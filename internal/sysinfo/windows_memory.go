//go:build windows

package sysinfo

import (
	"fmt"
	"strings"
	"unsafe"

	"github.com/Git1946/MemScope/internal/model"
)

func collectWindowsMemory(processes []model.ProcessInfo) model.MemoryOverview {
	var ms memoryStatusEx
	ms.Length = uint32(unsafe.Sizeof(ms))
	procGlobalMemoryStatusEx.Call(uintptr(unsafe.Pointer(&ms)))

	var installedKB uint64
	if err := procGetPhysicallyInstalledSystemMem.Find(); err == nil {
		procGetPhysicallyInstalledSystemMem.Call(uintptr(unsafe.Pointer(&installedKB)))
	}
	installedBytes := installedKB * 1024
	if installedBytes < ms.TotalPhys {
		installedBytes = ms.TotalPhys
	}
	hwReserved := uint64(0)
	if installedBytes > ms.TotalPhys {
		hwReserved = installedBytes - ms.TotalPhys
	}

	var pi performanceInformation
	pi.Cb = uint32(unsafe.Sizeof(pi))
	r1, _, _ := procK32GetPerformanceInfo.Call(uintptr(unsafe.Pointer(&pi)), uintptr(pi.Cb))
	if r1 == 0 {
		procPsapiGetPerformanceInfo.Call(uintptr(unsafe.Pointer(&pi)), uintptr(pi.Cb))
	}

	pageSize := uint64(pi.PageSize)
	if pageSize == 0 {
		pageSize = 4096
	}

	totalPhys := ms.TotalPhys
	if totalPhys == 0 && pi.PhysicalTotal > 0 {
		totalPhys = uint64(pi.PhysicalTotal) * pageSize
	}
	availPhys := ms.AvailPhys
	if availPhys == 0 && pi.PhysicalAvailable > 0 {
		availPhys = uint64(pi.PhysicalAvailable) * pageSize
	}
	usedPhys := uint64(0)
	if totalPhys > availPhys {
		usedPhys = totalPhys - availPhys
	}

	commitTotal := uint64(pi.CommitTotal) * pageSize
	commitLimit := uint64(pi.CommitLimit) * pageSize
	pagedPool := uint64(pi.KernelPaged) * pageSize
	nonPagedPool := uint64(pi.KernelNonpaged) * pageSize
	cachedBytes := uint64(pi.SystemCache) * pageSize

	// Query exact Standby, Modified, and Free page counts via NtQuerySystemInformation(SystemMemoryListInformation).
	var standbyBytes, modifiedBytes, freeBytes uint64
	var memList systemMemoryListInformation
	var retLen uint32
	status, _, _ := procNtQuerySystemInformation.Call(
		uintptr(sysInfoClassMemoryList),
		uintptr(unsafe.Pointer(&memList)),
		unsafe.Sizeof(memList),
		uintptr(unsafe.Pointer(&retLen)),
	)
	if status == 0 {
		var standbyPages uintptr
		for _, p := range memList.PageCountByPriority {
			standbyPages += p
		}
		standbyBytes = uint64(standbyPages) * pageSize
		modifiedBytes = uint64(memList.ModifiedPageCount+memList.ModifiedNoWritePageCount) * pageSize
		freeBytes = uint64(memList.FreePageCount+memList.ZeroPageCount) * pageSize
		// Task Manager's "Cached" = Standby + Modified
		cachedBytes = standbyBytes + modifiedBytes
	} else {
		// Fallback estimate if privilege wasn't available
		if cachedBytes > availPhys {
			standbyBytes = availPhys / 2
		} else {
			standbyBytes = cachedBytes
		}
		if availPhys > standbyBytes {
			freeBytes = availPhys - standbyBytes
		}
	}

	// Sum process private working set and extract MemCompression store size.
	var procPrivateSum uint64
	var compressedBytes uint64
	var sharedSum uint64
	for _, p := range processes {
		lower := strings.ToLower(p.Name)
		if lower == "memory compression" || lower == "memcompression" {
			// Memory Compression process's working set represents the compressed store
			if p.PrivateWorkingSet > 0 {
				compressedBytes += p.PrivateWorkingSet
			} else {
				compressedBytes += p.WorkingSet
			}
			continue
		}
		if p.PID == 0 {
			continue
		}
		procPrivateSum += p.PrivateWorkingSet
		sharedSum += p.SharedWorkingSet
	}

	// Estimate unique shared/mapped memory conservatively so breakdown sums cleanly to UsedBytes.
	// Note: SharedWorkingSet summed across processes double-counts shared DLLs; we cap it against remaining used RAM.
	accounted := procPrivateSum + compressedBytes + nonPagedPool + pagedPool
	var sharedEst, otherKernel uint64
	if usedPhys > accounted {
		remaining := usedPhys - accounted
		// Roughly estimate unique mapped DLLs/shared memory as min(sharedSum/4, remaining*0.45)
		candidateShared := sharedSum / 4
		maxShared := uint64(float64(remaining) * 0.45)
		if candidateShared > maxShared {
			candidateShared = maxShared
		}
		sharedEst = candidateShared
		otherKernel = remaining - sharedEst
	}

	// Hidden memory = UsedBytes minus what the user sees summed in Task Manager's Processes tab.
	hiddenBytes := uint64(0)
	if usedPhys > procPrivateSum {
		hiddenBytes = usedPhys - procPrivateSum
	}

	usagePct := 0.0
	if totalPhys > 0 {
		usagePct = float64(usedPhys) * 100.0 / float64(totalPhys)
	}

	ov := model.MemoryOverview{
		InstalledBytes:    installedBytes,
		TotalPhysBytes:    totalPhys,
		UsedBytes:         usedPhys,
		AvailableBytes:    availPhys,
		UsagePercent:      usagePct,
		CommitTotalBytes:  commitTotal,
		CommitLimitBytes:  commitLimit,
		CachedBytes:       cachedBytes,
		CompressedBytes:   compressedBytes,
		PagedPoolBytes:    pagedPool,
		NonPagedPoolBytes: nonPagedPool,
		HardwareReserved:  hwReserved,
		ProcessCount:      pi.ProcessCount,
		ThreadCount:       pi.ThreadCount,
		HandleCount:       pi.HandleCount,
		PageSize:          pageSize,
		HiddenMemoryBytes: hiddenBytes,
		Breakdown: model.MemoryBreakdown{
			ProcessPrivateBytes:   procPrivateSum,
			ProcessSharedBytes:    sharedEst,
			CompressedBytes:       compressedBytes,
			KernelNonPagedBytes:   nonPagedPool,
			KernelPagedBytes:      pagedPool,
			DriverAndSystemOther:  otherKernel,
			ModifiedBytes:         modifiedBytes,
			StandbyBytes:          standbyBytes,
			FreeBytes:             freeBytes,
			HardwareReservedBytes: hwReserved,
		},
	}

	// Detect Non-Paged Pool anomaly (> 500 MB)
	const mb = 1024 * 1024
	if nonPagedPool >= 500*mb {
		ov.NonPagedAnomaly = true
		ov.NonPagedAnomalyHint = fmt.Sprintf(
			"当前非分页缓冲池高达 %.0f MB（正常空载约 200~350 MB）。非分页池属于内核不可换出内存，常见元凶为企业安全/SASE/杀毒过滤驱动、虚拟网卡驱动或显卡驱动内存泄漏，请切换到「内核驱动池排查」定位具体驱动。",
			float64(nonPagedPool)/float64(mb),
		)
	}

	return ov
}
