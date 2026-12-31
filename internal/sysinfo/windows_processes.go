//go:build windows

package sysinfo

import (
	"fmt"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"github.com/Git1946/MemScope/internal/model"
)

type cpuSample struct {
	kernelUser int64
	createTime int64
}

type processCollector struct {
	mu           sync.Mutex
	prevSamples  map[uint32]cpuSample
	prevTime     time.Time
	versionCache map[string]fileVersionMeta
	cpuCount     int
}

func newProcessCollector() *processCollector {
	return &processCollector{
		prevSamples:  make(map[uint32]cpuSample),
		versionCache: make(map[string]fileVersionMeta),
		cpuCount:     getLogicalProcessorCount(),
	}
}

func (c *processCollector) collect() ([]model.ProcessInfo, error) {
	buf, err := querySystemProcessBuffer()
	if err != nil {
		return nil, err
	}

	svcMap := queryActiveServicesByPID()
	now := time.Now()

	c.mu.Lock()
	elapsed100ns := float64(now.Sub(c.prevTime).Nanoseconds()) / 100.0
	hasPrev := !c.prevTime.IsZero() && elapsed100ns > 100000 // > 10ms
	prevMap := c.prevSamples
	newSamples := make(map[uint32]cpuSample, 256)
	c.mu.Unlock()

	procs := make([]model.ProcessInfo, 0, 256)
	nameByPID := make(map[uint32]string, 256)
	createByPID := make(map[uint32]int64, 256)
	childrenMap := make(map[uint32][]uint32, 64)

	offset := uintptr(0)
	for {
		if offset+unsafe.Sizeof(systemProcessInformation{}) > uintptr(len(buf)) {
			break
		}
		spi := (*systemProcessInformation)(unsafe.Pointer(&buf[offset]))
		pid := uint32(spi.UniqueProcessId)
		ppid := uint32(spi.InheritedFromUniqueProcessId)

		name := unicodeStringToGo(spi.ImageName)
		if pid == 0 {
			name = "System Idle Process"
		} else if pid == 4 && name == "" {
			name = "System"
		}

		// Detect suspended state (e.g. suspended UWP apps): all threads in Waiting(5) & WaitReason=Suspended(5).
		isSuspended := false
		if spi.NumberOfThreads > 0 && pid > 4 {
			threadBase := offset + unsafe.Sizeof(systemProcessInformation{})
			threadSize := unsafe.Sizeof(systemThreadInformation{})
			allSuspended := true
			for i := uint32(0); i < spi.NumberOfThreads; i++ {
				tOff := threadBase + uintptr(i)*threadSize
				if tOff+threadSize > uintptr(len(buf)) {
					allSuspended = false
					break
				}
				ti := (*systemThreadInformation)(unsafe.Pointer(&buf[tOff]))
				if ti.ThreadState != 5 || ti.WaitReason != 5 {
					allSuspended = false
					break
				}
			}
			isSuspended = allSuspended
		}

		// CPU % delta
		totalKU := spi.KernelTime + spi.UserTime
		newSamples[pid] = cpuSample{kernelUser: totalKU, createTime: spi.CreateTime}
		cpuPct := 0.0
		if hasPrev && pid != 0 {
			if prev, ok := prevMap[pid]; ok && prev.createTime == spi.CreateTime && totalKU >= prev.kernelUser {
				delta := float64(totalKU - prev.kernelUser)
				cpuPct = (delta / (elapsed100ns * float64(c.cpuCount))) * 100.0
				if cpuPct > 100 {
					cpuPct = 100
				}
			}
		}

		privWS := uint64(0)
		if spi.WorkingSetPrivateSize > 0 {
			privWS = uint64(spi.WorkingSetPrivateSize)
		}
		ws := uint64(spi.WorkingSetSize)
		if privWS == 0 && ws > 0 && (strings.EqualFold(name, "Memory Compression") || pid == 4) {
			privWS = ws
		}
		sharedWS := uint64(0)
		if ws > privWS {
			sharedWS = ws - privWS
		}
		commit := uint64(spi.PrivatePageCount)
		if commit == 0 {
			commit = uint64(spi.PagefileUsage)
		}

		p := model.ProcessInfo{
			PID:               pid,
			ParentPID:         ppid,
			Name:              name,
			PrivateWorkingSet: privWS,
			WorkingSet:        ws,
			SharedWorkingSet:  sharedWS,
			CommitSize:        commit,
			PagedPoolUsage:    uint64(spi.QuotaPagedPoolUsage),
			NonPagedPoolUsage: uint64(spi.QuotaNonPagedPoolUsage),
			CPUPercent:        cpuPct,
			ThreadCount:       spi.NumberOfThreads,
			HandleCount:       spi.HandleCount,
			SessionID:         spi.SessionId,
			IsSuspended:       isSuspended,
			Services:          svcMap[pid],
		}

		// Query full image path, username, protection level, and file version info.
		if pid > 4 {
			c.enrichProcessDetails(&p)
		} else if pid == 4 {
			p.UserName = "SYSTEM"
			p.IsSystemAccount = true
			p.CompanyName = "Microsoft Corporation"
			p.FileDescription = "NT Kernel & System"
		}

		nameByPID[pid] = name
		createByPID[pid] = spi.CreateTime
		if pid != 0 {
			procs = append(procs, p)
		}

		if spi.NextEntryOffset == 0 {
			break
		}
		offset += uintptr(spi.NextEntryOffset)
	}

	c.mu.Lock()
	c.prevSamples = newSamples
	c.prevTime = now
	c.mu.Unlock()

	// Build verified parent-child relationships (ensure parent wasn't recycled after child started).
	for i := range procs {
		ppid := procs[i].ParentPID
		if ppid == 0 || ppid == procs[i].PID {
			continue
		}
		if pName, ok := nameByPID[ppid]; ok {
			pCreate := createByPID[ppid]
			cCreate := createByPID[procs[i].PID]
			if pCreate == 0 || cCreate == 0 || pCreate <= cCreate {
				procs[i].ParentName = pName
				childrenMap[ppid] = append(childrenMap[ppid], procs[i].PID)
			}
		}
	}
	for i := range procs {
		if kids := childrenMap[procs[i].PID]; len(kids) > 0 {
			procs[i].ChildPIDs = kids
		}
	}

	return procs, nil
}

func (c *processCollector) enrichProcessDetails(p *model.ProcessInfo) {
	h, err := syscall.OpenProcess(processQueryLimitedInformation, false, p.PID)
	if err != nil {
		return
	}
	defer syscall.CloseHandle(h)

	// 1. Full executable path
	var pathBuf [1024]uint16
	pathLen := uint32(len(pathBuf))
	r1, _, _ := procQueryFullProcessImageNameW.Call(
		uintptr(h),
		0,
		uintptr(unsafe.Pointer(&pathBuf[0])),
		uintptr(unsafe.Pointer(&pathLen)),
	)
	if r1 != 0 && pathLen > 0 {
		p.ExePath = syscall.UTF16ToString(pathBuf[:pathLen])
	}

	// 2. User account name
	p.UserName = queryProcessUserName(h)
	upperUser := strings.ToUpper(p.UserName)
	if upperUser == "SYSTEM" || upperUser == "LOCAL SERVICE" || upperUser == "NETWORK SERVICE" || strings.HasPrefix(upperUser, "DWM-") || strings.HasPrefix(upperUser, "UMFD-") {
		p.IsSystemAccount = true
	}

	// 3. Process Protection Level (PPL / Protected Process)
	var protByte byte
	var retLen uint32
	status, _, _ := procNtQueryInformationProcess.Call(
		uintptr(h),
		uintptr(processProtectionInformation),
		uintptr(unsafe.Pointer(&protByte)),
		1,
		uintptr(unsafe.Pointer(&retLen)),
	)
	if status == 0 && protByte != 0 {
		protType := protByte & 0x07
		signer := (protByte >> 4) & 0x0F
		if protType != 0 {
			p.IsProtected = true
			p.ProtectionLevel = describeProtection(protType, signer)
		}
	}

	// 4. Cached File Version Info (CompanyName + FileDescription)
	if p.ExePath != "" {
		c.mu.Lock()
		meta, ok := c.versionCache[p.ExePath]
		c.mu.Unlock()
		if !ok {
			meta = readFileVersionMeta(p.ExePath)
			c.mu.Lock()
			c.versionCache[p.ExePath] = meta
			c.mu.Unlock()
		}
		p.CompanyName = meta.CompanyName
		p.FileDescription = meta.FileDescription
	}
}

func describeProtection(protType, signer byte) string {
	typeStr := "Protected"
	if protType == 1 {
		typeStr = "PPL (受保护轻型进程)"
	} else if protType == 2 {
		typeStr = "PP (内核受保护进程)"
	}
	signerNames := map[byte]string{
		1: "Authenticode",
		2: "CodeGen",
		3: "Antimalware (反恶意软件保护)",
		4: "Lsa (本地安全机构)",
		5: "Windows",
		6: "WinTcb (系统可信核心)",
		7: "WinSystem",
	}
	if s, ok := signerNames[signer]; ok {
		return fmt.Sprintf("%s - %s", typeStr, s)
	}
	return typeStr
}

func queryProcessUserName(h syscall.Handle) string {
	var token syscall.Handle
	r1, _, _ := procOpenProcessToken.Call(
		uintptr(h),
		uintptr(tokenQuery),
		uintptr(unsafe.Pointer(&token)),
	)
	if r1 == 0 {
		return ""
	}
	defer syscall.CloseHandle(token)

	var needed uint32
	procGetTokenInformation.Call(uintptr(token), uintptr(tokenUserClass), 0, 0, uintptr(unsafe.Pointer(&needed)))
	if needed == 0 || needed > 65536 {
		return ""
	}
	buf := make([]byte, needed)
	r1, _, _ = procGetTokenInformation.Call(
		uintptr(token),
		uintptr(tokenUserClass),
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(needed),
		uintptr(unsafe.Pointer(&needed)),
	)
	if r1 == 0 {
		return ""
	}

	// TOKEN_USER starts with SID_AND_ATTRIBUTES { PSID Sid; DWORD Attributes; }
	sidPtr := *(*uintptr)(unsafe.Pointer(&buf[0]))
	if sidPtr == 0 {
		return ""
	}

	var nameBuf [256]uint16
	var domBuf [256]uint16
	nameLen := uint32(len(nameBuf))
	domLen := uint32(len(domBuf))
	var sidUse uint32
	r1, _, _ = procLookupAccountSidW.Call(
		0,
		sidPtr,
		uintptr(unsafe.Pointer(&nameBuf[0])),
		uintptr(unsafe.Pointer(&nameLen)),
		uintptr(unsafe.Pointer(&domBuf[0])),
		uintptr(unsafe.Pointer(&domLen)),
		uintptr(unsafe.Pointer(&sidUse)),
	)
	if r1 == 0 {
		return ""
	}
	return syscall.UTF16ToString(nameBuf[:nameLen])
}

func querySystemProcessBuffer() ([]byte, error) {
	size := uint32(512 * 1024)
	for attempt := 0; attempt < 8; attempt++ {
		buf := make([]byte, size)
		var retLen uint32
		status, _, _ := procNtQuerySystemInformation.Call(
			uintptr(sysInfoClassProcess),
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(size),
			uintptr(unsafe.Pointer(&retLen)),
		)
		if status == 0 {
			if retLen > 0 && retLen <= size {
				return buf[:retLen], nil
			}
			return buf, nil
		}
		if uint32(status) == statusInfoLengthMismatch || uint32(status) == statusBufferTooSmall {
			if retLen > size {
				size = retLen + 128*1024
			} else {
				size *= 2
			}
			continue
		}
		return nil, fmt.Errorf("NtQuerySystemInformation(Process) failed: 0x%08x", uint32(status))
	}
	return nil, fmt.Errorf("NtQuerySystemInformation(Process) buffer retry exhausted")
}

func queryActiveServicesByPID() map[uint32][]model.ServiceInfo {
	result := make(map[uint32][]model.ServiceInfo)
	scm, _, _ := procOpenSCManagerW.Call(0, 0, uintptr(scManagerEnumerateService|scManagerConnect))
	if scm == 0 {
		return result
	}
	defer procCloseServiceHandle.Call(scm)

	var bytesNeeded, servicesReturned, resumeHandle uint32
	procEnumServicesStatusExW.Call(
		scm,
		uintptr(scEnumProcessInfo),
		uintptr(serviceWin32),
		uintptr(serviceActive),
		0,
		0,
		uintptr(unsafe.Pointer(&bytesNeeded)),
		uintptr(unsafe.Pointer(&servicesReturned)),
		uintptr(unsafe.Pointer(&resumeHandle)),
		0,
	)
	if bytesNeeded == 0 {
		return result
	}
	buf := make([]byte, bytesNeeded+4096)
	r1, _, _ := procEnumServicesStatusExW.Call(
		scm,
		uintptr(scEnumProcessInfo),
		uintptr(serviceWin32),
		uintptr(serviceActive),
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(len(buf)),
		uintptr(unsafe.Pointer(&bytesNeeded)),
		uintptr(unsafe.Pointer(&servicesReturned)),
		uintptr(unsafe.Pointer(&resumeHandle)),
		0,
	)
	if r1 == 0 || servicesReturned == 0 {
		return result
	}

	entries := unsafe.Slice((*enumServiceStatusProcess)(unsafe.Pointer(&buf[0])), servicesReturned)
	for _, e := range entries {
		pid := e.ServiceStatusProcess.ProcessId
		if pid == 0 {
			continue
		}
		name := utf16PtrToString(e.ServiceName)
		display := utf16PtrToString(e.DisplayName)
		startType := queryServiceStartType(scm, name)
		result[pid] = append(result[pid], model.ServiceInfo{
			Name:        name,
			DisplayName: display,
			State:       "running",
			StartType:   startType,
			CanStop:     (e.ServiceStatusProcess.ControlsAccepted & serviceAcceptStop) != 0,
		})
	}
	return result
}

func queryServiceStartType(scm uintptr, name string) string {
	namePtr, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return "unknown"
	}
	svc, _, _ := procOpenServiceW.Call(scm, uintptr(unsafe.Pointer(namePtr)), uintptr(serviceQueryConfig))
	if svc == 0 {
		return "unknown"
	}
	defer procCloseServiceHandle.Call(svc)

	var needed uint32
	procQueryServiceConfigW.Call(svc, 0, 0, uintptr(unsafe.Pointer(&needed)))
	if needed == 0 || needed > 65536 {
		return "unknown"
	}
	buf := make([]byte, needed)
	r1, _, _ := procQueryServiceConfigW.Call(
		svc,
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(needed),
		uintptr(unsafe.Pointer(&needed)),
	)
	if r1 == 0 {
		return "unknown"
	}
	cfg := (*queryServiceConfig)(unsafe.Pointer(&buf[0]))
	switch cfg.StartType {
	case serviceAutoStart:
		return "auto"
	case serviceDemandStart:
		return "manual"
	case serviceDisabled:
		return "disabled"
	default:
		return "other"
	}
}
