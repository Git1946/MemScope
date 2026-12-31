//go:build windows

package sysinfo

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"unsafe"

	"github.com/Git1946/MemScope/internal/analyzer"
	"github.com/Git1946/MemScope/internal/model"
)

func collectWindowsPoolReport(isAdmin bool) (model.PoolReport, error) {
	report := model.PoolReport{
		RequiresAdminNotice: !isAdmin,
	}

	// 1. Enumerate loaded kernel drivers (.sys)
	drivers := enumerateLoadedDrivers()
	var thirdParty []model.DriverInfo
	for _, d := range drivers {
		if d.IsThirdParty {
			thirdParty = append(thirdParty, d)
		}
	}
	report.ThirdPartyDrivers = thirdParty

	// 2. Query NtQuerySystemInformation(SystemPoolTagInformation = 22)
	buf, err := querySystemPoolTagBuffer()
	if err != nil {
		report.Summary = fmt.Sprintf("未能读取内核缓冲池标签（%v），请确保以管理员权限运行。", err)
		return report, nil
	}

	if len(buf) < int(unsafe.Offsetof(systemPoolTagInformation{}.TagInfo)) {
		return report, nil
	}

	info := (*systemPoolTagInformation)(unsafe.Pointer(&buf[0]))
	count := int(info.Count)
	baseOff := unsafe.Offsetof(systemPoolTagInformation{}.TagInfo)
	entrySize := unsafe.Sizeof(systemPoolTag{})
	maxCount := int((uintptr(len(buf)) - baseOff) / entrySize)
	if count > maxCount {
		count = maxCount
	}
	report.TagCount = count

	tags := make([]model.PoolTagInfo, 0, count)
	var totalNP, totalP uint64
	entries := unsafe.Slice((*systemPoolTag)(unsafe.Pointer(&buf[baseOff])), count)

	for _, e := range entries {
		np := uint64(e.NonPagedUsed)
		p := uint64(e.PagedUsed)
		totalNP += np
		totalP += p
		if np+p < 512*1024 { // ignore tiny tags < 512 KB to keep list focused
			continue
		}
		tagStr := sanitizePoolTag(e.Tag)
		npAllocs := uint64(0)
		if e.NonPagedAllocs > e.NonPagedFrees {
			npAllocs = uint64(e.NonPagedAllocs - e.NonPagedFrees)
		}
		pAllocs := uint64(0)
		if e.PagedAllocs > e.PagedFrees {
			pAllocs = uint64(e.PagedAllocs - e.PagedFrees)
		}

		ti := model.PoolTagInfo{
			Tag:            tagStr,
			NonPagedBytes:  np,
			PagedBytes:     p,
			TotalBytes:     np + p,
			NonPagedAllocs: npAllocs,
			PagedAllocs:    pAllocs,
		}
		analyzer.EnrichPoolTag(&ti)
		tags = append(tags, ti)
	}

	report.TotalNonPagedBytes = totalNP
	report.TotalPagedBytes = totalP

	// Sort primarily by NonPagedBytes descending (since NonPaged is unswappable & the main leak culprit), then TotalBytes
	sort.Slice(tags, func(i, j int) bool {
		if tags[i].NonPagedBytes != tags[j].NonPagedBytes {
			return tags[i].NonPagedBytes > tags[j].NonPagedBytes
		}
		return tags[i].TotalBytes > tags[j].TotalBytes
	})

	if len(tags) > 40 {
		tags = tags[:40]
	}

	// 3. For top large/unknown tags (> 8 MB), scan loaded 3rd-party .sys binaries (like poolmon + findstr)
	const scanThreshold = 8 * 1024 * 1024
	var unknownTags []int
	for i := range tags {
		if i < 15 && tags[i].TotalBytes >= scanThreshold && (tags[i].DriverGuess == "" || tags[i].Category == "未知/第三方驱动") {
			unknownTags = append(unknownTags, i)
		}
	}
	if len(unknownTags) > 0 && len(thirdParty) > 0 {
		matchTagsAgainstDrivers(tags, unknownTags, thirdParty)
	}

	report.TopTags = tags
	report.Summary = analyzer.BuildPoolSummary(&report)
	return report, nil
}

func sanitizePoolTag(raw [4]byte) string {
	out := make([]byte, 4)
	for i, b := range raw {
		if b >= 0x20 && b <= 0x7E {
			out[i] = b
		} else {
			out[i] = '.'
		}
	}
	return string(out)
}

func querySystemPoolTagBuffer() ([]byte, error) {
	size := uint32(256 * 1024)
	for attempt := 0; attempt < 8; attempt++ {
		buf := make([]byte, size)
		var retLen uint32
		status, _, _ := procNtQuerySystemInformation.Call(
			uintptr(sysInfoClassPoolTag),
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
				size = retLen + 64*1024
			} else {
				size *= 2
			}
			continue
		}
		return nil, fmt.Errorf("NtQuerySystemInformation(PoolTag) failed: 0x%08x", uint32(status))
	}
	return nil, fmt.Errorf("NtQuerySystemInformation(PoolTag) buffer retry exhausted")
}

func enumerateLoadedDrivers() []model.DriverInfo {
	var needed uint32
	procK32EnumDeviceDrivers.Call(0, 0, uintptr(unsafe.Pointer(&needed)))
	if needed == 0 {
		return nil
	}
	ptrSize := unsafe.Sizeof(uintptr(0))
	count := int(uintptr(needed)/ptrSize) + 32
	addrs := make([]uintptr, count)
	r1, _, _ := procK32EnumDeviceDrivers.Call(
		uintptr(unsafe.Pointer(&addrs[0])),
		uintptr(count)*ptrSize,
		uintptr(unsafe.Pointer(&needed)),
	)
	if r1 == 0 {
		return nil
	}
	actual := int(uintptr(needed) / ptrSize)
	if actual > len(addrs) {
		actual = len(addrs)
	}

	winDir := os.Getenv("SystemRoot")
	if winDir == "" {
		winDir = `C:\Windows`
	}

	drivers := make([]model.DriverInfo, 0, actual)
	for i := 0; i < actual; i++ {
		if addrs[i] == 0 {
			continue
		}
		var pathBuf [512]uint16
		n, _, _ := procK32GetDeviceDriverFileNameW.Call(
			addrs[i],
			uintptr(unsafe.Pointer(&pathBuf[0])),
			uintptr(len(pathBuf)),
		)
		if n == 0 {
			continue
		}
		rawPath := syscall.UTF16ToString(pathBuf[:n])
		resolvedPath := normalizeDriverPath(rawPath, winDir)
		name := filepath.Base(resolvedPath)

		meta := readFileVersionMeta(resolvedPath)
		lowerCo := strings.ToLower(meta.CompanyName)
		isMS := strings.Contains(lowerCo, "microsoft")
		isThirdParty := !isMS && !strings.EqualFold(name, "ntoskrnl.exe") && !strings.EqualFold(name, "hal.dll")

		drivers = append(drivers, model.DriverInfo{
			Name:         name,
			Path:         resolvedPath,
			Company:      meta.CompanyName,
			Description:  meta.FileDescription,
			IsThirdParty: isThirdParty,
			BaseAddress:  fmt.Sprintf("0x%X", addrs[i]),
		})
	}
	return drivers
}

func normalizeDriverPath(rawPath, winDir string) string {
	p := rawPath
	lower := strings.ToLower(p)
	if strings.HasPrefix(lower, `\systemroot\`) {
		p = filepath.Join(winDir, p[len(`\systemroot\`):])
	} else if strings.HasPrefix(lower, `\??\`) {
		p = p[4:]
	} else if strings.HasPrefix(lower, `system32\`) {
		p = filepath.Join(winDir, p)
	}
	return p
}

func matchTagsAgainstDrivers(tags []model.PoolTagInfo, indices []int, drivers []model.DriverInfo) {
	// Read each 3rd-party .sys file once (cap at 24 MB per driver to stay fast & memory-light).
	const maxDriverFileBytes = 24 * 1024 * 1024

	// Prepare raw 4-byte tag needles (and trimmed variants)
	needles := make([][]byte, len(indices))
	for k, idx := range indices {
		needles[k] = []byte(tags[idx].Tag)
	}

	for _, drv := range drivers {
		if drv.Path == "" {
			continue
		}
		st, err := os.Stat(drv.Path)
		if err != nil || st.IsDir() || st.Size() == 0 || st.Size() > maxDriverFileBytes {
			continue
		}
		data, err := os.ReadFile(drv.Path)
		if err != nil {
			continue
		}
		for k, idx := range indices {
			needle := needles[k]
			if len(needle) == 4 && bytes.Contains(data, needle) {
				label := drv.Name
				if drv.Company != "" {
					label = fmt.Sprintf("%s (%s)", drv.Name, drv.Company)
				}
				tags[idx].MatchedFiles = append(tags[idx].MatchedFiles, label)
				if tags[idx].DriverGuess == "" {
					tags[idx].DriverGuess = drv.Name
					tags[idx].Category = "第三方驱动命中"
					if drv.Description != "" {
						tags[idx].Description = fmt.Sprintf("在已加载的第三方驱动 %s 中匹配到此 Pool Tag（%s - %s）", drv.Name, drv.Company, drv.Description)
					} else {
						tags[idx].Description = fmt.Sprintf("在已加载的第三方驱动 %s (%s) 中匹配到此 Pool Tag", drv.Name, drv.Company)
					}
					tags[idx].Advice = fmt.Sprintf("该内核池标签高度关联驱动 %s。如内存持续增长不释放，建议升级/重装对应软件，或测试关闭对应软件后观察非分页池是否回落。", drv.Name)
				}
			}
		}
	}
}
