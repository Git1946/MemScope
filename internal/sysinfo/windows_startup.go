//go:build windows

package sysinfo

import (
	"encoding/base64"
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

const (
	regRunPath         = `Software\Microsoft\Windows\CurrentVersion\Run`
	regRunWow64Path    = `Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run`
	regApprovedRunPath = `Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run`
	regApproved32Path  = `Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run32`
)

func collectWindowsStartupItems(procs []model.ProcessInfo) []model.StartupItem {
	runningByExe := make(map[string]uint64)
	for _, p := range procs {
		runningByExe[strings.ToLower(p.Name)] += p.PrivateWorkingSet
	}

	var items []model.StartupItem

	// 1. Registry Run keys (HKCU, HKLM, HKLM WOW6432)
	items = append(items, readRegistryRunKey(hkeyCurrentUser, "HKCU", regRunPath, regApprovedRunPath, "当前用户注册表 (HKCU Run)", runningByExe)...)
	items = append(items, readRegistryRunKey(hkeyLocalMachine, "HKLM", regRunPath, regApprovedRunPath, "系统级注册表 (HKLM Run)", runningByExe)...)
	items = append(items, readRegistryRunKey(hkeyLocalMachine, "HKLM32", regRunWow64Path, regApproved32Path, "32位系统注册表 (WOW64 Run)", runningByExe)...)

	// 2. Startup Folders
	if appData := os.Getenv("APPDATA"); appData != "" {
		dir := filepath.Join(appData, `Microsoft\Windows\Start Menu\Programs\Startup`)
		items = append(items, readStartupFolder(dir, "用户启动文件夹", runningByExe)...)
	}
	if progData := os.Getenv("ProgramData"); progData != "" {
		dir := filepath.Join(progData, `Microsoft\Windows\Start Menu\Programs\Startup`)
		items = append(items, readStartupFolder(dir, "公共启动文件夹", runningByExe)...)
	}

	// 3. Third-party Auto-Start Windows Services (major hidden cause of idle RAM!)
	items = append(items, readThirdPartyAutoServices(runningByExe)...)

	// Sort: enabled & running first, then by memory desc
	sort.Slice(items, func(i, j int) bool {
		if items[i].Enabled != items[j].Enabled {
			return items[i].Enabled
		}
		if items[i].RunningMem != items[j].RunningMem {
			return items[i].RunningMem > items[j].RunningMem
		}
		return strings.ToLower(items[i].Name) < strings.ToLower(items[j].Name)
	})
	return items
}

func readRegistryRunKey(root uintptr, rootTag, runSubKey, approvedSubKey, label string, runningByExe map[string]uint64) []model.StartupItem {
	var hKey uintptr
	subPtr, _ := syscall.UTF16PtrFromString(runSubKey)
	r1, _, _ := procRegOpenKeyExW.Call(root, uintptr(unsafe.Pointer(subPtr)), 0, uintptr(keyRead), uintptr(unsafe.Pointer(&hKey)))
	if r1 != 0 {
		return nil
	}
	defer procRegCloseKey.Call(hKey)

	approved := readStartupApprovedMap(root, approvedSubKey)
	var items []model.StartupItem

	for idx := uint32(0); ; idx++ {
		var nameBuf [260]uint16
		nameLen := uint32(len(nameBuf))
		var valType uint32
		var dataBuf [2048]byte
		dataLen := uint32(len(dataBuf))

		ret, _, _ := procRegEnumValueW.Call(
			hKey,
			uintptr(idx),
			uintptr(unsafe.Pointer(&nameBuf[0])),
			uintptr(unsafe.Pointer(&nameLen)),
			0,
			uintptr(unsafe.Pointer(&valType)),
			uintptr(unsafe.Pointer(&dataBuf[0])),
			uintptr(unsafe.Pointer(&dataLen)),
		)
		if ret != 0 {
			break
		}
		if valType != regSZ && valType != regExpandSZ {
			continue
		}
		valName := syscall.UTF16ToString(nameBuf[:nameLen])
		u16Len := int(dataLen / 2)
		if u16Len <= 0 {
			continue
		}
		cmd := syscall.UTF16ToString(unsafe.Slice((*uint16)(unsafe.Pointer(&dataBuf[0])), u16Len))
		exePath := extractExeFromCommand(cmd)
		exeName := filepath.Base(exePath)
		meta := readFileVersionMeta(exePath)

		enabled := true
		if flag, ok := approved[strings.ToLower(valName)]; ok {
			enabled = flag
		}

		mem := runningByExe[strings.ToLower(exeName)]
		rawID := fmt.Sprintf("reg|%s|%s|%s", rootTag, approvedSubKey, valName)
		id := base64.RawURLEncoding.EncodeToString([]byte(rawID))

		dummyProc := model.ProcessInfo{
			Name:            exeName,
			ExePath:         exePath,
			CompanyName:     meta.CompanyName,
			FileDescription: meta.FileDescription,
		}
		assess := analyzer.AssessProcess(dummyProc, nil)

		items = append(items, model.StartupItem{
			ID:          id,
			Name:        valName,
			Command:     cmd,
			ExeName:     exeName,
			Location:    label,
			RawLocation: rawID,
			Enabled:     enabled,
			IsRunning:   mem > 0,
			RunningMem:  mem,
			Publisher:   meta.CompanyName,
			Assessment:  assess,
		})
	}
	return items
}

func readStartupApprovedMap(root uintptr, subKey string) map[string]bool {
	m := make(map[string]bool)
	var hKey uintptr
	subPtr, _ := syscall.UTF16PtrFromString(subKey)
	r1, _, _ := procRegOpenKeyExW.Call(root, uintptr(unsafe.Pointer(subPtr)), 0, uintptr(keyRead), uintptr(unsafe.Pointer(&hKey)))
	if r1 != 0 {
		return m
	}
	defer procRegCloseKey.Call(hKey)

	for idx := uint32(0); ; idx++ {
		var nameBuf [260]uint16
		nameLen := uint32(len(nameBuf))
		var valType uint32
		var dataBuf [32]byte
		dataLen := uint32(len(dataBuf))
		ret, _, _ := procRegEnumValueW.Call(
			hKey,
			uintptr(idx),
			uintptr(unsafe.Pointer(&nameBuf[0])),
			uintptr(unsafe.Pointer(&nameLen)),
			0,
			uintptr(unsafe.Pointer(&valType)),
			uintptr(unsafe.Pointer(&dataBuf[0])),
			uintptr(unsafe.Pointer(&dataLen)),
		)
		if ret != 0 {
			break
		}
		if valType == regBinary && dataLen >= 1 {
			name := strings.ToLower(syscall.UTF16ToString(nameBuf[:nameLen]))
			// Windows StartupApproved convention: first byte 0x02 or 0x06 = enabled; 0x03 or odd = disabled
			m[name] = (dataBuf[0] == 0x02 || dataBuf[0] == 0x06 || dataBuf[0] == 0x00)
		}
	}
	return m
}

func readStartupFolder(dir, label string, runningByExe map[string]uint64) []model.StartupItem {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var items []model.StartupItem
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		lower := strings.ToLower(name)
		if lower == "desktop.ini" {
			continue
		}
		enabled := !strings.HasSuffix(lower, ".disabled")
		cleanName := strings.TrimSuffix(name, ".disabled")
		exeGuess := strings.TrimSuffix(cleanName, filepath.Ext(cleanName)) + ".exe"
		mem := runningByExe[strings.ToLower(exeGuess)]
		fullPath := filepath.Join(dir, name)
		rawID := fmt.Sprintf("folder|%s", fullPath)
		id := base64.RawURLEncoding.EncodeToString([]byte(rawID))

		dummy := model.ProcessInfo{Name: exeGuess, ExePath: fullPath}
		items = append(items, model.StartupItem{
			ID:          id,
			Name:        cleanName,
			Command:     fullPath,
			ExeName:     cleanName,
			Location:    label,
			RawLocation: rawID,
			Enabled:     enabled,
			IsRunning:   mem > 0,
			RunningMem:  mem,
			Assessment:  analyzer.AssessProcess(dummy, nil),
		})
	}
	return items
}

func readThirdPartyAutoServices(runningByExe map[string]uint64) []model.StartupItem {
	scm, _, _ := procOpenSCManagerW.Call(0, 0, uintptr(scManagerEnumerateService|scManagerConnect))
	if scm == 0 {
		return nil
	}
	defer procCloseServiceHandle.Call(scm)

	var bytesNeeded, servicesReturned, resumeHandle uint32
	procEnumServicesStatusExW.Call(
		scm,
		uintptr(scEnumProcessInfo),
		uintptr(serviceWin32),
		uintptr(serviceStateAll),
		0, 0,
		uintptr(unsafe.Pointer(&bytesNeeded)),
		uintptr(unsafe.Pointer(&servicesReturned)),
		uintptr(unsafe.Pointer(&resumeHandle)),
		0,
	)
	if bytesNeeded == 0 {
		return nil
	}
	buf := make([]byte, bytesNeeded+4096)
	r1, _, _ := procEnumServicesStatusExW.Call(
		scm,
		uintptr(scEnumProcessInfo),
		uintptr(serviceWin32),
		uintptr(serviceStateAll),
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(len(buf)),
		uintptr(unsafe.Pointer(&bytesNeeded)),
		uintptr(unsafe.Pointer(&servicesReturned)),
		uintptr(unsafe.Pointer(&resumeHandle)),
		0,
	)
	if r1 == 0 || servicesReturned == 0 {
		return nil
	}

	entries := unsafe.Slice((*enumServiceStatusProcess)(unsafe.Pointer(&buf[0])), servicesReturned)
	var items []model.StartupItem

	for _, e := range entries {
		svcName := utf16PtrToString(e.ServiceName)
		displayName := utf16PtrToString(e.DisplayName)
		cfg := queryFullServiceConfig(scm, svcName)
		if cfg == nil {
			continue
		}
		// Only show Auto-Start or Manual services that are third-party (non-Windows System32 svchost)
		if cfg.startType != serviceAutoStart && cfg.startType != serviceDemandStart {
			continue
		}
		exePath := extractExeFromCommand(cfg.binaryPath)
		exeName := filepath.Base(exePath)
		if strings.EqualFold(exeName, "svchost.exe") || isWindowsSystemDir(exePath) {
			// Still include notable optional Windows background services if running? No, keep startup list clean for 3rd-party services + PC Manager
			lowerExe := strings.ToLower(exeName)
			if !strings.Contains(lowerExe, "mspcmanager") && !strings.Contains(strings.ToLower(svcName), "mspcmanager") {
				continue
			}
		}

		meta := readFileVersionMeta(exePath)
		isRunning := e.ServiceStatusProcess.CurrentState == serviceRunning
		mem := runningByExe[strings.ToLower(exeName)]
		rawID := fmt.Sprintf("svc|%s", svcName)
		id := base64.RawURLEncoding.EncodeToString([]byte(rawID))

		dummy := model.ProcessInfo{
			Name:            exeName,
			ExePath:         exePath,
			CompanyName:     meta.CompanyName,
			FileDescription: meta.FileDescription,
			Services: []model.ServiceInfo{{
				Name:        svcName,
				DisplayName: displayName,
				StartType:   startTypeStr(cfg.startType),
			}},
		}
		items = append(items, model.StartupItem{
			ID:          id,
			Name:        fmt.Sprintf("%s (%s)", displayName, svcName),
			Command:     cfg.binaryPath,
			ExeName:     exeName,
			Location:    "第三方后台服务 (Windows Service)",
			RawLocation: rawID,
			Enabled:     cfg.startType == serviceAutoStart,
			IsRunning:   isRunning,
			RunningMem:  mem,
			Publisher:   meta.CompanyName,
			Assessment:  analyzer.AssessProcess(dummy, nil),
		})
	}
	return items
}

type simpleSvcCfg struct {
	startType  uint32
	binaryPath string
}

func queryFullServiceConfig(scm uintptr, name string) *simpleSvcCfg {
	namePtr, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return nil
	}
	svc, _, _ := procOpenServiceW.Call(scm, uintptr(unsafe.Pointer(namePtr)), uintptr(serviceQueryConfig))
	if svc == 0 {
		return nil
	}
	defer procCloseServiceHandle.Call(svc)

	var needed uint32
	procQueryServiceConfigW.Call(svc, 0, 0, uintptr(unsafe.Pointer(&needed)))
	if needed == 0 || needed > 65536 {
		return nil
	}
	buf := make([]byte, needed)
	r1, _, _ := procQueryServiceConfigW.Call(svc, uintptr(unsafe.Pointer(&buf[0])), uintptr(needed), uintptr(unsafe.Pointer(&needed)))
	if r1 == 0 {
		return nil
	}
	cfg := (*queryServiceConfig)(unsafe.Pointer(&buf[0]))
	return &simpleSvcCfg{
		startType:  cfg.StartType,
		binaryPath: utf16PtrToString(cfg.BinaryPathName),
	}
}

func startTypeStr(st uint32) string {
	switch st {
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

func toggleWindowsStartupItem(id string, enabled bool) error {
	rawBytes, err := base64.RawURLEncoding.DecodeString(id)
	if err != nil {
		return fmt.Errorf("无效的自启项 ID")
	}
	raw := string(rawBytes)
	parts := strings.SplitN(raw, "|", 4)
	if len(parts) < 2 {
		return fmt.Errorf("无效的自启项格式")
	}

	switch parts[0] {
	case "reg":
		if len(parts) != 4 {
			return fmt.Errorf("注册表项格式错误")
		}
		rootTag, approvedSubKey, valName := parts[1], parts[2], parts[3]
		root := hkeyCurrentUser
		if rootTag == "HKLM" || rootTag == "HKLM32" {
			root = hkeyLocalMachine
		}
		return setStartupApprovedFlag(root, approvedSubKey, valName, enabled)

	case "folder":
		path := parts[1]
		if enabled && strings.HasSuffix(strings.ToLower(path), ".disabled") {
			newPath := path[:len(path)-len(".disabled")]
			return os.Rename(path, newPath)
		}
		if !enabled && !strings.HasSuffix(strings.ToLower(path), ".disabled") {
			return os.Rename(path, path+".disabled")
		}
		return nil

	case "svc":
		svcName := parts[1]
		targetStart := uint32(serviceDemandStart)
		if enabled {
			targetStart = serviceAutoStart
		}
		return setServiceStartType(svcName, targetStart)

	default:
		return fmt.Errorf("不支持的自启项类型: %s", parts[0])
	}
}

func setStartupApprovedFlag(root uintptr, subKey, valName string, enabled bool) error {
	var hKey uintptr
	var disp uint32
	subPtr, _ := syscall.UTF16PtrFromString(subKey)
	r1, _, _ := procRegCreateKeyExW.Call(
		root,
		uintptr(unsafe.Pointer(subPtr)),
		0, 0, 0,
		uintptr(keyWrite),
		0,
		uintptr(unsafe.Pointer(&hKey)),
		uintptr(unsafe.Pointer(&disp)),
	)
	if r1 != 0 {
		return fmt.Errorf("打开 StartupApproved 注册表键失败 (code=%d)，请确认具备管理员权限", r1)
	}
	defer procRegCloseKey.Call(hKey)

	// 12-byte StartupApproved value matching Windows Task Manager behavior:
	// 0x02 00..00 = Enabled; 0x03 00..00 = Disabled
	var data [12]byte
	if enabled {
		data[0] = 0x02
	} else {
		data[0] = 0x03
	}
	namePtr, _ := syscall.UTF16PtrFromString(valName)
	r1, _, _ = procRegSetValueExW.Call(
		hKey,
		uintptr(unsafe.Pointer(namePtr)),
		0,
		uintptr(regBinary),
		uintptr(unsafe.Pointer(&data[0])),
		uintptr(len(data)),
	)
	if r1 != 0 {
		return fmt.Errorf("写入 StartupApproved 失败 (code=%d)", r1)
	}
	return nil
}

func setServiceStartType(svcName string, startType uint32) error {
	scm, _, e1 := procOpenSCManagerW.Call(0, 0, uintptr(scManagerConnect))
	if scm == 0 {
		return fmt.Errorf("打开服务管理器失败: %v", e1)
	}
	defer procCloseServiceHandle.Call(scm)

	namePtr, _ := syscall.UTF16PtrFromString(svcName)
	svc, _, e1 := procOpenServiceW.Call(scm, uintptr(unsafe.Pointer(namePtr)), uintptr(serviceChangeConfig))
	if svc == 0 {
		return fmt.Errorf("无权修改服务 %s: %v", svcName, e1)
	}
	defer procCloseServiceHandle.Call(svc)

	r1, _, e1 := procChangeServiceConfigW.Call(
		svc,
		uintptr(serviceNoChange),
		uintptr(startType),
		uintptr(serviceNoChange),
		0, 0, 0, 0, 0, 0, 0,
	)
	if r1 == 0 {
		return fmt.Errorf("修改服务启动类型失败: %v", e1)
	}
	return nil
}

func extractExeFromCommand(cmd string) string {
	s := strings.TrimSpace(cmd)
	if s == "" {
		return ""
	}
	if strings.HasPrefix(s, `"`) {
		if end := strings.Index(s[1:], `"`); end > 0 {
			return s[1 : end+1]
		}
	}
	lower := strings.ToLower(s)
	if idx := strings.Index(lower, ".exe"); idx > 0 {
		return strings.Trim(s[:idx+4], `" `)
	}
	fields := strings.Fields(s)
	if len(fields) > 0 {
		return strings.Trim(fields[0], `"`)
	}
	return s
}
