//go:build windows

package sysinfo

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"github.com/Git1946/MemScope/internal/analyzer"
	"github.com/Git1946/MemScope/internal/model"
)

func (p *windowsProvider) KillProcesses(req model.KillRequest) (model.KillResult, error) {
	enableAllMemScopePrivileges()

	beforeProcs, _ := p.collector.collect()
	beforeMem := collectWindowsMemory(beforeProcs)

	res := model.KillResult{
		MemoryBeforeBytes: beforeMem.UsedBytes,
	}

	selfPID := uint32(os.Getpid())

	// Index current processes
	byPID := make(map[uint32]model.ProcessInfo, len(beforeProcs))
	for i := range beforeProcs {
		beforeProcs[i].Assessment = analyzer.AssessProcess(beforeProcs[i], beforeProcs)
		groupKey, groupName := analyzer.ResolveProcessGroup(beforeProcs[i], beforeProcs)
		beforeProcs[i].GroupKey = groupKey
		beforeProcs[i].GroupName = groupName
		byPID[beforeProcs[i].PID] = beforeProcs[i]
	}

	// Build target PID set
	targetSet := make(map[uint32]bool)
	for _, pid := range req.PIDs {
		if _, ok := byPID[pid]; ok {
			targetSet[pid] = true
		}
	}
	if len(req.GroupKeys) > 0 {
		gSet := make(map[string]bool, len(req.GroupKeys))
		for _, g := range req.GroupKeys {
			gSet[strings.ToLower(g)] = true
		}
		for _, pr := range beforeProcs {
			if gSet[strings.ToLower(pr.GroupKey)] {
				targetSet[pr.PID] = true
			}
		}
	}

	// Expand child process tree recursively
	if req.IncludeTree {
		changed := true
		for changed {
			changed = false
			for _, pr := range beforeProcs {
				if targetSet[pr.PID] {
					for _, childPID := range pr.ChildPIDs {
						if !targetSet[childPID] {
							targetSet[childPID] = true
							changed = true
						}
					}
				}
			}
		}
	}

	// Expand same-family / same-directory watchdog siblings (excluding Windows system directories!)
	if req.IncludeWatchdogs {
		targetDirs := make(map[string]bool)
		targetGroups := make(map[string]bool)
		for pid := range targetSet {
			pr := byPID[pid]
			if pr.GroupKey != "" && !strings.HasPrefix(pr.GroupKey, "system:") && !strings.HasPrefix(pr.GroupKey, "svchost:") {
				targetGroups[pr.GroupKey] = true
			}
			if pr.ExePath != "" && !isWindowsSystemDir(pr.ExePath) {
				targetDirs[strings.ToLower(filepath.Dir(pr.ExePath))] = true
			}
		}
		for _, pr := range beforeProcs {
			if targetSet[pr.PID] || pr.PID <= 4 || pr.PID == selfPID {
				continue
			}
			if pr.Assessment.Level == model.SafetyCritical {
				continue
			}
			if pr.GroupKey != "" && targetGroups[pr.GroupKey] {
				targetSet[pr.PID] = true
				continue
			}
			if pr.ExePath != "" && !isWindowsSystemDir(pr.ExePath) {
				dir := strings.ToLower(filepath.Dir(pr.ExePath))
				if targetDirs[dir] {
					targetSet[pr.PID] = true
				}
			}
		}
	}

	// Enforce safety guard: never kill PID 0, 4, self, or critical system processes (unless ForceCritical)
	finalPIDs := make([]uint32, 0, len(targetSet))
	serviceSet := make(map[string]model.ServiceInfo)
	for pid := range targetSet {
		pr := byPID[pid]
		if pid == 0 || pid == 4 || pid == selfPID {
			res.Items = append(res.Items, model.KillItemResult{
				Type:    "process",
				PID:     pid,
				Name:    pr.Name,
				Success: false,
				Message: "已跳过：不能结束系统内核或本工具自身进程",
			})
			continue
		}
		if !req.ForceCritical && (pr.Assessment.KillLocked || analyzer.IsHardCriticalProcess(pr.Name)) {
			res.FailedCount++
			res.Items = append(res.Items, model.KillItemResult{
				Type:    "process",
				PID:     pid,
				Name:    pr.Name,
				Success: false,
				Message: "已被安全锁拦截：系统核心进程不可直接结束（可能导致蓝屏或黑屏）",
			})
			continue
		}
		finalPIDs = append(finalPIDs, pid)
		if req.StopServices {
			for _, svc := range pr.Services {
				serviceSet[svc.Name] = svc
			}
		}
	}

	// Phase 1: Stop associated Windows services FIRST to prevent SCM auto-respawn
	if req.StopServices && len(serviceSet) > 0 {
		for _, svc := range serviceSet {
			err := stopWindowsService(svc.Name, req.DisableServiceAuto)
			if err != nil {
				res.Items = append(res.Items, model.KillItemResult{
					Type:    "service",
					Name:    svc.Name,
					Success: false,
					Message: fmt.Sprintf("服务停止失败（%v），将尝试直接结束进程", err),
				})
			} else {
				res.StoppedServices++
				msg := "已停止关联服务"
				if req.DisableServiceAuto {
					msg = "已停止关联服务并改为「手动启动」防止复活"
				}
				res.Items = append(res.Items, model.KillItemResult{
					Type:    "service",
					Name:    svc.Name,
					Success: true,
					Message: msg,
				})
			}
		}
		time.Sleep(250 * time.Millisecond)
	}

	// Phase 2: Suspend ALL target processes simultaneously first so dual-watchdogs cannot resurrect each other!
	suspendedHandles := make([]syscall.Handle, 0, len(finalPIDs))
	for _, pid := range finalPIDs {
		h, err := syscall.OpenProcess(processSuspendResume, false, pid)
		if err == nil {
			procNtSuspendProcess.Call(uintptr(h))
			suspendedHandles = append(suspendedHandles, h)
		}
	}

	// Phase 3: Terminate every target process
	for _, pid := range finalPIDs {
		pr := byPID[pid]
		ok, msg := terminateSingleProcess(pid, pr)
		if ok {
			res.KilledProcesses++
		} else {
			res.FailedCount++
		}
		res.Items = append(res.Items, model.KillItemResult{
			Type:    "process",
			PID:     pid,
			Name:    pr.Name,
			Success: ok,
			Message: msg,
		})
	}

	// Close suspend handles
	for _, h := range suspendedHandles {
		syscall.CloseHandle(h)
	}

	// Wait briefly for OS to release terminated working sets
	time.Sleep(350 * time.Millisecond)
	afterProcs, _ := p.collector.collect()
	afterMem := collectWindowsMemory(afterProcs)
	res.MemoryAfterBytes = afterMem.UsedBytes
	res.ReclaimedBytes = int64(beforeMem.UsedBytes) - int64(afterMem.UsedBytes)
	res.Success = res.KilledProcesses > 0 || res.StoppedServices > 0
	if res.FailedCount > 0 && res.KilledProcesses == 0 {
		res.Warning = "部分或全部进程受 Windows PPL 内核保护或企业安全自保护机制限制，无法被外部工具强杀。"
	}
	return res, nil
}

func terminateSingleProcess(pid uint32, pr model.ProcessInfo) (bool, string) {
	// Check if already exited (e.g., stopped cleanly by SCM service stop)
	hCheck, err := syscall.OpenProcess(processQueryLimitedInformation, false, pid)
	if err != nil {
		// Process no longer exists
		return true, "进程已随关联服务退出"
	}
	var exitCode uint32
	if err := syscall.GetExitCodeProcess(hCheck, &exitCode); err == nil && exitCode != 259 { // STILL_ACTIVE = 259
		syscall.CloseHandle(hCheck)
		return true, "进程已退出"
	}
	syscall.CloseHandle(hCheck)

	h, err := syscall.OpenProcess(processTerminate, false, pid)
	if err == nil {
		defer syscall.CloseHandle(h)
		if termErr := syscall.TerminateProcess(h, 1); termErr == nil {
			return true, "已彻底结束进程"
		}
	}

	// Fallback: taskkill /F /PID <pid> (hidden window)
	cmd := exec.Command("taskkill.exe", "/F", "/PID", fmt.Sprintf("%d", pid))
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	out, cmdErr := cmd.CombinedOutput()
	if cmdErr == nil {
		return true, "已通过 taskkill 强制结束"
	}

	if pr.IsProtected {
		return false, fmt.Sprintf("拒绝访问：该进程受 %s 保护（如 Defender/企业安全客户端防卸载保护），需在软件自身设置中退出或卸载", pr.ProtectionLevel)
	}
	outStr := strings.TrimSpace(string(out))
	if outStr != "" {
		return false, fmt.Sprintf("结束失败：%s", outStr)
	}
	return false, fmt.Sprintf("拒绝访问（%v），可能需要更高权限或软件自带驱动级自保护", err)
}

func stopWindowsService(name string, setManual bool) error {
	scm, _, e1 := procOpenSCManagerW.Call(0, 0, uintptr(scManagerConnect))
	if scm == 0 {
		return fmt.Errorf("打开服务管理器失败: %v", e1)
	}
	defer procCloseServiceHandle.Call(scm)

	namePtr, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return err
	}
	access := uint32(serviceStop | serviceQueryStatus)
	if setManual {
		access |= serviceChangeConfig
	}
	svc, _, e1 := procOpenServiceW.Call(scm, uintptr(unsafe.Pointer(namePtr)), uintptr(access))
	if svc == 0 {
		return fmt.Errorf("无权操作服务 %s: %v", name, e1)
	}
	defer procCloseServiceHandle.Call(svc)

	// Optionally switch from Auto-Start to Manual first so SCM/reboot won't bring it back
	if setManual {
		procChangeServiceConfigW.Call(
			svc,
			uintptr(serviceNoChange),
			uintptr(serviceDemandStart),
			uintptr(serviceNoChange),
			0, 0, 0, 0, 0, 0, 0,
		)
	}

	var status serviceStatusProcess
	r1, _, e1 := procControlService.Call(
		svc,
		uintptr(serviceControlStop),
		uintptr(unsafe.Pointer(&status)),
	)
	if r1 == 0 {
		// ERROR_SERVICE_NOT_ACTIVE = 1062
		if errno, ok := e1.(syscall.Errno); ok && errno == 1062 {
			return nil
		}
		return e1
	}

	// Poll up to 3 seconds until stopped
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		var needed uint32
		var ssp serviceStatusProcess
		ok, _, _ := procQueryServiceStatusEx.Call(
			svc,
			0, // SC_STATUS_PROCESS_INFO
			uintptr(unsafe.Pointer(&ssp)),
			unsafe.Sizeof(ssp),
			uintptr(unsafe.Pointer(&needed)),
		)
		if ok != 0 && ssp.CurrentState == serviceStopped {
			return nil
		}
		time.Sleep(150 * time.Millisecond)
	}
	return nil
}

func isWindowsSystemDir(exePath string) bool {
	lower := strings.ToLower(exePath)
	winDir := strings.ToLower(os.Getenv("SystemRoot"))
	if winDir == "" {
		winDir = `c:\windows`
	}
	return strings.HasPrefix(lower, winDir+`\`)
}

// CleanMemory invokes low-level Windows NTAPI memory list and working set release commands.
func (p *windowsProvider) CleanMemory(req model.CleanRequest) (model.CleanResult, error) {
	enableAllMemScopePrivileges()

	beforeProcs, _ := p.collector.collect()
	beforeMem := collectWindowsMemory(beforeProcs)

	res := model.CleanResult{
		UsedBeforeBytes:   beforeMem.UsedBytes,
		CachedBeforeBytes: beforeMem.CachedBytes,
		AvailBeforeBytes:  beforeMem.AvailableBytes,
	}

	if req.EmptyWorkingSets {
		// 1. System-wide MemoryEmptyWorkingSets via NTAPI
		ntOK := callMemoryListCommand(memoryEmptyWorkingSets)
		// 2. Also trim individual accessible processes via K32EmptyWorkingSet
		trimmedCount := 0
		for _, pr := range beforeProcs {
			if pr.PID <= 4 {
				continue
			}
			h, err := syscall.OpenProcess(processQueryLimitedInformation|processSetQuota, false, pr.PID)
			if err == nil {
				r1, _, _ := procK32EmptyWorkingSet.Call(uintptr(h))
				syscall.CloseHandle(h)
				if r1 != 0 {
					trimmedCount++
				}
			}
		}
		if ntOK == nil {
			res.Steps = append(res.Steps, model.CleanStepResult{
				Name:    "清理进程工作集 (Working Sets)",
				Success: true,
				Message: fmt.Sprintf("已通过 NTAPI 全局收缩工作集并修剪 %d 个进程空闲页", trimmedCount),
			})
		} else if trimmedCount > 0 {
			res.Steps = append(res.Steps, model.CleanStepResult{
				Name:    "清理进程工作集 (Working Sets)",
				Success: true,
				Message: fmt.Sprintf("已修剪 %d 个用户进程工作集（全局命令需管理员权限：%v）", trimmedCount, ntOK),
			})
		} else {
			res.Steps = append(res.Steps, model.CleanStepResult{
				Name:    "清理进程工作集 (Working Sets)",
				Success: false,
				Message: fmt.Sprintf("权限不足：%v", ntOK),
			})
		}
	}

	if req.FlushModifiedList {
		if err := callMemoryListCommand(memoryFlushModifiedList); err == nil {
			res.Steps = append(res.Steps, model.CleanStepResult{
				Name:    "刷新修改页列表 (Modified Page List)",
				Success: true,
				Message: "已将脏页安全落盘并转为可回收状态",
			})
		} else {
			res.Steps = append(res.Steps, model.CleanStepResult{
				Name:    "刷新修改页列表 (Modified Page List)",
				Success: false,
				Message: fmt.Sprintf("执行失败（需要管理员与 SeProfileSingleProcessPrivilege）：%v", err),
			})
		}
	}

	if req.PurgeStandbyList {
		if err := callMemoryListCommand(memoryPurgeStandbyList); err == nil {
			res.Steps = append(res.Steps, model.CleanStepResult{
				Name:    "清理备用缓存列表 (Standby List)",
				Success: true,
				Message: "已清空备用缓存页并释放为空闲内存",
			})
		} else {
			res.Steps = append(res.Steps, model.CleanStepResult{
				Name:    "清理备用缓存列表 (Standby List)",
				Success: false,
				Message: fmt.Sprintf("执行失败（需要管理员权限）：%v", err),
			})
		}
	}

	if req.CombineMemoryPages {
		var combine memoryCombineInformationEx
		status, _, _ := procNtSetSystemInformation.Call(
			uintptr(sysInfoClassCombinePhysicalMemory),
			uintptr(unsafe.Pointer(&combine)),
			unsafe.Sizeof(combine),
		)
		if status == 0 {
			mb := float64(combine.PagesCombined*4096) / (1024 * 1024)
			res.Steps = append(res.Steps, model.CleanStepResult{
				Name:    "合并重复物理内存页 (Memory Combining)",
				Success: true,
				Message: fmt.Sprintf("已合并 %d 个重复内存页（约节省 %.1f MB）", combine.PagesCombined, mb),
			})
		} else {
			res.Steps = append(res.Steps, model.CleanStepResult{
				Name:    "合并重复物理内存页 (Memory Combining)",
				Success: false,
				Message: fmt.Sprintf("当前系统状态跳过或权限不足 (0x%08X)", uint32(status)),
			})
		}
	}

	if req.ClearFileCache {
		negOne := ^uintptr(0)
		r1, _, e1 := procSetSystemFileCacheSize.Call(negOne, negOne, 0)
		if r1 != 0 {
			res.Steps = append(res.Steps, model.CleanStepResult{
				Name:    "清理系统文件缓存 (System File Cache)",
				Success: true,
				Message: "已重置并释放系统文件缓存工作集",
			})
		} else {
			res.Steps = append(res.Steps, model.CleanStepResult{
				Name:    "清理系统文件缓存 (System File Cache)",
				Success: false,
				Message: fmt.Sprintf("需要管理员及 SeIncreaseQuotaPrivilege 权限：%v", e1),
			})
		}
	}

	time.Sleep(250 * time.Millisecond)
	afterProcs, _ := p.collector.collect()
	afterMem := collectWindowsMemory(afterProcs)
	res.UsedAfterBytes = afterMem.UsedBytes
	res.CachedAfterBytes = afterMem.CachedBytes
	res.AvailAfterBytes = afterMem.AvailableBytes
	res.ReclaimedUsedBytes = int64(beforeMem.UsedBytes) - int64(afterMem.UsedBytes)
	res.ReclaimedCache = int64(beforeMem.CachedBytes) - int64(afterMem.CachedBytes)

	anyOK := false
	for _, s := range res.Steps {
		if s.Success {
			anyOK = true
			break
		}
	}
	res.Success = anyOK
	return res, nil
}

func callMemoryListCommand(cmd uint32) error {
	c := cmd
	status, _, _ := procNtSetSystemInformation.Call(
		uintptr(sysInfoClassMemoryList),
		uintptr(unsafe.Pointer(&c)),
		unsafe.Sizeof(c),
	)
	if status != 0 {
		return fmt.Errorf("NTSTATUS 0x%08X", uint32(status))
	}
	return nil
}
