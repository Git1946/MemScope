package sysinfo

import (
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/Git1946/MemScope/internal/analyzer"
	"github.com/Git1946/MemScope/internal/model"
)

const (
	demoKB = uint64(1024)
	demoMB = 1024 * demoKB
	demoGB = 1024 * demoMB
)

type demoProvider struct {
	mu           sync.Mutex
	reason       string
	procs        []model.ProcessInfo
	startupItems []model.StartupItem
	nonPagedPool uint64
	pagedPool    uint64
	compressed   uint64
	standby      uint64
	modified     uint64
	otherKernel  uint64
}

// NewDemoProvider creates a realistic, mutable Windows 11 16GB simulation
// closely matching the user's screenshots so every feature can be tested interactively.
func NewDemoProvider(reason string) Provider {
	d := &demoProvider{
		reason:       reason,
		nonPagedPool: 828 * demoMB,
		pagedPool:    750 * demoMB,
		compressed:   664 * demoMB,
		standby:      5480 * demoMB,
		modified:     420 * demoMB,
		otherKernel:  3540 * demoMB, // shared DLLs + DWM/iGPU shared + page tables + remaining small svchost
	}
	d.seedData()
	return d
}

func (d *demoProvider) seedData() {
	d.procs = []model.ProcessInfo{
		{
			PID: 4, ParentPID: 0, Name: "System", ExePath: "", UserName: "SYSTEM",
			CompanyName: "Microsoft Corporation", FileDescription: "NT Kernel & System",
			PrivateWorkingSet: 55 * demoMB, WorkingSet: 62 * demoMB, SharedWorkingSet: 7 * demoMB,
			CommitSize: 8 * demoMB, CPUPercent: 0.3, ThreadCount: 245, HandleCount: 8420,
			IsSystemAccount: true, IsProtected: true, ProtectionLevel: "PP (内核受保护进程) - WinSystem",
		},
		{
			PID: 108, ParentPID: 4, Name: "Registry", ExePath: "", UserName: "SYSTEM",
			CompanyName: "Microsoft Corporation", FileDescription: "Windows 注册表内核存储",
			PrivateWorkingSet: 48 * demoMB, WorkingSet: 58 * demoMB, SharedWorkingSet: 10 * demoMB,
			CommitSize: 42 * demoMB, ThreadCount: 4, HandleCount: 0,
			IsSystemAccount: true, IsProtected: true, ProtectionLevel: "PP (内核受保护进程) - WinSystem",
		},
		{
			PID: 2480, ParentPID: 4, Name: "Memory Compression", ExePath: "", UserName: "SYSTEM",
			CompanyName: "Microsoft Corporation", FileDescription: "Windows 内存压缩存储进程",
			PrivateWorkingSet: 664 * demoMB, WorkingSet: 664 * demoMB, SharedWorkingSet: 0,
			CommitSize: 664 * demoMB, ThreadCount: 0, HandleCount: 0,
			IsSystemAccount: true, IsProtected: true, ProtectionLevel: "PP (内核受保护进程) - WinSystem",
		},
		{
			PID: 5040, ParentPID: 824, Name: "MsMpEng.exe", ExePath: `C:\ProgramData\Microsoft\Windows Defender\Platform\4.18\MsMpEng.exe`,
			UserName: "SYSTEM", CompanyName: "Microsoft Corporation", FileDescription: "Antimalware Service Executable",
			PrivateWorkingSet: 192 * demoMB, WorkingSet: 235 * demoMB, SharedWorkingSet: 43 * demoMB,
			CommitSize: 427 * demoMB, CPUPercent: 0.4, ThreadCount: 44, HandleCount: 1410,
			IsSystemAccount: true, IsProtected: true, ProtectionLevel: "PPL (受保护轻型进程) - Antimalware (反恶意软件保护)",
			Services: []model.ServiceInfo{{Name: "WinDefend", DisplayName: "Microsoft Defender Antivirus Service", State: "running", StartType: "auto", CanStop: false}},
		},
		{
			PID: 6232, ParentPID: 6180, Name: "explorer.exe", ExePath: `C:\Windows\explorer.exe`,
			UserName: "DemoUser", CompanyName: "Microsoft Corporation", FileDescription: "Windows 资源管理器",
			PrivateWorkingSet: 158 * demoMB, WorkingSet: 248 * demoMB, SharedWorkingSet: 90 * demoMB,
			CommitSize: 433 * demoMB, CPUPercent: 0.5, ThreadCount: 92, HandleCount: 3120,
		},
		{
			PID: 1840, ParentPID: 1212, Name: "dwm.exe", ExePath: `C:\Windows\System32\dwm.exe`,
			UserName: "DWM-1", CompanyName: "Microsoft Corporation", FileDescription: "桌面窗口管理器",
			PrivateWorkingSet: 158 * demoMB, WorkingSet: 215 * demoMB, SharedWorkingSet: 57 * demoMB,
			CommitSize: 324 * demoMB, CPUPercent: 0.9, ThreadCount: 22, HandleCount: 1088,
			IsSystemAccount: true,
		},
		// SASE Server family (10 processes mirrored from screenshot!)
		{
			PID: 13796, ParentPID: 5396, Name: "SaseFs.exe", ExePath: `C:\Program Files\SASE\SaseFs.exe`,
			UserName: "SYSTEM", CompanyName: "SASE Enterprise Security", FileDescription: "SASE 文件安全与防泄密引擎",
			PrivateWorkingSet: 62 * demoMB, WorkingSet: 88 * demoMB, SharedWorkingSet: 26 * demoMB,
			CommitSize: 293 * demoMB, CPUPercent: 0.2, ThreadCount: 36, HandleCount: 940,
			IsSystemAccount: true,
			Services: []model.ServiceInfo{{Name: "SaseFsSvc", DisplayName: "SASE File Security Service", State: "running", StartType: "auto", CanStop: true}},
		},
		{
			PID: 5396, ParentPID: 824, Name: "SASE.exe", ExePath: `C:\Program Files\SASE\SASE.exe`,
			UserName: "SYSTEM", CompanyName: "SASE Enterprise Security", FileDescription: "SASE 零信任安全主控守护进程",
			PrivateWorkingSet: 46 * demoMB, WorkingSet: 72 * demoMB, SharedWorkingSet: 26 * demoMB,
			CommitSize: 95 * demoMB, CPUPercent: 0.1, ThreadCount: 28, HandleCount: 680,
			IsSystemAccount: true, ChildPIDs: []uint32{13796, 12312},
			Services: []model.ServiceInfo{{Name: "SaseCoreSvc", DisplayName: "SASE Server Core Service", State: "running", StartType: "auto", CanStop: true}},
		},
		{
			PID: 12312, ParentPID: 5396, Name: "SaseTunnel.exe", ExePath: `C:\Program Files\SASE\SaseTunnel.exe`,
			UserName: "SYSTEM", CompanyName: "SASE Enterprise Security", FileDescription: "SASE 加密隧道代理服务",
			PrivateWorkingSet: 38 * demoMB, WorkingSet: 58 * demoMB, SharedWorkingSet: 20 * demoMB,
			CommitSize: 74 * demoMB, CPUPercent: 0.1, ThreadCount: 19, HandleCount: 410,
			IsSystemAccount: true,
		},
		// WeType (微信输入法) family
		{
			PID: 2308, ParentPID: 6232, Name: "wetype_server.exe", ExePath: `C:\Program Files (x86)\Tencent\WeType\wetype_server.exe`,
			UserName: "DemoUser", CompanyName: "Tencent Technology (Shenzhen) Co., Ltd.", FileDescription: "微信输入法核心服务",
			PrivateWorkingSet: 62 * demoMB, WorkingSet: 92 * demoMB, SharedWorkingSet: 30 * demoMB,
			CommitSize: 243 * demoMB, CPUPercent: 0.2, ThreadCount: 26, HandleCount: 612,
			ChildPIDs: []uint32{2344, 17672},
			Services:  []model.ServiceInfo{{Name: "WeTypeService", DisplayName: "WeType Management Service", State: "running", StartType: "auto", CanStop: true}},
		},
		{
			PID: 2344, ParentPID: 2308, Name: "wetype_update.exe", ExePath: `C:\Program Files (x86)\Tencent\WeType\wetype_update.exe`,
			UserName: "DemoUser", CompanyName: "Tencent Technology (Shenzhen) Co., Ltd.", FileDescription: "微信输入法后台更新模块",
			PrivateWorkingSet: 25 * demoMB, WorkingSet: 39 * demoMB, SharedWorkingSet: 14 * demoMB,
			CommitSize: 120 * demoMB, ThreadCount: 11, HandleCount: 245,
		},
		{
			PID: 17672, ParentPID: 2308, Name: "wetype_renderer.exe", ExePath: `C:\Program Files (x86)\Tencent\WeType\wetype_renderer.exe`,
			UserName: "DemoUser", CompanyName: "Tencent Technology (Shenzhen) Co., Ltd.", FileDescription: "微信输入法候选项渲染器",
			PrivateWorkingSet: 21 * demoMB, WorkingSet: 36 * demoMB, SharedWorkingSet: 15 * demoMB,
			CommitSize: 72 * demoMB, ThreadCount: 14, HandleCount: 280,
		},
		// Microsoft PC Manager (微软电脑管家)
		{
			PID: 135184, ParentPID: 8996, Name: "MSPCManagerCore.exe", ExePath: `C:\Program Files\WindowsApps\Microsoft.MicrosoftPCManager\MSPCManagerCore.exe`,
			UserName: "DemoUser", CompanyName: "Microsoft Corporation", FileDescription: "Microsoft PC Manager 核心主程序",
			PrivateWorkingSet: 69 * demoMB, WorkingSet: 102 * demoMB, SharedWorkingSet: 33 * demoMB,
			CommitSize: 76 * demoMB, CPUPercent: 0.1, ThreadCount: 21, HandleCount: 510,
		},
		{
			PID: 8996, ParentPID: 824, Name: "MSPCManagerService.exe", ExePath: `C:\Program Files\WindowsApps\Microsoft.MicrosoftPCManager\MSPCManagerService.exe`,
			UserName: "SYSTEM", CompanyName: "Microsoft Corporation", FileDescription: "Microsoft PC Manager 后台驻留服务",
			PrivateWorkingSet: 17 * demoMB, WorkingSet: 32 * demoMB, SharedWorkingSet: 15 * demoMB,
			CommitSize: 45 * demoMB, ThreadCount: 15, HandleCount: 380,
			IsSystemAccount: true, ChildPIDs: []uint32{135184},
			Services: []model.ServiceInfo{{Name: "PCManagerService", DisplayName: "Microsoft PC Manager Service", State: "running", StartType: "auto", CanStop: true}},
		},
		// PixPin
		{
			PID: 12012, ParentPID: 6232, Name: "PixPin.exe", ExePath: `C:\Program Files\PixPin\PixPin.exe`,
			UserName: "DemoUser", CompanyName: "PixPin", FileDescription: "PixPin 截图与贴图工具",
			PrivateWorkingSet: 65 * demoMB, WorkingSet: 108 * demoMB, SharedWorkingSet: 43 * demoMB,
			CommitSize: 189 * demoMB, CPUPercent: 0.1, ThreadCount: 24, HandleCount: 530,
		},
		// WPS Office background resident
		{
			PID: 13136, ParentPID: 6232, Name: "wps.exe", ExePath: `C:\Users\DemoUser\AppData\Local\Kingsoft\WPS Office\ksolaunch.exe`,
			UserName: "DemoUser", CompanyName: "Kingsoft Corp.", FileDescription: "WPS Office 后台驻留组件",
			PrivateWorkingSet: 25 * demoMB, WorkingSet: 64 * demoMB, SharedWorkingSet: 39 * demoMB,
			CommitSize: 139 * demoMB, CPUPercent: 0.2, ThreadCount: 29, HandleCount: 740,
		},
		// UninstallMonitor
		{
			PID: 12096, ParentPID: 6232, Name: "UninstallMonitor.exe", ExePath: `C:\Program Files\GeekUninstaller\UninstallMonitor.exe`,
			UserName: "DemoUser", CompanyName: "Third-Party Utility", FileDescription: "软件卸载残留后台监控",
			PrivateWorkingSet: 22 * demoMB, WorkingSet: 36 * demoMB, SharedWorkingSet: 14 * demoMB,
			CommitSize: 50 * demoMB, ThreadCount: 8, HandleCount: 195,
		},
		// Suspended UWP Settings & LockApp & IGCC
		{
			PID: 10812, ParentPID: 992, Name: "SystemSettings.exe", ExePath: `C:\Windows\ImmersiveControlPanel\SystemSettings.exe`,
			UserName: "DemoUser", CompanyName: "Microsoft Corporation", FileDescription: "Windows 设置 (已挂起)",
			PrivateWorkingSet: 42 * demoMB, WorkingSet: 74 * demoMB, SharedWorkingSet: 32 * demoMB,
			CommitSize: 217 * demoMB, ThreadCount: 18, HandleCount: 620, IsSuspended: true,
		},
		{
			PID: 9680, ParentPID: 992, Name: "IGCC.exe", ExePath: `C:\Program Files\WindowsApps\AppUp.IntelGraphicsExperience\IGCC.exe`,
			UserName: "DemoUser", CompanyName: "Intel Corporation", FileDescription: "英特尔显卡控制中心 (已挂起)",
			PrivateWorkingSet: 18 * demoMB, WorkingSet: 35 * demoMB, SharedWorkingSet: 17 * demoMB,
			CommitSize: 44 * demoMB, ThreadCount: 12, HandleCount: 310, IsSuspended: true,
		},
		// Search + WebView2 instances
		{
			PID: 12996, ParentPID: 992, Name: "SearchHost.exe", ExePath: `C:\Windows\SystemApps\MicrosoftWindows.Client.CBS\SearchHost.exe`,
			UserName: "DemoUser", CompanyName: "Microsoft Corporation", FileDescription: "Windows 搜索界面宿主",
			PrivateWorkingSet: 85 * demoMB, WorkingSet: 126 * demoMB, SharedWorkingSet: 41 * demoMB,
			CommitSize: 75 * demoMB, ThreadCount: 31, HandleCount: 890,
			ChildPIDs: []uint32{15456, 12180},
		},
		{
			PID: 15456, ParentPID: 12996, Name: "msedgewebview2.exe", ExePath: `C:\Program Files (x86)\Microsoft\EdgeWebView\Application\msedgewebview2.exe`,
			UserName: "DemoUser", CompanyName: "Microsoft Corporation", FileDescription: "Microsoft Edge WebView2 (搜索/小组件渲染进程)",
			PrivateWorkingSet: 44 * demoMB, WorkingSet: 78 * demoMB, SharedWorkingSet: 34 * demoMB,
			CommitSize: 93 * demoMB, ThreadCount: 16, HandleCount: 410,
		},
		{
			PID: 12180, ParentPID: 12996, Name: "msedgewebview2.exe", ExePath: `C:\Program Files (x86)\Microsoft\EdgeWebView\Application\msedgewebview2.exe`,
			UserName: "DemoUser", CompanyName: "Microsoft Corporation", FileDescription: "Microsoft Edge WebView2 (GPU/网络辅助进程)",
			PrivateWorkingSet: 36 * demoMB, WorkingSet: 62 * demoMB, SharedWorkingSet: 26 * demoMB,
			CommitSize: 85 * demoMB, ThreadCount: 14, HandleCount: 365,
		},
		{
			PID: 14560, ParentPID: 135184, Name: "msedgewebview2.exe", ExePath: `C:\Program Files (x86)\Microsoft\EdgeWebView\Application\msedgewebview2.exe`,
			UserName: "DemoUser", CompanyName: "Microsoft Corporation", FileDescription: "Microsoft Edge WebView2 (由微软电脑管家拉起)",
			PrivateWorkingSet: 28 * demoMB, WorkingSet: 48 * demoMB, SharedWorkingSet: 20 * demoMB,
			CommitSize: 45 * demoMB, ThreadCount: 11, HandleCount: 250,
		},
		// Windows UI hosts & svchost examples
		{
			PID: 13032, ParentPID: 992, Name: "StartMenuExperienceHost.exe", ExePath: `C:\Windows\SystemApps\Microsoft.Windows.StartMenuExperienceHost\StartMenuExperienceHost.exe`,
			UserName: "DemoUser", CompanyName: "Microsoft Corporation", FileDescription: "Windows 开始菜单",
			PrivateWorkingSet: 33 * demoMB, WorkingSet: 58 * demoMB, SharedWorkingSet: 25 * demoMB,
			CommitSize: 110 * demoMB, ThreadCount: 17, HandleCount: 510,
		},
		{
			PID: 16488, ParentPID: 992, Name: "TextInputHost.exe", ExePath: `C:\Windows\SystemApps\MicrosoftWindows.Client.Core\TextInputHost.exe`,
			UserName: "DemoUser", CompanyName: "Microsoft Corporation", FileDescription: "Windows 输入体验宿主",
			PrivateWorkingSet: 24 * demoMB, WorkingSet: 44 * demoMB, SharedWorkingSet: 20 * demoMB,
			CommitSize: 134 * demoMB, ThreadCount: 14, HandleCount: 370,
		},
		{
			PID: 4428, ParentPID: 824, Name: "svchost.exe", ExePath: `C:\Windows\System32\svchost.exe`,
			UserName: "LOCAL SERVICE", CompanyName: "Microsoft Corporation", FileDescription: "Windows 服务主机",
			PrivateWorkingSet: 33 * demoMB, WorkingSet: 52 * demoMB, SharedWorkingSet: 19 * demoMB,
			CommitSize: 95 * demoMB, CPUPercent: 0.6, ThreadCount: 18, HandleCount: 490,
			IsSystemAccount: true,
			Services: []model.ServiceInfo{{Name: "DPS", DisplayName: "Diagnostic Policy Service", State: "running", StartType: "auto", CanStop: true}},
		},
		{
			PID: 4412, ParentPID: 824, Name: "svchost.exe", ExePath: `C:\Windows\System32\svchost.exe`,
			UserName: "SYSTEM", CompanyName: "Microsoft Corporation", FileDescription: "Windows 服务主机",
			PrivateWorkingSet: 19 * demoMB, WorkingSet: 34 * demoMB, SharedWorkingSet: 15 * demoMB,
			CommitSize: 47 * demoMB, ThreadCount: 12, HandleCount: 330,
			IsSystemAccount: true,
			Services: []model.ServiceInfo{{Name: "DiagTrack", DisplayName: "Connected User Experiences and Telemetry (UtcSvc)", State: "running", StartType: "auto", CanStop: true}},
		},
		{
			PID: 5060, ParentPID: 824, Name: "IntelAudioService.exe", ExePath: `C:\Windows\System32\DriverStore\FileRepository\IntelAudioService.exe`,
			UserName: "SYSTEM", CompanyName: "Intel Corporation", FileDescription: "英特尔智音音频辅助服务",
			PrivateWorkingSet: 14 * demoMB, WorkingSet: 28 * demoMB, SharedWorkingSet: 14 * demoMB,
			CommitSize: 43 * demoMB, ThreadCount: 9, HandleCount: 210,
			IsSystemAccount: true,
			Services: []model.ServiceInfo{{Name: "IntelAudioService", DisplayName: "Intel(R) Audio Service", State: "running", StartType: "auto", CanStop: true}},
		},
		{
			PID: 8436, ParentPID: 992, Name: "WmiPrvSE.exe", ExePath: `C:\Windows\System32\wbem\WmiPrvSE.exe`,
			UserName: "SYSTEM", CompanyName: "Microsoft Corporation", FileDescription: "WMI Provider Host",
			PrivateWorkingSet: 15 * demoMB, WorkingSet: 31 * demoMB, SharedWorkingSet: 16 * demoMB,
			CommitSize: 44 * demoMB, ThreadCount: 11, HandleCount: 290,
			IsSystemAccount: true,
		},
		{
			PID: 14776, ParentPID: 992, Name: "ShellExperienceHost.exe", ExePath: `C:\Windows\SystemApps\ShellExperienceHost\ShellExperienceHost.exe`,
			UserName: "DemoUser", CompanyName: "Microsoft Corporation", FileDescription: "Windows Shell 体验宿主 (已挂起)",
			PrivateWorkingSet: 22 * demoMB, WorkingSet: 41 * demoMB, SharedWorkingSet: 19 * demoMB,
			CommitSize: 72 * demoMB, ThreadCount: 10, HandleCount: 320, IsSuspended: true,
		},
	}

	// Fill parent names cleanly
	byPID := make(map[uint32]string)
	for _, p := range d.procs {
		byPID[p.PID] = p.Name
	}
	for i := range d.procs {
		if pn, ok := byPID[d.procs[i].ParentPID]; ok {
			d.procs[i].ParentName = pn
		}
	}

	d.startupItems = []model.StartupItem{
		{
			ID: "demo-wps", Name: "WPS Office 后台启动与云同步", ExeName: "wps.exe",
			Command: `"C:\Users\DemoUser\AppData\Local\Kingsoft\WPS Office\ksolaunch.exe" /autorun`,
			Location: "当前用户注册表 (HKCU Run)", Enabled: true, Publisher: "Kingsoft Corp.",
		},
		{
			ID: "demo-pcmanager", Name: "Microsoft PC Manager Service (PCManagerService)", ExeName: "MSPCManagerService.exe",
			Command: `"C:\Program Files\WindowsApps\Microsoft.MicrosoftPCManager\MSPCManagerService.exe"`,
			Location: "第三方后台服务 (Windows Service)", Enabled: true, Publisher: "Microsoft Corporation",
		},
		{
			ID: "demo-uninstallmon", Name: "UninstallMonitor", ExeName: "UninstallMonitor.exe",
			Command: `"C:\Program Files\GeekUninstaller\UninstallMonitor.exe" /tray`,
			Location: "当前用户注册表 (HKCU Run)", Enabled: true, Publisher: "Third-Party Utility",
		},
		{
			ID: "demo-pixpin", Name: "PixPin 截图工具", ExeName: "PixPin.exe",
			Command: `"C:\Program Files\PixPin\PixPin.exe" --minimized`,
			Location: "当前用户注册表 (HKCU Run)", Enabled: true, Publisher: "PixPin",
		},
		{
			ID: "demo-wetype", Name: "WeType 微信输入法服务", ExeName: "wetype_server.exe",
			Command: `"C:\Program Files (x86)\Tencent\WeType\wetype_server.exe"`,
			Location: "系统级注册表 (HKLM Run)", Enabled: true, Publisher: "Tencent Technology",
		},
		{
			ID: "demo-sase", Name: "SASE Server Core Service (SaseCoreSvc)", ExeName: "SASE.exe",
			Command: `"C:\Program Files\SASE\SASE.exe" --service`,
			Location: "第三方后台服务 (Windows Service)", Enabled: true, Publisher: "SASE Enterprise Security",
		},
		{
			ID: "demo-igcc", Name: "Intel Graphics Command Center", ExeName: "IGCC.exe",
			Command: `shell:AppsFolder\AppUp.IntelGraphicsExperience`,
			Location: "当前用户注册表 (HKCU Run)", Enabled: false, Publisher: "Intel Corporation",
		},
	}
}

func (d *demoProvider) Snapshot() (model.SystemSnapshot, error) {
	d.mu.Lock()
	defer d.mu.Unlock()

	procsCopy := make([]model.ProcessInfo, len(d.procs))
	copy(procsCopy, d.procs)

	var procPrivSum uint64
	var commitSum uint64
	for _, p := range procsCopy {
		if strings.EqualFold(p.Name, "Memory Compression") {
			continue
		}
		procPrivSum += p.PrivateWorkingSet
		commitSum += p.CommitSize
	}

	installed := 16 * demoGB
	hwReserved := 217 * demoMB
	totalPhys := installed - hwReserved // ~15.8 GB

	usedBytes := procPrivSum + d.compressed + d.nonPagedPool + d.pagedPool + d.otherKernel
	if usedBytes > totalPhys-512*demoMB {
		usedBytes = totalPhys - 512*demoMB
	}
	availBytes := totalPhys - usedBytes
	cachedBytes := d.standby + d.modified
	if cachedBytes > availBytes {
		cachedBytes = availBytes - 256*demoMB
	}
	freeBytes := uint64(0)
	if availBytes > d.standby {
		freeBytes = availBytes - d.standby
	}
	hiddenBytes := uint64(0)
	if usedBytes > procPrivSum {
		hiddenBytes = usedBytes - procPrivSum
	}

	sharedEst := uint64(float64(d.otherKernel) * 0.42)
	driverOther := d.otherKernel - sharedEst

	mem := model.MemoryOverview{
		InstalledBytes:    installed,
		TotalPhysBytes:    totalPhys,
		UsedBytes:         usedBytes,
		AvailableBytes:    availBytes,
		UsagePercent:      float64(usedBytes) * 100.0 / float64(totalPhys),
		CommitTotalBytes:  commitSum + 6800*demoMB,
		CommitLimitBytes:  36800 * demoMB,
		CachedBytes:       cachedBytes,
		CompressedBytes:   d.compressed,
		PagedPoolBytes:    d.pagedPool,
		NonPagedPoolBytes: d.nonPagedPool,
		HardwareReserved:  hwReserved,
		ProcessCount:      uint32(len(procsCopy) + 142),
		ThreadCount:       2480,
		HandleCount:       98420,
		PageSize:          4096,
		HiddenMemoryBytes: hiddenBytes,
		Breakdown: model.MemoryBreakdown{
			ProcessPrivateBytes:   procPrivSum,
			ProcessSharedBytes:    sharedEst,
			CompressedBytes:       d.compressed,
			KernelNonPagedBytes:   d.nonPagedPool,
			KernelPagedBytes:      d.pagedPool,
			DriverAndSystemOther:  driverOther,
			ModifiedBytes:         d.modified,
			StandbyBytes:          d.standby,
			FreeBytes:             freeBytes,
			HardwareReservedBytes: hwReserved,
		},
	}
	if d.nonPagedPool >= 500*demoMB {
		mem.NonPagedAnomaly = true
		mem.NonPagedAnomalyHint = fmt.Sprintf(
			"当前非分页缓冲池高达 %.0f MB（正常空载约 200~350 MB）。非分页池属于内核不可换出内存，常见元凶为企业安全/SASE/杀毒过滤驱动、虚拟网卡驱动或显卡驱动内存泄漏，请切换到「内核驱动池排查」定位具体驱动。",
			float64(d.nonPagedPool)/float64(demoMB),
		)
	}

	snap := model.SystemSnapshot{
		Timestamp:       time.Now(),
		HostName:        "DEMO-WIN11 (Demo)",
		OSVersion:       "Windows 11 24H2 (Build 26100)",
		IsAdmin:         true,
		IsDemoMode:      true,
		DemoReason:      d.reason,
		SelfPID:         uint32(os.Getpid()),
		SelfMemoryBytes: 18 * demoMB,
		Memory:          mem,
		Processes:       procsCopy,
	}
	FinalizeSnapshot(&snap)
	return snap, nil
}

func (d *demoProvider) PoolReport() (model.PoolReport, error) {
	d.mu.Lock()
	defer d.mu.Unlock()

	tags := []model.PoolTagInfo{
		{
			Tag: "SaFs", NonPagedBytes: 312 * demoMB, PagedBytes: 42 * demoMB, TotalBytes: 354 * demoMB,
			NonPagedAllocs: 428100, PagedAllocs: 18400,
			DriverGuess: "SaseFsDrv.sys", Category: "第三方驱动命中",
			MatchedFiles: []string{"SaseFsDrv.sys (SASE Enterprise Security)"},
			Description:  "在已加载的第三方驱动 SaseFsDrv.sys 中匹配到此 Pool Tag（企业 SASE 文件加密/防泄密微过滤驱动）",
			IsSuspicious: true,
			Advice:       "该内核过滤驱动占用了 312 MB 不可换出非分页池，是空载内存居高不下的首要隐形来源。如属公司强制客户端请勿强删，可反馈 IT 升级最新版客户端缓解内存泄露。",
		},
		{
			Tag: "igdk", NonPagedBytes: 138 * demoMB, PagedBytes: 64 * demoMB, TotalBytes: 202 * demoMB,
			NonPagedAllocs: 92400, PagedAllocs: 21000,
			DriverGuess: "igdkmdn64.sys", Category: "显卡驱动",
			MatchedFiles: []string{"igdkmdn64.sys (Intel Corporation)"},
			Description:  "Intel Iris Xe 核显内核驱动显存/命令缓冲分配",
			IsSuspicious: false,
			Advice:       "核显机型正常会占用 80~180 MB，若超过 300 MB 建议更新 Intel 官方显卡驱动。",
		},
		{
			Tag: "FMfn", NonPagedBytes: 86 * demoMB, PagedBytes: 148 * demoMB, TotalBytes: 234 * demoMB,
			NonPagedAllocs: 184200, PagedAllocs: 295000,
		},
		{
			Tag: "Ntfs", NonPagedBytes: 54 * demoMB, PagedBytes: 196 * demoMB, TotalBytes: 250 * demoMB,
			NonPagedAllocs: 112000, PagedAllocs: 410000,
		},
		{
			Tag: "Ndis", NonPagedBytes: 68 * demoMB, PagedBytes: 12 * demoMB, TotalBytes: 80 * demoMB,
			NonPagedAllocs: 88300, PagedAllocs: 6100,
		},
		{
			Tag: "Thre", NonPagedBytes: 49 * demoMB, PagedBytes: 4 * demoMB, TotalBytes: 53 * demoMB,
			NonPagedAllocs: 2940, PagedAllocs: 310,
		},
		{
			Tag: "CM31", NonPagedBytes: 8 * demoMB, PagedBytes: 162 * demoMB, TotalBytes: 170 * demoMB,
			NonPagedAllocs: 1200, PagedAllocs: 39800,
		},
		{
			Tag: "Wdf ", NonPagedBytes: 44 * demoMB, PagedBytes: 18 * demoMB, TotalBytes: 62 * demoMB,
			NonPagedAllocs: 56200, PagedAllocs: 14100,
		},
		{
			Tag: "MmSt", NonPagedBytes: 12 * demoMB, PagedBytes: 88 * demoMB, TotalBytes: 100 * demoMB,
			NonPagedAllocs: 4200, PagedAllocs: 64300,
		},
	}
	for i := range tags {
		if tags[i].DriverGuess == "" {
			analyzer.EnrichPoolTag(&tags[i])
		}
	}

	report := model.PoolReport{
		TotalNonPagedBytes: d.nonPagedPool,
		TotalPagedBytes:    d.pagedPool,
		TagCount:           542,
		TopTags:            tags,
		ThirdPartyDrivers: []model.DriverInfo{
			{Name: "SaseFsDrv.sys", Path: `C:\Windows\System32\drivers\SaseFsDrv.sys`, Company: "SASE Enterprise Security", Description: "SASE File System Minifilter Driver", IsThirdParty: true, BaseAddress: "0xFFFFF80641200000"},
			{Name: "SaseNetTun.sys", Path: `C:\Windows\System32\drivers\SaseNetTun.sys`, Company: "SASE Enterprise Security", Description: "SASE Virtual Network Tunnel Driver", IsThirdParty: true, BaseAddress: "0xFFFFF80641800000"},
			{Name: "igdkmdn64.sys", Path: `C:\Windows\System32\DriverStore\FileRepository\igdkmdn64.sys`, Company: "Intel Corporation", Description: "Intel Iris Xe Graphics Kernel Driver", IsThirdParty: true, BaseAddress: "0xFFFFF80638100000"},
			{Name: "Netwtw14.sys", Path: `C:\Windows\System32\drivers\Netwtw14.sys`, Company: "Intel Corporation", Description: "Intel Wi-Fi 6E Wireless Adapter Driver", IsThirdParty: true, BaseAddress: "0xFFFFF8063C400000"},
		},
	}
	report.Summary = analyzer.BuildPoolSummary(&report)
	return report, nil
}

func (d *demoProvider) StartupItems() ([]model.StartupItem, error) {
	d.mu.Lock()
	defer d.mu.Unlock()

	runningMem := make(map[string]uint64)
	for _, p := range d.procs {
		runningMem[strings.ToLower(p.Name)] += p.PrivateWorkingSet
	}
	out := make([]model.StartupItem, len(d.startupItems))
	for i, it := range d.startupItems {
		it.RunningMem = runningMem[strings.ToLower(it.ExeName)]
		it.IsRunning = it.RunningMem > 0
		it.Assessment = analyzer.AssessProcess(model.ProcessInfo{
			Name:        it.ExeName,
			CompanyName: it.Publisher,
		}, d.procs)
		out[i] = it
	}
	return out, nil
}

func (d *demoProvider) ToggleStartup(req model.StartupToggleRequest) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	for i := range d.startupItems {
		if d.startupItems[i].ID == req.ID {
			d.startupItems[i].Enabled = req.Enabled
			return nil
		}
	}
	return fmt.Errorf("未找到自启项 %s", req.ID)
}

func (d *demoProvider) KillProcesses(req model.KillRequest) (model.KillResult, error) {
	d.mu.Lock()
	defer d.mu.Unlock()

	beforeUsed := d.estimateUsedLocked()
	res := model.KillResult{MemoryBeforeBytes: beforeUsed}

	// Build enriched copy to match groups/trees accurately
	enriched := make([]model.ProcessInfo, len(d.procs))
	copy(enriched, d.procs)
	for i := range enriched {
		enriched[i].Assessment = analyzer.AssessProcess(enriched[i], enriched)
		gKey, gName := analyzer.ResolveProcessGroup(enriched[i], enriched)
		enriched[i].GroupKey = gKey
		enriched[i].GroupName = gName
	}

	targetSet := make(map[uint32]bool)
	for _, pid := range req.PIDs {
		targetSet[pid] = true
	}
	if len(req.GroupKeys) > 0 {
		gSet := make(map[string]bool)
		for _, g := range req.GroupKeys {
			gSet[strings.ToLower(g)] = true
		}
		for _, p := range enriched {
			if gSet[strings.ToLower(p.GroupKey)] {
				targetSet[p.PID] = true
			}
		}
	}

	if req.IncludeTree {
		changed := true
		for changed {
			changed = false
			for _, p := range enriched {
				if targetSet[p.PID] {
					for _, child := range p.ChildPIDs {
						if !targetSet[child] {
							targetSet[child] = true
							changed = true
						}
					}
				}
			}
		}
	}
	if req.IncludeWatchdogs {
		groups := make(map[string]bool)
		for _, p := range enriched {
			if targetSet[p.PID] && !strings.HasPrefix(p.GroupKey, "system:") {
				groups[p.GroupKey] = true
			}
		}
		for _, p := range enriched {
			if groups[p.GroupKey] && p.Assessment.Level != model.SafetyCritical {
				targetSet[p.PID] = true
			}
		}
	}

	remaining := make([]model.ProcessInfo, 0, len(d.procs))
	for _, p := range enriched {
		if !targetSet[p.PID] {
			remaining = append(remaining, p)
			continue
		}
		if !req.ForceCritical && (p.Assessment.KillLocked || analyzer.IsHardCriticalProcess(p.Name)) {
			res.FailedCount++
			res.Items = append(res.Items, model.KillItemResult{
				Type: "process", PID: p.PID, Name: p.Name, Success: false,
				Message: "已被安全锁拦截：系统核心进程不可直接结束（防止蓝屏/黑屏）",
			})
			remaining = append(remaining, p)
			continue
		}
		if p.IsProtected {
			res.FailedCount++
			res.Items = append(res.Items, model.KillItemResult{
				Type: "process", PID: p.PID, Name: p.Name, Success: false,
				Message: fmt.Sprintf("拒绝访问：受 %s 保护，无法外部结束", p.ProtectionLevel),
			})
			remaining = append(remaining, p)
			continue
		}
		if req.StopServices && len(p.Services) > 0 {
			for _, svc := range p.Services {
				res.StoppedServices++
				msg := "已停止关联服务"
				if req.DisableServiceAuto {
					msg = "已停止关联服务并改为手动启动防复活"
				}
				res.Items = append(res.Items, model.KillItemResult{
					Type: "service", Name: svc.Name, Success: true, Message: msg,
				})
			}
		}
		res.KilledProcesses++
		res.Items = append(res.Items, model.KillItemResult{
			Type: "process", PID: p.PID, Name: p.Name, Success: true, Message: "已彻底结束进程并释放内存",
		})
	}
	d.procs = remaining

	afterUsed := d.estimateUsedLocked()
	res.MemoryAfterBytes = afterUsed
	res.ReclaimedBytes = int64(beforeUsed) - int64(afterUsed)
	res.Success = res.KilledProcesses > 0 || res.StoppedServices > 0
	return res, nil
}

func (d *demoProvider) CleanMemory(req model.CleanRequest) (model.CleanResult, error) {
	d.mu.Lock()
	defer d.mu.Unlock()

	usedBefore := d.estimateUsedLocked()
	cachedBefore := d.standby + d.modified
	totalPhys := 16*demoGB - 217*demoMB
	availBefore := totalPhys - usedBefore

	res := model.CleanResult{
		UsedBeforeBytes:   usedBefore,
		CachedBeforeBytes: cachedBefore,
		AvailBeforeBytes:  availBefore,
	}

	if req.EmptyWorkingSets {
		for i := range d.procs {
			if d.procs[i].PID > 4 && !strings.EqualFold(d.procs[i].Name, "Memory Compression") {
				d.procs[i].PrivateWorkingSet = uint64(float64(d.procs[i].PrivateWorkingSet) * 0.72)
				d.procs[i].WorkingSet = uint64(float64(d.procs[i].WorkingSet) * 0.74)
			}
		}
		d.otherKernel = uint64(float64(d.otherKernel) * 0.85)
		res.Steps = append(res.Steps, model.CleanStepResult{
			Name: "清理进程工作集 (Working Sets)", Success: true,
			Message: fmt.Sprintf("已通过 NTAPI 全局修剪 %d 个进程空闲工作集", len(d.procs)),
		})
	}
	if req.FlushModifiedList {
		freed := d.modified * 3 / 4
		d.modified -= freed
		d.standby += freed
		res.Steps = append(res.Steps, model.CleanStepResult{
			Name: "刷新修改页列表 (Modified Page List)", Success: true,
			Message: "已将修改页安全写回并转为可回收备用页",
		})
	}
	if req.PurgeStandbyList {
		d.standby = d.standby / 6
		res.Steps = append(res.Steps, model.CleanStepResult{
			Name: "清理备用缓存列表 (Standby List)", Success: true,
			Message: "已清空备用缓存列表并立即释放为空闲物理内存",
		})
	}
	if req.CombineMemoryPages {
		saved := d.compressed / 5
		if saved > 0 {
			d.compressed -= saved
		}
		res.Steps = append(res.Steps, model.CleanStepResult{
			Name: "合并重复物理内存页 (Memory Combining)", Success: true,
			Message: fmt.Sprintf("已合并重复只读内存页（约节省 %.1f MB）", float64(saved)/float64(demoMB)),
		})
	}
	if req.ClearFileCache {
		if d.pagedPool > 520*demoMB {
			d.pagedPool -= 110 * demoMB
		}
		res.Steps = append(res.Steps, model.CleanStepResult{
			Name: "清理系统文件缓存 (System File Cache)", Success: true,
			Message: "已重置并释放系统文件缓存工作集",
		})
	}

	usedAfter := d.estimateUsedLocked()
	cachedAfter := d.standby + d.modified
	availAfter := totalPhys - usedAfter

	res.UsedAfterBytes = usedAfter
	res.CachedAfterBytes = cachedAfter
	res.AvailAfterBytes = availAfter
	res.ReclaimedUsedBytes = int64(usedBefore) - int64(usedAfter)
	res.ReclaimedCache = int64(cachedBefore) - int64(cachedAfter)
	res.Success = len(res.Steps) > 0
	return res, nil
}

func (d *demoProvider) estimateUsedLocked() uint64 {
	var procPriv uint64
	for _, p := range d.procs {
		if strings.EqualFold(p.Name, "Memory Compression") {
			continue
		}
		procPriv += p.PrivateWorkingSet
	}
	return procPriv + d.compressed + d.nonPagedPool + d.pagedPool + d.otherKernel
}
