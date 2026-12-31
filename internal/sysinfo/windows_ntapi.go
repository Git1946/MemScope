//go:build windows

package sysinfo

import (
	"fmt"
	"strings"
	"syscall"
	"unsafe"
)

var (
	modNtdll    = syscall.NewLazyDLL("ntdll.dll")
	modKernel32 = syscall.NewLazyDLL("kernel32.dll")
	modPsapi    = syscall.NewLazyDLL("psapi.dll")
	modAdvapi32 = syscall.NewLazyDLL("advapi32.dll")
	modVersion  = syscall.NewLazyDLL("version.dll")
	modShell32  = syscall.NewLazyDLL("shell32.dll")

	procNtQuerySystemInformation  = modNtdll.NewProc("NtQuerySystemInformation")
	procNtSetSystemInformation    = modNtdll.NewProc("NtSetSystemInformation")
	procNtQueryInformationProcess = modNtdll.NewProc("NtQueryInformationProcess")
	procNtSuspendProcess          = modNtdll.NewProc("NtSuspendProcess")
	procNtResumeProcess           = modNtdll.NewProc("NtResumeProcess")
	procRtlGetVersion             = modNtdll.NewProc("RtlGetVersion")

	procGlobalMemoryStatusEx             = modKernel32.NewProc("GlobalMemoryStatusEx")
	procGetPhysicallyInstalledSystemMem  = modKernel32.NewProc("GetPhysicallyInstalledSystemMemory")
	procQueryFullProcessImageNameW       = modKernel32.NewProc("QueryFullProcessImageNameW")
	procSetSystemFileCacheSize           = modKernel32.NewProc("SetSystemFileCacheSize")
	procK32GetPerformanceInfo            = modKernel32.NewProc("K32GetPerformanceInfo")
	procK32EmptyWorkingSet               = modKernel32.NewProc("K32EmptyWorkingSet")
	procK32EnumDeviceDrivers             = modKernel32.NewProc("K32EnumDeviceDrivers")
	procK32GetDeviceDriverFileNameW      = modKernel32.NewProc("K32GetDeviceDriverFileNameW")
	procK32GetProcessMemoryInfo          = modKernel32.NewProc("K32GetProcessMemoryInfo")
	procGetSystemInfo                    = modKernel32.NewProc("GetSystemInfo")

	// Fallbacks in psapi.dll if needed
	procPsapiGetPerformanceInfo = modPsapi.NewProc("GetPerformanceInfo")

	procOpenProcessToken      = modAdvapi32.NewProc("OpenProcessToken")
	procLookupPrivilegeValueW = modAdvapi32.NewProc("LookupPrivilegeValueW")
	procAdjustTokenPrivileges = modAdvapi32.NewProc("AdjustTokenPrivileges")
	procGetTokenInformation   = modAdvapi32.NewProc("GetTokenInformation")
	procLookupAccountSidW     = modAdvapi32.NewProc("LookupAccountSidW")
	procOpenSCManagerW        = modAdvapi32.NewProc("OpenSCManagerW")
	procOpenServiceW          = modAdvapi32.NewProc("OpenServiceW")
	procCloseServiceHandle    = modAdvapi32.NewProc("CloseServiceHandle")
	procEnumServicesStatusExW = modAdvapi32.NewProc("EnumServicesStatusExW")
	procQueryServiceConfigW   = modAdvapi32.NewProc("QueryServiceConfigW")
	procQueryServiceStatusEx  = modAdvapi32.NewProc("QueryServiceStatusEx")
	procControlService        = modAdvapi32.NewProc("ControlService")
	procChangeServiceConfigW  = modAdvapi32.NewProc("ChangeServiceConfigW")
	procRegOpenKeyExW         = modAdvapi32.NewProc("RegOpenKeyExW")
	procRegEnumValueW         = modAdvapi32.NewProc("RegEnumValueW")
	procRegQueryValueExW      = modAdvapi32.NewProc("RegQueryValueExW")
	procRegSetValueExW        = modAdvapi32.NewProc("RegSetValueExW")
	procRegDeleteValueW       = modAdvapi32.NewProc("RegDeleteValueW")
	procRegCreateKeyExW       = modAdvapi32.NewProc("RegCreateKeyExW")
	procRegCloseKey           = modAdvapi32.NewProc("RegCloseKey")

	procGetFileVersionInfoSizeW = modVersion.NewProc("GetFileVersionInfoSizeW")
	procGetFileVersionInfoW     = modVersion.NewProc("GetFileVersionInfoW")
	procVerQueryValueW          = modVersion.NewProc("VerQueryValueW")

	procIsUserAnAdmin = modShell32.NewProc("IsUserAnAdmin")
)

const (
	statusInfoLengthMismatch = 0xC0000004
	statusBufferTooSmall     = 0xC0000023

	sysInfoClassProcess               = 5
	sysInfoClassPoolTag               = 22
	sysInfoClassMemoryList            = 80
	sysInfoClassCombinePhysicalMemory = 130

	memoryEmptyWorkingSets          = 2
	memoryFlushModifiedList         = 3
	memoryPurgeStandbyList          = 4
	memoryPurgeLowPriorityStandby   = 5

	processProtectionInformation = 61

	processTerminate               = 0x0001
	processSetQuota                = 0x0100
	processQueryInformation        = 0x0400
	processSuspendResume           = 0x0800
	processQueryLimitedInformation = 0x1000

	tokenAdjustPrivileges = 0x0020
	tokenQuery            = 0x0008
	tokenUserClass        = 1
	sePrivilegeEnabled    = 0x00000002

	scManagerConnect          = 0x0001
	scManagerEnumerateService = 0x0004
	serviceQueryConfig        = 0x0001
	serviceChangeConfig       = 0x0002
	serviceQueryStatus        = 0x0004
	serviceStop               = 0x0020
	serviceControlStop        = 0x00000001
	serviceWin32              = 0x00000030
	serviceActive             = 0x00000001
	serviceStateAll           = 0x00000003
	scEnumProcessInfo         = 0

	serviceStopped       = 1
	serviceStartPending  = 2
	serviceStopPending   = 3
	serviceRunning       = 4
	serviceAutoStart     = 2
	serviceDemandStart   = 3
	serviceDisabled      = 4
	serviceNoChange      = 0xFFFFFFFF
	serviceAcceptStop    = 0x00000001

	hkeyCurrentUser  = uintptr(0x80000001)
	hkeyLocalMachine = uintptr(0x80000002)
	keyRead          = 0x20019
	keyWrite         = 0x20006
	keyAllAccess     = 0xF003F
	regSZ            = 1
	regExpandSZ      = 2
	regBinary        = 3
)

type unicodeString struct {
	Length        uint16
	MaximumLength uint16
	Buffer        uintptr
}

type memoryStatusEx struct {
	Length               uint32
	MemoryLoad           uint32
	TotalPhys            uint64
	AvailPhys            uint64
	TotalPageFile        uint64
	AvailPageFile        uint64
	TotalVirtual         uint64
	AvailVirtual         uint64
	AvailExtendedVirtual uint64
}

type performanceInformation struct {
	Cb                uint32
	CommitTotal       uintptr
	CommitLimit       uintptr
	CommitPeak        uintptr
	PhysicalTotal     uintptr
	PhysicalAvailable uintptr
	SystemCache       uintptr
	KernelTotal       uintptr
	KernelPaged       uintptr
	KernelNonpaged    uintptr
	PageSize          uintptr
	HandleCount       uint32
	ProcessCount      uint32
	ThreadCount       uint32
}

type systemMemoryListInformation struct {
	ZeroPageCount             uintptr
	FreePageCount             uintptr
	ModifiedPageCount         uintptr
	ModifiedNoWritePageCount  uintptr
	BadPageCount              uintptr
	PageCountByPriority       [8]uintptr
	RepurposedPagesByPriority [8]uintptr
	ModifiedPageCountPageFile uintptr
}

// Matches Windows x64 SYSTEM_PROCESS_INFORMATION (0x100 = 256 bytes).
type systemProcessInformation struct {
	NextEntryOffset              uint32
	NumberOfThreads              uint32
	WorkingSetPrivateSize        int64
	HardFaultCount               uint32
	NumberOfThreadsHighWatermark uint32
	CycleTime                    uint64
	CreateTime                   int64
	UserTime                     int64
	KernelTime                   int64
	ImageName                    unicodeString
	BasePriority                 int32
	UniqueProcessId              uintptr
	InheritedFromUniqueProcessId uintptr
	HandleCount                  uint32
	SessionId                    uint32
	UniqueProcessKey             uintptr
	PeakVirtualSize              uintptr
	VirtualSize                  uintptr
	PageFaultCount               uint32
	PeakWorkingSetSize           uintptr
	WorkingSetSize               uintptr
	QuotaPeakPagedPoolUsage      uintptr
	QuotaPagedPoolUsage          uintptr
	QuotaPeakNonPagedPoolUsage   uintptr
	QuotaNonPagedPoolUsage       uintptr
	PagefileUsage                uintptr
	PeakPagefileUsage            uintptr
	PrivatePageCount             uintptr
	ReadOperationCount           int64
	WriteOperationCount          int64
	OtherOperationCount          int64
	ReadTransferCount            int64
	WriteTransferCount           int64
	OtherTransferCount           int64
}

// Matches Windows x64 SYSTEM_THREAD_INFORMATION (0x50 = 80 bytes).
type systemThreadInformation struct {
	KernelTime      int64
	UserTime        int64
	CreateTime      int64
	WaitTime        uint32
	StartAddress    uintptr
	ClientProcessId uintptr
	ClientThreadId  uintptr
	Priority        int32
	BasePriority    int32
	ContextSwitches uint32
	ThreadState     uint32
	WaitReason      uint32
}

// Matches Windows x64 SYSTEM_POOLTAG (40 bytes).
type systemPoolTag struct {
	Tag            [4]byte
	PagedAllocs    uint32
	PagedFrees     uint32
	PagedUsed      uintptr
	NonPagedAllocs uint32
	NonPagedFrees  uint32
	NonPagedUsed   uintptr
}

type systemPoolTagInformation struct {
	Count   uint32
	TagInfo [1]systemPoolTag
}

type memoryCombineInformationEx struct {
	Handle        uintptr
	PagesCombined uintptr
	Flags         uint32
}

type luid struct {
	LowPart  uint32
	HighPart int32
}

type luidAndAttributes struct {
	Luid       luid
	Attributes uint32
}

type tokenPrivileges struct {
	PrivilegeCount uint32
	Privileges     [1]luidAndAttributes
}

type serviceStatusProcess struct {
	ServiceType             uint32
	CurrentState            uint32
	ControlsAccepted        uint32
	Win32ExitCode           uint32
	ServiceSpecificExitCode uint32
	CheckPoint              uint32
	WaitHint                uint32
	ProcessId               uint32
	ServiceFlags            uint32
}

type enumServiceStatusProcess struct {
	ServiceName          *uint16
	DisplayName          *uint16
	ServiceStatusProcess serviceStatusProcess
}

type queryServiceConfig struct {
	ServiceType      uint32
	StartType        uint32
	ErrorControl     uint32
	BinaryPathName   *uint16
	LoadOrderGroup   *uint16
	TagId            uint32
	Dependencies     *uint16
	ServiceStartName *uint16
	DisplayName      *uint16
}

type rtlOSVersionInfoExW struct {
	OSVersionInfoSize uint32
	MajorVersion      uint32
	MinorVersion      uint32
	BuildNumber       uint32
	PlatformId        uint32
	CSDVersion        [128]uint16
	ServicePackMajor  uint16
	ServicePackMinor  uint16
	SuiteMask         uint16
	ProductType       byte
	Reserved          byte
}

type systemInfo struct {
	ProcessorArchitecture     uint16
	Reserved                  uint16
	PageSize                  uint32
	MinimumApplicationAddress uintptr
	MaximumApplicationAddress uintptr
	ActiveProcessorMask       uintptr
	NumberOfProcessors        uint32
	ProcessorType             uint32
	AllocationGranularity     uint32
	ProcessorLevel            uint16
	ProcessorRevision         uint16
}

type processMemoryCountersEx struct {
	Cb                         uint32
	PageFaultCount             uint32
	PeakWorkingSetSize         uintptr
	WorkingSetSize             uintptr
	QuotaPeakPagedPoolUsage    uintptr
	QuotaPagedPoolUsage        uintptr
	QuotaPeakNonPagedPoolUsage uintptr
	QuotaNonPagedPoolUsage     uintptr
	PagefileUsage              uintptr
	PeakPagefileUsage          uintptr
	PrivateUsage               uintptr
}

func isAdminWindows() bool {
	if err := procIsUserAnAdmin.Find(); err == nil {
		r1, _, _ := procIsUserAnAdmin.Call()
		return r1 != 0
	}
	return false
}

func getWindowsVersionString() string {
	var info rtlOSVersionInfoExW
	info.OSVersionInfoSize = uint32(unsafe.Sizeof(info))
	r1, _, _ := procRtlGetVersion.Call(uintptr(unsafe.Pointer(&info)))
	if r1 == 0 {
		name := "Windows"
		if info.MajorVersion == 10 && info.BuildNumber >= 22000 {
			name = "Windows 11"
		} else if info.MajorVersion == 10 {
			name = "Windows 10"
		}
		return fmt.Sprintf("%s (Build %d)", name, info.BuildNumber)
	}
	return "Windows"
}

func getLogicalProcessorCount() int {
	var si systemInfo
	procGetSystemInfo.Call(uintptr(unsafe.Pointer(&si)))
	if si.NumberOfProcessors == 0 {
		return 1
	}
	return int(si.NumberOfProcessors)
}

func enablePrivilege(name string) error {
	var token syscall.Handle
	hProc, err := syscall.GetCurrentProcess()
	if err != nil {
		return err
	}
	r1, _, e1 := procOpenProcessToken.Call(
		uintptr(hProc),
		uintptr(tokenAdjustPrivileges|tokenQuery),
		uintptr(unsafe.Pointer(&token)),
	)
	if r1 == 0 {
		return e1
	}
	defer syscall.CloseHandle(token)

	privName, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return err
	}
	var privLuid luid
	r1, _, e1 = procLookupPrivilegeValueW.Call(
		0,
		uintptr(unsafe.Pointer(privName)),
		uintptr(unsafe.Pointer(&privLuid)),
	)
	if r1 == 0 {
		return e1
	}

	tp := tokenPrivileges{
		PrivilegeCount: 1,
		Privileges: [1]luidAndAttributes{
			{
				Luid:       privLuid,
				Attributes: sePrivilegeEnabled,
			},
		},
	}
	r1, _, e1 = procAdjustTokenPrivileges.Call(
		uintptr(token),
		0,
		uintptr(unsafe.Pointer(&tp)),
		0,
		0,
		0,
	)
	if r1 == 0 {
		return e1
	}
	// ERROR_NOT_ALL_ASSIGNED = 1300
	if errno, ok := e1.(syscall.Errno); ok && errno == 1300 {
		return fmt.Errorf("privilege %s not held (run as administrator)", name)
	}
	return nil
}

func enableAllMemScopePrivileges() {
	_ = enablePrivilege("SeDebugPrivilege")
	_ = enablePrivilege("SeProfileSingleProcessPrivilege")
	_ = enablePrivilege("SeIncreaseQuotaPrivilege")
}

func utf16PtrToString(p *uint16) string {
	if p == nil {
		return ""
	}
	return syscall.UTF16ToString((*[1 << 15]uint16)(unsafe.Pointer(p))[:])
}

func unicodeStringToGo(u unicodeString) string {
	if u.Buffer == 0 || u.Length == 0 {
		return ""
	}
	n := int(u.Length / 2)
	if n <= 0 || n > 4096 {
		return ""
	}
	slice := unsafe.Slice((*uint16)(unsafe.Pointer(u.Buffer)), n)
	return syscall.UTF16ToString(slice)
}

type fileVersionMeta struct {
	CompanyName     string
	FileDescription string
}

func readFileVersionMeta(path string) fileVersionMeta {
	if path == "" {
		return fileVersionMeta{}
	}
	pathPtr, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return fileVersionMeta{}
	}
	var handle uint32
	size, _, _ := procGetFileVersionInfoSizeW.Call(
		uintptr(unsafe.Pointer(pathPtr)),
		uintptr(unsafe.Pointer(&handle)),
	)
	if size == 0 || size > 4*1024*1024 {
		return fileVersionMeta{}
	}
	buf := make([]byte, size)
	r1, _, _ := procGetFileVersionInfoW.Call(
		uintptr(unsafe.Pointer(pathPtr)),
		0,
		size,
		uintptr(unsafe.Pointer(&buf[0])),
	)
	if r1 == 0 {
		return fileVersionMeta{}
	}

	// Read Translation table to construct \StringFileInfo\<lang><codepage>\...
	type langCodePage struct {
		Lang     uint16
		CodePage uint16
	}
	subBlock, _ := syscall.UTF16PtrFromString(`\VarFileInfo\Translation`)
	var transPtr uintptr
	var transLen uint32
	r1, _, _ = procVerQueryValueW.Call(
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(subBlock)),
		uintptr(unsafe.Pointer(&transPtr)),
		uintptr(unsafe.Pointer(&transLen)),
	)

	locales := make([]string, 0, 4)
	if r1 != 0 && transPtr != 0 && transLen >= 4 {
		count := int(transLen / 4)
		if count > 4 {
			count = 4
		}
		entries := unsafe.Slice((*langCodePage)(unsafe.Pointer(transPtr)), count)
		for _, e := range entries {
			locales = append(locales, fmt.Sprintf("%04x%04x", e.Lang, e.CodePage))
		}
	}
	locales = append(locales, "080404b0", "040904b0", "040904e4")

	queryStr := func(key string) string {
		for _, loc := range locales {
			q, _ := syscall.UTF16PtrFromString(fmt.Sprintf(`\StringFileInfo\%s\%s`, loc, key))
			var valPtr uintptr
			var valLen uint32
			ok, _, _ := procVerQueryValueW.Call(
				uintptr(unsafe.Pointer(&buf[0])),
				uintptr(unsafe.Pointer(q)),
				uintptr(unsafe.Pointer(&valPtr)),
				uintptr(unsafe.Pointer(&valLen)),
			)
			if ok != 0 && valPtr != 0 && valLen > 0 {
				s := strings.TrimSpace(utf16PtrToString((*uint16)(unsafe.Pointer(valPtr))))
				if s != "" {
					return s
				}
			}
		}
		return ""
	}

	return fileVersionMeta{
		CompanyName:     queryStr("CompanyName"),
		FileDescription: queryStr("FileDescription"),
	}
}

func getCurrentProcessMemoryBytes() uint64 {
	hProc, err := syscall.GetCurrentProcess()
	if err != nil {
		return 0
	}
	var pmc processMemoryCountersEx
	pmc.Cb = uint32(unsafe.Sizeof(pmc))
	r1, _, _ := procK32GetProcessMemoryInfo.Call(
		uintptr(hProc),
		uintptr(unsafe.Pointer(&pmc)),
		uintptr(pmc.Cb),
	)
	if r1 != 0 {
		return uint64(pmc.WorkingSetSize)
	}
	return 0
}
