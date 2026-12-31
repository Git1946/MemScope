package model

import "time"

// SafetyLevel represents how safe it is to terminate a process or group.
type SafetyLevel string

const (
	SafetySafe     SafetyLevel = "safe"     // 绿色：安全可关，不影响系统稳定
	SafetyOptional SafetyLevel = "optional" // 蓝色/黄色：按需关闭，对应功能暂停
	SafetyCaution  SafetyLevel = "caution"  // 橙色：谨慎关闭，可能自动复活/断网/受保护
	SafetyCritical SafetyLevel = "critical" // 红色：禁止关闭，系统核心（关了会蓝屏或黑屏）
)

// MemoryBreakdown explains where every byte of physical RAM is going.
type MemoryBreakdown struct {
	ProcessPrivateBytes   uint64 `json:"processPrivateBytes"`   // 所有进程私有工作集之和（任务管理器“进程”页之和）
	ProcessSharedBytes    uint64 `json:"processSharedBytes"`    // 进程共享工作集 / 映射 DLL（扣除重复计算后的估算）
	CompressedBytes       uint64 `json:"compressedBytes"`       // Windows 内存压缩存储 (MemCompression)
	KernelNonPagedBytes   uint64 `json:"kernelNonPagedBytes"`   // 内核非分页缓冲池（不可换出，驱动泄漏常见源头）
	KernelPagedBytes      uint64 `json:"kernelPagedBytes"`      // 内核分页缓冲池
	DriverAndSystemOther  uint64 `json:"driverAndSystemOther"`  // 其他内核/驱动/显存共享/页表等隐形占用
	ModifiedBytes         uint64 `json:"modifiedBytes"`         // 已修改页列表（脏页）
	StandbyBytes          uint64 `json:"standbyBytes"`          // 备用缓存列表（已缓存，可立即回收）
	FreeBytes             uint64 `json:"freeBytes"`             // 完全空闲页
	HardwareReservedBytes uint64 `json:"hardwareReservedBytes"` // 硬件保留内存
}

// MemoryOverview summarizes system-wide memory state.
type MemoryOverview struct {
	InstalledBytes      uint64          `json:"installedBytes"`      // 物理安装内存 (e.g. 16 GB)
	TotalPhysBytes      uint64          `json:"totalPhysBytes"`      // 系统可用总内存 (e.g. 15.8 GB)
	UsedBytes           uint64          `json:"usedBytes"`           // 使用中 (含已压缩)
	AvailableBytes      uint64          `json:"availableBytes"`      // 可用
	UsagePercent        float64         `json:"usagePercent"`        // 占用率 %
	CommitTotalBytes    uint64          `json:"commitTotalBytes"`    // 已提交
	CommitLimitBytes    uint64          `json:"commitLimitBytes"`    // 提交上限
	CachedBytes         uint64          `json:"cachedBytes"`         // 已缓存 (Standby + Modified)
	CompressedBytes     uint64          `json:"compressedBytes"`     // 已压缩
	PagedPoolBytes      uint64          `json:"pagedPoolBytes"`      // 分页缓冲池
	NonPagedPoolBytes   uint64          `json:"nonPagedPoolBytes"`   // 非分页缓冲池
	HardwareReserved    uint64          `json:"hardwareReserved"`    // 硬件保留
	ProcessCount        uint32          `json:"processCount"`        // 进程总数
	ThreadCount         uint32          `json:"threadCount"`         // 线程总数
	HandleCount         uint32          `json:"handleCount"`         // 句柄总数
	PageSize            uint64          `json:"pageSize"`            // 内存页大小
	NonPagedAnomaly     bool            `json:"nonPagedAnomaly"`     // 非分页缓冲池是否异常偏高 (>500MB)
	NonPagedAnomalyHint string          `json:"nonPagedAnomalyHint"` // 异常诊断提示
	HiddenMemoryBytes   uint64          `json:"hiddenMemoryBytes"`   // 任务管理器进程列表“看不见”的隐形内存
	Breakdown           MemoryBreakdown `json:"breakdown"`
	Warnings            []DiagnosticTip `json:"warnings"`
}

// DiagnosticTip is a high-level actionable insight surfaced at the top of the UI.
type DiagnosticTip struct {
	Severity string `json:"severity"` // "high", "medium", "info"
	Title    string `json:"title"`
	Detail   string `json:"detail"`
	Action   string `json:"action,omitempty"` // UI action hint: "pool", "clean", "safe-kill", "startup"
}

// ServiceInfo describes a Windows service hosted inside a process.
type ServiceInfo struct {
	Name        string `json:"name"`
	DisplayName string `json:"displayName"`
	State       string `json:"state"`
	StartType   string `json:"startType"` // "auto", "manual", "disabled", "unknown"
	CanStop     bool   `json:"canStop"`
}

// SafetyAssessment explains whether a process can be closed and what happens if closed.
type SafetyAssessment struct {
	Level             SafetyLevel `json:"level"`             // safe / optional / caution / critical
	Label             string      `json:"label"`             // 安全可关 / 按需关闭 / 谨慎关闭 / 禁止关闭
	Category          string      `json:"category"`          // 系统核心 / 企业安全 / 输入法 / 办公软件 / 浏览器内核 / 优化管家 / 挂起应用 / 未知第三方
	DisplayName       string      `json:"displayName"`       // 友好中文名
	Summary           string      `json:"summary"`           // 一句话说明它是干什么的
	KillImpact        string      `json:"killImpact"`        // 关闭后会产生什么影响
	WillRespawn       bool        `json:"willRespawn"`       // 是否可能会自动复活
	RespawnReason     string      `json:"respawnReason"`     // 为何会复活以及如何彻底停止
	ProtectedWarning  string      `json:"protectedWarning"`  // PPL 或企业防卸载提示
	KillLocked        bool        `json:"killLocked"`        // 是否默认锁定禁止结束
	RecommendAction   string      `json:"recommendAction"`   // 建议操作文案
	Source            string      `json:"source"`            // "builtin" / "heuristic" / "ai"
	Confidence        string      `json:"confidence"`        // "high" / "medium" / "low"
}

// ProcessInfo represents a single running OS process with rich memory and safety details.
type ProcessInfo struct {
	PID                  uint32           `json:"pid"`
	ParentPID            uint32           `json:"parentPid"`
	ParentName           string           `json:"parentName"`
	Name                 string           `json:"name"`
	ExePath              string           `json:"exePath"`
	UserName             string           `json:"userName"`
	CompanyName          string           `json:"companyName"`
	FileDescription      string           `json:"fileDescription"`
	GroupKey             string           `json:"groupKey"`
	GroupName            string           `json:"groupName"`
	PrivateWorkingSet    uint64           `json:"privateWorkingSet"`    // 私有工作集（同任务管理器“进程”页）
	WorkingSet           uint64           `json:"workingSet"`           // 总工作集
	SharedWorkingSet     uint64           `json:"sharedWorkingSet"`     // 共享工作集
	CommitSize           uint64           `json:"commitSize"`           // 提交大小（同任务管理器“详细信息”页）
	PagedPoolUsage       uint64           `json:"pagedPoolUsage"`       // 进程分页池配额
	NonPagedPoolUsage    uint64           `json:"nonPagedPoolUsage"`    // 进程非分页池配额
	CPUPercent           float64          `json:"cpuPercent"`           // CPU 占用 %
	ThreadCount          uint32           `json:"threadCount"`          // 线程数
	HandleCount          uint32           `json:"handleCount"`          // 句柄数
	SessionID            uint32           `json:"sessionId"`            // 会话 ID
	IsSuspended          bool             `json:"isSuspended"`          // 是否已挂起（UWP 常见）
	IsProtected          bool             `json:"isProtected"`          // 是否 PPL 内核保护进程
	ProtectionLevel      string           `json:"protectionLevel"`      // 保护级别说明
	IsSystemAccount      bool             `json:"isSystemAccount"`      // 是否 SYSTEM/LOCAL SERVICE/DWM
	ChildPIDs            []uint32         `json:"childPids"`            // 子进程 PID 列表
	Services             []ServiceInfo    `json:"services"`             // 关联的 Windows 服务
	Assessment           SafetyAssessment `json:"assessment"`           // 安全评估结果
}

// ProcessGroup aggregates related processes (e.g. SASE Server (10), WeType (3), WPS, etc.).
type ProcessGroup struct {
	GroupKey          string           `json:"groupKey"`
	GroupName         string           `json:"groupName"`
	ProcessCount      int              `json:"processCount"`
	PIDs              []uint32         `json:"pids"`
	TotalPrivateWS    uint64           `json:"totalPrivateWs"`
	TotalWorkingSet   uint64           `json:"totalWorkingSet"`
	TotalCommit       uint64           `json:"totalCommit"`
	TotalCPUPercent   float64          `json:"totalCpuPercent"`
	Services          []ServiceInfo    `json:"services"`
	HasProtected      bool             `json:"hasProtected"`
	AllSuspended      bool             `json:"allSuspended"`
	Assessment        SafetyAssessment `json:"assessment"`
	Processes         []ProcessInfo    `json:"processes"`
}

// PoolTagInfo represents a Windows kernel memory pool allocation tag.
type PoolTagInfo struct {
	Tag            string   `json:"tag"`
	NonPagedBytes  uint64   `json:"nonPagedBytes"`
	PagedBytes     uint64   `json:"pagedBytes"`
	TotalBytes     uint64   `json:"totalBytes"`
	NonPagedAllocs uint64   `json:"nonPagedAllocs"`
	PagedAllocs    uint64   `json:"pagedAllocs"`
	DriverGuess    string   `json:"driverGuess"`    // 匹配到的驱动文件名或子系统
	Category       string   `json:"category"`       // 内核子系统 / 文件过滤驱动 / 网络驱动 / 显卡驱动 / 第三方驱动
	Description    string   `json:"description"`    // 中文说明
	MatchedFiles   []string `json:"matchedFiles"`   // 在磁盘 .sys 中扫描命中的驱动文件
	IsSuspicious   bool     `json:"isSuspicious"`   // 是否异常偏大或疑似泄露
	Advice         string   `json:"advice"`         // 排查建议
}

// DriverInfo describes a loaded kernel driver (.sys).
type DriverInfo struct {
	Name        string `json:"name"`
	Path        string `json:"path"`
	Company     string `json:"company"`
	Description string `json:"description"`
	IsThirdParty bool  `json:"isThirdParty"`
	BaseAddress string `json:"baseAddress"`
}

// PoolReport contains kernel pool tag diagnostics and loaded 3rd-party drivers.
type PoolReport struct {
	TotalNonPagedBytes  uint64        `json:"totalNonPagedBytes"`
	TotalPagedBytes     uint64        `json:"totalPagedBytes"`
	TagCount            int           `json:"tagCount"`
	TopTags             []PoolTagInfo `json:"topTags"`
	ThirdPartyDrivers   []DriverInfo  `json:"thirdPartyDrivers"`
	Summary             string        `json:"summary"`
	RequiresAdminNotice bool          `json:"requiresAdminNotice"`
}

// StartupItem represents a Windows auto-start entry (Registry, Folder, or Service).
type StartupItem struct {
	ID          string           `json:"id"`
	Name        string           `json:"name"`
	Command     string           `json:"command"`
	ExeName     string           `json:"exeName"`
	Location    string           `json:"location"`    // "HKCU Run", "HKLM Run", "Startup Folder", "Windows Service"
	RawLocation string           `json:"rawLocation"` // 内部还原/切换路径
	Enabled     bool             `json:"enabled"`
	IsRunning   bool             `json:"isRunning"`
	RunningMem  uint64           `json:"runningMem"`
	Publisher   string           `json:"publisher"`
	Assessment  SafetyAssessment `json:"assessment"`
}

// SystemSnapshot is the complete live state returned to the UI.
type SystemSnapshot struct {
	Timestamp         time.Time      `json:"timestamp"`
	HostName          string         `json:"hostName"`
	OSVersion         string         `json:"osVersion"`
	IsAdmin           bool           `json:"isAdmin"`
	IsDemoMode        bool           `json:"isDemoMode"`
	DemoReason        string         `json:"demoReason,omitempty"`
	SelfPID           uint32         `json:"selfPid"`
	SelfMemoryBytes   uint64         `json:"selfMemoryBytes"`
	Memory            MemoryOverview `json:"memory"`
	Processes         []ProcessInfo  `json:"processes"`
	Groups            []ProcessGroup `json:"groups"`
	ReclaimableSafe   uint64         `json:"reclaimableSafeBytes"`     // 一键清理“安全可关”进程预计释放私有工作集
	ReclaimableCommit uint64         `json:"reclaimableSafeCommit"`    // 预计释放提交内存
	SafeProcessCount  int            `json:"safeProcessCount"`
	AIConfigured      bool           `json:"aiConfigured"`
}

// KillRequest asks the backend to thoroughly terminate processes/groups.
type KillRequest struct {
	PIDs                 []uint32 `json:"pids"`
	GroupKeys            []string `json:"groupKeys,omitempty"`
	IncludeTree          bool     `json:"includeTree"`          // 同时结束子进程树
	IncludeWatchdogs     bool     `json:"includeWatchdogs"`     // 同时结束同家族/同目录守护进程
	StopServices         bool     `json:"stopServices"`         // 同时停止关联 Windows 服务
	DisableServiceAuto   bool     `json:"disableServiceAuto"`   // 将关联服务改为手动启动防重启复活
	ForceCritical        bool     `json:"forceCritical"`        // 默认 false，禁止杀系统核心进程
}

// KillItemResult records the outcome for one targeted PID or service.
type KillItemResult struct {
	Type    string `json:"type"` // "process" / "service"
	PID     uint32 `json:"pid,omitempty"`
	Name    string `json:"name"`
	Success bool   `json:"success"`
	Message string `json:"message"`
}

// KillResult summarizes a thorough termination action.
type KillResult struct {
	Success           bool             `json:"success"`
	KilledProcesses   int              `json:"killedProcesses"`
	StoppedServices   int              `json:"stoppedServices"`
	FailedCount       int              `json:"failedCount"`
	MemoryBeforeBytes uint64           `json:"memoryBeforeBytes"`
	MemoryAfterBytes  uint64           `json:"memoryAfterBytes"`
	ReclaimedBytes    int64            `json:"reclaimedBytes"`
	Items             []KillItemResult `json:"items"`
	Warning           string           `json:"warning,omitempty"`
}

// CleanRequest asks the backend to perform low-level Windows memory release.
type CleanRequest struct {
	EmptyWorkingSets   bool `json:"emptyWorkingSets"`   // 清理进程工作集
	FlushModifiedList  bool `json:"flushModifiedList"`  // 刷新已修改页列表
	PurgeStandbyList   bool `json:"purgeStandbyList"`   // 清理备用缓存列表
	CombineMemoryPages bool `json:"combineMemoryPages"` // 合并重复物理内存页
	ClearFileCache     bool `json:"clearFileCache"`     // 清理系统文件缓存
}

// CleanStepResult reports one sub-operation of memory release.
type CleanStepResult struct {
	Name    string `json:"name"`
	Success bool   `json:"success"`
	Message string `json:"message"`
}

// CleanResult reports exact before/after metrics of a memory clean.
type CleanResult struct {
	Success            bool              `json:"success"`
	UsedBeforeBytes    uint64            `json:"usedBeforeBytes"`
	UsedAfterBytes     uint64            `json:"usedAfterBytes"`
	CachedBeforeBytes  uint64            `json:"cachedBeforeBytes"`
	CachedAfterBytes   uint64            `json:"cachedAfterBytes"`
	AvailBeforeBytes   uint64            `json:"availBeforeBytes"`
	AvailAfterBytes    uint64            `json:"availAfterBytes"`
	ReclaimedUsedBytes int64             `json:"reclaimedUsedBytes"`
	ReclaimedCache     int64             `json:"reclaimedCacheBytes"`
	Steps              []CleanStepResult `json:"steps"`
}

// StartupToggleRequest enables or disables a startup item.
type StartupToggleRequest struct {
	ID      string `json:"id"`
	Enabled bool   `json:"enabled"`
}

// AIConfig stores optional user-supplied LLM credentials for unknown process analysis.
type AIConfig struct {
	Provider string `json:"provider"` // "openai" (OpenAI-compatible) | "gemini"
	BaseURL  string `json:"baseUrl"`
	Model    string `json:"model"`
	APIKey   string `json:"apiKey,omitempty"`
	HasKey   bool   `json:"hasKey"`
}

// AIAnalyzeRequest asks the AI engine to evaluate a process or whole system.
type AIAnalyzeRequest struct {
	Mode       string   `json:"mode"` // "process" | "system"
	PID        uint32   `json:"pid,omitempty"`
	ProcessName string  `json:"processName,omitempty"`
	GroupKey   string   `json:"groupKey,omitempty"`
}

// AIAnalysisResult returns structured AI diagnosis.
type AIAnalysisResult struct {
	Mode            string      `json:"mode"`
	Target          string      `json:"target"`
	Level           SafetyLevel `json:"level,omitempty"`
	Label           string      `json:"label,omitempty"`
	DisplayName     string      `json:"displayName,omitempty"`
	Summary         string      `json:"summary"`
	KillImpact      string      `json:"killImpact,omitempty"`
	RespawnAdvice   string      `json:"respawnAdvice,omitempty"`
	Recommendations []string    `json:"recommendations,omitempty"`
	RawMarkdown     string      `json:"rawMarkdown,omitempty"`
	ModelUsed       string      `json:"modelUsed"`
}
