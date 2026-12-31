package sysinfo

import (
	"fmt"
	"sort"

	"github.com/Git1946/MemScope/internal/analyzer"
	"github.com/Git1946/MemScope/internal/model"
)

// Provider abstracts live Windows telemetry/actions and cross-platform demo mode.
type Provider interface {
	Snapshot() (model.SystemSnapshot, error)
	PoolReport() (model.PoolReport, error)
	StartupItems() ([]model.StartupItem, error)
	ToggleStartup(req model.StartupToggleRequest) error
	KillProcesses(req model.KillRequest) (model.KillResult, error)
	CleanMemory(req model.CleanRequest) (model.CleanResult, error)
}

// FinalizeSnapshot enriches raw processes with safety assessments, software groups,
// reclaimable totals, and high-level diagnostic warnings.
func FinalizeSnapshot(snap *model.SystemSnapshot) {
	// 1. Assess each process and resolve group membership
	for i := range snap.Processes {
		snap.Processes[i].Assessment = analyzer.AssessProcess(snap.Processes[i], snap.Processes)
		gKey, gName := analyzer.ResolveProcessGroup(snap.Processes[i], snap.Processes)
		snap.Processes[i].GroupKey = gKey
		snap.Processes[i].GroupName = gName
	}

	// 2. Sort flat processes by PrivateWorkingSet desc, then CommitSize desc
	sort.Slice(snap.Processes, func(i, j int) bool {
		if snap.Processes[i].PrivateWorkingSet != snap.Processes[j].PrivateWorkingSet {
			return snap.Processes[i].PrivateWorkingSet > snap.Processes[j].PrivateWorkingSet
		}
		return snap.Processes[i].CommitSize > snap.Processes[j].CommitSize
	})

	// 3. Aggregate into Software / Family Groups
	groupMap := make(map[string]*model.ProcessGroup)
	for _, p := range snap.Processes {
		g, ok := groupMap[p.GroupKey]
		if !ok {
			g = &model.ProcessGroup{
				GroupKey:     p.GroupKey,
				GroupName:    p.GroupName,
				AllSuspended: true,
				Assessment:   p.Assessment,
			}
			groupMap[p.GroupKey] = g
		}
		g.ProcessCount++
		g.PIDs = append(g.PIDs, p.PID)
		g.TotalPrivateWS += p.PrivateWorkingSet
		g.TotalWorkingSet += p.WorkingSet
		g.TotalCommit += p.CommitSize
		g.TotalCPUPercent += p.CPUPercent
		if p.IsProtected {
			g.HasProtected = true
		}
		if !p.IsSuspended {
			g.AllSuspended = false
		}
		if len(p.Services) > 0 {
			g.Services = appendUniqueServices(g.Services, p.Services)
		}
		g.Processes = append(g.Processes, p)
		// Group safety uses the most conservative (highest risk) level among members
		if safetySeverity(p.Assessment.Level) > safetySeverity(g.Assessment.Level) {
			g.Assessment = p.Assessment
		}
	}

	groups := make([]model.ProcessGroup, 0, len(groupMap))
	var reclaimWS, reclaimCommit uint64
	safeCount := 0
	for _, g := range groupMap {
		if g.ProcessCount > 1 && g.Assessment.DisplayName == "" {
			g.Assessment.DisplayName = g.GroupName
		}
		groups = append(groups, *g)
	}
	for _, p := range snap.Processes {
		if p.Assessment.Level == model.SafetySafe && !p.Assessment.KillLocked && p.PID != snap.SelfPID {
			reclaimWS += p.PrivateWorkingSet
			reclaimCommit += p.CommitSize
			safeCount++
		}
	}

	sort.Slice(groups, func(i, j int) bool {
		if groups[i].TotalPrivateWS != groups[j].TotalPrivateWS {
			return groups[i].TotalPrivateWS > groups[j].TotalPrivateWS
		}
		return groups[i].TotalCommit > groups[j].TotalCommit
	})

	snap.Groups = groups
	snap.ReclaimableSafe = reclaimWS
	snap.ReclaimableCommit = reclaimCommit
	snap.SafeProcessCount = safeCount

	// 4. Generate actionable diagnostic tips answering "Why is RAM > 40% while idle?"
	snap.Memory.Warnings = buildDiagnosticTips(snap)
}

func safetySeverity(l model.SafetyLevel) int {
	switch l {
	case model.SafetyCritical:
		return 4
	case model.SafetyCaution:
		return 3
	case model.SafetyOptional:
		return 2
	default:
		return 1
	}
}

func appendUniqueServices(existing, incoming []model.ServiceInfo) []model.ServiceInfo {
	seen := make(map[string]bool, len(existing))
	for _, s := range existing {
		seen[s.Name] = true
	}
	for _, s := range incoming {
		if !seen[s.Name] {
			seen[s.Name] = true
			existing = append(existing, s)
		}
	}
	return existing
}

func buildDiagnosticTips(snap *model.SystemSnapshot) []model.DiagnosticTip {
	const mb = 1024 * 1024
	const gb = 1024 * mb
	var tips []model.DiagnosticTip

	m := snap.Memory
	if m.NonPagedAnomaly {
		tips = append(tips, model.DiagnosticTip{
			Severity: "high",
			Title:    fmt.Sprintf("非分页缓冲池异常偏高（%.0f MB）", float64(m.NonPagedPoolBytes)/mb),
			Detail:   m.NonPagedAnomalyHint,
			Action:   "pool",
		})
	}

	if m.HiddenMemoryBytes >= 2*gb && m.UsedBytes > 0 {
		pct := float64(m.HiddenMemoryBytes) * 100.0 / float64(m.UsedBytes)
		tips = append(tips, model.DiagnosticTip{
			Severity: "medium",
			Title:    fmt.Sprintf("任务管理器“看不见”的隐形内存占 %.2f GB（占总已用的 %.0f%%）", float64(m.HiddenMemoryBytes)/gb, pct),
			Detail: fmt.Sprintf(
				"进程私有工作集总和仅 %.2f GB，其余来自内核非分页/分页池（%.2f GB）、压缩内存（%.0f MB）以及共享 DLL/驱动/核显占用。单纯看任务管理器“进程”页很难找全。",
				float64(m.Breakdown.ProcessPrivateBytes)/gb,
				float64(m.NonPagedPoolBytes+m.PagedPoolBytes)/gb,
				float64(m.CompressedBytes)/mb,
			),
			Action: "clean",
		})
	}

	if snap.SafeProcessCount > 0 && snap.ReclaimableSafe >= 100*mb {
		tips = append(tips, model.DiagnosticTip{
			Severity: "info",
			Title:    fmt.Sprintf("发现 %d 个可安全关闭的后台驻留/挂起进程", snap.SafeProcessCount),
			Detail: fmt.Sprintf(
				"一键清理可立即释放约 %.0f MB 私有工作集及 %.0f MB 已提交内存（不包含系统核心及输入法等常用功能）。",
				float64(snap.ReclaimableSafe)/mb,
				float64(snap.ReclaimableCommit)/mb,
			),
			Action: "safe-kill",
		})
	}

	if m.CachedBytes >= 3*gb {
		tips = append(tips, model.DiagnosticTip{
			Severity: "info",
			Title:    fmt.Sprintf("备用缓存占 %.2f GB（属于可用内存，可一键深度清理）", float64(m.CachedBytes)/gb),
			Detail:   "Windows 会把空闲内存拿来预读常用文件以加速启动；如需立即腾出纯空闲内存，可使用「底层内存释放」清理工作集与备用列表。",
			Action:   "clean",
		})
	}

	return tips
}
