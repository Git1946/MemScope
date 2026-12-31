package analyzer

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/Git1946/MemScope/internal/model"
)

// AssessProcess evaluates a process using curated rules, svchost service lookup,
// parent context (e.g. WebView2), and multi-signal dynamic heuristics.
func AssessProcess(p model.ProcessInfo, all []model.ProcessInfo) model.SafetyAssessment {
	lower := strings.ToLower(strings.TrimSpace(p.Name))

	// 1. Exact process knowledge base match
	if rule, ok := exactProcessDB[lower]; ok {
		a := ruleToAssessment(rule, "builtin", "high")
		// Special enrichment: WebView2 inherits helpful parent context!
		if lower == "msedgewebview2.exe" && p.ParentName != "" {
			parentDisp := resolveParentLabel(p.ParentPID, p.ParentName, all)
			a.DisplayName = fmt.Sprintf("Edge WebView2 (由 %s 拉起)", parentDisp)
			a.Summary = fmt.Sprintf("由「%s」启动的内嵌浏览器渲染进程，负责绘制该软件内的网页或面板。", parentDisp)
			// If parent itself is safe to kill (e.g. MSPCManager, Widgets, WPS), WebView2 is safe too
			if parentRule, ok := exactProcessDB[strings.ToLower(p.ParentName)]; ok && parentRule.Level == model.SafetySafe {
				a.Level = model.SafetySafe
				a.Label = safetyLabel(model.SafetySafe)
				a.RecommendAction = fmt.Sprintf("宿主「%s」属于安全可关软件，建议直接整组关闭它以彻底释放所有 WebView2。", parentDisp)
			}
		}
		// Special enrichment: Suspended UWP/System process becomes safer to close
		if p.IsSuspended && a.Level == model.SafetyOptional {
			a.Level = model.SafetySafe
			a.Label = safetyLabel(model.SafetySafe)
			a.Summary = a.Summary + "（当前处于已挂起状态，几乎不工作但占着已提交内存）"
		}
		// Append real PPL protection status if detected from kernel
		if p.IsProtected && a.ProtectedWarning == "" {
			a.ProtectedWarning = fmt.Sprintf("内核检测到该进程开启了 %s，外部强制结束可能会被系统拒绝。", p.ProtectionLevel)
		}
		return a
	}

	// 2. Prefix family match (e.g., other SASE*, WeType*, WPS*, Adobe*, 360*, Sangfor*, etc.)
	if a, ok := matchFamilyPrefix(lower, p); ok {
		return a
	}

	// 3. svchost.exe intelligent service inspection!
	if lower == "svchost.exe" {
		return assessSvchost(p)
	}

	// 4. Multi-signal dynamic heuristic for unknown / uncommon processes
	return assessHeuristic(p)
}

func matchFamilyPrefix(lower string, p model.ProcessInfo) (model.SafetyAssessment, bool) {
	switch {
	case strings.HasPrefix(lower, "sase"):
		r := exactProcessDB["sase.exe"]
		a := ruleToAssessment(r, "builtin", "high")
		a.DisplayName = fmt.Sprintf("SASE 安全组件 (%s)", p.Name)
		return a, true
	case strings.HasPrefix(lower, "wetype"):
		r := exactProcessDB["wetype_server.exe"]
		a := ruleToAssessment(r, "builtin", "high")
		a.DisplayName = fmt.Sprintf("微信输入法模块 (%s)", p.Name)
		return a, true
	case strings.HasPrefix(lower, "mspcmanager"):
		r := exactProcessDB["mspcmanagercore.exe"]
		a := ruleToAssessment(r, "builtin", "high")
		a.DisplayName = fmt.Sprintf("微软电脑管家模块 (%s)", p.Name)
		return a, true
	case strings.HasPrefix(lower, "wps") || strings.HasPrefix(lower, "kso"):
		r := exactProcessDB["wps.exe"]
		a := ruleToAssessment(r, "builtin", "high")
		a.DisplayName = fmt.Sprintf("WPS Office 组件 (%s)", p.Name)
		return a, true
	case strings.HasPrefix(lower, "sangfor") || strings.HasPrefix(lower, "aTrust") || strings.Contains(lower, "atrust") || strings.Contains(lower, "qianxin") || strings.Contains(lower, "edr"):
		return model.SafetyAssessment{
			Level: model.SafetyCaution, Label: safetyLabel(model.SafetyCaution),
			Category: "企业安全/VPN", DisplayName: fmt.Sprintf("企业安全/VPN 组件 (%s)", p.Name),
			Summary: "疑似企业安全终端 / 零信任 VPN / EDR 管控客户端组件。",
			KillImpact: "强杀可能导致公司内网断连或触发合规告警，且常具备自保与复活机制。",
			WillRespawn: true, RespawnReason: "企业安全客户端通常由 SYSTEM 服务与内核驱动守护。",
			ProtectedWarning: "若属办公电脑强制安装的管控客户端，请先确认是否允许关闭。",
			RecommendAction: "办公时段建议保留；非办公场景请在客户端托盘正常退出。",
			Source: "heuristic", Confidence: "medium",
		}, true
	case strings.Contains(lower, "update") || strings.Contains(lower, "updater") || strings.Contains(lower, "crashpad") || strings.Contains(lower, "crashhandler") || strings.Contains(lower, "telemetry"):
		// Exclude Windows core update
		if !strings.Contains(strings.ToLower(p.ExePath), `\windows\system32\`) {
			return model.SafetyAssessment{
				Level: model.SafetySafe, Label: safetyLabel(model.SafetySafe),
				Category: "后台更新/遥测", DisplayName: fmt.Sprintf("软件后台更新/上报 (%s)", p.Name),
				Summary: "第三方软件的后台自动更新检查器、崩溃上报或遥测进程。",
				KillImpact: "安全可关，不影响主软件当前正常使用。",
				WillRespawn: len(p.Services) > 0,
				RespawnReason: "如挂靠了自动启动服务或计划任务，下次开机可能再次出现。",
				RecommendAction: "放心关闭，建议顺便在开机自启管理中禁用。",
				Source: "heuristic", Confidence: "medium",
			}, true
		}
	}
	return model.SafetyAssessment{}, false
}

func assessSvchost(p model.ProcessInfo) model.SafetyAssessment {
	if len(p.Services) == 0 {
		return model.SafetyAssessment{
			Level: model.SafetyCaution, Label: safetyLabel(model.SafetyCaution),
			Category: "系统服务主机", DisplayName: "Windows 服务主机 (svchost.exe)",
			Summary: "Windows 通用服务宿主进程（未枚举到具体子服务名，建议以管理员运行以精准识别）。",
			KillImpact: "未知其承载的系统服务，盲目强杀可能导致网络、音频或桌面功能异常。",
			WillRespawn: true, RespawnReason: "由 Windows SCM 服务管理器托管。",
			RecommendAction: "未明确具体服务名时不建议直接结束。",
			Source: "heuristic", Confidence: "medium",
		}
	}

	// Evaluate all hosted services; pick highest severity
	var worst *model.SafetyAssessment
	var names []string
	for _, svc := range p.Services {
		names = append(names, svc.Name)
		if rule, ok := svchostServiceDB[strings.ToLower(svc.Name)]; ok {
			a := ruleToAssessment(rule, "builtin", "high")
			if worst == nil || levelWeight(a.Level) > levelWeight(worst.Level) {
				cp := a
				worst = &cp
			}
		}
	}
	if worst != nil {
		if len(p.Services) > 1 {
			worst.DisplayName = fmt.Sprintf("服务主机: %s (+%d项)", p.Services[0].DisplayName, len(p.Services)-1)
		}
		return *worst
	}

	disp := p.Services[0].DisplayName
	if disp == "" {
		disp = p.Services[0].Name
	}
	return model.SafetyAssessment{
		Level: model.SafetyCaution, Label: safetyLabel(model.SafetyCaution),
		Category: "系统服务主机", DisplayName: fmt.Sprintf("服务主机: %s", disp),
		Summary: fmt.Sprintf("承载 Windows 系统服务（%s）。", strings.Join(names, ", ")),
		KillImpact: "直接结束可能导致对应系统功能短暂中断，随后由 SCM 自动重启。",
		WillRespawn: true, RespawnReason: "托管在 Windows 服务控制管理器 (SCM) 下。",
		RecommendAction: "占用不高时建议保留；若不熟悉该服务，可点击「AI 深度分析」确认用途。",
		Source: "heuristic", Confidence: "medium",
	}
}

func assessHeuristic(p model.ProcessInfo) model.SafetyAssessment {
	lowerPath := strings.ToLower(p.ExePath)
	lowerCo := strings.ToLower(p.CompanyName)
	isMS := strings.Contains(lowerCo, "microsoft")
	inWinDir := strings.Contains(lowerPath, `\windows\system32\`) || strings.Contains(lowerPath, `\windows\syswow64\`) || strings.Contains(lowerPath, `\windows\systemapps\`)

	disp := p.FileDescription
	if disp == "" {
		disp = strings.TrimSuffix(p.Name, filepath.Ext(p.Name))
	}

	// Suspended UWP / background app -> Safe!
	if p.IsSuspended {
		return model.SafetyAssessment{
			Level: model.SafetySafe, Label: safetyLabel(model.SafetySafe),
			Category: "已挂起应用", DisplayName: fmt.Sprintf("%s (已挂起)", disp),
			Summary: "该进程当前所有线程已被系统挂起暂停执行，但仍占用物理/提交内存。",
			KillImpact: "安全可关，关闭后立刻释放其占用的工作集与已提交内存，下次打开自动恢复。",
			RecommendAction: "可安全一键清理。",
			Source: "heuristic", Confidence: "high",
		}
	}

	// PPL Protected kernel process -> Caution
	if p.IsProtected {
		return model.SafetyAssessment{
			Level: model.SafetyCaution, Label: safetyLabel(model.SafetyCaution),
			Category: "受保护进程", DisplayName: disp,
			Summary: fmt.Sprintf("受系统内核保护的进程（%s），多为安全防护或核心系统组件。", p.ProtectionLevel),
			KillImpact: "受 PPL 保护，外部工具无法直接强制结束。",
			ProtectedWarning: p.ProtectionLevel,
			RecommendAction: "不建议强杀；如系第三方软件请在软件内正常退出。",
			Source: "heuristic", Confidence: "medium",
		}
	}

	// System32 Microsoft SYSTEM process -> Caution
	if (inWinDir || isMS) && p.IsSystemAccount {
		return model.SafetyAssessment{
			Level: model.SafetyCaution, Label: safetyLabel(model.SafetyCaution),
			Category: "系统后台进程", DisplayName: disp,
			Summary: fmt.Sprintf("运行在 %s 账户下的 Windows 系统目录进程（发行商：%s）。", p.UserName, nonEmpty(p.CompanyName, "未知")),
			KillImpact: "关闭可能影响部分 Windows 系统特性或硬件驱动，且大概率会被系统服务重新拉起。",
			WillRespawn: len(p.Services) > 0,
			RespawnReason: "由 Windows 系统服务托管。",
			RecommendAction: "不了解用途前谨慎关闭，可先用「AI 深度分析」查询详情。",
			Source: "heuristic", Confidence: "medium",
		}
	}

	// Third-party Windows Service running as SYSTEM -> Optional / Caution depending on respawn
	if len(p.Services) > 0 && !isMS {
		return model.SafetyAssessment{
			Level: model.SafetyOptional, Label: safetyLabel(model.SafetyOptional),
			Category: "第三方后台服务", DisplayName: disp,
			Summary: fmt.Sprintf("第三方软件注册的常驻后台服务（%s，发行商：%s）。", p.Services[0].DisplayName, nonEmpty(p.CompanyName, "未知")),
			KillImpact: "关闭后对应第三方软件的后台常驻功能暂停，不影响 Windows 本身稳定。",
			WillRespawn: true,
			RespawnReason: fmt.Sprintf("关联 Windows 服务「%s」，普通结束任务极易复活，需勾选“停止关联服务”。", p.Services[0].Name),
			RecommendAction: "不使用该软件时，可勾选「停止关联服务并改为手动」彻底结束。",
			Source: "heuristic", Confidence: "medium",
		}
	}

	// Regular user-space third-party application -> Optional (or Safe if in AppData/Temp)
	level := model.SafetyOptional
	rec := "属于你当前登录账户下的第三方程序，不使用时可放心关闭释放内存；不确认作用可点「AI 深度分析」。"
	if strings.Contains(lowerPath, `\appdata\`) || strings.Contains(lowerPath, `\temp\`) {
		rec = "运行于用户 AppData/临时目录的第三方程序，如非当前正在使用的工具可安全关闭。"
	}
	return model.SafetyAssessment{
		Level: level, Label: safetyLabel(level),
		Category: "第三方应用", DisplayName: disp,
		Summary: fmt.Sprintf("第三方应用程序（发行商：%s，路径：%s）。", nonEmpty(p.CompanyName, "未签名/未知"), nonEmpty(p.ExePath, "未知")),
		KillImpact: "关闭将退出该软件（请确认其中没有未保存的数据），不会影响 Windows 系统稳定性。",
		WillRespawn: len(p.Services) > 0,
		RecommendAction: rec,
		Source: "heuristic", Confidence: "low",
	}
}

// ResolveProcessGroup determines which logical software group a process belongs to
// (e.g., grouping 10 SASE processes or 3 WeType processes together just like Task Manager—only smarter!).
func ResolveProcessGroup(p model.ProcessInfo, all []model.ProcessInfo) (string, string) {
	lower := strings.ToLower(strings.TrimSpace(p.Name))

	// WebView2: attach to its non-system parent's group if identifiable!
	if lower == "msedgewebview2.exe" && p.ParentPID > 4 {
		for _, parent := range all {
			if parent.PID == p.ParentPID {
				pLower := strings.ToLower(parent.Name)
				if pLower != "explorer.exe" && pLower != "svchost.exe" && pLower != "msedgewebview2.exe" {
					gKey, gName := ResolveProcessGroup(parent, all)
					if gKey != "" {
						return gKey, gName
					}
				}
				break
			}
		}
		return "app:webview2", "Microsoft Edge WebView2 (独立渲染)"
	}

	if rule, ok := exactProcessDB[lower]; ok && rule.GroupKey != "" {
		return rule.GroupKey, rule.GroupName
	}

	switch {
	case strings.HasPrefix(lower, "sase"):
		return "app:sase", "SASE Server (企业安全全家桶)"
	case strings.HasPrefix(lower, "wetype"):
		return "app:wetype", "微信输入法 (WeType)"
	case strings.HasPrefix(lower, "mspcmanager"):
		return "app:mspcmanager", "微软电脑管家 (PC Manager)"
	case strings.HasPrefix(lower, "wps") || strings.HasPrefix(lower, "kso"):
		return "app:wps", "WPS Office (后台全家桶)"
	case lower == "svchost.exe":
		if len(p.Services) > 0 {
			disp := p.Services[0].DisplayName
			if disp == "" {
				disp = p.Services[0].Name
			}
			return "svchost:" + strings.ToLower(p.Services[0].Name), "服务主机: " + disp
		}
		return fmt.Sprintf("svchost:pid-%d", p.PID), "服务主机 (svchost.exe)"
	}

	// Default: group identical executable names together
	base := strings.TrimSuffix(p.Name, filepath.Ext(p.Name))
	if p.FileDescription != "" && len([]rune(p.FileDescription)) <= 32 {
		return "exe:" + lower, p.FileDescription
	}
	return "exe:" + lower, base
}

func resolveParentLabel(ppid uint32, parentName string, all []model.ProcessInfo) string {
	lower := strings.ToLower(parentName)
	if rule, ok := exactProcessDB[lower]; ok && rule.DisplayName != "" {
		return rule.DisplayName
	}
	for _, x := range all {
		if x.PID == ppid && x.FileDescription != "" {
			return x.FileDescription
		}
	}
	return parentName
}

func ruleToAssessment(r knowledgeRule, source, conf string) model.SafetyAssessment {
	return model.SafetyAssessment{
		Level:            r.Level,
		Label:            safetyLabel(r.Level),
		Category:         r.Category,
		DisplayName:      r.DisplayName,
		Summary:          r.Summary,
		KillImpact:       r.KillImpact,
		WillRespawn:      r.WillRespawn,
		RespawnReason:    r.RespawnReason,
		ProtectedWarning: r.ProtectedWarning,
		KillLocked:       r.KillLocked,
		RecommendAction:  r.RecommendAction,
		Source:           source,
		Confidence:       conf,
	}
}

func safetyLabel(l model.SafetyLevel) string {
	switch l {
	case model.SafetySafe:
		return "安全可关"
	case model.SafetyOptional:
		return "按需关闭"
	case model.SafetyCaution:
		return "谨慎关闭"
	case model.SafetyCritical:
		return "禁止关闭"
	default:
		return "按需评估"
	}
}

func levelWeight(l model.SafetyLevel) int {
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

func nonEmpty(v, fallback string) string {
	if strings.TrimSpace(v) == "" {
		return fallback
	}
	return v
}
