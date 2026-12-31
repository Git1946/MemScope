package analyzer

import (
	"fmt"
	"strings"

	"github.com/Git1946/MemScope/internal/model"
)

type poolTagRule struct {
	DriverGuess string
	Category    string
	Description string
	Advice      string
}

var knownPoolTags = map[string]poolTagRule{
	"FMfn": {
		DriverGuess: "fltmgr.sys", Category: "文件系统过滤管理器",
		Description: "Windows 文件系统微过滤驱动（Filter Manager）文件名缓存。杀毒、防泄密/SASE、网盘同步等安全驱动越多，此标签占用越大。",
		Advice:      "若非分页池或分页池超 200 MB，通常是由某个第三方文件监控驱动（如 SASE/杀毒/同步盘）未释放文件名引用导致，可在下方第三方驱动列表中重点排查。",
	},
	"FltM": {
		DriverGuess: "fltmgr.sys", Category: "文件系统过滤管理器",
		Description: "Filter Manager 内核上下文与回调结构，与安全/加密过滤驱动强相关。",
		Advice:      "持续增长说明存在安全/加密类微过滤驱动泄漏。",
	},
	"Ntfs": {
		DriverGuess: "ntfs.sys", Category: "NTFS 文件系统",
		Description: "NTFS 磁盘文件系统元数据与文件控制块缓存（主要在分页池）。",
		Advice:      "分页池占用 100~300 MB 属正常；若非分页池异常飙升，通常被第三方过滤驱动拖累。",
	},
	"Ntff": {
		DriverGuess: "ntfs.sys", Category: "NTFS 文件系统",
		Description: "NTFS 文件控制块 (FCB) 结构缓存。",
		Advice:      "属于正常磁盘文件缓存，内存紧张时系统会自动回收。",
	},
	"CM31": {
		DriverGuess: "ntoskrnl.exe (注册表)", Category: "内核注册表",
		Description: "Windows 配置管理器（注册表 Hive 分页池缓存）。",
		Advice:      "分页池占 80~250 MB 属正常现象，无需干预。",
	},
	"CM25": {
		DriverGuess: "ntoskrnl.exe (注册表)", Category: "内核注册表",
		Description: "注册表键控制块缓存。",
		Advice:      "正常系统占用。",
	},
	"MmSt": {
		DriverGuess: "ntoskrnl.exe (内存管理)", Category: "内存管理器",
		Description: "内存映射文件段控制区（Section Prototype PTEs），记录已映射的 DLL/EXE/缓存文件。",
		Advice:      "属于正常系统缓存，清理备用列表或关闭驻留软件后会自然回落。",
	},
	"MmCa": {
		DriverGuess: "ntoskrnl.exe (内存管理)", Category: "内存管理器",
		Description: "内存控制区对象 (Control Areas)。",
		Advice:      "正常系统内存管理结构。",
	},
	"Thre": {
		DriverGuess: "ntoskrnl.exe (线程对象)", Category: "内核对象",
		Description: "内核 ETHREAD 线程对象（每个活跃线程都会占少量非分页池）。",
		Advice:      "进程与线程过多时偏高；清理多余后台软件可降低。",
	},
	"Proc": {
		DriverGuess: "ntoskrnl.exe (进程对象)", Category: "内核对象",
		Description: "内核 EPROCESS 进程对象。",
		Advice:      "正常内核结构。",
	},
	"File": {
		DriverGuess: "ntoskrnl.exe (I/O 管理)", Category: "内核 I/O",
		Description: "内核文件句柄对象 (FILE_OBJECT)。",
		Advice:      "若长期超过 100 MB 说明有软件存在严重文件句柄泄漏。",
	},
	"Io  ": {
		DriverGuess: "ntoskrnl.exe (I/O 管理)", Category: "内核 I/O",
		Description: "通用 I/O 管理器分配。",
		Advice:      "若异常偏大通常是硬件驱动或安全驱动 I/O 堆积。",
	},
	"Irp ": {
		DriverGuess: "ntoskrnl.exe (I/O 请求包)", Category: "内核 I/O",
		Description: "内核 I/O 请求包 (IRP) 结构。",
		Advice:      "偏高说明有驱动积压未完成的 I/O 请求。",
	},
	"Ndis": {
		DriverGuess: "ndis.sys (网卡驱动栈)", Category: "网络驱动",
		Description: "网络驱动接口规范（网卡、Wi-Fi、VPN 虚拟网卡驱动内存分配）。",
		Advice:      "如果 Ndis 或相关网络标签占超 150 MB，常见元凶为 Killer 网卡管理软件、旧版 Intel Wi-Fi 驱动或 VPN/SASE 虚拟网卡驱动，建议更新网卡驱动。",
	},
	"NDnd": {
		DriverGuess: "ndis.sys (网络数据包)", Category: "网络驱动",
		Description: "NDIS 网络数据包缓冲区。",
		Advice:      "高占用常见于网卡驱动或透明代理/VPN 过滤驱动泄漏。",
	},
	"Tdx ": {
		DriverGuess: "tdx.sys / tcpip.sys", Category: "网络驱动",
		Description: "Windows TCP/IP 传输层驱动内存分配。",
		Advice:      "若持续暴涨，检查下载软件、代理工具或企业 VPN 隧道。",
	},
	"TcpE": {
		DriverGuess: "tcpip.sys", Category: "网络驱动",
		Description: "TCP 连接端点内核结构。",
		Advice:      "大量 P2P 连接或代理软件会推高此项。",
	},
	"DxgK": {
		DriverGuess: "dxgkrnl.sys (DirectX 图形内核)", Category: "显卡驱动",
		Description: "Windows 图形内核子系统显存/渲染调度结构。",
		Advice:      "核显或高分屏多显示器机型占 50~150 MB 属正常；超过 300 MB 建议升级显卡驱动。",
	},
	"ViMm": {
		DriverGuess: "dxgmms2.sys (显存管理)", Category: "显卡驱动",
		Description: "DirectX 视频内存管理器 (VidMm) 分配。",
		Advice:      "升级显卡驱动可缓解异常增长。",
	},
	"igdk": {
		DriverGuess: "igdkmdn64.sys / igdkmd64.sys", Category: "显卡驱动",
		Description: "Intel 核显（Iris Xe / UHD）驱动内核池分配。",
		Advice:      "Intel 核显常占 80~180 MB；若超过 300 MB 强烈建议更新 Intel 官方最新显卡驱动。",
	},
	"NVRM": {
		DriverGuess: "nvlddmkm.sys", Category: "显卡驱动",
		Description: "NVIDIA 独立显卡内核驱动资源管理器。",
		Advice:      "占用异常时建议清洁安装最新 NVIDIA 驱动。",
	},
	"Wdf ": {
		DriverGuess: "Wdf01000.sys (KMDF 驱动框架)", Category: "驱动框架",
		Description: "Windows 内核模式驱动框架分配（众多主板/USB/蓝牙/触控板驱动共用）。",
		Advice:      "通常占 30~80 MB；若异常偏大检查外接 USB 扩展坞或主板芯片组驱动。",
	},
	"WdfL": {
		DriverGuess: "Wdf01000.sys", Category: "驱动框架",
		Description: "KMDF 驱动内部调试日志缓冲。",
		Advice:      "正常占用几十 MB。",
	},
	"ConT": {
		DriverGuess: "ntoskrnl.exe (连续物理内存)", Category: "内核/驱动 DMA",
		Description: "驱动申请的连续物理内存（常用于网卡、显卡、虚拟机 DMA 缓冲）。",
		Advice:      "若偏大，多为硬件驱动或虚拟化软件预留。",
	},
	"EtwB": {
		DriverGuess: "ntoskrnl.exe (ETW 事件追踪)", Category: "系统追踪",
		Description: "Windows 事件追踪 (ETW) 环形缓冲区；安全/EDR/SASE 客户端开启大量实时行为审计时会显著增大此项！",
		Advice:      "如超 100 MB，多为监控或企业安全客户端开启了高频 ETW 采集。",
	},
	"EtwD": {
		DriverGuess: "ntoskrnl.exe (ETW 事件追踪)", Category: "系统追踪",
		Description: "ETW 事件追踪数据块。",
		Advice:      "同 EtwB，与诊断或安全审计工具相关。",
	},
	"Alpc": {
		DriverGuess: "ntoskrnl.exe (进程通信)", Category: "内核通信",
		Description: "高级本地过程调用 (ALPC) 端口与消息对象。",
		Advice:      "后台进程数量多时会略微上升。",
	},
	"Vad ": {
		DriverGuess: "ntoskrnl.exe (虚拟地址描述)", Category: "内存管理",
		Description: "进程虚拟地址空间描述符 (VAD)。",
		Advice:      "打开大量浏览器标签或大型软件时会增长。",
	},
	"SeSd": {
		DriverGuess: "ntoskrnl.exe (安全描述符)", Category: "内核安全",
		Description: "文件与对象访问控制安全描述符缓存。",
		Advice:      "正常系统缓存。",
	},
	"WdFl": {
		DriverGuess: "WdFilter.sys (Windows Defender)", Category: "安全微过滤驱动",
		Description: "Microsoft Defender 实时文件防毒过滤驱动内核分配。",
		Advice:      "通常在 20~80 MB；若过高可在安全中心为大型代码仓库/虚拟机目录添加排除项。",
	},
	"KLbg": {
		DriverGuess: "Kaspersky 驱动", Category: "第三方安全驱动",
		Description: "卡巴斯基安全软件内核驱动分配。",
		Advice:      "第三方杀毒驱动常驻占用。",
	},
	"NonP": {
		DriverGuess: "通用非分页池标签", Category: "内核池",
		Description: "部分未声明独立标签的驱动使用的通用非分页分配。",
		Advice:      "如持续增长说明存在老旧驱动内存泄漏。",
	},
}

// EnrichPoolTag fills driver guess, description, suspicious flag, and troubleshooting advice for a PoolTagInfo.
func EnrichPoolTag(t *model.PoolTagInfo) {
	const mb = 1024 * 1024

	// Exact match or trimmed-space match
	rule, ok := knownPoolTags[t.Tag]
	if !ok {
		trimmed := strings.TrimSpace(t.Tag)
		for k, v := range knownPoolTags {
			if strings.TrimSpace(k) == trimmed {
				rule = v
				ok = true
				break
			}
		}
	}

	if ok {
		t.DriverGuess = rule.DriverGuess
		t.Category = rule.Category
		t.Description = rule.Description
		t.Advice = rule.Advice
	} else {
		t.Category = "未知/第三方驱动"
		t.Description = fmt.Sprintf("未在 Windows 标准内核字典中命中标签「%s」，高度疑似第三方硬件驱动或安全/VPN 内核驱动。", t.Tag)
		t.Advice = "如非分页池持续偏高，建议核对下方「已加载的第三方驱动」列表，或更新近期安装的安全客户端/网卡/显卡驱动。"
	}

	// Flag suspicious non-paged pool consumers (> 100 MB single tag, or > 60 MB unknown 3rd-party tag)
	if t.NonPagedBytes >= 150*mb || (!ok && t.NonPagedBytes >= 50*mb) {
		t.IsSuspicious = true
	}
}

// BuildPoolSummary produces a human-readable Chinese diagnosis for the Kernel Pool diagnostics view.
func BuildPoolSummary(r *model.PoolReport) string {
	const mb = 1024 * 1024
	npMB := float64(r.TotalNonPagedBytes) / mb
	pMB := float64(r.TotalPagedBytes) / mb

	var suspects []string
	for _, t := range r.TopTags {
		if t.IsSuspicious {
			name := t.Tag
			if t.DriverGuess != "" {
				name = fmt.Sprintf("%s (%s)", t.Tag, t.DriverGuess)
			}
			suspects = append(suspects, fmt.Sprintf("%s 占 %.0f MB", name, float64(t.NonPagedBytes)/mb))
			if len(suspects) >= 3 {
				break
			}
		}
	}

	if npMB >= 500 {
		if len(suspects) > 0 {
			return fmt.Sprintf(
				"非分页缓冲池当前 %.0f MB（偏高，正常空载约 200~350 MB），分页缓冲池 %.0f MB。重点疑似占用源：%s。这类内核池内存不会显示在任务管理器进程列表中，且无法通过“清理缓存”释放，需要排查或升级对应驱动/客户端。",
				npMB, pMB, strings.Join(suspects, "、"),
			)
		}
		return fmt.Sprintf(
			"非分页缓冲池当前 %.0f MB（高于正常空载 200~350 MB），分页缓冲池 %.0f MB。请优先排查下方非分页占用排名前列的 Pool Tag 及已加载的 %d 个第三方 .sys 驱动。",
			npMB, pMB, len(r.ThirdPartyDrivers),
		)
	}

	return fmt.Sprintf(
		"当前内核非分页缓冲池 %.0f MB、分页缓冲池 %.0f MB，处于相对健康范围。系统已加载 %d 个第三方内核驱动。",
		npMB, pMB, len(r.ThirdPartyDrivers),
	)
}
