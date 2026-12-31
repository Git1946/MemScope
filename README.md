# MemScope 内存透视镜

**轻量级 Windows 10 / 11 深度内存分析、内核驱动池排查与防复活进程清理工具**

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Platform](https://img.shields.io/badge/Platform-Windows%2010%20%2F%2011%20x64-0078D6.svg)](https://github.com/Git1946/MemScope/releases)
[![Go](https://img.shields.io/badge/Go-1.24%20Zero--Dependency-00ADD8.svg)](go.mod)
[![Release](https://img.shields.io/github/v/release/Git1946/MemScope?display_name=tag)](https://github.com/Git1946/MemScope/releases/latest)

> 专门解决 **“什么软件都没开，Windows 空载内存却高达 40% ~ 50%，而且任务管理器里的进程加起来根本对不上总数”** 的排查与清理难题。
>
> 纯 Go 标准库编写（零第三方依赖、零外挂运行库），单文件 `.exe` 仅约 **7 MB**，工具自身内存占用 `< 30 MB`，关闭窗口后自动退出不留后台驻留。

![MemScope 界面预览](docs/assets/overview.png)

---

## 核心功能

### 1. 全景内存构成透视（Memory X-Ray）
- 还原 100% 物理内存去向：**进程私有工作集**、**内核非分页缓冲池（Non-Paged Pool）**、**内核分页缓冲池**、**Windows 内存压缩存储（MemCompression）**、**共享 DLL / 核显 / 系统隐形占用**、**备用缓存**与**完全空闲页**。
- 一眼看清任务管理器“进程”页隐藏掉了多少隐形占用，并自动生成可执行优化建议。

### 2. 内核驱动池排查（定位 500MB+ 非分页池偏高元凶）
- 直接调用 `NtQuerySystemInformation(SystemPoolTagInformation)` 列出高占用内核 **Pool Tag**。
- 自动枚举所有已加载的第三方 `.sys` 内核驱动，并对大占用未知标签自动扫描磁盘 `.sys` 文件反向归因（自动化 `poolmon + findstr` 流程），精准排查企业安全/SASE 过滤驱动、虚拟网卡或显卡驱动内存占用与泄漏。

### 3. 智能进程安全评估（能不能关 · 关了会怎样 · 会不会复活）
- **软件家族智能聚合**：自动合并多进程全家桶（如 SASE、输入法、电脑管家、WPS 等），并将 `msedgewebview2.exe` 精准归属回拉起它的父软件。
- **细分 `svchost.exe`**：通过 Windows 服务控制管理器（SCM）还原每个 `svchost.exe` 承载的具体服务（如 `DiagTrack / UtcSvc`、`DPS`、`SysMain`、`RpcSs`）。
- **4 级安全评估 + 防蓝屏锁**：`安全可关` / `按需关闭` / `谨慎关闭` / `禁止关闭`，后端硬编码保护 `System`、`csrss.exe`、`lsass.exe`、`dwm.exe` 等系统核心进程。
- **可选 AI 深度分析**：内置 120+ 离线安全知识库；同时支持填入自己的 API Key（DeepSeek / OpenAI / 硅基流动 / Google Gemini / 本地 Ollama）分析冷门未知进程或生成整机优化报告（内置「测试连接」按钮），不填 Key 也可一键复制脱敏诊断摘要。

### 4. “防复活”彻底结束进程
- 先停止关联 Windows 后台服务（可选改为“手动启动”防止重启复活）→ 并发调用 `NtSuspendProcess` 挂起进程树与同家族守护进程防双进程互拉 → 强杀进程并实时汇报实测释放的内存。

### 5. 底层 Windows NTAPI 内存释放
- 支持一键清理进程工作集（`EmptyWorkingSets`）、刷新修改页列表（`FlushModifiedList`）、清理备用缓存列表（`PurgeStandbyList`）、合并重复物理内存页（`CombinePhysicalPages`）与重置系统文件缓存，附带释放前后实时对比。

### 6. 开机自启与第三方后台服务管理
- 扫描 `HKCU/HKLM Run`、启动文件夹与第三方自动启动服务，标出哪些项正在运行及占用内存。
- 禁用操作使用 Windows 官方 `StartupApproved` 注册表标志与服务手动模式，**100% 安全可逆**。

---

## 快速下载与使用（Windows 10 / 11 64 位）

1. 前往 [**Releases（发行版）页面**](https://github.com/Git1946/MemScope/releases/latest) 下载最新的 `MemScope-v*-windows-amd64.exe`（可同时下载 `SHA256SUMS.txt` 校验文件完整性）。
2. 双击运行，在 Windows UAC 提权弹窗中点击 **“是”**（管理员权限用于读取内核驱动 Pool Tag、停止 SYSTEM 服务与底层 NTAPI 内存释放）。
3. 工具将自动以独立桌面窗口（Edge / Chrome App 模式）打开，无黑色命令行窗口；关闭窗口后后台自动退出，不残留内存。

### 常见提示：Windows SmartScreen 警告说明
由于个人开源项目未购买商业代码签名证书，且程序包含管理员提权清单与进程/内存管理底层 API 调用，首次运行可能弹出 Windows Defender SmartScreen“Windows 已保护你的电脑”提示。
- 如确认来自本仓库官方 Releases 且 SHA256 一致，可点击 **「更多信息」→「仍要运行」**；
- 如有任何安全顾虑，非常欢迎直接查阅全部源码，并在本地用下方的一键命令**自行编译**。

### 命令行可选参数

```powershell
# 指定固定端口且仅启动本地服务不自动弹窗
.\MemScope.exe --port 18990 --no-browser --keep-alive

# 启动交互式演示模式（使用模拟数据，不操作真实进程）
.\MemScope.exe --demo
```

---

## 从源码自行编译（零第三方依赖）

仅需安装 [Go 1.24+](https://go.dev/dl/)（无需 CGO / GCC / Node.js）：

```powershell
git clone https://github.com/Git1946/MemScope.git
cd MemScope
.\build.ps1
```

编译产物与校验文件将输出至 `dist/MemScope.exe` 与 `dist/SHA256SUMS.txt`。

---

## 安全与免责声明

- 详细安全设计请阅读 [SECURITY.md](SECURITY.md)：本地服务严格仅监听 `127.0.0.1`，所有写接口受随机 `X-MemScope-Token` 与 `Host/Origin` 校验保护；默认完全离线，不上传任何本机数据。
- **使用提示**：本工具以 [MIT License](LICENSE) 按“现状（AS IS）”开源提供。在执行批量结束进程或修改开机自启/服务启动类型前，请先保存未存盘的文档，并谨慎操作公司办公电脑的企业安全客户端与系统组件。

## 贡献与反馈

欢迎提交 Issue 反馈问题，或使用 [进程规则补充模板](.github/ISSUE_TEMPLATE/process_rule_request.md) 一起完善常见软件和内核 Pool Tag 的识别知识库！
