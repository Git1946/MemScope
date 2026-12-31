# Security Policy / 安全政策

## 设计安全原则

MemScope 需要管理员权限（UAC）以调用 Windows 底层 NTAPI 与服务控制管理器，因此我们在设计上采取了以下最小暴露与纵深防御原则：

1. **纯本地运行与跨站防护**：
   - 本地 Web 界面严格仅监听 `127.0.0.1` 回环地址（绝不暴露到局域网）。
   - 服务端强制校验 `Host` 与 `Origin` 头（防止 DNS 重绑定与跨站调用），所有写操作（结束进程、释放内存、开关自启、保存配置）均要求每次启动随机生成的 `X-MemScope-Token` 请求头。
2. **系统核心防误杀锁**：
   - 后端内置硬编码核心进程保护列表（`System`、`csrss.exe`、`lsass.exe`、`wininit.exe`、`winlogon.exe`、`services.exe`、`dwm.exe`、`RpcSs` 等），默认拒绝终止以防止蓝屏或桌面会话崩溃。
3. **无静默联网与隐私最小化**：
   - 工具默认完全离线运行，不收集遥测数据，不上传用户本机数据。
   - 仅当用户主动配置第三方 AI 模型并点击分析时，才会向用户指定的 API 地址发送所选进程的元数据（名称、路径、签名、内存大小、关联服务），不包含任何个人文档内容。API Key 仅保存在本机 `%APPDATA%\MemScope\config.json`（权限 `0600`）。
4. **可验证的纯 Go 源码构建**：
   - 本仓库不提交任何预编译二进制或第三方闭源 DLL，仅依赖 Go 标准库，任何人均可查阅全部源码并通过 `.\build.ps1` 自行编译验证。

## 关于 Windows SmartScreen / 杀毒误报说明

由于个人开源项目未购买商业 EV 代码签名证书，且程序包含管理员提权清单（`requireAdministrator`）与进程/内存管理 Win32 API 调用，下载官方 Release 中的 `.exe` 时可能触发 Windows Defender SmartScreen“未知发布者”提示或个别杀毒引擎启发式误报。

如您有安全顾虑，强烈建议核对 Release 附带的 `SHA256SUMS.txt`，或直接拉取源码在本地执行 `.\build.ps1` 自行编译。

## 报告安全漏洞

如果您发现本项目存在安全隐患（例如本地提权绕过、CSRF 漏洞或误杀高危系统进程问题），请通过 GitHub 仓库的 **Security → Report a vulnerability** 提交私密漏洞报告，或提交 Issue 联系维护者。
