//go:build !windows

package sysinfo

// NewProvider returns the interactive Windows 11 demo provider on non-Windows hosts.
func NewProvider(_ bool) Provider {
	return NewDemoProvider("当前运行在非 Windows 预览环境，已载入典型 16GB Windows 11 空载高占用交互模拟数据（所有分析、清理与进程管理均可实时体验）")
}
