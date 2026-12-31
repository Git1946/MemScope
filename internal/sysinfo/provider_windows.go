//go:build windows

package sysinfo

import (
	"os"
	"time"

	"github.com/Git1946/MemScope/internal/model"
)

type windowsProvider struct {
	collector *processCollector
	osVersion string
	hostName  string
	isAdmin   bool
}

// NewProvider returns the live Windows provider unless forceDemo is true.
func NewProvider(forceDemo bool) Provider {
	if forceDemo {
		return NewDemoProvider("已通过 --demo 参数启动交互式演示模式（数据模拟自典型 16GB Windows 11 环境）")
	}
	enableAllMemScopePrivileges()
	host, _ := os.Hostname()
	return &windowsProvider{
		collector: newProcessCollector(),
		osVersion: getWindowsVersionString(),
		hostName:  host,
		isAdmin:   isAdminWindows(),
	}
}

func (p *windowsProvider) Snapshot() (model.SystemSnapshot, error) {
	procs, err := p.collector.collect()
	if err != nil {
		return model.SystemSnapshot{}, err
	}
	mem := collectWindowsMemory(procs)
	snap := model.SystemSnapshot{
		Timestamp:       time.Now(),
		HostName:        p.hostName,
		OSVersion:       p.osVersion,
		IsAdmin:         p.isAdmin,
		IsDemoMode:      false,
		SelfPID:         uint32(os.Getpid()),
		SelfMemoryBytes: getCurrentProcessMemoryBytes(),
		Memory:          mem,
		Processes:       procs,
	}
	FinalizeSnapshot(&snap)
	return snap, nil
}

func (p *windowsProvider) PoolReport() (model.PoolReport, error) {
	return collectWindowsPoolReport(p.isAdmin)
}

func (p *windowsProvider) StartupItems() ([]model.StartupItem, error) {
	procs, _ := p.collector.collect()
	return collectWindowsStartupItems(procs), nil
}

func (p *windowsProvider) ToggleStartup(req model.StartupToggleRequest) error {
	return toggleWindowsStartupItem(req.ID, req.Enabled)
}
