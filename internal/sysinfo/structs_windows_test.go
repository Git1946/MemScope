//go:build windows

package sysinfo

import (
	"testing"
	"unsafe"
)

// TestWindowsStructLayouts verifies that our Go NTAPI/Win32 struct definitions
// match the exact Windows x64 ABI sizes and offsets to prevent memory corruption.
func TestWindowsStructLayouts(t *testing.T) {
	if unsafe.Sizeof(uintptr(0)) != 8 {
		t.Skip("layout assertions are for amd64")
	}

	checks := []struct {
		name string
		got  uintptr
		want uintptr
	}{
		{"MEMORYSTATUSEX", unsafe.Sizeof(memoryStatusEx{}), 64},
		{"PERFORMANCE_INFORMATION", unsafe.Sizeof(performanceInformation{}), 104},
		{"SYSTEM_MEMORY_LIST_INFORMATION", unsafe.Sizeof(systemMemoryListInformation{}), 176},
		{"SYSTEM_PROCESS_INFORMATION", unsafe.Sizeof(systemProcessInformation{}), 0x100},
		{"SYSTEM_THREAD_INFORMATION", unsafe.Sizeof(systemThreadInformation{}), 0x50},
		{"SYSTEM_POOLTAG", unsafe.Sizeof(systemPoolTag{}), 40},
		{"SYSTEM_POOLTAG_INFORMATION.TagInfo offset", unsafe.Offsetof(systemPoolTagInformation{}.TagInfo), 8},
		{"MEMORY_COMBINE_INFORMATION_EX", unsafe.Sizeof(memoryCombineInformationEx{}), 24},
		{"TOKEN_PRIVILEGES", unsafe.Sizeof(tokenPrivileges{}), 16},
		{"ENUM_SERVICE_STATUS_PROCESSW", unsafe.Sizeof(enumServiceStatusProcess{}), 56},
		{"QUERY_SERVICE_CONFIGW", unsafe.Sizeof(queryServiceConfig{}), 64},
	}

	for _, c := range checks {
		if c.got != c.want {
			t.Errorf("%s: got %d (0x%X), want %d (0x%X)", c.name, c.got, c.got, c.want, c.want)
		}
	}
}
