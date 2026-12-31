package analyzer

import (
	"strings"
	"testing"

	"github.com/Git1946/MemScope/internal/model"
)

func TestAssessProcessSafetyRules(t *testing.T) {
	procs := []model.ProcessInfo{
		{PID: 4, Name: "System"},
		{PID: 1840, Name: "dwm.exe"},
		{PID: 5040, Name: "MsMpEng.exe", IsProtected: true, ProtectionLevel: "PPL - Antimalware"},
		{PID: 5396, Name: "SASE.exe", UserName: "SYSTEM", IsSystemAccount: true},
		{PID: 13796, ParentPID: 5396, ParentName: "SASE.exe", Name: "SaseFs.exe"},
		{PID: 135184, Name: "MSPCManagerCore.exe"},
		{PID: 14560, ParentPID: 135184, ParentName: "MSPCManagerCore.exe", Name: "msedgewebview2.exe"},
		{PID: 2344, Name: "wetype_update.exe"},
		{PID: 10812, Name: "SystemSettings.exe", IsSuspended: true},
		{PID: 4412, Name: "svchost.exe", Services: []model.ServiceInfo{{Name: "DiagTrack", DisplayName: "UtcSvc"}}},
		{PID: 800, Name: "svchost.exe", Services: []model.ServiceInfo{{Name: "RpcSs", DisplayName: "Remote Procedure Call"}}},
		{PID: 9999, Name: "custom_tool.exe", ExePath: `C:\Users\DemoUser\AppData\Local\Tool\custom_tool.exe`},
	}

	cases := []struct {
		idx      int
		wantLvl  model.SafetyLevel
		wantLock bool
	}{
		{0, model.SafetyCritical, true},  // System
		{1, model.SafetyCritical, true},  // dwm.exe
		{2, model.SafetyCaution, false},  // MsMpEng.exe
		{3, model.SafetyCaution, false},  // SASE.exe
		{4, model.SafetyCaution, false},  // SaseFs.exe
		{5, model.SafetySafe, false},     // MSPCManagerCore.exe
		{6, model.SafetySafe, false},     // WebView2 spawned by MSPCManagerCore -> inherited Safe!
		{7, model.SafetySafe, false},     // wetype_update.exe
		{8, model.SafetySafe, false},     // SystemSettings.exe suspended
		{9, model.SafetySafe, false},     // svchost DiagTrack (UtcSvc)
		{10, model.SafetyCritical, true}, // svchost RpcSs
		{11, model.SafetyOptional, false},
	}

	for _, tc := range cases {
		p := procs[tc.idx]
		got := AssessProcess(p, procs)
		if got.Level != tc.wantLvl {
			t.Errorf("%s: got level %q, want %q", p.Name, got.Level, tc.wantLvl)
		}
		if got.KillLocked != tc.wantLock {
			t.Errorf("%s: got killLocked=%v, want %v", p.Name, got.KillLocked, tc.wantLock)
		}
	}

	// Verify WebView2 groups under MSPCManager instead of generic WebView2!
	gKey, gName := ResolveProcessGroup(procs[6], procs)
	if gKey != "app:mspcmanager" {
		t.Errorf("WebView2 spawned by MSPCManagerCore grouped as %q (%s), want app:mspcmanager", gKey, gName)
	}
}

func TestPoolTagEnrichment(t *testing.T) {
	tag := model.PoolTagInfo{
		Tag:           "FMfn",
		NonPagedBytes: 220 * 1024 * 1024,
		PagedBytes:    140 * 1024 * 1024,
	}
	EnrichPoolTag(&tag)
	if !strings.Contains(tag.DriverGuess, "fltmgr.sys") {
		t.Errorf("expected fltmgr.sys for FMfn, got %q", tag.DriverGuess)
	}
	if !tag.IsSuspicious {
		t.Errorf("expected 220 MB NonPaged FMfn to be flagged suspicious")
	}

	unknown := model.PoolTagInfo{
		Tag:           "XyZz",
		NonPagedBytes: 90 * 1024 * 1024,
	}
	EnrichPoolTag(&unknown)
	if !unknown.IsSuspicious {
		t.Errorf("expected 90 MB unknown NonPaged tag to be flagged suspicious")
	}
}
