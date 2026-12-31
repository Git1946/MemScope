package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Git1946/MemScope/internal/analyzer"
	"github.com/Git1946/MemScope/internal/model"
	"github.com/Git1946/MemScope/internal/sysinfo"
)

func TestServerSecurityAndFlows(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	prov := sysinfo.NewDemoProvider("test")
	ai := analyzer.NewAIService()
	srv := New(prov, ai, nil)

	// 1. DNS rebinding host rejection
	req := httptest.NewRequest(http.MethodGet, "http://evil.example.com/api/snapshot", nil)
	req.Host = "evil.example.com"
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for non-localhost host, got %d", rec.Code)
	}

	// 2. Fetch index.html and confirm session token injected
	req = httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/", nil)
	req.Host = "127.0.0.1:8080"
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for index, got %d", rec.Code)
	}
	wantSnippet := `window.__MEMSCOPE_TOKEN__ = "` + srv.token + `"`
	if !strings.Contains(rec.Body.String(), wantSnippet) {
		t.Fatalf("expected %q in served index.html", wantSnippet)
	}

	// 3. Snapshot endpoint
	req = httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/api/snapshot", nil)
	req.Host = "127.0.0.1:8080"
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("snapshot failed: %d", rec.Code)
	}
	var snap model.SystemSnapshot
	if err := json.Unmarshal(rec.Body.Bytes(), &snap); err != nil {
		t.Fatalf("unmarshal snapshot: %v", err)
	}
	if !snap.Memory.NonPagedAnomaly {
		t.Errorf("expected demo 828MB Non-Paged Pool to trigger NonPagedAnomaly")
	}
	if snap.SafeProcessCount == 0 {
		t.Errorf("expected safe processes in demo snapshot")
	}

	// 4. POST /api/kill without token must fail with 403
	killBody, _ := json.Marshal(model.KillRequest{PIDs: []uint32{13136}})
	req = httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/kill", bytes.NewReader(killBody))
	req.Host = "127.0.0.1:8080"
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 without token, got %d", rec.Code)
	}

	// 5. POST /api/kill with valid token kills WPS (13136) and blocks critical dwm.exe (1840)
	killBody, _ = json.Marshal(model.KillRequest{PIDs: []uint32{13136, 1840}})
	req = httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/kill", bytes.NewReader(killBody))
	req.Host = "127.0.0.1:8080"
	req.Header.Set("X-MemScope-Token", srv.token)
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("kill with token failed: %d %s", rec.Code, rec.Body.String())
	}
	var killRes model.KillResult
	_ = json.Unmarshal(rec.Body.Bytes(), &killRes)
	if killRes.KilledProcesses != 1 || killRes.FailedCount != 1 {
		t.Errorf("expected 1 killed (wps) and 1 blocked (dwm), got killed=%d failed=%d", killRes.KilledProcesses, killRes.FailedCount)
	}

	// 6. POST /api/clean frees memory
	cleanBody, _ := json.Marshal(model.CleanRequest{EmptyWorkingSets: true, PurgeStandbyList: true})
	req = httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/clean", bytes.NewReader(cleanBody))
	req.Host = "127.0.0.1:8080"
	req.Header.Set("X-MemScope-Token", srv.token)
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("clean failed: %d", rec.Code)
	}
	var cleanRes model.CleanResult
	_ = json.Unmarshal(rec.Body.Bytes(), &cleanRes)
	if !cleanRes.Success || cleanRes.ReclaimedUsedBytes <= 0 {
		t.Errorf("expected clean to succeed and reclaim used memory, got %+v", cleanRes)
	}

	// 7. POST /api/ai/config saves cleanly
	aiBody, _ := json.Marshal(model.AIConfig{
		Provider: "openai",
		BaseURL:  "https://api.deepseek.com/v1",
		Model:    "deepseek-chat",
		APIKey:   "sk-test-placeholder",
	})
	req = httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/ai/config", bytes.NewReader(aiBody))
	req.Host = "127.0.0.1:8080"
	req.Header.Set("X-MemScope-Token", srv.token)
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("save ai config failed: %d %s", rec.Code, rec.Body.String())
	}
	var savedCfg model.AIConfig
	_ = json.Unmarshal(rec.Body.Bytes(), &savedCfg)
	if !savedCfg.HasKey || savedCfg.APIKey != "" {
		t.Errorf("expected hasKey=true and secret omitted from response, got %+v", savedCfg)
	}

	// 8. SSE /api/events increments active client count and exits cleanly on CloseStreams
	done := make(chan struct{})
	go func() {
		defer close(done)
		sseReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/api/events", nil)
		sseReq.Host = "127.0.0.1:8080"
		sseRec := httptest.NewRecorder()
		srv.ServeHTTP(sseRec, sseReq)
	}()
	// Wait briefly until activeClients == 1
	for i := 0; i < 100; i++ {
		_, active, _ := srv.ClientPresence()
		if active == 1 {
			break
		}
		if i == 99 {
			t.Fatalf("expected active SSE client count == 1")
		}
		time.Sleep(5 * time.Millisecond)
	}
	srv.CloseStreams()
	<-done
	ever, active, _ := srv.ClientPresence()
	if !ever || active != 0 {
		t.Fatalf("expected everConnected=true and active=0 after stream close, got ever=%v active=%d", ever, active)
	}
}
