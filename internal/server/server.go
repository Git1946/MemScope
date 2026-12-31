package server

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Git1946/MemScope/internal/analyzer"
	"github.com/Git1946/MemScope/internal/model"
	"github.com/Git1946/MemScope/internal/sysinfo"
	"github.com/Git1946/MemScope/internal/web"
)

// Server serves the embedded MemScope UI and localhost-only REST APIs.
type Server struct {
	provider   sysinfo.Provider
	ai         *analyzer.AIService
	token      string
	mux        *http.ServeMux
	onShutdown func()
	shutdownCh chan struct{}
	closeOnce  sync.Once

	mu            sync.Mutex
	lastHeartbeat time.Time
	everConnected atomic.Bool
	activeClients atomic.Int32
}

// New constructs a configured HTTP Server.
func New(provider sysinfo.Provider, ai *analyzer.AIService, onShutdown func()) *Server {
	tok := generateToken()
	s := &Server{
		provider:   provider,
		ai:         ai,
		token:      tok,
		mux:        http.NewServeMux(),
		onShutdown: onShutdown,
		shutdownCh: make(chan struct{}),
	}
	s.registerRoutes()
	return s
}

// CloseStreams unblocks any open SSE connections before HTTP server shutdown.
func (s *Server) CloseStreams() {
	s.closeOnce.Do(func() {
		close(s.shutdownCh)
	})
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// Strict localhost Host check to prevent DNS rebinding attacks
	host := r.Host
	if idx := strings.LastIndex(host, ":"); idx > 0 {
		host = host[:idx]
	}
	if host != "127.0.0.1" && host != "localhost" && host != "[::1]" {
		http.Error(w, "Forbidden host", http.StatusForbidden)
		return
	}
	s.mux.ServeHTTP(w, r)
}

// ClientPresence returns whether any UI window has connected, how many live SSE streams
// are currently open, and when the last activity or disconnect occurred.
func (s *Server) ClientPresence() (everConnected bool, active int32, lastActivity time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.everConnected.Load(), s.activeClients.Load(), s.lastHeartbeat
}

func (s *Server) touchHeartbeat() {
	s.mu.Lock()
	s.lastHeartbeat = time.Now()
	s.everConnected.Store(true)
	s.mu.Unlock()
}

func (s *Server) registerRoutes() {
	// API routes
	s.mux.HandleFunc("GET /api/events", s.handleEvents)
	s.mux.HandleFunc("GET /api/snapshot", s.handleSnapshot)
	s.mux.HandleFunc("GET /api/pool", s.handlePool)
	s.mux.HandleFunc("GET /api/startup", s.handleStartup)
	s.mux.HandleFunc("GET /api/ai/config", s.handleGetAIConfig)
	s.mux.HandleFunc("GET /api/export-prompt", s.handleExportPrompt)

	// Mutating / sensitive routes require per-session CSRF token
	s.mux.HandleFunc("POST /api/kill", s.requireToken(s.handleKill))
	s.mux.HandleFunc("POST /api/clean", s.requireToken(s.handleClean))
	s.mux.HandleFunc("POST /api/startup/toggle", s.requireToken(s.handleToggleStartup))
	s.mux.HandleFunc("POST /api/ai/config", s.requireToken(s.handleSaveAIConfig))
	s.mux.HandleFunc("POST /api/ai/test", s.requireToken(s.handleTestAI))
	s.mux.HandleFunc("POST /api/ai/analyze", s.requireToken(s.handleAIAnalyze))
	s.mux.HandleFunc("POST /api/heartbeat", s.requireToken(s.handleHeartbeat))
	s.mux.HandleFunc("POST /api/shutdown", s.requireToken(s.handleShutdown))

	// Static files with session token injected into index.html
	sub, err := fs.Sub(web.StaticFS, "static")
	if err != nil {
		panic(err)
	}
	fileServer := http.FileServer(http.FS(sub))
	s.mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/favicon.ico" {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if r.URL.Path == "/" || r.URL.Path == "/index.html" {
			s.touchHeartbeat()
			raw, err := fs.ReadFile(sub, "index.html")
			if err != nil {
				http.Error(w, "UI asset missing", http.StatusInternalServerError)
				return
			}
			html := strings.ReplaceAll(string(raw), "{{MEMSCOPE_TOKEN}}", s.token)
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Cache-Control", "no-store")
			_, _ = w.Write([]byte(html))
			return
		}
		fileServer.ServeHTTP(w, r)
	})
}

func (s *Server) requireToken(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tok := r.Header.Get("X-MemScope-Token")
		if tok == "" || tok != s.token {
			writeJSONError(w, http.StatusForbidden, "无效的本地会话令牌，请刷新界面重试")
			return
		}
		if origin := r.Header.Get("Origin"); origin != "" {
			if !strings.HasPrefix(origin, "http://127.0.0.1:") && !strings.HasPrefix(origin, "http://localhost:") {
				writeJSONError(w, http.StatusForbidden, "拒绝跨站请求")
				return
			}
		}
		s.touchHeartbeat()
		next(w, r)
	}
}

func (s *Server) handleSnapshot(w http.ResponseWriter, r *http.Request) {
	s.touchHeartbeat()
	snap, err := s.provider.Snapshot()
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, fmt.Sprintf("采集系统内存状态失败: %v", err))
		return
	}
	snap.AIConfigured = s.ai.IsConfigured()
	writeJSON(w, http.StatusOK, snap)
}

func (s *Server) handlePool(w http.ResponseWriter, r *http.Request) {
	s.touchHeartbeat()
	report, err := s.provider.PoolReport()
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, fmt.Sprintf("排查内核缓冲池失败: %v", err))
		return
	}
	writeJSON(w, http.StatusOK, report)
}

func (s *Server) handleStartup(w http.ResponseWriter, r *http.Request) {
	s.touchHeartbeat()
	items, err := s.provider.StartupItems()
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, fmt.Sprintf("读取开机自启项失败: %v", err))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) handleToggleStartup(w http.ResponseWriter, r *http.Request) {
	var req model.StartupToggleRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "请求参数解析失败")
		return
	}
	if err := s.provider.ToggleStartup(req); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleKill(w http.ResponseWriter, r *http.Request) {
	var req model.KillRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "请求参数解析失败")
		return
	}
	if len(req.PIDs) == 0 && len(req.GroupKeys) == 0 {
		writeJSONError(w, http.StatusBadRequest, "未指定需要结束的进程")
		return
	}
	res, err := s.provider.KillProcesses(req)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleClean(w http.ResponseWriter, r *http.Request) {
	var req model.CleanRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "请求参数解析失败")
		return
	}
	res, err := s.provider.CleanMemory(req)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "Streaming unsupported", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")

	s.activeClients.Add(1)
	s.touchHeartbeat()
	defer func() {
		s.activeClients.Add(-1)
		s.touchHeartbeat()
	}()

	_, _ = fmt.Fprint(w, "event: ready\ndata: ok\n\n")
	flusher.Flush()

	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-s.shutdownCh:
			return
		case <-ticker.C:
			s.touchHeartbeat()
			if _, err := fmt.Fprint(w, ": ping\n\n"); err != nil {
				return
			}
			flusher.Flush()
		}
	}
}

func (s *Server) handleGetAIConfig(w http.ResponseWriter, r *http.Request) {
	s.touchHeartbeat()
	writeJSON(w, http.StatusOK, s.ai.GetPublicConfig())
}

func (s *Server) handleSaveAIConfig(w http.ResponseWriter, r *http.Request) {
	var cfg model.AIConfig
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&cfg); err != nil {
		writeJSONError(w, http.StatusBadRequest, "AI 配置格式无效")
		return
	}
	if err := s.ai.SaveConfig(cfg); err != nil {
		writeJSONError(w, http.StatusInternalServerError, fmt.Sprintf("保存配置失败: %v", err))
		return
	}
	writeJSON(w, http.StatusOK, s.ai.GetPublicConfig())
}

func (s *Server) handleTestAI(w http.ResponseWriter, r *http.Request) {
	var cfg model.AIConfig
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&cfg); err != nil {
		writeJSONError(w, http.StatusBadRequest, "AI 配置格式无效")
		return
	}
	latency, modelUsed, err := s.ai.TestConnection(r.Context(), cfg)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":        true,
		"model":     modelUsed,
		"latencyMs": latency.Milliseconds(),
	})
}

func (s *Server) handleAIAnalyze(w http.ResponseWriter, r *http.Request) {
	var req model.AIAnalyzeRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "分析请求格式无效")
		return
	}

	snap, err := s.provider.Snapshot()
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, fmt.Sprintf("获取系统快照失败: %v", err))
		return
	}

	if req.Mode == "system" {
		pool, _ := s.provider.PoolReport()
		res, err := s.ai.AnalyzeSystem(r.Context(), snap, pool)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, res)
		return
	}

	// Single process analysis
	var target *model.ProcessInfo
	for i := range snap.Processes {
		if req.PID != 0 && snap.Processes[i].PID == req.PID {
			target = &snap.Processes[i]
			break
		}
		if req.ProcessName != "" && strings.EqualFold(snap.Processes[i].Name, req.ProcessName) {
			target = &snap.Processes[i]
			break
		}
	}
	if target == nil {
		writeJSONError(w, http.StatusNotFound, "未找到目标进程（可能已退出）")
		return
	}

	res, err := s.ai.AnalyzeProcess(r.Context(), *target)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleExportPrompt(w http.ResponseWriter, r *http.Request) {
	s.touchHeartbeat()
	snap, err := s.provider.Snapshot()
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	pool, _ := s.provider.PoolReport()
	prompt := analyzer.BuildDiagnosticPrompt(snap, pool)
	writeJSON(w, http.StatusOK, map[string]string{"prompt": prompt})
}

func (s *Server) handleHeartbeat(w http.ResponseWriter, r *http.Request) {
	s.touchHeartbeat()
	writeJSON(w, http.StatusOK, map[string]bool{"alive": true})
}

func (s *Server) handleShutdown(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]bool{"exiting": true})
	s.CloseStreams()
	if s.onShutdown != nil {
		go func() {
			time.Sleep(150 * time.Millisecond)
			s.onShutdown()
		}()
	}
}

func generateToken() string {
	b := make([]byte, 24)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func writeJSON(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(data)
}

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}
