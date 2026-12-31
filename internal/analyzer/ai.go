package analyzer

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/Git1946/MemScope/internal/model"
)

// AIService handles optional user-configured LLM analysis (OpenAI-compatible & Gemini).
type AIService struct {
	mu         sync.RWMutex
	cfg        model.AIConfig
	configPath string
	client     *http.Client
}

// NewAIService loads persisted local AI settings if present.
func NewAIService() *AIService {
	cfgDir, err := os.UserConfigDir()
	if err != nil || cfgDir == "" {
		cfgDir = os.TempDir()
	}
	path := filepath.Join(cfgDir, "MemScope", "config.json")

	s := &AIService{
		configPath: path,
		cfg: model.AIConfig{
			Provider: "openai",
			BaseURL:  "https://api.deepseek.com/v1",
			Model:    "deepseek-chat",
		},
		client: &http.Client{Timeout: 45 * time.Second},
	}
	s.loadConfig()
	return s
}

func (s *AIService) loadConfig() {
	data, err := os.ReadFile(s.configPath)
	if err != nil {
		return
	}
	var loaded model.AIConfig
	if err := json.Unmarshal(data, &loaded); err == nil {
		s.mu.Lock()
		if loaded.Provider != "" {
			s.cfg.Provider = loaded.Provider
		}
		if loaded.BaseURL != "" {
			s.cfg.BaseURL = loaded.BaseURL
		}
		if loaded.Model != "" {
			s.cfg.Model = loaded.Model
		}
		if loaded.APIKey != "" {
			s.cfg.APIKey = loaded.APIKey
		}
		s.cfg.HasKey = strings.TrimSpace(s.cfg.APIKey) != ""
		s.mu.Unlock()
	}
}

// GetPublicConfig returns config without exposing raw API key.
func (s *AIService) GetPublicConfig() model.AIConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return model.AIConfig{
		Provider: s.cfg.Provider,
		BaseURL:  s.cfg.BaseURL,
		Model:    s.cfg.Model,
		HasKey:   strings.TrimSpace(s.cfg.APIKey) != "",
	}
}

// IsConfigured reports whether an API key (or local Ollama endpoint) is ready.
func (s *AIService) IsConfigured() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if strings.TrimSpace(s.cfg.APIKey) != "" {
		return true
	}
	lower := strings.ToLower(s.cfg.BaseURL)
	return strings.Contains(lower, "127.0.0.1") || strings.Contains(lower, "localhost")
}

// SaveConfig persists updated AI settings to local disk (0600 permissions).
func (s *AIService) SaveConfig(in model.AIConfig) error {
	s.mu.Lock()
	if in.Provider != "" {
		s.cfg.Provider = in.Provider
	}
	if in.BaseURL != "" {
		s.cfg.BaseURL = strings.TrimRight(strings.TrimSpace(in.BaseURL), "/")
	}
	if in.Model != "" {
		s.cfg.Model = strings.TrimSpace(in.Model)
	}
	// Only overwrite API key if user explicitly entered a new one (or "__CLEAR__" to wipe)
	if in.APIKey == "__CLEAR__" {
		s.cfg.APIKey = ""
	} else if strings.TrimSpace(in.APIKey) != "" {
		s.cfg.APIKey = strings.TrimSpace(in.APIKey)
	}
	s.cfg.HasKey = strings.TrimSpace(s.cfg.APIKey) != ""
	snapshotCfg := s.cfg
	s.mu.Unlock()

	if err := os.MkdirAll(filepath.Dir(s.configPath), 0700); err != nil {
		// Fallback to executable directory if %APPDATA% is inaccessible under elevated UAC account
		if exe, exeErr := os.Executable(); exeErr == nil {
			s.configPath = filepath.Join(filepath.Dir(exe), "memscope-ai-config.json")
			if mkErr := os.MkdirAll(filepath.Dir(s.configPath), 0700); mkErr != nil {
				return err
			}
		} else {
			return err
		}
	}
	data, err := json.MarshalIndent(snapshotCfg, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(s.configPath, data, 0600)
}

// TestConnection verifies the provided (or currently saved) AI endpoint, model, and API key.
func (s *AIService) TestConnection(ctx context.Context, in model.AIConfig) (time.Duration, string, error) {
	s.mu.RLock()
	cfg := s.cfg
	s.mu.RUnlock()

	if in.Provider != "" {
		cfg.Provider = in.Provider
	}
	if strings.TrimSpace(in.BaseURL) != "" {
		cfg.BaseURL = strings.TrimRight(strings.TrimSpace(in.BaseURL), "/")
	}
	if strings.TrimSpace(in.Model) != "" {
		cfg.Model = strings.TrimSpace(in.Model)
	}
	if strings.TrimSpace(in.APIKey) != "" && in.APIKey != "__CLEAR__" {
		cfg.APIKey = strings.TrimSpace(in.APIKey)
	}

	lowerURL := strings.ToLower(cfg.BaseURL)
	isLocal := strings.Contains(lowerURL, "127.0.0.1") || strings.Contains(lowerURL, "localhost")
	if strings.TrimSpace(cfg.APIKey) == "" && !isLocal {
		return 0, cfg.Model, fmt.Errorf("请先输入 API Key")
	}

	start := time.Now()
	var err error
	if strings.EqualFold(cfg.Provider, "gemini") {
		_, _, err = s.callGemini(ctx, cfg, "Reply with OK only.")
	} else {
		_, _, err = s.callOpenAICompat(ctx, cfg, "Reply with OK only.")
	}
	return time.Since(start), cfg.Model, err
}

// AnalyzeProcess asks the configured LLM to diagnose a specific process in structured Chinese.
func (s *AIService) AnalyzeProcess(ctx context.Context, p model.ProcessInfo) (model.AIAnalysisResult, error) {
	if !s.IsConfigured() {
		return model.AIAnalysisResult{}, fmt.Errorf("尚未配置 AI 模型 API Key，请先点击右上角「AI 设置」填写 API Key（支持 DeepSeek / OpenAI / 硅基流动 / Gemini / 本地 Ollama）")
	}

	var svcNames []string
	for _, sv := range p.Services {
		svcNames = append(svcNames, fmt.Sprintf("%s(%s,%s)", sv.Name, sv.DisplayName, sv.StartType))
	}

	prompt := fmt.Sprintf(`你是一位精通 Windows 11 内核、进程管理与内存调优的系统专家。请分析以下 Windows 进程，严格只返回 JSON 对象（不要 markdown 代码块包裹，不要额外文字），JSON 字段如下：
{
  "level": "safe" | "optional" | "caution" | "critical",
  "displayName": "简短中文名称",
  "summary": "2句话内说明该进程是什么软件、为什么占内存",
  "killImpact": "结束它后会有什么实际影响（有没有副作用）",
  "respawnAdvice": "它会不会自动复活？如何彻底关闭或禁止自启？",
  "recommendations": ["具体建议1", "具体建议2"]
}

进程元数据：
- 进程名: %s (PID %d)
- 父进程: %s (PID %d)
- 可执行路径: %s
- 发行商: %s
- 文件描述: %s
- 运行账户: %s
- 私有工作集: %.1f MB / 提交内存: %.1f MB
- 已挂起(UWP): %v
- PPL 内核保护: %v (%s)
- 关联 Windows 服务: %s
- 子进程数量: %d`,
		p.Name, p.PID,
		nonEmpty(p.ParentName, "未知"), p.ParentPID,
		nonEmpty(p.ExePath, "未知"),
		nonEmpty(p.CompanyName, "未知"),
		nonEmpty(p.FileDescription, "无"),
		nonEmpty(p.UserName, "未知"),
		float64(p.PrivateWorkingSet)/(1024*1024),
		float64(p.CommitSize)/(1024*1024),
		p.IsSuspended,
		p.IsProtected, p.ProtectionLevel,
		nonEmpty(strings.Join(svcNames, "; "), "无"),
		len(p.ChildPIDs),
	)

	raw, modelUsed, err := s.callLLM(ctx, prompt)
	if err != nil {
		return model.AIAnalysisResult{}, err
	}

	cleaned := extractJSON(raw)
	var parsed struct {
		Level           string   `json:"level"`
		DisplayName     string   `json:"displayName"`
		Summary         string   `json:"summary"`
		KillImpact      string   `json:"killImpact"`
		RespawnAdvice   string   `json:"respawnAdvice"`
		Recommendations []string `json:"recommendations"`
	}
	if err := json.Unmarshal([]byte(cleaned), &parsed); err != nil {
		// Graceful fallback to raw text
		return model.AIAnalysisResult{
			Mode:        "process",
			Target:      p.Name,
			Level:       p.Assessment.Level,
			Label:       p.Assessment.Label,
			DisplayName: p.Name,
			Summary:     strings.TrimSpace(raw),
			RawMarkdown: raw,
			ModelUsed:   modelUsed,
		}, nil
	}

	lvl := parseSafetyLevel(parsed.Level)
	return model.AIAnalysisResult{
		Mode:            "process",
		Target:          p.Name,
		Level:           lvl,
		Label:           safetyLabel(lvl),
		DisplayName:     nonEmpty(parsed.DisplayName, p.Name),
		Summary:         parsed.Summary,
		KillImpact:      parsed.KillImpact,
		RespawnAdvice:   parsed.RespawnAdvice,
		Recommendations: parsed.Recommendations,
		ModelUsed:       modelUsed,
	}, nil
}

// AnalyzeSystem asks the configured LLM to diagnose the entire machine's idle memory usage.
func (s *AIService) AnalyzeSystem(ctx context.Context, snap model.SystemSnapshot, pool model.PoolReport) (model.AIAnalysisResult, error) {
	if !s.IsConfigured() {
		return model.AIAnalysisResult{}, fmt.Errorf("尚未配置 AI 模型 API Key，请先在「AI 设置」中配置后再试，或使用「复制离线诊断报告」粘贴给任意 AI。")
	}

	prompt := BuildDiagnosticPrompt(snap, pool) + "\n\n请用简洁清晰的中文输出诊断结论，包含：1）为什么空载占用这么高（分点拆解隐形内存与软件驻留）；2）优先可安全清理的 Top 5 目标；3）长期降低空载占用的 3 条具体设置建议。"

	raw, modelUsed, err := s.callLLM(ctx, prompt)
	if err != nil {
		return model.AIAnalysisResult{}, err
	}
	return model.AIAnalysisResult{
		Mode:        "system",
		Target:      snap.HostName,
		DisplayName: "整机空载内存深度诊断报告",
		Summary:     raw,
		RawMarkdown: raw,
		ModelUsed:   modelUsed,
	}, nil
}

// BuildDiagnosticPrompt creates a compact, privacy-safe summary of the machine's RAM state
// for either built-in AI calls or zero-API-key clipboard copy.
func BuildDiagnosticPrompt(snap model.SystemSnapshot, pool model.PoolReport) string {
	const mb = 1024 * 1024
	const gb = 1024 * mb
	m := snap.Memory

	var b strings.Builder
	b.WriteString("以下是我的 Windows 电脑空载内存快照，请帮我分析高占用的根因，并告诉我哪些进程能安全关闭、哪些不能关：\n\n")
	fmt.Fprintf(&b, "【系统内存全景】(%s)\n", snap.OSVersion)
	fmt.Fprintf(&b, "- 物理内存: %.1f GB (可用 %.1f GB), 使用中: %.2f GB (%.1f%%)\n",
		float64(m.InstalledBytes)/gb, float64(m.TotalPhysBytes)/gb, float64(m.UsedBytes)/gb, m.UsagePercent)
	fmt.Fprintf(&b, "- 已提交: %.2f / %.2f GB | 已缓存: %.2f GB | 已压缩: %.0f MB\n",
		float64(m.CommitTotalBytes)/gb, float64(m.CommitLimitBytes)/gb, float64(m.CachedBytes)/gb, float64(m.CompressedBytes)/mb)
	fmt.Fprintf(&b, "- 分页缓冲池: %.0f MB | 非分页缓冲池: %.0f MB | 进程私有工作集总和: %.2f GB\n\n",
		float64(m.PagedPoolBytes)/mb, float64(m.NonPagedPoolBytes)/mb, float64(m.Breakdown.ProcessPrivateBytes)/gb)

	b.WriteString("【Top 15 内存占用软件组】\n")
	limit := len(snap.Groups)
	if limit > 15 {
		limit = 15
	}
	for i := 0; i < limit; i++ {
		g := snap.Groups[i]
		fmt.Fprintf(&b, "%2d. %s (%d进程) | 私有工作集: %.0f MB | 提交: %.0f MB | 本地评估: %s\n",
			i+1, g.GroupName, g.ProcessCount,
			float64(g.TotalPrivateWS)/mb, float64(g.TotalCommit)/mb, g.Assessment.Label)
	}

	if len(pool.TopTags) > 0 {
		b.WriteString("\n【内核非分页缓冲池 Top 6 标签】\n")
		pl := len(pool.TopTags)
		if pl > 6 {
			pl = 6
		}
		for i := 0; i < pl; i++ {
			t := pool.TopTags[i]
			fmt.Fprintf(&b, "- Tag [%s] 非分页 %.0f MB / 分页 %.0f MB (推测: %s)\n",
				t.Tag, float64(t.NonPagedBytes)/mb, float64(t.PagedBytes)/mb, nonEmpty(t.DriverGuess, "未知"))
		}
	}
	return b.String()
}

func (s *AIService) callLLM(ctx context.Context, prompt string) (string, string, error) {
	s.mu.RLock()
	cfg := s.cfg
	s.mu.RUnlock()

	if strings.EqualFold(cfg.Provider, "gemini") {
		return s.callGemini(ctx, cfg, prompt)
	}
	return s.callOpenAICompat(ctx, cfg, prompt)
}

func (s *AIService) callOpenAICompat(ctx context.Context, cfg model.AIConfig, prompt string) (string, string, error) {
	endpoint := strings.TrimRight(cfg.BaseURL, "/")
	if !strings.HasSuffix(endpoint, "/chat/completions") {
		endpoint += "/chat/completions"
	}
	payload := map[string]any{
		"model": cfg.Model,
		"messages": []map[string]string{
			{"role": "system", "content": "你是 Windows 内核与内存优化专家，回答准确、简洁、注重系统安全。"},
			{"role": "user", "content": prompt},
		},
		"temperature": 0.2,
	}
	bodyBytes, _ := json.Marshal(payload)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(bodyBytes))
	if err != nil {
		return "", cfg.Model, err
	}
	req.Header.Set("Content-Type", "application/json")
	if cfg.APIKey != "" {
		req.Header.Set("Authorization", "Bearer "+cfg.APIKey)
	}

	resp, err := s.client.Do(req)
	if err != nil {
		return "", cfg.Model, fmt.Errorf("请求 AI 接口失败: %w", err)
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 2*1024*1024))
	if resp.StatusCode >= 300 {
		return "", cfg.Model, fmt.Errorf("AI 接口返回 HTTP %d: %s", resp.StatusCode, truncateStr(string(respBody), 300))
	}

	var out struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}
	if err := json.Unmarshal(respBody, &out); err != nil || len(out.Choices) == 0 {
		return "", cfg.Model, fmt.Errorf("解析 AI 返回结果失败")
	}
	return out.Choices[0].Message.Content, cfg.Model, nil
}

func (s *AIService) callGemini(ctx context.Context, cfg model.AIConfig, prompt string) (string, string, error) {
	base := strings.TrimRight(cfg.BaseURL, "/")
	if base == "" {
		base = "https://generativelanguage.googleapis.com/v1beta"
	}
	modelName := cfg.Model
	if modelName == "" {
		modelName = "gemini-2.5-flash"
	}
	endpoint := fmt.Sprintf("%s/models/%s:generateContent?key=%s", base, modelName, cfg.APIKey)

	payload := map[string]any{
		"contents": []map[string]any{
			{
				"parts": []map[string]string{
					{"text": prompt},
				},
			},
		},
	}
	bodyBytes, _ := json.Marshal(payload)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(bodyBytes))
	if err != nil {
		return "", modelName, err
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := s.client.Do(req)
	if err != nil {
		return "", modelName, fmt.Errorf("请求 Gemini 接口失败: %w", err)
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 2*1024*1024))
	if resp.StatusCode >= 300 {
		return "", modelName, fmt.Errorf("Gemini 返回 HTTP %d: %s", resp.StatusCode, truncateStr(string(respBody), 300))
	}

	var out struct {
		Candidates []struct {
			Content struct {
				Parts []struct {
					Text string `json:"text"`
				} `json:"parts"`
			} `json:"content"`
		} `json:"candidates"`
	}
	if err := json.Unmarshal(respBody, &out); err != nil || len(out.Candidates) == 0 || len(out.Candidates[0].Content.Parts) == 0 {
		return "", modelName, fmt.Errorf("解析 Gemini 响应失败")
	}
	return out.Candidates[0].Content.Parts[0].Text, modelName, nil
}

func extractJSON(raw string) string {
	s := strings.TrimSpace(raw)
	if start := strings.Index(s, "{"); start >= 0 {
		if end := strings.LastIndex(s, "}"); end > start {
			return s[start : end+1]
		}
	}
	return s
}

func parseSafetyLevel(s string) model.SafetyLevel {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "safe":
		return model.SafetySafe
	case "optional":
		return model.SafetyOptional
	case "caution":
		return model.SafetyCaution
	case "critical":
		return model.SafetyCritical
	default:
		return model.SafetyOptional
	}
}

func truncateStr(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "..."
}
