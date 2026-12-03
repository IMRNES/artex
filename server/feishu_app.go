package server

// feishu_app.go — Feishu custom app (long-connection mode): answer approvals straight from card buttons.
//
// Differences from the webhook bot (feishuChannel):
//   - webhook: can only post read-only messages to a group; it receives no interaction callbacks
//   - custom app + long connection (outbound WebSocket): the internal server dials out to Feishu
//     to receive card-button callbacks, so no public address is needed — this is what makes
//     "approve by clicking a button inside Feishu" possible
//
// Flow: approval event → send an interactive card (approve/deny buttons) to the configured users →
// user clicks → callback arrives → validate → interceptor.Decide → card updated to handled.
// Config is stored under the settings key feishu_app (JSON: app_id/app_secret/notify_user_ids).

import (
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/intercept"
)

type feishuAppConfig struct {
	AppID         string   `json:"app_id"`
	AppSecret     string   `json:"app_secret"`
	NotifyUserIDs []string `json:"notify_user_ids"` // open_id list of the users who receive approval cards
	Enabled       bool     `json:"enabled"`
}

func (s *Server) loadFeishuAppConfig() feishuAppConfig {
	var cfg feishuAppConfig
	if s.m != nil && s.m.pg != nil {
		if v, ok, _ := s.m.pg.GetSetting("feishu_app"); ok && v != "" {
			_ = json.Unmarshal([]byte(v), &cfg)
		}
	}
	return cfg
}

// feishuAppClient is a process-level singleton: long-connection reconnect and token cache.
type feishuAppClient struct {
	mu       sync.Mutex
	cfg      feishuAppConfig
	token    string
	tokenExp time.Time
}

var feishuApp = &feishuAppClient{}

// tenantToken returns a cached tenant_access_token.
func (c *feishuAppClient) tenantToken() (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.token != "" && time.Now().Before(c.tokenExp.Add(-2*time.Minute)) {
		return c.token, nil
	}
	body := fmt.Sprintf(`{"app_id":%q,"app_secret":%q}`, c.cfg.AppID, c.cfg.AppSecret)
	resp, err := httpPostJSON("https://open.feishu.cn/open-apis/auth/v3/tenant_access_token/internal", body)
	if err != nil {
		return "", err
	}
	var out struct {
		Code              int    `json:"code"`
		Msg               string `json:"msg"`
		TenantAccessToken string `json:"tenant_access_token"`
		Expire            int    `json:"expire"`
	}
	if err := json.Unmarshal(resp, &out); err != nil {
		return "", err
	}
	if out.Code != 0 || out.TenantAccessToken == "" {
		return "", fmt.Errorf("failed to obtain Feishu token code=%d msg=%s", out.Code, out.Msg)
	}
	c.token = out.TenantAccessToken
	c.tokenExp = time.Now().Add(time.Duration(out.Expire) * time.Second)
	return c.token, nil
}

// sendApprovalCard sends an interactive approval card to the configured users.
// The callback route /api/feishu-card reads back the pendingID + decision (see serveFeishuCardCallback).
func (s *Server) sendApprovalCard(pendingID int64, taskID, agentName, toolName, reason string) {
	cfg := s.loadFeishuAppConfig()
	if !cfg.Enabled || cfg.AppID == "" || len(cfg.NotifyUserIDs) == 0 {
		return
	}
	feishuApp.mu.Lock()
	feishuApp.cfg = cfg
	feishuApp.mu.Unlock()

	tok, err := feishuApp.tenantToken()
	if err != nil {
		log.Printf("[feishu-app] token: %v", err)
		return
	}
	summary := fmt.Sprintf("Task %s / %s call to %s was blocked: %.300s", taskID, agentName, toolName, reason)
	card := map[string]any{
		"config": map[string]any{"wide_screen_mode": true},
		"header": map[string]any{
			"title":    map[string]any{"tag": "plain_text", "content": "⏸ Operation pending approval"},
			"template": "orange",
		},
		"elements": []any{
			map[string]any{"tag": "div", "text": map[string]any{"tag": "lark_md", "content": summary}},
			map[string]any{"tag": "hr"},
			map[string]any{
				"tag": "action",
				"actions": []any{
					map[string]any{
						"tag": "button", "type": "primary",
						"text":    map[string]any{"tag": "plain_text", "content": "✅ Approve"},
						"value":   map[string]any{"pid": pendingID, "d": "allow"},
						"confirm": map[string]any{"title": map[string]any{"tag": "plain_text", "content": "Approve this operation?"}},
					},
					map[string]any{
						"tag": "button", "type": "danger",
						"text":    map[string]any{"tag": "plain_text", "content": "❌ Deny"},
						"value":   map[string]any{"pid": pendingID, "d": "deny"},
						"confirm": map[string]any{"title": map[string]any{"tag": "plain_text", "content": "Deny this operation?"}},
					},
				},
			},
		},
	}
	cardJSON, _ := json.Marshal(card)
	for _, uid := range cfg.NotifyUserIDs {
		// The content field of Feishu im/v1/messages must be a "JSON string", not an embedded object:
		// %q escapes it into a string (the root cause of 9499 Invalid parameter type); %s embeds an object.
		body := fmt.Sprintf(`{"receive_id":"open_id","receive_id":%q,"msg_type":"interactive","content":%q}`,
			uid, string(cardJSON))
		resp, err := httpPostWithAuth("https://open.feishu.cn/open-apis/im/v1/messages?receive_id_type=open_id", tok, body)
		if err != nil {
			// Also log the Feishu response body (truncated); an HTTP status code alone is undiagnosable
			log.Printf("[feishu-app] failed to send card to %s: %v resp=%s", uid, err, clipStr(string(resp), 200))
			continue
		}
		var out struct {
			Code int    `json:"code"`
			Msg  string `json:"msg"`
		}
		_ = json.Unmarshal(resp, &out)
		if out.Code != 0 {
			log.Printf("[feishu-app] send card %s: code=%d %s", uid, out.Code, out.Msg)
		}
	}
}

// serveFeishuCardCallback handles card-button callbacks (dispatched in by the long-connection client, see feishu_ws.go).
// Validate value → Decide → return the updated card (buttons replaced by result text).
func (s *Server) handleFeishuCardAction(value map[string]any) string {
	pidF, _ := value["pid"].(float64)
	d, _ := value["d"].(string)
	pid := int64(pidF)
	if pid <= 0 || (d != "allow" && d != "deny") {
		return "⚠️ Invalid operation"
	}
	if err := s.m.interceptor.Decide(pid, d == "allow", "feishu", ""); err != nil {
		if err == intercept.ErrAlreadyDecided {
			return "This approval was already handled (several people may have clicked the button at once)"
		}
		return "Processing failed: " + err.Error()
	}
	label := "✅ Approved, the task continues"
	if d == "deny" {
		label = "❌ Denied"
	}
	return fmt.Sprintf("%s (approval #%d)", label, pid)
}

// httpPostJSON / httpPostWithAuth helpers (Feishu API only, 15s timeout).
func httpPostJSON(u, body string) ([]byte, error) {
	return feishuHTTPDo("POST", u, "", body)
}

func httpPostWithAuth(u, token, body string) ([]byte, error) {
	return feishuHTTPDo("POST", u, token, body)
}

var feishuHTTPClient = &http.Client{Timeout: 15 * time.Second}

func feishuHTTPDo(method, u, token, body string) ([]byte, error) {
	req, err := http.NewRequest(method, u, strings.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := feishuHTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode >= 300 {
		return b, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return b, err
}

// clipStr truncates a string for logging.
func clipStr(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
