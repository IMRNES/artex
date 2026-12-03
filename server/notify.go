package server

// notify.go — Webhook notifications (DingTalk/Feishu; the signing algorithm is ported from
// Full-Chain-Sentinel-System notify.ts, MIT: DingTalk timestamp+sign=HMAC-SHA256(webhook secret); Feishu sign is isomorphic).
// Trigger: high/critical vulnerabilities confirmed by review. Config is stored under the settings keys notify.dingtalk /
// notify.feishu (JSON); disabled channels stay silent.

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/server/perm"
)

type notifyChannel struct {
	Enabled bool   `json:"enabled"`
	Webhook string `json:"webhook"`
	Secret  string `json:"secret"` // DingTalk sign / Feishu signing secret
}

type notifyConfig struct {
	Dingtalk notifyChannel `json:"dingtalk"`
	Feishu   notifyChannel `json:"feishu"`
}

func (s *Server) loadNotifyConfig() notifyConfig {
	var cfg notifyConfig
	if s.m.pg == nil {
		return cfg
	}
	if v, ok, _ := s.m.pg.GetSetting("notify.config"); ok && v != "" {
		_ = json.Unmarshal([]byte(v), &cfg)
	}
	return cfg
}

func (s *Server) saveNotifyConfig(cfg notifyConfig) error {
	b, _ := json.Marshal(cfg)
	return s.m.pg.SetSetting("notify.config", string(b))
}

// GET/PUT /api/notify/config
func (s *Server) notifyGetConfig(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, s.loadNotifyConfig())
}

func (s *Server) notifySetConfig(w http.ResponseWriter, r *http.Request) {
	var cfg notifyConfig
	if err := decode(w, r, &cfg); err != nil {
		writeErr(w, 400, "invalid request body")
		return
	}
	if err := s.saveNotifyConfig(cfg); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, cfg)
}

// POST /api/notify/test
func (s *Server) notifyTest(w http.ResponseWriter, r *http.Request) {
	if err := s.sendAll("FORANG notification test", "If you can see this message, the notification channel is configured correctly."); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// sendFindingNotify pushes high-severity findings (markdown summary).
func (s *Server) sendFindingNotify(f *db.DBFinding, severity string, score float64) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("[notify] finding %d push panic: %v", f.ID, r)
		}
	}()
	title := f.Name
	if title == "" {
		title = f.VulnClass
	}
	t := fmt.Sprintf("🚨 High-severity vulnerability confirmed by review (%s)", title)
	body := fmt.Sprintf("**%s**\n\nSeverity: %s · CVSS %.1f\nSubmitted: %s\n\n> %s",
		title, severity, score, f.CreatedAt.Format("01-02 15:04"), clipTo(f.Summary, 300))
	if err := s.sendAll(t, body); err != nil {
		log.Printf("[notify] finding %d push failed: %v", f.ID, err)
	}
}

func (s *Server) sendAll(title, body string) error {
	cfg := s.loadNotifyConfig()
	var errs []string
	if cfg.Dingtalk.Enabled && cfg.Dingtalk.Webhook != "" {
		if err := sendDingtalk(cfg.Dingtalk, title, body); err != nil {
			errs = append(errs, "DingTalk: "+err.Error())
		}
	}
	if cfg.Feishu.Enabled && cfg.Feishu.Webhook != "" {
		if err := sendFeishu(cfg.Feishu, title, body); err != nil {
			errs = append(errs, "Feishu: "+err.Error())
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("%s", strings.Join(errs, "; "))
	}
	return nil
}

func postJSONRequest(u string, payload any, timeout time.Duration) error {
	b, _ := json.Marshal(payload)
	client := &http.Client{Timeout: timeout}
	resp, err := client.Post(u, "application/json", bytes.NewReader(b))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	var out struct {
		ErrCode float64 `json:"errcode"` // DingTalk
		Code    float64 `json:"code"`    // Feishu
	}
	_ = json.NewDecoder(resp.Body).Decode(&out)
	if out.ErrCode != 0 {
		return fmt.Errorf("errcode %.0f", out.ErrCode)
	}
	if out.Code != 0 {
		return fmt.Errorf("code %.0f", out.Code)
	}
	return nil
}

// sendDingtalk DingTalk custom robot (signed): sign = base64(HMAC-SHA256(secret, ts+"\n"+secret)).
func sendDingtalk(c notifyChannel, title, body string) error {
	u := c.Webhook
	ts := time.Now().UnixMilli()
	if c.Secret != "" {
		mac := hmac.New(sha256.New, []byte(c.Secret))
		mac.Write([]byte(fmt.Sprintf("%d\n%s", ts, c.Secret)))
		sign := url.QueryEscape(base64.StdEncoding.EncodeToString(mac.Sum(nil)))
		sep := "&"
		if !strings.Contains(u, "?") {
			sep = "?"
		}
		u = fmt.Sprintf("%s%stimestamp=%d&sign=%s", u, sep, ts, sign)
	}
	return postJSONRequest(u, map[string]any{
		"msgtype": "markdown",
		"markdown": map[string]string{
			"title": title,
			"text":  fmt.Sprintf("### %s\n\n%s", title, body),
		},
	}, 10*time.Second)
}

// sendFeishu Feishu custom robot (signature check): sign = base64(HMAC-SHA256(key=ts+"\n"+secret, "")).
func sendFeishu(c notifyChannel, title, body string) error {
	payload := map[string]any{
		"msg_type": "interactive",
		"card": map[string]any{
			"header": map[string]any{
				"title":    map[string]string{"tag": "plain_text", "content": title},
				"template": "red",
			},
			"elements": []map[string]any{{"tag": "markdown", "content": body}},
		},
	}
	if c.Secret != "" {
		ts := time.Now().Unix()
		mac := hmac.New(sha256.New, []byte(fmt.Sprintf("%d\n%s", ts, c.Secret)))
		sign := base64.StdEncoding.EncodeToString(mac.Sum(nil))
		payload["timestamp"] = fmt.Sprintf("%d", ts)
		payload["sign"] = sign
	}
	return postJSONRequest(c.Webhook, payload, 10*time.Second)
}

func (s *Server) registerNotifyRoutes(mux *apiMux) {
	s.handle(mux, "GET /api/notify/config", perm.Authenticated, s.notifyGetConfig)
	s.handle(mux, "PUT /api/notify/config", perm.Authenticated, s.notifySetConfig)
	s.handle(mux, "POST /api/notify/test", perm.Authenticated, s.notifyTest)
}
