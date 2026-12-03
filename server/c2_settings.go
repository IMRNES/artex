package server

// c2_settings.go — goc2 (C2 teamserver) connection config: settings keys c2_url/c2_token,
// synced into the c2client runtime defaults at startup and on save (priority: settings > env > built-in default).
// The token only ever goes into the server-side settings table, never into code or the repository.

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/Autumn-27/artex/c2client"
)

const (
	settingC2URL   = "c2_url"
	settingC2Token = "c2_token"
)

// syncC2Settings syncs the goc2 config from settings into the c2client defaults.
// When nothing is configured the env/built-in defaults are kept.
func (s *Server) syncC2Settings() {
	if s.m == nil || s.m.pg == nil {
		return
	}
	u, okU, _ := s.m.PG().GetSetting(settingC2URL)
	t, okT, _ := s.m.PG().GetSetting(settingC2Token)
	applyC2Config(u, okU, t, okT)
}

// applyC2Config resolves the effective goc2 config and installs it as the runtime default.
// Precedence: saved setting > environment > built-in default.
//
// It rebuilds from the environment on every call instead of patching whatever is currently
// live. Patching left a previously-saved token in effect after the operator cleared the
// field, so a deliberate credential reset silently did nothing until the next restart.
func applyC2Config(url string, urlSet bool, token string, tokenSet bool) {
	base := c2client.FromEnv()
	if urlSet && strings.TrimSpace(url) != "" {
		base.BaseURL = strings.TrimRight(strings.TrimSpace(url), "/")
	}
	if tokenSet && strings.TrimSpace(token) != "" {
		base.Token = strings.TrimSpace(token)
	}
	c2client.SetDefault(base)
}

func (s *Server) c2SettingsGet(w http.ResponseWriter, r *http.Request) {
	u, _, _ := s.m.PG().GetSetting(settingC2URL)
	t, _, _ := s.m.PG().GetSetting(settingC2Token)
	// only the first 6 characters of the token are returned for confirmation; the full value is never sent down
	masked := ""
	if len(t) > 6 {
		masked = t[:6] + "…"
	} else if t != "" {
		masked = "configured"
	}
	writeJSON(w, 200, map[string]any{"url": u, "token_masked": masked})
}

func (s *Server) c2SettingsSet(w http.ResponseWriter, r *http.Request) {
	var body struct {
		URL   string `json:"url"`
		Token string `json:"token"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	if body.URL != "" && !strings.HasPrefix(strings.TrimSpace(body.URL), "http") {
		writeErr(w, 400, "url must start with http(s)://")
		return
	}
	if body.URL != "" {
		if err := s.m.PG().SetSetting(settingC2URL, strings.TrimSpace(body.URL)); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	// empty token = clear the config (fall back to env/default); the "…" placeholder means leave it unchanged
	if body.Token != "…" {
		if err := s.m.PG().SetSetting(settingC2Token, strings.TrimSpace(body.Token)); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	s.syncC2Settings()
	// Liveness probe: list clients once to validate the config. A missing token is reported as
	// a configuration problem, not "unreachable" — the two need different fixes.
	cli := c2client.New(c2client.CurrentOrDefault())
	_, err := cli.ListClients(r.Context(), nil)
	status := "ok"
	if errors.Is(err, c2client.ErrNotConfigured) {
		status = "not configured: " + err.Error()
	} else if err != nil {
		status = "unreachable: " + err.Error()
	}
	writeJSON(w, 200, map[string]any{"ok": err == nil, "status": status})
}
