package server

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

const defaultVPNWatchdogURL = "http://127.0.0.1:18889"

func vpnWatchdogBaseURL() string {
	raw := strings.TrimSpace(os.Getenv("ARTEX_VPN_WATCHDOG_URL"))
	if raw == "" {
		raw = defaultVPNWatchdogURL
	}
	switch strings.ToLower(raw) {
	case "off", "disabled", "none":
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return ""
	}
	host := strings.ToLower(u.Hostname())
	if host != "127.0.0.1" && host != "localhost" && host != "::1" {
		return ""
	}
	return strings.TrimRight(u.String(), "/")
}

func validVPNPattern(s string) bool {
	if len(s) > 64 {
		return false
	}
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z',
			r >= 'A' && r <= 'Z',
			r >= '0' && r <= '9',
			r == '.', r == '_', r == '-', r == ' ':
		default:
			return false
		}
	}
	return true
}

func (s *Server) systemRuntime(w http.ResponseWriter, r *http.Request) {
	sandboxInfo := map[string]any{
		"mode":                    s.sandboxMode,
		"backend":                 s.isolation.Backend,
		"healthy":                 false,
		"workers":                 0,
		"version":                 "",
		"egress_proxy_configured": false,
	}
	if s.sandboxClient != nil {
		hctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
		h, err := s.sandboxClient.Health(hctx)
		cancel()
		if err == nil {
			backend := h.Backend
			if backend == "" {
				backend = s.isolation.Backend
			}
			sandboxInfo["backend"] = backend
			sandboxInfo["healthy"] = h.OK && h.Docker
			sandboxInfo["workers"] = h.Workers
			sandboxInfo["version"] = h.Version
			sandboxInfo["egress_proxy_configured"] = h.EgressProxyConfigured
		}
	}

	vpnInfo := map[string]any{"available": false}
	if base := vpnWatchdogBaseURL(); base != "" {
		if fetched := fetchSanitizedVPNStatus(r.Context(), base); fetched != nil {
			vpnInfo = fetched
		}
	}

	supervisorInfo := map[string]any{
		"enabled":       false,
		"strategy":      "all",
		"strategies":    allSupervisorStrategies(),
		"interval_sec":  120,
		"min_actions":   8,
		"tracked_tasks": 0,
	}
	if s.supervisor != nil {
		scfg := s.supervisor.GetConfig()
		supervisorInfo["enabled"] = scfg.Enabled
		supervisorInfo["strategy"] = scfg.Strategy
		supervisorInfo["strategies"] = scfg.Strategies
		supervisorInfo["supervisor_count"] = len(scfg.Strategies)
		supervisorInfo["interval_sec"] = scfg.IntervalSec
		supervisorInfo["min_actions"] = scfg.MinActions
		supervisorInfo["tracked_tasks"] = len(s.supervisor.TaskStatuses())
	}

	sharedBrowserInfo := map[string]any{
		"enabled":  false,
		"running":  false,
		"backend":  "",
		"operator": false,
		"agent":    "",
		"tabs":     0,
	}
	if s.browser != nil {
		st := s.browser.Status()
		sharedBrowserInfo["enabled"] = st.Enabled
		sharedBrowserInfo["running"] = st.Running
		sharedBrowserInfo["backend"] = st.Backend
		sharedBrowserInfo["operator"] = st.Operator
		sharedBrowserInfo["agent"] = st.Agent
		sharedBrowserInfo["tabs"] = len(st.Tabs)
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"isolation": s.isolation,
		"sandbox":   sandboxInfo,
		"worker_recovery": map[string]any{
			"clean_restart_on_deploy": true,
			"force_shutdown_journal":  s.m != nil && s.m.holdsDataDirLock,
		},
		"proxy": map[string]any{
			"global_proxy_set": s.m != nil && s.m.GlobalProxy() != "",
			"traffic_capture":  s.m != nil && s.m.TrafficEnabled(),
			"camoufox_synced":  true,
		},
		"vpn_watchdog":   vpnInfo,
		"supervisor":     supervisorInfo,
		"shared_browser": sharedBrowserInfo,
	})
}

func fetchSanitizedVPNStatus(ctx context.Context, base string) map[string]any {
	qctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(qctx, http.MethodGet, base+"/status", nil)
	if err != nil {
		return nil
	}
	resp, err := (&http.Client{}).Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil
	}
	var raw struct {
		Profile        string           `json:"profile"`
		ExitIP         string           `json:"exit_ip"`
		Healthy        bool             `json:"healthy"`
		LastRotateAt   float64          `json:"last_rotate_at"`
		ProxyFailures  int              `json:"proxy_failures"`
		TargetFailures map[string]int   `json:"target_failures"`
		Rotations      []map[string]any `json:"rotations"`
	}
	if err := json.Unmarshal(body, &raw); err != nil {
		return nil
	}
	return map[string]any{
		"available":       true,
		"healthy":         raw.Healthy,
		"profile":         raw.Profile,
		"exit_ip":         raw.ExitIP,
		"last_rotate_at":  raw.LastRotateAt,
		"proxy_failures":  raw.ProxyFailures,
		"target_failures": raw.TargetFailures,
		"rotations":       raw.Rotations,
	}
}

func (s *Server) systemVPNRotate(w http.ResponseWriter, r *http.Request) {
	base := vpnWatchdogBaseURL()
	if base == "" {
		writeErr(w, http.StatusServiceUnavailable, "VPN watchdog is not configured")
		return
	}
	var reqBody struct {
		Pattern string `json:"pattern"`
		Reason  string `json:"reason"`
	}
	if r.Body != nil {
		if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&reqBody); err != nil && err != io.EOF {
			writeErr(w, http.StatusBadRequest, "bad json: "+err.Error())
			return
		}
	}
	pattern := strings.TrimSpace(reqBody.Pattern)
	if !validVPNPattern(pattern) {
		writeErr(w, http.StatusBadRequest, "invalid VPN profile pattern")
		return
	}
	reason := strings.TrimSpace(reqBody.Reason)
	if reason == "" {
		reason = "ui_manual_rotate"
	}
	if len(reason) > 64 {
		reason = reason[:64]
	}

	payload, _ := json.Marshal(map[string]string{
		"pattern": pattern,
		"reason":  reason,
	})
	qctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	hreq, err := http.NewRequestWithContext(qctx, http.MethodPost, base+"/rotate", bytes.NewReader(payload))
	if err != nil {
		writeErr(w, http.StatusBadGateway, "failed to build watchdog request")
		return
	}
	hreq.Header.Set("Content-Type", "application/json")
	resp, err := (&http.Client{}).Do(hreq)
	if err != nil {
		writeErr(w, http.StatusBadGateway, "VPN watchdog unreachable: "+err.Error())
		return
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		writeErr(w, http.StatusBadGateway, "failed to read watchdog response")
		return
	}
	var out map[string]any
	if err := json.Unmarshal(body, &out); err != nil {
		writeErr(w, http.StatusBadGateway, "invalid watchdog response")
		return
	}
	writeJSON(w, resp.StatusCode, out)
}
