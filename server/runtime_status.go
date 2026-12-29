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

// vpnRelayConfig is the fastvpnrelay endpoint the panel reads status from and
// asks for a rotation. It replaces the old local vpn-watchdog (a Python process
// on 127.0.0.1:18889 that rotated a Gluetun container). The relay is a public
// HTTPS endpoint (e.g. https://relay.asepharyana.my.id) that owns the VPN
// tunnel; ARTEX only calls its JSON API, never proxies through it directly.
//
// ARTEX_VPN_RELAY_URL unset / "off" disables the card. ARTEX_VPN_RELAY_TOKEN is
// optional: when the relay runs with public_no_auth=false it is sent as a
// bearer token.
type vpnRelayConfig struct {
	Base  string
	Token string
}

func vpnRelayFromEnv() vpnRelayConfig {
	raw := strings.TrimSpace(os.Getenv("ARTEX_VPN_RELAY_URL"))
	if raw == "" {
		return vpnRelayConfig{}
	}
	switch strings.ToLower(raw) {
	case "off", "disabled", "none":
		return vpnRelayConfig{}
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return vpnRelayConfig{}
	}
	return vpnRelayConfig{
		Base:  strings.TrimRight(u.String(), "/"),
		Token: strings.TrimSpace(os.Getenv("ARTEX_VPN_RELAY_TOKEN")),
	}
}

func (c vpnRelayConfig) request(ctx context.Context, method, path string, body []byte, timeout time.Duration) (*http.Response, error) {
	qctx, cancel := context.WithTimeout(ctx, timeout)
	req, err := http.NewRequestWithContext(qctx, method, c.Base+path, bytes.NewReader(body))
	if err != nil {
		cancel()
		return nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}
	resp, err := (&http.Client{}).Do(req)
	if err != nil {
		cancel()
		return nil, err
	}
	// The body is small; read it now so the context can be released with it.
	defer cancel()
	data, readErr := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	resp.Body.Close()
	if readErr != nil {
		return nil, readErr
	}
	resp.Body = io.NopCloser(bytes.NewReader(data))
	return resp, nil
}

// vpnRelayWatchdog is the `watchdog` object inside GET /api/vpn. local_ip and
// host_ip are deliberately not carried into the panel response: the panel shows
// the exit IP only, and the relay's own address is not the operator's business.
type vpnRelayWatchdog struct {
	Healthy           bool             `json:"healthy"`
	Protocol          string           `json:"protocol"`
	Profile           string           `json:"profile"`
	ProfilesAvailable int              `json:"profiles_available"`
	AllowedRegions    []string         `json:"allowed_regions"`
	BlockedRegions    []string         `json:"blocked_regions"`
	ExitIP            string           `json:"exit_ip"`
	ProxyFailures     int              `json:"proxy_failures"`
	LastRotateAt      float64          `json:"last_rotate_at"`
	Rotations         []map[string]any `json:"rotations"`
}

type vpnRelayStatus struct {
	OK           bool              `json:"ok"`
	Protocol     string            `json:"protocol"`
	CooldownSecs int               `json:"cooldown_secs"`
	AutoRotate   bool              `json:"auto_rotate"`
	Watchdog     *vpnRelayWatchdog `json:"watchdog"`
	Error        string            `json:"error"`
}

func fetchVPNRelayStatus(ctx context.Context, cfg vpnRelayConfig) map[string]any {
	resp, err := cfg.request(ctx, http.MethodGet, "/api/vpn", nil, 3*time.Second)
	if err != nil {
		return nil
	}
	if resp.StatusCode != http.StatusOK {
		return nil
	}
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil
	}
	var st vpnRelayStatus
	if err := json.Unmarshal(raw, &st); err != nil || !st.OK || st.Watchdog == nil {
		return nil
	}
	wd := st.Watchdog
	return map[string]any{
		"available":          true,
		"healthy":            wd.Healthy,
		"protocol":           wd.Protocol,
		"profile":            wd.Profile,
		"profiles_available": wd.ProfilesAvailable,
		"allowed_regions":    wd.AllowedRegions,
		"blocked_regions":    wd.BlockedRegions,
		"exit_ip":            wd.ExitIP,
		"proxy_failures":     wd.ProxyFailures,
		"last_rotate_at":     wd.LastRotateAt,
		"rotations":          wd.Rotations,
		"auto_rotate":        st.AutoRotate,
		"cooldown_secs":      st.CooldownSecs,
	}
}

func (s *Server) systemRuntime(w http.ResponseWriter, r *http.Request) {
	s.isolationMu.RLock()
	iso := s.isolation
	s.isolationMu.RUnlock()
	sandboxInfo := map[string]any{
		"mode":                    s.sandboxMode,
		"backend":                 iso.Backend,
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
				backend = iso.Backend
			} else {
				s.setIsolationBackend(backend)
				iso.Backend = backend
			}
			sandboxInfo["backend"] = backend
			sandboxInfo["healthy"] = h.OK && h.Docker
			sandboxInfo["workers"] = h.Workers
			sandboxInfo["version"] = h.Version
			sandboxInfo["egress_proxy_configured"] = h.EgressProxyConfigured
		}
	}

	vpnInfo := map[string]any{"available": false}
	if cfg := vpnRelayFromEnv(); cfg.Base != "" {
		if fetched := fetchVPNRelayStatus(r.Context(), cfg); fetched != nil {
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
		"isolation": iso,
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

func (s *Server) systemVPNRotate(w http.ResponseWriter, r *http.Request) {
	cfg := vpnRelayFromEnv()
	if cfg.Base == "" {
		writeErr(w, http.StatusServiceUnavailable, "VPN relay is not configured (set ARTEX_VPN_RELAY_URL)")
		return
	}
	var reqBody struct {
		Reason string `json:"reason"`
	}
	if r.Body != nil {
		if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&reqBody); err != nil && err != io.EOF {
			writeErr(w, http.StatusBadRequest, "bad json: "+err.Error())
			return
		}
	}
	reason := strings.TrimSpace(reqBody.Reason)
	if reason == "" {
		reason = "ui_manual_rotate"
	}
	if len(reason) > 64 {
		reason = reason[:64]
	}

	// Capture the old exit before rotating so the UI can show old → new; the
	// relay's rotate response only carries the post-rotation state.
	old := fetchVPNRelayStatus(r.Context(), cfg)

	payload, _ := json.Marshal(map[string]string{"reason": reason})
	resp, err := cfg.request(r.Context(), http.MethodPost, "/api/rotate", payload, 40*time.Second)
	if err != nil {
		writeErr(w, http.StatusBadGateway, "VPN relay unreachable: "+err.Error())
		return
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		writeErr(w, http.StatusBadGateway, "failed to read relay response")
		return
	}
	var out struct {
		OK       bool   `json:"ok"`
		Rotated  bool   `json:"rotated"`
		Protocol string `json:"protocol"`
		Profile  string `json:"profile"`
		ExitIP   string `json:"exit_ip"`
		Error    string `json:"error"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		writeErr(w, http.StatusBadGateway, "invalid relay response")
		return
	}
	if resp.StatusCode != http.StatusOK || !out.OK {
		msg := out.Error
		if msg == "" {
			msg = "relay rejected rotation"
		}
		writeErr(w, resp.StatusCode, msg)
		return
	}

	result := map[string]any{
		"ok":          true,
		"rotated":     out.Rotated,
		"reason":      reason,
		"protocol":    out.Protocol,
		"new_ip":      out.ExitIP,
		"new_profile": out.Profile,
		"ts":          time.Now().UTC().Format(time.RFC3339),
	}
	if old != nil {
		result["old_ip"] = old["exit_ip"]
		result["old_profile"] = old["profile"]
	}
	writeJSON(w, http.StatusOK, result)
}
