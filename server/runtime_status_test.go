package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSystemRuntimeReturnsSandboxAndSanitizedVPNStatus(t *testing.T) {
	wd := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/status" {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"profile":        "NCVPN-SG-Singapore-TCP.ovpn",
			"exit_ip":        "108.171.108.70",
			"host_ip":        "1.2.3.4",
			"healthy":        true,
			"last_rotate_at": 1700000000,
			"proxy_failures": 0,
			"target_failures": map[string]int{
				"polaterbang.com": 0,
			},
			"rotations": []map[string]any{},
		})
	}))
	defer wd.Close()
	t.Setenv("ARTEX_VPN_WATCHDOG_URL", wd.URL)

	s := &Server{
		isolation:   IsolationStatus{Mode: IsolationSandboxed, Backend: "daytona"},
		sandboxMode: "required",
	}
	rec := httptest.NewRecorder()
	s.systemRuntime(rec, httptest.NewRequest(http.MethodGet, "/api/system/runtime", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if strings.Contains(body, "1.2.3.4") || strings.Contains(body, "host_ip") {
		t.Fatalf("host_ip leaked in runtime response: %s", body)
	}
	if !strings.Contains(body, `"exit_ip":"108.171.108.70"`) || !strings.Contains(body, `"backend":"daytona"`) {
		t.Fatalf("unexpected runtime response: %s", body)
	}
}

func TestSystemVPNRotateForwardsPatternAndBlocksNonLoopbackURL(t *testing.T) {
	var gotPattern, gotReason string
	wd := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/rotate" {
			http.NotFound(w, r)
			return
		}
		var req map[string]string
		_ = json.NewDecoder(r.Body).Decode(&req)
		gotPattern = req["pattern"]
		gotReason = req["reason"]
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok":          true,
			"old_ip":      "108.171.108.70",
			"new_ip":      "103.175.51.142",
			"new_profile": "NCVPN-MY-Kuala Lumpur-TCP.ovpn",
		})
	}))
	defer wd.Close()
	t.Setenv("ARTEX_VPN_WATCHDOG_URL", wd.URL)

	s := &Server{}
	rec := httptest.NewRecorder()
	s.systemVPNRotate(rec, httptest.NewRequest(http.MethodPost, "/api/system/vpn/rotate", strings.NewReader(`{"pattern":"MY-Kuala","reason":"test_rotate"}`)))
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	if gotPattern != "MY-Kuala" || gotReason != "test_rotate" {
		t.Fatalf("forwarded pattern=%q reason=%q", gotPattern, gotReason)
	}

	// Non-loopback URL must be rejected (SSRF guard).
	t.Setenv("ARTEX_VPN_WATCHDOG_URL", "http://169.254.169.254")
	rec2 := httptest.NewRecorder()
	s.systemVPNRotate(rec2, httptest.NewRequest(http.MethodPost, "/api/system/vpn/rotate", strings.NewReader(`{}`)))
	if rec2.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 for non-loopback watchdog URL, got %d", rec2.Code)
	}
}

func TestSupervisorConfigIncludesActiveTasksAndRuntimeSummary(t *testing.T) {
	sv := NewSupervisor(&Manager{}, nil)
	sv.cfg = SupervisorConfig{
		Enabled:     true,
		IntervalSec: 90,
		MinActions:  5,
		MaxEvents:   30,
		Strategy:    "offensive",
	}
	sv.tasks["42"] = &supervisorTask{
		phase:    "recon",
		tested:   []string{"dns"},
		excluded: []string{"axfr"},
	}
	sv.order = []string{"42"}

	s := &Server{m: &Manager{}, supervisor: sv}
	rec := httptest.NewRecorder()
	s.supervisorGetConfig(rec, httptest.NewRequest(http.MethodGet, "/api/supervisor/config", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("supervisorGetConfig status=%d body=%s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"task_id":"42"`) || !strings.Contains(rec.Body.String(), `"phase":"recon"`) {
		t.Fatalf("expected active_tasks in supervisor config: %s", rec.Body.String())
	}

	t.Setenv("ARTEX_VPN_WATCHDOG_URL", "off")
	recRT := httptest.NewRecorder()
	s.systemRuntime(recRT, httptest.NewRequest(http.MethodGet, "/api/system/runtime", nil))
	if recRT.Code != http.StatusOK {
		t.Fatalf("systemRuntime status=%d body=%s", recRT.Code, recRT.Body.String())
	}
	if !strings.Contains(recRT.Body.String(), `"tracked_tasks":1`) || !strings.Contains(recRT.Body.String(), `"strategy":"offensive"`) {
		t.Fatalf("expected supervisor summary in runtime: %s", recRT.Body.String())
	}
}
