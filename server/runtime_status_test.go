package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func relayStatusServer(t *testing.T, seen *[]string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/vpn":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok":            true,
				"protocol":      "openvpn",
				"cooldown_secs": 5,
				"auto_rotate":   false,
				"watchdog": map[string]any{
					"healthy":            true,
					"protocol":           "openvpn",
					"profile":            "NCVPN-SG-Singapore-TCP.ovpn",
					"profiles_available": 87,
					"allowed_regions":    []string{},
					"blocked_regions":    []string{"AU"},
					"local_ip":           "172.21.89.108",
					"exit_ip":            "108.171.108.70",
					"host_ip":            "1.2.3.4",
					"proxy_failures":     0,
					"last_rotate_at":     1700000000,
					"rotations":          []map[string]any{},
				},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/api/rotate":
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			if seen != nil {
				*seen = append(*seen, body["reason"])
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok":       true,
				"rotated":  true,
				"protocol": "openvpn",
				"profile":  "NCVPN-MY-Kuala Lumpur-TCP.ovpn",
				"exit_ip":  "103.175.51.142",
				"watchdog": map[string]any{"healthy": true},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestSystemRuntimeReturnsSandboxAndSanitizedVPNStatus(t *testing.T) {
	relay := relayStatusServer(t, nil)
	t.Setenv("ARTEX_VPN_RELAY_URL", relay.URL)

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
	if strings.Contains(body, "172.21.89.108") || strings.Contains(body, "local_ip") {
		t.Fatalf("local_ip leaked in runtime response: %s", body)
	}
	if !strings.Contains(body, `"exit_ip":"108.171.108.70"`) || !strings.Contains(body, `"backend":"daytona"`) {
		t.Fatalf("unexpected runtime response: %s", body)
	}
	if !strings.Contains(body, `"profiles_available":87`) {
		t.Fatalf("relay status fields missing: %s", body)
	}
}

func TestSystemVPNRotateForwardsReasonAndReportsOldNewIP(t *testing.T) {
	var reasons []string
	relay := relayStatusServer(t, &reasons)
	t.Setenv("ARTEX_VPN_RELAY_URL", relay.URL)

	s := &Server{}
	rec := httptest.NewRecorder()
	s.systemVPNRotate(rec, httptest.NewRequest(http.MethodPost, "/api/system/vpn/rotate", strings.NewReader(`{"reason":"test_rotate"}`)))
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	if len(reasons) != 1 || reasons[0] != "test_rotate" {
		t.Fatalf("forwarded reasons=%v", reasons)
	}
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out["old_ip"] != "108.171.108.70" || out["new_ip"] != "103.175.51.142" {
		t.Fatalf("rotation result = %v", out)
	}
	if out["new_profile"] != "NCVPN-MY-Kuala Lumpur-TCP.ovpn" {
		t.Fatalf("new_profile = %v", out["new_profile"])
	}

	// No relay configured must be 503, not a dial attempt.
	t.Setenv("ARTEX_VPN_RELAY_URL", "off")
	rec2 := httptest.NewRecorder()
	s.systemVPNRotate(rec2, httptest.NewRequest(http.MethodPost, "/api/system/vpn/rotate", strings.NewReader(`{}`)))
	if rec2.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 for unconfigured relay, got %d", rec2.Code)
	}
}

func TestSystemRuntimeVPNStatusUnavailableWithoutRelay(t *testing.T) {
	t.Setenv("ARTEX_VPN_RELAY_URL", "")
	s := &Server{}
	rec := httptest.NewRecorder()
	s.systemRuntime(rec, httptest.NewRequest(http.MethodGet, "/api/system/runtime", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), `"vpn_watchdog":{"available":false}`) {
		t.Fatalf("expected unavailable vpn status: %s", rec.Body.String())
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

	t.Setenv("ARTEX_VPN_RELAY_URL", "off")
	recRT := httptest.NewRecorder()
	s.systemRuntime(recRT, httptest.NewRequest(http.MethodGet, "/api/system/runtime", nil))
	if recRT.Code != http.StatusOK {
		t.Fatalf("systemRuntime status=%d body=%s", recRT.Code, recRT.Body.String())
	}
	if !strings.Contains(recRT.Body.String(), `"tracked_tasks":1`) || !strings.Contains(recRT.Body.String(), `"strategy":"offensive"`) {
		t.Fatalf("expected supervisor summary in runtime: %s", recRT.Body.String())
	}
}
