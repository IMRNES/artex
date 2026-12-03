package server

// forang_wiring_test.go — regression tests for the FORANG startup wiring.
//
// Each test pins one defect that made the ported screens inert: the internal
// token was never minted, and an empty bearer token short-circuited the cookie
// fallback (rejecting valid sessions and, worse, suppressing the same-origin
// check on state-changing requests).

import (
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
)

// TestMintInternalTokenExportsEnv pins the fix for the whole agent toolchain:
// port_scan / dir_scan / fingerprint / auto_escalate read FORANG_TOKEN and fail
// with "platform token not set" when it is absent.
func TestMintInternalTokenExportsEnv(t *testing.T) {
	t.Setenv("FORANG_TOKEN", "")
	os.Unsetenv("FORANG_TOKEN")

	s := &Server{jwtKey: []byte("test-signing-key")}
	s.mintInternalToken()

	tok := os.Getenv("FORANG_TOKEN")
	if tok == "" {
		t.Fatal("mintInternalToken did not export FORANG_TOKEN")
	}
	// It must be the platform's own session token, not an arbitrary string.
	if subject := jwtSubject(tok, s.jwtKey); subject == "" {
		t.Fatalf("minted token does not validate against the server key: %q", tok)
	}
}

// TestExtractTokenFallsThroughEmptyBearer pins the cookie fallback. Thirteen
// ported panels send `Authorization: Bearer ${localStorage.forang_token || ""}`,
// and nothing writes that key, so they all send a bare "Bearer ".
func TestExtractTokenFallsThroughEmptyBearer(t *testing.T) {
	const cookieTok = "cookie-session-token"
	cases := []struct {
		name   string
		header string
		want   string
	}{
		{"bare bearer falls through to the cookie", "Bearer ", cookieTok},
		{"bearer with only spaces falls through", "Bearer    ", cookieTok},
		{"real bearer wins over the cookie", "Bearer header-token", "header-token"},
		{"no header uses the cookie", "", cookieTok},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "/api/x", nil)
			r.AddCookie(&http.Cookie{Name: "artex_token", Value: cookieTok})
			if c.header != "" {
				r.Header.Set("Authorization", c.header)
			}
			if got := extractToken(r); got != c.want {
				t.Errorf("extractToken = %q, want %q", got, c.want)
			}
		})
	}
}

// TestCookieAuthenticatedRejectsBareBearer pins the CSRF fix. A bare "Bearer "
// carries no token, so the session still comes from the cookie and the
// same-origin check must stay armed; otherwise any foreign page could disable
// it with one header.
func TestCookieAuthenticatedRejectsBareBearer(t *testing.T) {
	cases := []struct {
		name   string
		header string
		want   bool
	}{
		{"bare bearer must not disable the same-origin check", "Bearer ", true},
		{"real bearer means caller-supplied, check stays off", "Bearer real-token", false},
		{"no header means cookie session", "", true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodPost, "/api/x", nil)
			r.AddCookie(&http.Cookie{Name: "artex_token", Value: "tok"})
			if c.header != "" {
				r.Header.Set("Authorization", c.header)
			}
			if got := cookieAuthenticated(r); got != c.want {
				t.Errorf("cookieAuthenticated = %v, want %v", got, c.want)
			}
		})
	}
}

// TestGateInternalRequestAllowsLoopbackToolbox pins the gate bypass: with the
// gate on, the agent's loopback toolbox calls carried no gate cookie and got a
// bare 404, surfacing as "scan failed to start: HTTP 404".
func TestGateInternalRequestAllowsLoopbackToolbox(t *testing.T) {
	s := &Server{}
	cases := []struct {
		name   string
		remote string
		path   string
		proxy  string
		want   bool
	}{
		{"loopback toolbox call", "127.0.0.1:54321", "/api/tools/portscan", "", true},
		{"ipv6 loopback", "[::1]:54321", "/api/tools/fingerprint", "", true},
		{"non-loopback peer", "203.0.113.9:54321", "/api/tools/portscan", "", false},
		{"loopback but proxied", "127.0.0.1:54321", "/api/tools/portscan", "203.0.113.9", false},
		{"loopback but outside the toolbox prefix", "127.0.0.1:54321", "/api/tasks", "", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, c.path, nil)
			r.RemoteAddr = c.remote
			if c.proxy != "" {
				r.Header.Set("X-Forwarded-For", c.proxy)
			}
			if got := s.gateInternalRequest(r); got != c.want {
				t.Errorf("gateInternalRequest = %v, want %v", got, c.want)
			}
		})
	}
}
