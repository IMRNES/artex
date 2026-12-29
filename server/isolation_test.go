package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"log"
	"net/http/httptest"
	"strings"
	"testing"
)

// captureLog collects what the standard logger writes while fn runs.
func captureLog(t *testing.T, fn func()) string {
	t.Helper()
	var buf bytes.Buffer
	prev, flags := log.Writer(), log.Flags()
	log.SetOutput(&buf)
	log.SetFlags(0)
	defer func() { log.SetOutput(prev); log.SetFlags(flags) }()
	fn()
	return buf.String()
}

// The start decision, branch by branch.
func TestEnforceIsolation(t *testing.T) {
	cause := errors.New("Bash runs as uid 0, not the executor uid 10001")
	root := ExecPrivilege{Enabled: true, UID: 10001, GID: 10001} // drop on: the server is root
	off := ExecPrivilege{}                                       // not root, or -exec-uid=-1
	const banner = "AGENT ISOLATION IS DEGRADED"

	var (
		st  IsolationStatus
		err error
	)

	// Fail-closed everywhere when self-test fails and ARTEX_ALLOW_UNISOLATED=1 is not set.
	var out string
	for _, c := range []struct {
		goos string
		p    ExecPrivilege
	}{{"linux", root}, {"linux", off}, {"windows", off}, {"darwin", off}, {"darwin", root}} {
		out = captureLog(t, func() { st, err = EnforceIsolation(c.goos, c.p, cause, false) })
		if err == nil || !strings.Contains(err.Error(), cause.Error()) || !strings.Contains(err.Error(), AllowUnisolatedEnv+"=1") {
			t.Fatalf("%s drop=%v: err = %v, want fatal error naming cause and %s=1", c.goos, c.p.Enabled, err, AllowUnisolatedEnv)
		}
		if st.Mode != "" || strings.Contains(out, banner) {
			t.Fatalf("%s drop=%v: status %+v, unexpected banner in\n%s", c.goos, c.p.Enabled, st, out)
		}
	}

	// Explicit opt-out (ARTEX_ALLOW_UNISOLATED=1): starts degraded with a loud warning banner.
	for _, c := range []struct {
		goos string
		p    ExecPrivilege
	}{{"linux", root}, {"linux", off}, {"darwin", off}} {
		out := captureLog(t, func() { st, err = EnforceIsolation(c.goos, c.p, cause, true) })
		if err != nil || st.Mode != IsolationDegraded || st.Reason != cause.Error() {
			t.Fatalf("%s drop=%v with opt-out: status %+v err %v, want degraded", c.goos, c.p.Enabled, st, err)
		}
		for _, want := range []string{banner, AllowUnisolatedEnv + "=1", "DEVELOPMENT ONLY", cause.Error(), "keys", "database"} {
			if !strings.Contains(out, want) {
				t.Errorf("%s drop=%v opt-out banner lacks %q:\n%s", c.goos, c.p.Enabled, want, out)
			}
		}
	}

	// A passing self-test starts isolated, escape or not, without a banner.
	for _, escape := range []bool{false, true} {
		out = captureLog(t, func() { st, err = EnforceIsolation("linux", root, nil, escape) })
		if err != nil || st.Mode != IsolationIsolated || !strings.Contains(out, "self-test passed") || strings.Contains(out, banner) {
			t.Fatalf("passing self-test (escape %v): status %+v err=%v\n%s", escape, st, err, out)
		}
	}
}

// GET /api/health reports the isolation status to a signed-in caller only: the web
// UI shows the degraded banner from it.
func TestHealthReportsIsolation(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	s := &Server{jwtKey: key}
	WithIsolationStatus(IsolationStatus{Mode: IsolationDegraded, Reason: "the server is not root"})(s)

	w := httptest.NewRecorder()
	s.health(w, httptest.NewRequest("GET", "/api/health", nil))
	if got := strings.TrimSpace(w.Body.String()); got != `{"ok":true}` {
		t.Fatalf("no token: %s, want no isolation status", got)
	}

	tok, err := signJWT(key)
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("GET", "/api/health", nil)
	r.Header.Set("Authorization", "Bearer "+tok)
	w = httptest.NewRecorder()
	s.health(w, r)
	var body struct {
		Isolation *IsolationStatus `json:"isolation"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || body.Isolation == nil ||
		body.Isolation.Mode != IsolationDegraded || body.Isolation.Reason != "the server is not root" {
		t.Fatalf("signed in: %s, want the degraded status", w.Body.String())
	}
}

// With the drop disabled (the server is not root, -exec-uid=-1, or no credentials
// on this platform) the self-test reports isolation as unavailable.
func TestIsolationSelfTestUnavailableWithoutDrop(t *testing.T) {
	t.Parallel()
	if err := IsolationSelfTest(ExecPrivilege{}, IsolationTargets{}); err == nil {
		t.Fatal("a disabled drop must fail the self-test")
	}
}

// Under ARTEX_SANDBOX=required the panel reports "sandboxed", never "degraded":
// no agent process starts in this binary, so the local self-test's verdict says
// nothing about the isolation the host actually has, and a degraded banner would
// claim an exposure that does not exist.
func TestSandboxIsolationStatusIsNotDegraded(t *testing.T) {
	out := captureLog(t, func() {
		st := SandboxIsolationStatus()
		if st.Mode != IsolationSandboxed {
			t.Fatalf("mode = %q, want %q", st.Mode, IsolationSandboxed)
		}
		if st.Reason != "" {
			t.Fatalf("reason = %q, want none: a sandboxed panel has no self-test failure to report", st.Reason)
		}
	})
	if strings.Contains(out, "DEGRADED") {
		t.Fatalf("sandboxed start logged a degraded banner:\n%s", out)
	}
	if !strings.Contains(out, "sandbox") {
		t.Fatalf("sandboxed start did not say where agent execution runs:\n%s", out)
	}
}

// A signed-in caller sees the sandboxed mode, and the web UI's banner predicate
// (mode == "degraded") stays off for it.
func TestHealthReportsSandboxedIsolation(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	s := &Server{jwtKey: key}
	WithIsolationStatus(SandboxIsolationStatus())(s)
	tok, err := signJWT(key)
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("GET", "/api/health", nil)
	r.Header.Set("Authorization", "Bearer "+tok)
	w := httptest.NewRecorder()
	s.health(w, r)
	var body struct {
		Isolation *IsolationStatus `json:"isolation"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || body.Isolation == nil || body.Isolation.Mode != IsolationSandboxed {
		t.Fatalf("signed in: %s, want mode %q", w.Body.String(), IsolationSandboxed)
	}
	if body.Isolation.Mode == IsolationDegraded {
		t.Fatal("a sandboxed panel must never report degraded: the banner would be false")
	}
}
