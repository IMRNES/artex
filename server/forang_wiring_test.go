package server

// forang_wiring_test.go — regression tests for the FORANG startup wiring.
//
// Each test pins one defect that made the ported screens inert: the internal
// token was never minted, and the panels read their session from a localStorage
// key nothing ever wrote, so every call reached the API without a credential.

import (
	"context"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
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
	if pr, err := s.principalForToken(context.Background(), tok); err != nil || pr.Username == "" {
		t.Fatalf("minted token does not validate against the server: %v (%+v)", err, pr)
	}
}

// TestPortedPanelsSendTheConsoleToken pins the wiring the ported FORANG panels
// need. They read the session out of localStorage under a key of their own; it
// used to be a key nothing ever wrote, so every call carried an empty bearer and
// the API refused it. They now read the same key the console writes, and send it
// as a bearer, which is the only session extractToken accepts.
func TestPortedPanelsSendTheConsoleToken(t *testing.T) {
	const consoleKey = "artex_token"
	root := filepath.Join("..", "web", "src")
	var scanned int
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(path, ".tsx") {
			return nil
		}
		body, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		src := string(body)
		if strings.Contains(src, "forang_token") {
			t.Errorf("%s: reads a localStorage key nothing writes", path)
		}
		if strings.Contains(src, `localStorage.getItem("`+consoleKey+`")`) {
			scanned++
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if scanned == 0 {
		t.Fatalf("no panel reads %q; the walk stopped matching the tree", consoleKey)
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
