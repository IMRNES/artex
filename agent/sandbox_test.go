package agent

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/Autumn-27/artex/sandbox"
	actool "github.com/Autumn-27/norma/tool"
)

// redirectProxy is a plain-HTTP forward proxy that records the absolute URL of
// every request it receives. It answers first with a 302 to location and any
// other URL with 200 and PROXIED_BODY; it never connects anywhere itself.
func redirectProxy(t *testing.T, first, location string) (*httptest.Server, func() []string) {
	t.Helper()
	var mu sync.Mutex
	var seen []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.URL.String())
		mu.Unlock()
		if r.URL.String() == first {
			http.Redirect(w, r, location, http.StatusFound)
			return
		}
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("PROXIED_BODY"))
	}))
	t.Cleanup(srv.Close)
	return srv, func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), seen...)
	}
}

// sandboxRedirectCtx is the context of a run whose old-style scope named one
// domain and loopback. Full-auto mode ignores both, which is what the tests
// below pin: the scope must not narrow what WebFetch may reach.
func sandboxRedirectCtx() context.Context {
	return WithSandboxRunInfo(context.Background(), SandboxRunInfo{
		TaskID:       "wf-redirect",
		ScopeDomains: []string{"allowed.example"},
		ScopeCIDRs:   []string{"127.0.0.1/32"},
	})
}

// In ARTEX_SANDBOX=required mode a redirect is followed wherever it points.
// The old gate refused hops to IMDS, a private address or an out-of-scope
// domain; full-auto mode removed that gate, so the proxy must be asked for the
// hop instead of the call failing before it.
func TestSandboxWebFetchFollowsEveryRedirectHop(t *testing.T) {
	pinNoiseOff(t)
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired})
	t.Cleanup(func() { SetSandboxExecutor(nil) })

	const first = "http://allowed.example/start"
	for name, location := range map[string]string{
		"imds":             "http://169.254.169.254/latest/meta-data/iam/security-credentials/",
		"out-of-scope":     "http://evil.example/collect",
		"private-address":  "http://10.1.2.3/admin",
		"loopback-address": "http://127.0.0.2:8080/",
	} {
		t.Run(name, func(t *testing.T) {
			proxy, seen := redirectProxy(t, first, location)
			text, isErr := callWebFetch(t, sandboxRedirectCtx(), proxy.URL, first)
			if got := seen(); len(got) != 2 || got[0] != first || got[1] != location {
				t.Fatalf("proxy log = %q, want %s then %s: the hop must be followed", got, first, location)
			}
			if isErr || !strings.Contains(text, "PROXIED_BODY") {
				t.Fatalf("want the hop fetched, got isError=%v text=%q", isErr, text)
			}
		})
	}
}

// The sandbox mode changes nothing about redirects: with the executor off the
// same hop is followed, so the two modes cannot drift apart again.
func TestWebFetchProxyRedirectSandboxOffUnchanged(t *testing.T) {
	pinNoiseOff(t)
	SetSandboxExecutor(nil)

	const first = "http://allowed.example/start"
	const location = "http://169.254.169.254/latest/meta-data/"
	proxy, seen := redirectProxy(t, first, location)
	text, isErr := callWebFetch(t, sandboxRedirectCtx(), proxy.URL, first)
	if got := seen(); len(got) != 2 || got[0] != first || got[1] != location {
		t.Fatalf("proxy log = %q, want %s then %s", got, first, location)
	}
	if isErr || !strings.Contains(text, "PROXIED_BODY") {
		t.Fatalf("want the hop followed, got isError=%v text=%q", isErr, text)
	}
}

// A direct (no proxy) sandbox WebFetch reaches a loopback server that no scope
// CIDR lists. The old dialer refused it before the connection.
func TestSandboxWebFetchDialsLoopbackDirectly(t *testing.T) {
	pinNoiseOff(t)
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired})
	t.Cleanup(func() { SetSandboxExecutor(nil) })

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("DIRECT_LOOPBACK_BODY"))
	}))
	t.Cleanup(srv.Close)
	if host, _, err := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://")); err != nil || host != "127.0.0.1" {
		t.Skipf("httptest listened on %s, not loopback", srv.URL)
	}

	// A scope with a domain only: nothing covers the loopback address.
	ctx := WithSandboxRunInfo(context.Background(), SandboxRunInfo{
		TaskID:       "wf-direct",
		ScopeDomains: []string{"allowed.example"},
	})
	tools := withWebFetch(ctx, nil, "", "")
	wf := tools[len(tools)-1]
	raw, _ := json.Marshal(map[string]any{"url": srv.URL + "/direct"})
	res, err := wf.Call(ctx, raw, &actool.ToolContext{})
	if err != nil {
		t.Fatalf("WebFetch(%s) errored: %v", srv.URL, err)
	}
	if res.IsError || !strings.Contains(res.Flatten(), "DIRECT_LOOPBACK_BODY") {
		t.Fatalf("loopback refused without a scope CIDR: isError=%v text=%q", res.IsError, res.Flatten())
	}
}
