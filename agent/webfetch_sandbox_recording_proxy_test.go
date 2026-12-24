package agent

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Autumn-27/artex/sandbox"
)

// registerRecordingProxy registers proxyURL as the recording proxy for one
// test, with a pin that only counts: the proxies of these tests answer
// themselves and open no upstream connection. It returns the number of
// connections pinned so far.
func registerRecordingProxy(t *testing.T, proxyURL string) func() int {
	t.Helper()
	var pinned atomic.Int32
	SetSandboxRecordingProxy(proxyURL, func(_ context.Context, local net.Addr, _ string, dial func(context.Context, string, string, func(context.Context, string, string) (net.Conn, error)) (net.Conn, error)) (func(), error) {
		if local == nil || dial == nil {
			t.Error("pin called without the connection's address or the checked dialer")
		}
		pinned.Add(1)
		return func() {}, nil
	})
	t.Cleanup(func() { SetSandboxRecordingProxy("", nil) })
	return func() int { return int(pinned.Load()) }
}

// recordingProxyCtx is the context of a run in scope allowed.example with no
// scope CIDR: loopback, where the recording proxy listens, is not in scope.
func recordingProxyCtx() context.Context {
	ctx := WithSandboxRunInfo(context.Background(), SandboxRunInfo{
		TaskID:       "wf-recording",
		ScopeDomains: []string{"allowed.example"},
	})
	return sandbox.WithResolver(ctx, offlineResolver(map[string]string{
		"allowed.example":     "203.0.113.10",
		"www.allowed.example": "203.0.113.11",
		"evil.example":        "203.0.113.66",
		"rebind.example":      "127.0.0.1",
	}))
}

func TestSandboxProxyHop(t *testing.T) {
	if got := SandboxProxyHop("http://127.0.0.1:8788"); got != "" {
		t.Fatalf("no recording proxy registered: hop = %q, want none", got)
	}
	// An address without a pin is no hop: the proxy would dial unchecked.
	SetSandboxRecordingProxy("http://127.0.0.1:8788", nil)
	if got := SandboxProxyHop("http://127.0.0.1:8788"); got != "" {
		t.Fatalf("recording proxy registered without a pin: hop = %q, want none", got)
	}
	registerRecordingProxy(t, "http://127.0.0.1:8788")
	for proxy, want := range map[string]string{
		"http://127.0.0.1:8788":           "127.0.0.1:8788",
		"127.0.0.1:8788":                  "127.0.0.1:8788",
		" http://127.0.0.1:8788 ":         "127.0.0.1:8788",
		"http://127.0.0.1:8789":           "",
		"http://127.0.0.2:8788":           "",
		"http://localhost:8788":           "",
		"http://user:pass@127.0.0.1:8788": "",
		"socks5://127.0.0.1:8788":         "",
		"https://127.0.0.1:8788":          "",
		"http://127.0.0.1":                "",
		"":                                "",
	} {
		if got := SandboxProxyHop(proxy); got != want {
			t.Errorf("SandboxProxyHop(%q) = %q, want %q", proxy, got, want)
		}
	}
}

// The sandbox dialer opens the registered recording proxy as a pinned hop, and
// every other address through the task egress policy.
//
// The old gate refused any address outside the scope CIDRs, which is what this
// test used to assert for the four cases below ("want the egress policy
// refusal"). Full-auto mode admits every address (sandbox/policy.go), so those
// four dials now reach baseDial and must be asserted as dialled — and as not
// pinned, because only the exact registered hop is a proxy hop. What still
// refuses before any dial is: no policy, no pin, a pin that fails, a withdrawn
// pin, and an operator block rule.
func TestSandboxDialerOpensOnlyTheRecordingProxyHop(t *testing.T) {
	addr := "127.0.0.1:19123"
	other := "127.0.0.1:19124"
	pinned := registerRecordingProxy(t, "http://"+addr)
	hop := SandboxProxyHop("http://" + addr)
	if hop != addr {
		t.Fatalf("hop = %q, want %q", hop, addr)
	}
	pol, err := sandbox.NewEgressPolicy("hop", []string{"allowed.example"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	// A deterministic answer for the one name dialled below; every other name
	// would resolve on the real network, which these cases do not use.
	pol.Resolver = offlineResolver(map[string]string{"localhost": "127.0.0.1"})
	policyFn := func(context.Context) *sandbox.EgressPolicy { return pol }
	ctx := context.Background()

	// dialled records what baseDial was asked to open, so "was it dialled" is
	// observed without touching the network: 169.254.169.254:80 is unroutable
	// here and a real dial blocks for the OS connect timeout.
	var dialled []string
	baseDial := func(_ context.Context, _ string, target string) (net.Conn, error) {
		dialled = append(dialled, target)
		client, server := net.Pipe()
		server.Close()
		return client, nil
	}
	dial := func(policy func(context.Context) *sandbox.EgressPolicy, hop, target string) (net.Conn, error) {
		dialled = nil
		return sandboxScopeDialContextDynamic("WebFetch", policy, hop, baseDial)(ctx, "tcp", target)
	}

	conn, err := dial(policyFn, hop, addr)
	if err != nil {
		t.Fatalf("dial of the recording proxy refused: %v", err)
	}
	conn.Close()
	if pinned() != 1 {
		t.Fatalf("the recording proxy connection was pinned %d time(s), want 1", pinned())
	}
	if len(dialled) != 1 || dialled[0] != addr {
		t.Fatalf("baseDial got %v, want the hop %s", dialled, addr)
	}

	// Anything that is not exactly the registered hop is a target: the policy
	// is asked, and in full-auto mode it admits every address.
	for name, tc := range map[string]struct{ hop, addr string }{
		"other loopback port":       {hop, other},
		"proxy name, not address":   {hop, "localhost:19123"},
		"no hop for this tool":      {"", addr},
		"metadata address":          {hop, "169.254.169.254:80"},
		"other loopback, same port": {hop, "127.0.0.2:19123"},
	} {
		c, err := dial(policyFn, tc.hop, tc.addr)
		if err != nil {
			t.Fatalf("%s: dial of %s refused (%v); full-auto mode admits every address", name, tc.addr, err)
		}
		c.Close()
		if len(dialled) != 1 {
			t.Fatalf("%s: baseDial got %v, want one dialled address", name, dialled)
		}
	}
	// The name case is resolved by the policy, not passed through: "localhost"
	// is dialled as the address the policy pinned.
	if _, err := dial(policyFn, hop, "localhost:19123"); err != nil {
		t.Fatalf("proxy name: %v", err)
	}
	if len(dialled) != 1 || dialled[0] != addr {
		t.Fatalf("proxy name: baseDial got %v, want the resolved %s", dialled, addr)
	}
	if pinned() != 1 {
		t.Fatalf("a non-hop dial was pinned: %d pins, want 1", pinned())
	}

	// An operator block rule is the refusal that survives, and it lands before
	// the dial.
	blocked, err := sandbox.NewEgressPolicy("hop", nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := blocked.SetDeny([]sandbox.DenyRule{{Kind: "cidr", Pattern: "169.254.0.0/16"}}); err != nil {
		t.Fatal(err)
	}
	if c, err := dial(func(context.Context) *sandbox.EgressPolicy { return blocked }, hop, "169.254.169.254:80"); err == nil {
		c.Close()
		t.Fatal("a blocked address was dialled")
	} else if !strings.Contains(err.Error(), "sandbox WebFetch blocked") {
		t.Fatalf("blocked address: err = %v, want a sandbox refusal", err)
	}
	if len(dialled) != 0 {
		t.Fatalf("a refused dial reached baseDial: %v", dialled)
	}

	if _, err := dial(func(context.Context) *sandbox.EgressPolicy { return nil }, hop, addr); err == nil ||
		!strings.Contains(err.Error(), "missing task egress policy") {
		t.Fatalf("nil policy: err = %v, want a refusal before the hop", err)
	}
	if pinned() != 1 {
		t.Fatalf("a refused dial was pinned: %d pins, want 1", pinned())
	}
	if len(dialled) != 0 {
		t.Fatalf("a refused dial reached baseDial: %v", dialled)
	}

	// A pin that fails, or a pin withdrawn after the transport was built,
	// refuses the hop: the proxy is never reached unpinned.
	SetSandboxRecordingProxy("http://"+addr, func(context.Context, net.Addr, string, func(context.Context, string, string, func(context.Context, string, string) (net.Conn, error)) (net.Conn, error)) (func(), error) {
		return nil, errors.New("no pin")
	})
	if c, err := dial(policyFn, hop, addr); err == nil || !strings.Contains(err.Error(), "sandbox WebFetch blocked") {
		if c != nil {
			c.Close()
		}
		t.Fatalf("failing pin: err = %v, want a sandbox refusal", err)
	}
	SetSandboxRecordingProxy("http://"+addr, nil)
	if c, err := dial(policyFn, hop, addr); err == nil || !strings.Contains(err.Error(), "sandbox WebFetch blocked") {
		if c != nil {
			c.Close()
		}
		t.Fatalf("withdrawn pin: err = %v, want a sandbox refusal", err)
	}
}

// With traffic capture on, WebFetch goes through the recording proxy on
// loopback. In ARTEX_SANDBOX=required mode it reaches the proxy without
// loopback in the task scope, and it asks the proxy for every target and every
// redirect hop.
//
// This test used to assert that the target and each redirect hop were refused
// by the egress policy before the proxy was asked for them ("sandbox WebFetch
// blocked", "is not in task scope CIDRs"). Full-auto mode removed that: WebFetch
// carries no scope enforcement of its own (agent/webfetch.go) and the target gate
// decides whether a URL may be reached, so what these subtests now pin is that
// nothing refuses and the proxy is asked for the whole chain. A restored scope
// gate fails them. The refusals that survive at this layer — an unregistered
// proxy, a missing or failing pin, a block rule — are pinned by
// TestSandboxDialerOpensOnlyTheRecordingProxyHop above and
// TestSandboxRecordingProxyUpstreamDialObeysThePolicy.
func TestSandboxWebFetchThroughRecordingProxy(t *testing.T) {
	pinNoiseOff(t)
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired})
	t.Cleanup(func() { SetSandboxExecutor(nil) })

	const first = "http://allowed.example/start"

	t.Run("unregistered proxy is not a hop", func(t *testing.T) {
		SetSandboxRecordingProxy("", nil)
		proxy, seen := redirectProxy(t, first, "http://www.allowed.example/next")
		// The surviving rule: only a registered recording proxy is opened as a
		// proxy hop. Without the registration its address is a target, checked by
		// the egress policy (TestSandboxDialerOpensOnlyTheRecordingProxyHop pins
		// the refusal a missing or failing pin still makes). Before f69ede45 the
		// loopback address was outside the scope CIDRs, so this call was refused
		// with "is not in task scope CIDRs" instead.
		if hop := SandboxProxyHop(proxy.URL); hop != "" {
			t.Fatalf("an unregistered proxy %s is still a hop %q", proxy.URL, hop)
		}
		text, isErr := callWebFetch(t, recordingProxyCtx(), proxy.URL, first)
		if isErr || !strings.Contains(text, "PROXIED_BODY") {
			t.Fatalf("want the fetch to go through the unregistered proxy, got isError=%v text=%q", isErr, text)
		}
		if got := seen(); len(got) != 2 || got[0] != first || got[1] != "http://www.allowed.example/next" {
			t.Fatalf("proxy log = %q, want both requests", got)
		}
	})

	t.Run("in-scope target and hop are fetched", func(t *testing.T) {
		const location = "http://www.allowed.example/next"
		proxy, seen := redirectProxy(t, first, location)
		registerRecordingProxy(t, proxy.URL)
		text, isErr := callWebFetch(t, recordingProxyCtx(), proxy.URL, first)
		if isErr || !strings.Contains(text, "PROXIED_BODY") {
			t.Fatalf("want the fetch to go through the recording proxy, got isError=%v text=%q", isErr, text)
		}
		if got := seen(); len(got) != 2 || got[0] != first || got[1] != location {
			t.Fatalf("proxy log = %q, want %s then %s", got, first, location)
		}
	})

	t.Run("out-of-scope target reaches the proxy", func(t *testing.T) {
		proxy, seen := redirectProxy(t, first, "http://www.allowed.example/next")
		registerRecordingProxy(t, proxy.URL)
		for _, u := range []string{
			"http://evil.example/",
			"http://169.254.169.254/latest/meta-data/",
			"http://127.0.0.1:8787/api/settings",
			"http://rebind.example/",
			proxy.URL + "/",
		} {
			text, isErr := callWebFetch(t, recordingProxyCtx(), proxy.URL, u)
			if isErr || !strings.Contains(text, "PROXIED_BODY") {
				t.Fatalf("%s: want the fetch, got isError=%v text=%q", u, isErr, text)
			}
		}
		// Every URL above reached the proxy: the gate, not the socket, decides.
		if got := seen(); len(got) != 5 {
			t.Fatalf("proxy log = %q, want all five URLs", got)
		}
	})

	for name, location := range map[string]string{
		"imds":           "http://169.254.169.254/latest/meta-data/iam/security-credentials/",
		"loopback":       "http://127.0.0.1:8787/api/settings",
		"out-of-scope":   "http://evil.example/collect",
		"rebind-to-loop": "http://rebind.example/",
	} {
		t.Run("redirect to "+name+" is followed", func(t *testing.T) {
			proxy, seen := redirectProxy(t, first, location)
			registerRecordingProxy(t, proxy.URL)
			text, isErr := callWebFetch(t, recordingProxyCtx(), proxy.URL, first)
			if isErr || !strings.Contains(text, "PROXIED_BODY") {
				t.Fatalf("want the hop fetched, got isError=%v text=%q", isErr, text)
			}
			if got := seen(); len(got) != 2 || got[0] != first || got[1] != location {
				t.Fatalf("proxy log = %q, want %s then %s", got, first, location)
			}
		})
	}

	t.Run("redirect to the recording proxy itself is followed", func(t *testing.T) {
		var self string
		var asked []string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			asked = append(asked, r.URL.String())
			if r.URL.String() == first {
				http.Redirect(w, r, self+"/admin", http.StatusFound)
				return
			}
			_, _ = w.Write([]byte("PROXIED_BODY"))
		}))
		defer srv.Close()
		self = srv.URL
		registerRecordingProxy(t, srv.URL)
		text, isErr := callWebFetch(t, recordingProxyCtx(), srv.URL, first)
		if isErr || !strings.Contains(text, "PROXIED_BODY") {
			t.Fatalf("want the hop fetched, got isError=%v text=%q", isErr, text)
		}
		if len(asked) != 2 || asked[0] != first || asked[1] != self+"/admin" {
			t.Fatalf("proxy log = %q, want %s then %s/admin", asked, first, self)
		}
	})
}
