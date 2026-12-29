package server

import (
	"context"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/sandbox"
)

// An http tool with use_recording_proxy goes through the recording proxy on
// loopback while capture is on. In ARTEX_SANDBOX=required mode the transport
// opens that proxy as a hop, and the proxy's upstream connections are pinned to
// the task policy.
//
// The loopback proxy is not refused for its address: the egress policy runs in
// full-auto mode (f69ede45), so ResolveAndCheck admits loopback like any other
// address. What still refuses is a hop that cannot be pinned — an unregistered
// recording proxy — because that would let the proxy connect anywhere without
// the policy seeing it.
func TestSandboxHTTPTransportOpensRecordingProxyHop(t *testing.T) {
	sandboxRequired(t)
	proxy, hits := canaryServer(t, "127.0.0.1", nil)
	// The canary answers itself and opens no upstream connection: its pin
	// only counts the connections the transport pinned.
	var pinned atomic.Int32
	agent.SetSandboxRecordingProxy(proxy.URL, func(context.Context, net.Addr, string, func(context.Context, string, string, func(context.Context, string, string) (net.Conn, error)) (net.Conn, error)) (func(), error) {
		pinned.Add(1)
		return func() {}, nil
	})
	t.Cleanup(func() { agent.SetSandboxRecordingProxy("", nil) })

	pol, err := sandbox.NewEgressPolicy("custom-http-recording", []string{"allowed.example"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	pol.Resolver = dnsTable(map[string][]string{"allowed.example": {"203.0.113.10"}})
	policyFn := func(context.Context) *sandbox.EgressPolicy { return pol }
	pu, _ := url.Parse(proxy.URL)
	newTransport := func(hop string) *http.Transport {
		return sandboxHTTPTransportVia(&http.Transport{Proxy: http.ProxyURL(pu)}, policyFn, hop, nil)
	}
	get := func(tr *http.Transport, target string) (*http.Response, error) {
		req, _ := http.NewRequest(http.MethodGet, target, nil)
		return (&http.Client{Transport: tr}).Do(req)
	}

	hop := agent.SandboxProxyHop(proxy.URL)
	if hop != pu.Host {
		t.Fatalf("hop = %q, want %q", hop, pu.Host)
	}
	resp, err := get(newTransport(hop), "http://allowed.example/")
	if err != nil {
		t.Fatalf("request through the recording proxy refused: %v", err)
	}
	resp.Body.Close()
	if hits.Load() != 1 || pinned.Load() != 1 {
		t.Fatalf("recording proxy hits = %d, pinned connections = %d, want 1 and 1", hits.Load(), pinned.Load())
	}

	// Without the hop the loopback proxy is dialled as a plain target. Full-auto
	// admits the address, so nothing refuses it: the connection succeeds, and the
	// difference the hop makes is that no pin is taken, so the proxy's upstream
	// connections would go unchecked. The caller always passes the hop for that
	// reason; this records what happens when it does not.
	unpinnedBefore := pinned.Load()
	if resp, err := get(newTransport(""), "http://allowed.example/"); err != nil {
		t.Fatalf("without the hop: err = %v, want the loopback proxy reached (full-auto admits its address)", err)
	} else {
		resp.Body.Close()
	}
	if pinned.Load() != unpinnedBefore {
		t.Fatalf("without the hop: pins = %d, want %d: an unpinned proxy connection is what the hop exists to prevent", pinned.Load(), unpinnedBefore)
	}
	// Another loopback proxy, likewise unpinned.
	other, otherHits := canaryServer(t, "127.0.0.1", nil)
	ou, _ := url.Parse(other.URL)
	tr := sandboxHTTPTransportVia(&http.Transport{Proxy: http.ProxyURL(ou)}, policyFn, hop, nil)
	if resp, err := get(tr, "http://allowed.example/"); err != nil {
		t.Fatalf("another loopback proxy: err = %v, want it reached unpinned", err)
	} else {
		resp.Body.Close()
	}
	if otherHits.Load() != 1 {
		t.Fatalf("other proxy hits = %d, want 1: it is not the pinned hop", otherHits.Load())
	}
	if hits.Load() != 2 || pinned.Load() != unpinnedBefore {
		t.Fatalf("hits: recording=%d pinned=%d, want 2 (the pinned hop and the unpinned one) and %d", hits.Load(), pinned.Load(), unpinnedBefore)
	}
}

// The redirect check of an http tool call still runs on every hop through the
// recording proxy, and an operator block rule still refuses a hop to the address
// it names. The never-list is not what refuses here: the policy runs in
// full-auto mode (f69ede45), so the metadata and loopback addresses are admitted
// for their address; a block rule is the control that remains.
func TestSandboxHTTPToolRecordingProxyRedirectStillChecked(t *testing.T) {
	t.Parallel()
	pol, err := sandbox.NewEgressPolicy("custom-http-recording", []string{"allowed.example"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	pol.Resolver = dnsTable(map[string][]string{"allowed.example": {"203.0.113.10"}})
	if err := pol.SetDeny([]sandbox.DenyRule{
		{Kind: "exact_ip", Pattern: "169.254.169.254"},
		{Kind: "cidr", Pattern: "127.0.0.0/8"},
	}); err != nil {
		t.Fatalf("SetDeny: %v", err)
	}
	check := sandboxRedirectCheck(func(context.Context) *sandbox.EgressPolicy { return pol }, func(*http.Request, []*http.Request) error { return nil })
	via, _ := http.NewRequest(http.MethodGet, "http://allowed.example/", nil)
	for _, u := range []string{"http://169.254.169.254/latest/meta-data/", "http://127.0.0.1:8788/", "http://127.0.0.1:8787/api/settings"} {
		req, _ := http.NewRequest(http.MethodGet, u, nil)
		if err := check(req, []*http.Request{via}); err == nil || !strings.Contains(err.Error(), "sandbox http tool blocked redirect") {
			t.Fatalf("%s: err = %v, want a refusal", u, err)
		}
	}
	// A hop the block rules do not name is admitted, so the check is not
	// refusing everything.
	req, _ := http.NewRequest(http.MethodGet, "http://allowed.example/next", nil)
	if err := check(req, []*http.Request{via}); err != nil {
		t.Fatalf("in-scope hop refused: %v", err)
	}
}
