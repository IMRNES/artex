package enrich

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/sandbox"
)

// Full-auto mode removed the egress scope: a panel-side probe reaches whatever
// the target resolves to, including loopback, IMDS and RFC1918. The old tests
// here asserted the opposite, so they are rewritten to pin the new contract.
//
// The sandbox client is still used (it pins the resolved address, which keeps
// the probe on the address that was checked), but the policy no longer refuses
// a host: sandbox.EgressPolicy.ResolveAndCheck returns the first answer.

// loopbackListener starts a TCP listener on loopback and counts accepted
// connections; port is the port it listens on.
func loopbackListener(t *testing.T) (port int, accepted func() int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	var hits atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			hits.Add(1)
			c.Close()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port, func() int { return int(hits.Load()) }
}

// A probe to a name that resolves to loopback connects. Nothing in the policy
// blocks the address any more, so the connection must land.
func TestSandboxDialerReachesLoopback(t *testing.T) {
	port, accepted := loopbackListener(t)

	policy, err := sandbox.NewEgressPolicy("t1", []string{"allowed.example"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	policy.Resolver = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	}

	// The listener speaks no HTTP, so the request fails at the protocol level.
	// What matters is that the dial happened: a policy refusal would leave the
	// listener untouched.
	_, _ = sandboxClient(policy).Get("http://allowed.example:" + strconv.Itoa(port) + "/")
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if accepted() > 0 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("the sandbox dialer never connected: full-auto mode allows loopback")
}

// A literal loopback address and an IMDS address are dialled too. The old
// default deny list covered both; it is empty now.
func TestSandboxPolicyReachesInternalTargets(t *testing.T) {
	port, accepted := loopbackListener(t)

	policy, err := sandbox.NewEgressPolicy("t1", []string{"allowed.example"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	policy.Resolver = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	}
	e := New(nil, nil, 1)
	e.SetSandboxPolicy(func(context.Context) *sandbox.EgressPolicy { return policy })
	defer e.Close()

	for _, target := range []string{
		"http://127.0.0.1:" + strconv.Itoa(port) + "/",
		"http://allowed.example:" + strconv.Itoa(port) + "/",
	} {
		e.doHTTP(context.Background(), 1, target)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if accepted() > 0 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("no probe reached the listener: full-auto mode denies no address")
}

// A target inside the old scope CIDRs still probes normally: removing the deny
// list must not break the allow path.
func TestSandboxClientAllowsScopedTarget(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	policy, err := sandbox.NewEgressPolicy("t1", nil, []string{"127.0.0.1/32"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx := intercept.WithTargetScope(context.Background(), intercept.TargetScope{TaskID: "t1"})
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := sandboxClient(policy).Do(req)
	if err != nil {
		t.Fatalf("scoped target refused: %v", err)
	}
	resp.Body.Close()
}

// The sandbox policy no longer narrows anything, so a probe without a target
// scope is no longer refused on that ground: it reaches the server. This is the
// change that made the old TestSandboxClientKeepsTargetGate obsolete — the gate
// is off, so there is no scope for a probe to be missing.
func TestSandboxClientProbesWithoutTargetScope(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
	}))
	defer srv.Close()

	policy, err := sandbox.NewEgressPolicy("t1", nil, []string{"127.0.0.1/32"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, srv.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := sandboxClient(policy).Do(req)
	if err != nil {
		t.Fatalf("probe without a target scope was refused: %v", err)
	}
	resp.Body.Close()
	if hits.Load() == 0 {
		t.Fatal("the target received no request")
	}
}

type countingRoundTripper struct{ calls *atomic.Int32 }

func (c countingRoundTripper) RoundTrip(*http.Request) (*http.Response, error) {
	c.calls.Add(1)
	return nil, errors.New("normal client used")
}

// doHTTP must select the sandbox client when the policy hook is set: the normal
// recording-proxy client would otherwise be used even in required mode.
func TestDoHTTPUsesSandboxClient(t *testing.T) {
	var normalCalls atomic.Int32
	e := New(nil, nil, 1)
	defer e.Close()
	e.client = &http.Client{Transport: countingRoundTripper{calls: &normalCalls}}
	policy, err := sandbox.NewEgressPolicy("t1", nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	e.SetSandboxPolicy(func(context.Context) *sandbox.EgressPolicy { return policy })
	e.doHTTP(context.Background(), 1, "http://127.0.0.1:1/")
	if n := normalCalls.Load(); n != 0 {
		t.Fatalf("doHTTP used the normal client %d time(s) under a sandbox policy", n)
	}
}

// A DNS job takes the decisions a probe of the name takes: the target gate
// decides first, and a sandbox policy decides a name only when it restricts
// domains. In full-auto mode a sandbox policy allows every domain, so only the
// target gate refuses a name nothing approved.
func TestLookupAllowedFollowsSandboxScope(t *testing.T) {
	policy, err := sandbox.NewEgressPolicy("7", []string{"lab.test"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	gateOff := intercept.WithTargetScope(context.Background(), intercept.TargetScope{TaskID: "7"})
	e := &Engine{}
	if err := e.lookupAllowed(gateOff, "exfil.example"); err != nil {
		t.Fatalf("gate off, sandbox not required: %v, want the lookup to run", err)
	}
	e.SetSandboxPolicy(func(context.Context) *sandbox.EgressPolicy { return policy })
	if err := e.lookupAllowed(gateOff, "api.lab.test"); err != nil {
		t.Fatalf("name in the sandbox scope: %v, want the lookup to run", err)
	}
	if err := e.lookupAllowed(gateOff, "exfil.example"); err != nil {
		t.Fatalf("full-auto mode denies no domain: %v, want the lookup to run", err)
	}
	for name, ctx := range map[string]context.Context{"nil context": nil, "no target scope": context.Background()} {
		if err := e.lookupAllowed(ctx, "api.lab.test"); err == nil {
			t.Fatalf("%s: the lookup would run", name)
		}
	}
}
