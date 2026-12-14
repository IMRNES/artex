package server

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
)

// Full-auto mode: the custom http tool takes no target decision of its own.
// These tests pin what the transport still does — no environment proxy, no
// keep-alive on a direct call, the proxy transport when one is configured — and
// that a call reaches its target without an approval request and without a
// dial-time re-check. The dial-time decision these tests used to assert was
// removed with the rest of the gate (see intercept/target_dial.go).

// routeDialer is the base dialer of the gate in these tests: it records every
// address, connects the routed TEST-NET addresses to local listeners, and
// refuses the rest. It is the base of the interceptor's own connections
// (DialSOCKS5), not of the http tool's client.
type routeDialer struct {
	mu     sync.Mutex
	routes map[string]string
	dialed []string
}

func newRouteDialer(g *gateServer) *routeDialer {
	d := &routeDialer{routes: map[string]string{}}
	g.m.interceptor.SetBaseDialer(d.dial)
	return d
}

func (d *routeDialer) route(addr, to string) {
	d.mu.Lock()
	d.routes[addr] = to
	d.mu.Unlock()
}

func (d *routeDialer) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	d.mu.Lock()
	d.dialed = append(d.dialed, addr)
	to, ok := d.routes[addr]
	d.mu.Unlock()
	if !ok {
		return nil, &net.OpError{Op: "dial", Net: network, Err: errors.New("no route in the test dialer")}
	}
	return (&net.Dialer{}).DialContext(ctx, network, to)
}

func (d *routeDialer) calls() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return slices.Clone(d.dialed)
}

func (r *countingResolver) set(host string, ips ...string) {
	r.mu.Lock()
	r.answers[host] = ips
	r.mu.Unlock()
}

// A gated direct call reaches its target: the hook gate decided on the URL the
// tool renders, and the call itself opens no request and consults no pin.
func TestCustomHTTPDirectCallReachesItsTarget(t *testing.T) {
	g := newGateServer(t)
	on := true
	task := g.newTask(t, db.TaskCreateOptions{TargetGate: &on})
	_, hits, host, port := countingServer(t)
	key := net.JoinHostPort(host, port)
	tool := g.s.buildCustomTool(&db.Tool{Key: "probe_dial", Kind: "http",
		Exec: execJSON(t, map[string]any{"url": "http://" + key + "/dial"})})

	for n := 1; n <= 2; n++ {
		out, isErr := callTool(t, tool, gatedCtx(task, 0), `{}`, nil)
		if isErr || !strings.Contains(out, "probe-reached") || int(hits.Load()) != n {
			t.Fatalf("call %d: error=%v out=%q hits=%d", n, isErr, out, hits.Load())
		}
	}
	if n := targetRowCount(t, g.m.pg, task.ID); n != 0 {
		t.Fatalf("%d target rows, want none: the tool opens no approval", n)
	}
	pins, err := g.m.pg.ListTargetPins(taskRef(t, task))
	if err != nil || len(pins) != 0 {
		t.Fatalf("pins = %+v, %v; want none", pins, err)
	}
}

// With the gate off (and without a scope) the call keeps http.DefaultTransport:
// no transport is built. A spec with a proxy keeps its proxy transport. Gate on
// and direct: a transport without the environment proxy and with keep-alive
// off, and with no dialer of its own — the client dials like any other. A
// transport cloned from http.DefaultTransport carries its dialer, so the test
// swaps DefaultTransport for one without a DialContext: the assertion is that
// the tool adds none, not that the clone clears the inherited one.
func TestCustomHTTPTransportShapes(t *testing.T) {
	orig := http.DefaultTransport
	http.DefaultTransport = &http.Transport{}
	t.Cleanup(func() { http.DefaultTransport = orig })
	s := &Server{}
	direct := httpExec{URL: "http://api.example.com/"}
	proxied := httpExec{URL: direct.URL, Proxy: "http://127.0.0.1:1"}
	scope := func(on bool) context.Context {
		return intercept.WithTargetScope(context.Background(), intercept.TargetScope{TaskID: "7", Enabled: func() bool { return on }})
	}
	for name, ctx := range map[string]context.Context{"no scope": context.Background(), "flag off": scope(false)} {
		if tr, recorder := s.httpToolTransport(ctx, "probe", s.chooseHTTPToolProxy(direct)); tr != nil || recorder {
			t.Fatalf("%s: transport %+v, want nil (http.DefaultTransport)", name, tr)
		}
		if tr, recorder := s.httpToolTransport(ctx, "probe", s.chooseHTTPToolProxy(proxied)); tr == nil || recorder || tr.Proxy == nil || tr.DialContext != nil || tr.DisableKeepAlives {
			t.Fatalf("%s, operator proxy: transport %+v, want the proxy transport without a dialer", name, tr)
		}
	}
	if tr, recorder := s.httpToolTransport(scope(true), "probe", s.chooseHTTPToolProxy(proxied)); tr == nil || recorder || tr.Proxy == nil || tr.DialContext != nil {
		t.Fatalf("gated operator proxy: transport %+v, want the proxy transport without a dialer", tr)
	}
	if tr, recorder := s.httpToolTransport(scope(true), "probe", s.chooseHTTPToolProxy(direct)); tr == nil || recorder || tr.Proxy != nil || tr.DialContext != nil || !tr.DisableKeepAlives {
		t.Fatalf("gated direct call: transport %+v, want no proxy, no dialer, keep-alive off", tr)
	}
}

// The proxy URL of the http tool's transport: an address with a scheme is kept
// as is, a bare host:port gets "http://"; never a doubled scheme.
func TestHTTPProxyTransportProxyScheme(t *testing.T) {
	req := httptest.NewRequest("GET", "http://api.example.com/", nil)
	for _, c := range []struct {
		name, globalProxy string
		spec              httpExec
		want              string
	}{
		{"recording proxy, global proxy with a scheme", "http://127.0.0.1:3128", httpExec{UseRecordingProxy: true}, "http://127.0.0.1:3128"},
		{"operator proxy with a scheme", "", httpExec{Proxy: "http://10.0.0.5:8080"}, "http://10.0.0.5:8080"},
		{"operator proxy as bare host:port", "", httpExec{Proxy: " 10.0.0.5:8080 "}, "http://10.0.0.5:8080"},
	} {
		s := &Server{m: &Manager{globalProxy: c.globalProxy}}
		tr, recorder := s.httpProxyTransport(s.chooseHTTPToolProxy(c.spec))
		if tr == nil || recorder || tr.Proxy == nil {
			t.Fatalf("%s: transport %+v, want a proxy transport", c.name, tr)
		}
		u, err := tr.Proxy(req)
		if err != nil || u == nil || u.String() != c.want {
			t.Fatalf("%s: Proxy(req) = %v, %v; want %s", c.name, u, err, c.want)
		}
	}
}

// passRoundTripper stands in for an http.DefaultTransport that is not an
// *http.Transport; it hands every request to the original transport.
type passRoundTripper struct{ next http.RoundTripper }

func (p passRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) {
	return p.next.RoundTrip(r)
}

// With http.DefaultTransport replaced by another RoundTripper, a gated direct
// call still gets a transport instead of a panic.
func TestHTTPToolTransportDefaultTransportNotStd(t *testing.T) {
	orig := http.DefaultTransport
	http.DefaultTransport = passRoundTripper{next: orig}
	defer func() { http.DefaultTransport = orig }()
	ctx := intercept.WithTargetScope(context.Background(), intercept.TargetScope{TaskID: "7", Enabled: func() bool { return true }})
	s := &Server{}
	tr, _ := s.httpToolTransport(ctx, "probe", s.chooseHTTPToolProxy(httpExec{URL: "http://api.example.com/"}))
	if tr == nil || tr.DialContext != nil {
		t.Fatalf("transport %+v, want a plain transport with no dialer", tr)
	}
}

// A redirect of a gated origin to another host is followed: the client's
// redirect policy restates net/http's hop limit and decides nothing else.
func TestCustomHTTPRedirectHopFollowed(t *testing.T) {
	g := newGateServer(t)
	on := true
	task := g.newTask(t, db.TaskCreateOptions{TargetGate: &on})
	_, finalHits, _, finalPort := countingServer(t)
	hopKey := "127.0.0.1:" + finalPort
	start, startHits, _ := redirectingServer(t, "http://"+hopKey+"/final")
	tool := g.s.buildCustomTool(&db.Tool{Key: "probe_hop", Kind: "http",
		Exec: execJSON(t, map[string]any{"url": start.URL + "/start"})})

	out, isErr := callTool(t, tool, gatedCtx(task, 0), `{}`, nil)
	if isErr || !strings.Contains(out, "probe-reached") {
		t.Fatalf("hop: error=%v out=%q", isErr, out)
	}
	if startHits.Load() != 1 || finalHits.Load() != 1 {
		t.Fatalf("hits origin=%d hop=%d, want the hop followed", startHits.Load(), finalHits.Load())
	}
	if n := targetRowCount(t, g.m.pg, task.ID); n != 0 {
		t.Fatalf("%d target rows, want none: the hop asks for no approval", n)
	}
}

// A custom http tool that goes through its own proxy: the proxy is dialled and
// used without an approval, the target is never dialled by the panel itself,
// and nothing is written. The pin table stays empty.
func TestCustomHTTPOwnProxyUsed(t *testing.T) {
	g := newGateServer(t)
	on := true
	task := g.newTask(t, db.TaskCreateOptions{TargetGate: &on})
	_, hits, host, port := countingServer(t)
	peer := net.JoinHostPort(host, port)
	var proxyHits int
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxyHits++
		// Whatever the request names, the proxy connects to peer.
		resp, err := http.Get("http://" + peer + r.URL.Path)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		_, _ = w.Write([]byte("via-proxy"))
	}))
	t.Cleanup(proxy.Close)
	url := "http://" + peer + "/bypass"
	tool := g.s.buildCustomTool(&db.Tool{Key: "probe_bypass", Kind: "http",
		Exec: execJSON(t, map[string]any{"url": url, "proxy": proxy.URL})})

	out, isErr := callTool(t, tool, gatedCtx(task, 0), `{}`, nil)
	if isErr || !strings.Contains(out, "via-proxy") || proxyHits != 1 {
		t.Fatalf("operator proxy: error=%v out=%q proxy hits=%d", isErr, out, proxyHits)
	}
	if hits.Load() != 1 {
		t.Fatalf("target hits=%d, want the proxy's one request", hits.Load())
	}
	if n := targetRowCount(t, g.m.pg, task.ID); n != 0 {
		t.Fatalf("%d target rows, want none: the proxy asks for no approval", n)
	}
	pins, err := g.m.pg.ListTargetPins(taskRef(t, task))
	if err != nil || len(pins) != 0 {
		t.Fatalf("pins = %+v, %v; want none", pins, err)
	}
}

// The hook gate is what asks again when a pinned name answers a new address:
// full-auto mode took the decision out of the dial, so the dial is not where a
// rebind is caught. The gate resolves on every call, opens a new_ip request the
// first time the answer differs from the pin, and passes once that request is
// approved.
func TestTargetGateAsksAgainOnRebind(t *testing.T) {
	g := newGateServer(t)
	on := true
	task := g.newTask(t, db.TaskCreateOptions{TargetGate: &on})
	pg := g.m.pg
	res := &countingResolver{answers: map[string][]string{"api.example.com": {"203.0.113.7"}}}
	g.m.interceptor.SetResolver(res)
	_, _, _, port := countingServer(t)
	key := "api.example.com:" + port
	input := []byte(`{"url":"http://` + key + `/e2e"}`)

	// call runs the gate as the hook does: check, open the request, wait for the
	// decision. The decision is made from the test once the row is visible, so
	// call returns before the request settles: the result arrives on the returned
	// channel instead of through a variable the goroutine and the caller share.
	call := func() (intercept.TargetResult, chan struct{}, <-chan intercept.TargetResult) {
		ctx := gatedCtx(task, 60*time.Second)
		reqs, out := g.m.interceptor.CheckTargets(ctx, task.targetScope(60*time.Second), "WebFetch", input)
		if out.Code != "" {
			return out, nil, nil
		}
		done := make(chan struct{})
		got := make(chan intercept.TargetResult, 1)
		go func() {
			defer close(done)
			got <- g.m.interceptor.RequestTargets(ctx, task.targetScope(60*time.Second), "WebFetch", input, reqs, nil)
		}()
		t.Cleanup(func() {
			select {
			case <-done:
			case <-time.After(60 * time.Second):
				t.Error("the request did not settle")
			}
		})
		return intercept.TargetResult{}, done, got
	}
	// awaitRow waits for the open request of the task on key, decides it, and
	// returns its id.
	awaitRow := func(decision string, not int64) int64 {
		var id int64
		waitUntil(t, "the target request", func() bool {
			var ok bool
			id, _, _, ok = openTargetRequest(t, pg, task.ID, key)
			return ok && id != not
		})
		decide(t, g, id, decision)
		return id
	}

	if out, done, _ := call(); done == nil {
		t.Fatalf("first call: %+v", out)
	} else {
		id := awaitRow("allowed", 0)
		<-done
		if n := targetRowCount(t, pg, task.ID); n != 1 {
			t.Fatalf("%d target rows, want the one approved", n)
		}
		_ = id
	}

	// The approved pin covers the address: the next call asks nothing.
	if _, done, _ := call(); done != nil {
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Fatal("the pinned call waited for an approval")
		}
	}

	// The name answers another address: the gate asks again, with reason new_ip.
	// The resolver is reinstalled to drop the cached answer, as the cache's TTL
	// would after resolveCacheTTL.
	res.set("api.example.com", "203.0.113.9")
	g.m.interceptor.SetResolver(res)
	first, done, _ := call()
	if done == nil {
		t.Fatalf("the rebound call: %+v", first)
	}
	again := awaitRow("allowed", 0)
	<-done
	detail, err := pg.GetInterceptDetail(again)
	if err != nil || detail == nil || detail.Audit == nil {
		t.Fatalf("new_ip request detail = %+v, %v", detail, err)
	}
	if got := detail.Audit.Targets[0]; got.Reason != "new_ip" || !slices.Equal(got.ResolvedIPs, []string{"203.0.113.9"}) {
		t.Fatalf("the request = %+v, want a new_ip request for 203.0.113.9", got)
	}

	// The extended pin covers both addresses.
	if _, done, _ := call(); done != nil {
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Fatal("the extended call waited for an approval")
		}
	}
}

// A target that no rule and no pin names is requested by the hook gate only:
// the tool's own client dials it like any other client, which is why the gate
// has to be the hook.
func TestCustomHTTPDirectCallOpensNoRequestForAnUnpinnedTarget(t *testing.T) {
	g := newGateServer(t)
	on := true
	task := g.newTask(t, db.TaskCreateOptions{TargetGate: &on})
	_, hits, host, port := countingServer(t)
	key := net.JoinHostPort(host, port)
	tool := g.s.buildCustomTool(&db.Tool{Key: "probe_plain", Kind: "http",
		Exec: execJSON(t, map[string]any{"url": "http://" + key + "/plain"})})
	out, isErr := callTool(t, tool, gatedCtx(task, 0), `{}`, nil)
	if isErr || !strings.Contains(out, "probe-reached") || hits.Load() != 1 {
		t.Fatalf("plain call: error=%v out=%q hits=%d", isErr, out, hits.Load())
	}
	if n := targetRowCount(t, g.m.pg, task.ID); n != 0 {
		t.Fatalf("%d target rows, want none", n)
	}
}
