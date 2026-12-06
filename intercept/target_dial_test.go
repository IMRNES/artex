package intercept

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// The platform-owned HTTP clients dial through PinnedDialer, which in full-auto
// mode is the plain base dialer. The old suite here asserted the target gate:
// pins, block rules, fresh lookups, fail-closed scopes. All of that is gone, so
// the tests below pin what is left — that the dial is the plain dial, that the
// redirect policy does not stop a hop, and that a scope in the context changes
// nothing.

// dialRecorder is a base dialer for tests. It records every address it is
// asked to connect to, connects the routed ones to local listeners and loopback
// addresses to themselves, and refuses the rest.
type dialRecorder struct {
	mu     sync.Mutex
	routes map[string]string
	refuse map[string]bool
	dialed []string
}

func newDialRecorder() *dialRecorder {
	return &dialRecorder{routes: map[string]string{}, refuse: map[string]bool{}}
}

func (d *dialRecorder) route(addr, to string) {
	d.mu.Lock()
	d.routes[addr] = to
	d.mu.Unlock()
}

func (d *dialRecorder) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	d.mu.Lock()
	d.dialed = append(d.dialed, addr)
	to, ok := d.routes[addr]
	refused := d.refuse[addr]
	d.mu.Unlock()
	if !ok && strings.HasPrefix(addr, "127.0.0.1:") {
		to, ok = addr, true
	}
	if refused || !ok {
		return nil, &net.OpError{Op: "dial", Net: network, Err: errors.New("connection refused by the test dialer")}
	}
	return (&net.Dialer{}).DialContext(ctx, network, to)
}

func (d *dialRecorder) calls() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return slices.Clone(d.dialed)
}

// pinnedServer is a listener that counts its requests; port is its port.
func pinnedServer(t *testing.T, body string) (srv *httptest.Server, hits *atomic.Int64, port string) {
	t.Helper()
	hits = &atomic.Int64{}
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	_, port, _ = net.SplitHostPort(srv.Listener.Addr().String())
	return srv, hits, port
}

// dialGate is a gate fixture whose base dialer is a dialRecorder.
func dialGate(t *testing.T) (*gateFixture, *dialRecorder) {
	t.Helper()
	g := newGate(t)
	rec := newDialRecorder()
	g.ic.SetBaseDialer(rec.dial)
	return g, rec
}

func (g *gateFixture) pin(host string, port int, ips ...string) *db.TargetPin {
	g.store.mu.Lock()
	defer g.store.mu.Unlock()
	p := &db.TargetPin{ID: int64(len(g.store.pins) + 1), Host: host, Port: port, Version: 1, Status: db.TargetPinActive, PinnedIPs: ips}
	g.store.pins = append(g.store.pins, p)
	return p
}

// pinnedClient is a client built like the platform's: the redirect policy and
// the pinned dialer, keep-alive off.
func pinnedClient(scoped bool) *http.Client {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = nil
	tr.DialContext = PinnedDialer("WebFetch", scoped)
	tr.DisableKeepAlives = true
	return &http.Client{Transport: tr, CheckRedirect: RedirectCheck("WebFetch")}
}

func get(ctx context.Context, client *http.Client, rawURL string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return "", err
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	return string(b), err
}

// PinnedDialer is the plain dialer: the same function, not a wrapper that
// consults a scope. A scope in the context — absent, off or on — changes
// nothing, and a client built for a scope never fails closed.
func TestPinnedDialerIsThePlainDialer(t *testing.T) {
	g := newGate(t)
	srv, hits, port := pinnedServer(t, "plain")
	g.res.set("app.example.com", "203.0.113.7")

	// The dialer is the base dialer itself: same behaviour, no scope read.
	conn, err := PinnedDialer("WebFetch", true)(context.Background(), "tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatalf("dial without a scope: %v", err)
	}
	conn.Close()

	// A request to the listener's own address works under every scope shape.
	for name, scope := range map[string]TargetScope{
		"no flag":  {TaskID: "7", WaitBound: 0, Interceptor: g.ic},
		"flag off": {TaskID: "7", Enabled: func() bool { return false }, Interceptor: g.ic},
		"flag on":  {TaskID: "7", Enabled: func() bool { return true }, Interceptor: g.ic},
	} {
		if body, err := get(WithTargetScope(context.Background(), scope), pinnedClient(true), srv.URL+"/"); err != nil || body != "plain" {
			t.Fatalf("%s: %q, %v", name, body, err)
		}
	}
	if hits.Load() != 3 {
		t.Fatalf("%d hits, want 3", hits.Load())
	}
	// Nothing was read from the store and nothing was resolved: the dial is the
	// plain dial and the target gate is not consulted.
	if g.store.reads != 0 || len(g.store.logged) != 0 || g.res.total() != 0 {
		t.Fatalf("%d store reads, %d rows, %d lookups; want none", g.store.reads, len(g.store.logged), g.res.total())
	}
	_ = port
}

// A pin, a block rule and a stored exemption change nothing: the dial does not
// consult the store at all, so none of them can block or redirect a connection.
func TestPinnedDialerIgnoresPinsRulesAndExemptions(t *testing.T) {
	g := newGate(t)
	srv, hits, port := pinnedServer(t, "unaffected")
	g.res.set("app.example.com", "203.0.113.7")

	// A block rule on the host, a pin for a different address, and an exemption
	// for another host: the old gate blocked on the rule and refused the dial
	// because the pin did not cover the answer.
	g.store.rules = []db.AssetInterceptRule{{Enabled: true, Kind: "exact_domain", Pattern: "127.0.0.1"}}
	g.pin("app.example.com", atoiPort(t, port), "203.0.113.7")
	g.store.exempt = []db.TargetExemption{{Host: "other.example", Port: 443}}

	if body, err := get(g.ctx(), pinnedClient(true), srv.URL+"/"); err != nil || body != "unaffected" {
		t.Fatalf("fetch: %q, %v", body, err)
	}
	if hits.Load() != 1 || g.res.total() != 0 {
		t.Fatalf("hits=%d lookups=%d, want one hit and no lookup", hits.Load(), g.res.total())
	}
}

// A name that does not resolve still fails, and that failure comes from the
// network stack: the dialer passes the name through rather than resolving it.
func TestPinnedDialerLeavesResolutionToTheDialer(t *testing.T) {
	g := newGate(t)
	g.res.mu.Lock()
	g.res.errs["app.example.com"] = errors.New("no such host")
	g.res.mu.Unlock()

	_, err := PinnedDialer("WebFetch", true)(g.ctx(), "tcp", "app.example.com.invalid:443")
	if err == nil {
		t.Fatal("a name that does not resolve must still fail")
	}
	// The fake resolver was never asked: the error is the real dialer's.
	if g.res.total() != 0 {
		t.Fatalf("%d lookups, want none: the pinned dialer resolves nothing", g.res.total())
	}
}

// A client with the platform's dialer follows a redirect to any target: the
// origin and the hop are both fetched, and the body of the final server is what
// the caller reads.
func TestPinnedClientFollowsRedirectsAnywhere(t *testing.T) {
	g := newGate(t)
	final, finalHits, _ := hopServer(t, "")
	start, _, _ := hopServer(t, final.URL+"/final")

	body, err := get(g.ctx(), pinnedClient(true), start.URL+"/start")
	if err != nil || body != "hop-reached" || finalHits.Load() != 1 {
		t.Fatalf("redirect: %q, %v, final hits %d", body, err, finalHits.Load())
	}
}

// TLS still verifies the name it is asked for: the dialer does not rewrite the
// address, so net/http's own verification applies unchanged.
func TestPinnedDialerHTTPSVerifiesName(t *testing.T) {
	g := newGate(t)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("verified")) }))
	t.Cleanup(srv.Close)

	client := pinnedClient(true)
	client.Transport.(*http.Transport).TLSClientConfig = &tls.Config{RootCAs: srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs}
	// httptest's certificate holds example.com, and the request names it.
	if body, err := get(g.ctx(), client, srv.URL+"/"); err != nil || body != "verified" {
		t.Fatalf("https: %q, %v", body, err)
	}

	// A name the certificate does not hold fails verification, as it must.
	bad := pinnedClient(true)
	bad.Transport.(*http.Transport).TLSClientConfig = &tls.Config{
		RootCAs:    srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs,
		ServerName: "other.example",
	}
	_, err := get(g.ctx(), bad, srv.URL+"/")
	var verr *tls.CertificateVerificationError
	if !errors.As(err, &verr) {
		t.Fatalf("a name the certificate does not hold: %v, want a verification error", err)
	}
}

// With keep-alive off, a second fetch of one client dials again: nothing caches
// the connection.
func TestPinnedDialerNoReuseAcrossCalls(t *testing.T) {
	g := newGate(t)
	srv, hits, _ := pinnedServer(t, "again")
	client := pinnedClient(true)
	for i := 0; i < 2; i++ {
		if _, err := get(g.ctx(), client, srv.URL+"/"); err != nil {
			t.Fatal(err)
		}
	}
	if hits.Load() != 2 {
		t.Fatalf("%d hits, want 2", hits.Load())
	}
}

// A derived exemption is a no-op now, but the setter must keep accepting one
// without changing the dial: it is still configured at startup.
func TestDerivedExemptionsDoNotChangeTheDial(t *testing.T) {
	g := newGate(t)
	srv, hits, _ := pinnedServer(t, "gateway")
	g.ic.SetDerivedExemptions(func() []string { return []string{srv.URL} })

	conn, err := PinnedDialer("WebFetch", true)(g.ctx(), "tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatalf("%v", err)
	}
	conn.Close()
	if hits.Load() != 0 {
		t.Fatalf("the dial opened a request: %d hits", hits.Load())
	}
}

// The dial reads its address as the check reads the URL: same key for case,
// trailing dot, Unicode, IPv6 brackets and IPv4-mapped IPv6. net/http dials the
// ASCII form of a Unicode name with the scheme's port written.
func TestPinnedDialNormalisesLikeTheCheck(t *testing.T) {
	for _, tc := range []struct{ rawURL, addr string }{
		{"https://App.Example.COM./x", "App.Example.COM.:443"},
		{"http://bücher.example/", "xn--bcher-kva.example:80"},
		{"https://[2001:DB8::1]:8443/", "[2001:db8::1]:8443"},
		{"http://[::ffff:192.0.2.1]/", "[::ffff:192.0.2.1]:80"},
	} {
		want, err := urlTarget(tc.rawURL)
		if err != nil {
			t.Fatal(err)
		}
		got, err := addrTarget("tcp", tc.addr)
		if err != nil || got != want {
			t.Errorf("%s: dial key %+v (%v), check key %+v", tc.addr, got, err, want)
		}
	}
	var dialled string
	tr := &http.Transport{DialContext: func(_ context.Context, _, addr string) (net.Conn, error) {
		dialled = addr
		return nil, errors.New("recorded")
	}}
	_, _ = (&http.Client{Transport: tr}).Get("http://bücher.example/")
	if dialled != "xn--bcher-kva.example:80" {
		t.Fatalf("net/http dialled %q, want the ASCII name and the scheme's port", dialled)
	}
}

// D-2: a request raised while the upstream proxy is set says the platform does
// not bind the connection. targetReason is still reachable from the approval
// text even though no request is opened in full-auto mode.
func TestNameOnlyReasonSaysConnectionNotBound(t *testing.T) {
	scope := TargetScope{TaskID: "7"}
	r := target("app.example.com", 443, "203.0.113.7")
	const sentence = "For traffic through a proxy this approval is name-only: the platform does not bind that connection to these addresses."
	if got := targetReason(scope, r, nil, true); !strings.Contains(got, sentence) {
		t.Fatalf("name-only reason = %q", got)
	}
	if got := targetReason(scope, r, nil, false); strings.Contains(got, "does not bind") {
		t.Fatalf("reason without the upstream proxy = %q", got)
	}
}
