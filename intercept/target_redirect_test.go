package intercept

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// Step 1.9: every redirect hop of a platform-owned client goes through the gate.
// Without a database: a hop that would open a request is covered by the
// PostgreSQL tests.

// hopServer counts its requests and answers a fixed page, or a redirect to
// location when it is set.
func hopServer(t *testing.T, location string) (srv *httptest.Server, hits *atomic.Int64, key string) {
	t.Helper()
	hits = &atomic.Int64{}
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if location != "" {
			http.Redirect(w, r, location, http.StatusFound)
			return
		}
		_, _ = w.Write([]byte("hop-reached"))
	}))
	t.Cleanup(srv.Close)
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	return srv, hits, u.Host
}

// hop calls the redirect policy of tool on one hop, as the client does.
func hop(ctx context.Context, to string, from ...string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, to, nil)
	if err != nil {
		panic(err)
	}
	via := make([]*http.Request, len(from))
	for n, f := range from {
		if via[n], err = http.NewRequestWithContext(ctx, http.MethodGet, f, nil); err != nil {
			panic(err)
		}
	}
	return RedirectCheck("WebFetch")(req, via)
}

func gatedFetch(ctx context.Context, rawURL string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := (&http.Client{CheckRedirect: RedirectCheck("WebFetch")}).Do(req)
	if resp != nil {
		resp.Body.Close()
	}
	return resp, err
}

// The policy restates net/http's hop limit and nothing else. That limit is not
// optional: a CheckRedirect that always returns nil removes it, so a server
// answering 302 to itself is followed forever, allocating a request per hop —
// the redirect loop that exhausted the panel's memory. Every hop below the
// limit is followed, wherever it points, and the limit stops the loop with
// net/http's own error text.
func TestRedirectPolicyFollowsHopsUpToTheLimit(t *testing.T) {
	g := newGate(t)
	chain := make([]string, maxRedirects)
	for n := range chain {
		chain[n] = "http://app.example.com/"
	}
	for name, ctx := range map[string]context.Context{
		"no scope": context.Background(),
		"no flag":  WithTargetScope(context.Background(), TargetScope{TaskID: "7", WaitBound: time.Minute, Interceptor: g.ic}),
		"flag off": WithTargetScope(context.Background(), TargetScope{TaskID: "7", Enabled: func() bool { return false }, Interceptor: g.ic}),
		"flag on":  WithTargetScope(context.Background(), TargetScope{TaskID: "7", Enabled: func() bool { return true }, Interceptor: g.ic}),
	} {
		// A hop to any target is followed, including one the old gate refused.
		for _, u := range []string{"https://other.example.com/", "http://169.254.169.254/latest/meta-data/", "http://10.1.2.3/admin"} {
			if err := hop(ctx, u, chain[:1]...); err != nil {
				t.Errorf("%s: %s: %v, want the hop followed", name, u, err)
			}
		}
		if err := hop(ctx, "https://other.example.com/", chain[:maxRedirects-1]...); err != nil {
			t.Errorf("%s, hop 9: %v", name, err)
		}
		if err := hop(ctx, "https://other.example.com/", chain...); err == nil || err.Error() != "stopped after 10 redirects" {
			t.Errorf("%s, hop 10: %v, want net/http's limit", name, err)
		}

		// Through a real client: a chain across two ports is followed.
		final, finalHits, _ := hopServer(t, "")
		start, _, _ := hopServer(t, final.URL+"/final")
		if resp, err := gatedFetch(ctx, start.URL+"/start"); err != nil || resp.StatusCode != http.StatusOK || finalHits.Load() != 1 {
			t.Errorf("%s: chain not followed: %v, hits=%d", name, err, finalHits.Load())
		}
		// A redirect loop is stopped by the same limit, not followed forever.
		loop := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, r.URL.Path+"x", http.StatusFound)
		}))
		_, gotErr := gatedFetch(ctx, loop.URL+"/l")
		loop.Close()
		if gotErr == nil || !strings.Contains(gotErr.Error(), "stopped after 10 redirects") {
			t.Errorf("%s: redirect loop: %v, want the hop limit", name, gotErr)
		}
	}
	// The policy reads nothing: no store access, no lookup, no logged row.
	if g.store.reads != 0 || len(g.store.logged) != 0 || g.res.total() != 0 {
		t.Errorf("%d store reads, %d rows, %d lookups, want none", g.store.reads, len(g.store.logged), g.res.total())
	}
}

// The limit is what stops a loop, so it is the one behaviour that must not
// depend on a scope being present: a policy that returned nil for every hop
// would hang the fetch and grow the process without bound.
func TestRedirectPolicyNeverFollowsWithoutALimit(t *testing.T) {
	loop := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, r.URL.Path+"x", http.StatusFound)
	}))
	defer loop.Close()
	_, err := gatedFetch(context.Background(), loop.URL+"/l")
	if err == nil || !strings.Contains(err.Error(), "stopped after 10 redirects") {
		t.Fatalf("loop: %v, want the hop limit to stop it", err)
	}
}

// A hop is followed through a real client, and no row is written: the policy
// does not log a decision, because it makes none. The old test asserted the
// first use of a pin was recorded here.
func TestRedirectToAnyHostFollowed(t *testing.T) {
	g := newGate(t)
	final, finalHits, _ := hopServer(t, "")
	start, startHits, _ := hopServer(t, final.URL+"/final")
	g.store.pins = []*db.TargetPin{{ID: 1, Host: "unused.example", Port: 443, Version: 1, Status: db.TargetPinActive, PinnedIPs: []string{"203.0.113.7"}}}

	resp, err := gatedFetch(g.ctx(), start.URL+"/start")
	if err != nil || resp.StatusCode != http.StatusOK || startHits.Load() != 1 || finalHits.Load() != 1 {
		t.Fatalf("hop: %v, hits start=%d final=%d", err, startHits.Load(), finalHits.Load())
	}
	if got := g.store.outcomes(); len(got) != 0 {
		t.Fatalf("rows = %v, want none: the policy logs no decision", got)
	}
	if g.res.total() != 0 {
		t.Fatalf("%d lookups, want none", g.res.total())
	}
}

// A (host, 0) pin covers every port: http -> https on that host is followed.
func TestRedirectToPortZeroPinnedHostFollowed(t *testing.T) {
	g := newGate(t)
	g.res.set("app.example.com", "203.0.113.7")
	g.store.pins = []*db.TargetPin{{ID: 1, Host: "app.example.com", Port: 0, Version: 1, Status: db.TargetPinActive, PinnedIPs: []string{"203.0.113.7"}}}
	if err := hop(g.ctx(), "https://app.example.com/login", "http://app.example.com/login"); err != nil {
		t.Fatalf("http -> https under a (host, 0) pin: %v", err)
	}
}

// A hop to a name a block rule names is followed: no rule is consulted, and the
// name is not resolved by the policy (the client resolves it when it connects).
func TestRedirectToBlockedNameIsFollowed(t *testing.T) {
	g := newGate(t)
	g.res.set("app.example.com", "203.0.113.7")
	g.store.pins = []*db.TargetPin{{ID: 1, Host: "app.example.com", Port: 443, Version: 1, Status: db.TargetPinActive, PinnedIPs: []string{"203.0.113.7"}}}
	g.store.rules = []db.AssetInterceptRule{
		{Enabled: true, Kind: "exact_domain", Pattern: "evil.example"},
		{Enabled: true, Kind: "exact_url", Pattern: "https://app.example.com/admin"},
	}
	for _, u := range []string{"http://evil.example/x", "https://app.example.com/admin"} {
		if err := hop(g.ctx(), u, "https://app.example.com/"); err != nil {
			t.Fatalf("hop to %s: %v, want it followed", u, err)
		}
	}
	// The policy itself reads nothing: no lookup, no row.
	if g.res.total() != 0 || len(g.store.logged) != 0 || g.store.reads != 0 {
		t.Fatalf("%d lookups, %d rows, %d reads; want none", g.res.total(), len(g.store.logged), g.store.reads)
	}
}

// A hop whose URL the client cannot parse never reaches the policy: net/http
// refuses it before CheckRedirect runs. A hop whose host is unreadable but the
// URL parses is followed, because the policy does not read the target.
func TestRedirectUnreadableHopIsNotThePolicysDecision(t *testing.T) {
	check := RedirectCheck("WebFetch")
	via, _ := http.NewRequest(http.MethodGet, "https://app.example.com/", nil)
	for _, to := range []*url.URL{
		{Scheme: "http", Path: "/no-host"},
		{Scheme: "http", Host: "app.example.com:99999", Path: "/"},
	} {
		req, _ := http.NewRequest(http.MethodGet, "http://placeholder.example/", nil)
		req.URL = to
		if err := check(req, []*http.Request{via}); err != nil {
			t.Errorf("%s: %v, want the hop followed: the policy reads no target", to, err)
		}
	}
}

func atoiPort(t *testing.T, s string) int {
	t.Helper()
	p := validPort(s)
	if p == 0 {
		t.Fatalf("port %q", s)
	}
	return p
}
