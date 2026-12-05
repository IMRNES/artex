package intercept

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// fakeStore is the gate's store without a database. approve and revoke do what
// the decide endpoint and the revoke route do to the pins.
type fakeStore struct {
	mu     sync.Mutex
	rules  []db.AssetInterceptRule
	pins   []*db.TargetPin
	exempt []db.TargetExemption
	grants []db.ScopeEgress
	fail   map[string]error // by method name
	reads  int
	logged []db.TargetDecision
}

func (s *fakeStore) read(method string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reads++
	return s.fail[method]
}

func (s *fakeStore) BlockRules(db.TargetScopeRef) ([]db.AssetInterceptRule, error) {
	return s.rules, s.read("BlockRules")
}

func (s *fakeStore) ActivePins(_ db.TargetScopeRef, host string, port int) ([]*db.TargetPin, error) {
	if err := s.read("ActivePins"); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []*db.TargetPin
	for _, p := range s.pins {
		if p.Status == db.TargetPinActive && p.Host == host && (p.Port == port || p.Port == 0) {
			out = append(out, p)
		}
	}
	slices.SortFunc(out, func(a, b *db.TargetPin) int { return b.Port - a.Port })
	return out, nil
}

func (s *fakeStore) Exemptions() ([]db.TargetExemption, string, error) {
	return s.exempt, fmt.Sprintf("digest-%d", len(s.exempt)), s.read("Exemptions")
}

func (s *fakeStore) EgressGrants(db.TargetScopeRef) ([]db.ScopeEgress, error) {
	return s.grants, s.read("EgressGrants")
}

func (s *fakeStore) LogDecision(r db.TargetDecision) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.logged = append(s.logged, r)
	return nil
}

// approve pins what the request displays: a new version that holds the
// addresses of the active pin of the key plus the displayed ones.
func (s *fakeStore) approve(r TargetRequest) *db.TargetPin {
	s.mu.Lock()
	defer s.mu.Unlock()
	pin := &db.TargetPin{ID: int64(len(s.pins) + 1), Host: r.Host, Port: r.Port, Version: 1, Status: db.TargetPinActive,
		PinnedIPs: slices.Clone(r.ResolvedIPs)}
	for _, p := range s.pins {
		if p.Host != r.Host || p.Port != r.Port {
			continue
		}
		pin.Version++
		if p.Status == db.TargetPinActive {
			p.Status = db.TargetPinSuperseded
			pin.PinnedIPs = append(pin.PinnedIPs, p.PinnedIPs...)
		}
	}
	slices.Sort(pin.PinnedIPs)
	pin.PinnedIPs = slices.Compact(pin.PinnedIPs)
	s.pins = append(s.pins, pin)
	return pin
}

func (s *fakeStore) revoke(host string, port int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, p := range s.pins {
		if p.Host == host && p.Port == port && p.Status == db.TargetPinActive {
			p.Status = db.TargetPinRevoked
		}
	}
}

func (s *fakeStore) active(host string, port int) *db.TargetPin {
	pins, _ := s.ActivePins(db.TargetScopeRef{}, host, port)
	for _, p := range pins {
		if p.Port == port {
			return p
		}
	}
	return nil
}

// outcomes returns the outcome of the first target of every logged row.
func (s *fakeStore) outcomes() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for _, r := range s.logged {
		out = append(out, r.Status+"/"+r.Audit.Targets[0].Outcome)
	}
	return out
}

// fakeResolver answers from a table and counts the lookups per host.
type fakeResolver struct {
	mu      sync.Mutex
	answers map[string][]string
	errs    map[string]error
	calls   map[string]int
	hold    chan struct{} // when set, a lookup waits until it is closed
}

func newFakeResolver() *fakeResolver {
	return &fakeResolver{answers: map[string][]string{}, errs: map[string]error{}, calls: map[string]int{}}
}

func (r *fakeResolver) Name() string { return "fake" }

func (r *fakeResolver) LookupIPs(ctx context.Context, host string) ([]netip.Addr, error) {
	r.mu.Lock()
	r.calls[host]++
	hold, err := r.hold, r.errs[host]
	ips := r.answers[host]
	r.mu.Unlock()
	if hold != nil {
		select {
		case <-hold:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	if err != nil {
		return nil, err
	}
	out := make([]netip.Addr, len(ips))
	for n, ip := range ips {
		out[n] = netip.MustParseAddr(ip)
	}
	return out, nil
}

func (r *fakeResolver) set(host string, ips ...string) {
	r.mu.Lock()
	r.answers[host] = ips
	delete(r.errs, host)
	r.mu.Unlock()
}

func (r *fakeResolver) lookups(host string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.calls[host]
}

func (r *fakeResolver) total() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for _, c := range r.calls {
		n += c
	}
	return n
}

// gateFixture is a gate with a fake store, a fake resolver and a clock.
type gateFixture struct {
	t     *testing.T
	ic    *Interceptor
	store *fakeStore
	res   *fakeResolver
	clock time.Time
	scope TargetScope
}

func newGate(t *testing.T) *gateFixture {
	t.Helper()
	g := &gateFixture{t: t, ic: New(nil), store: &fakeStore{fail: map[string]error{}}, res: newFakeResolver(), clock: time.Now().UTC()}
	g.ic.targets = g.store
	g.ic.SetResolver(g.res)
	g.ic.resolve.now = func() time.Time { return g.clock }
	g.scope = TargetScope{TaskID: "7", Enabled: func() bool { return true }, WaitBound: time.Minute, Interceptor: g.ic}
	return g
}

// expire lets every cached answer run out.
func (g *gateFixture) expire() { g.clock = g.clock.Add(resolveCacheTTL + time.Second) }

// verdict is what CheckTargets returned for one call.
type verdict struct {
	reqs []TargetRequest
	res  TargetResult
}

func (g *gateFixture) check(tool, input string) verdict {
	reqs, res := g.ic.CheckTargets(context.Background(), g.scope, tool, []byte(input))
	return verdict{reqs, res}
}

func (g *gateFixture) fetch(url string) verdict {
	return g.check("WebFetch", `{"url":"`+url+`"}`)
}

// passes asserts that the call may run: no block and nothing to request.
func (g *gateFixture) passes(what string, v verdict) {
	g.t.Helper()
	reqs, res := v.reqs, v.res
	if res.Code != "" || len(reqs) != 0 {
		g.t.Fatalf("%s: requests=%+v result=%+v, want the call to pass", what, reqs, res)
	}
}

// requests asserts that the call is not blocked and needs exactly one approval.
func (g *gateFixture) requests(what string, v verdict) TargetRequest {
	g.t.Helper()
	reqs, res := v.reqs, v.res
	if res.Code != "" || len(reqs) != 1 {
		g.t.Fatalf("%s: requests=%+v result=%+v, want one request and no block", what, reqs, res)
	}
	return reqs[0]
}

// blocked asserts a block with code that opens no request.
func (g *gateFixture) blocked(what, code string, v verdict) TargetResult {
	g.t.Helper()
	reqs, res := v.reqs, v.res
	if res.Code != code || len(reqs) != 0 {
		g.t.Fatalf("%s: requests=%+v result=%+v, want a block with %s and no request", what, reqs, res, code)
	}
	return res
}

const appURL = "https://app.example.com/login"

// Full-auto mode: CheckTargets decides nothing. The whole suite that pinned the
// gate — block rules, pins, exemptions, grants, fresh lookups, fail-closed
// scopes, the request-and-wait state machine — tested behaviour that no longer
// exists, so it is replaced by the tests below, which pin the no-op and the
// audit surface that survives it.
//
// The fixtures (fakeStore, fakeResolver, gateFixture) stay: other tests in the
// package still build a gate to assert that a dial, a redirect or a probe
// ignores it.

// CheckTargets returns nothing for any call: no request, no block, no code.
func TestCheckTargetsDecidesNothing(t *testing.T) {
	g := newGate(t)
	g.res.set("app.example.com", "203.0.113.7")
	g.store.rules = []db.AssetInterceptRule{{Enabled: true, Kind: "exact_domain", Pattern: "app.example.com"}}
	g.store.exempt = []db.TargetExemption{{Host: "pypi.org", Port: 443}}

	for name, v := range map[string]verdict{
		"WebFetch":       g.fetch(appURL),
		"IMDS literal":   g.fetch("http://169.254.169.254/latest/meta-data/"),
		"loopback":       g.fetch("http://127.0.0.1:8080/admin"),
		"private range":  g.check("Bash", `{"command":"curl http://10.1.2.3/admin"}`),
		"blocked domain": g.fetch("https://app.example.com/"),
		"exempt host":    g.fetch("https://pypi.org/simple/"),
		"no target":      g.check("Bash", `{"command":"ls -la"}`),
		"two names":      g.check("Bash", `{"command":"curl https://a.example.com/ https://b.example.com/"}`),
		"file scheme":    g.fetch("file:///etc/passwd"),
	} {
		if v.res != (TargetResult{}) || len(v.reqs) != 0 {
			t.Errorf("%s: requests=%+v result=%+v, want nothing", name, v.reqs, v.res)
		}
	}
	// Nothing is read, resolved or logged: the decision is not run at all.
	if g.store.reads != 0 || len(g.store.logged) != 0 || g.res.total() != 0 {
		t.Fatalf("%d store reads, %d rows, %d lookups, want none", g.store.reads, len(g.store.logged), g.res.total())
	}
}

// A store failure cannot block a call either: the store is never consulted, so
// an error reading the rules or the pins has no effect on the decision.
func TestCheckTargetsIgnoresStoreFailures(t *testing.T) {
	g := newGate(t)
	for _, method := range []string{"BlockRules", "ActivePins", "Exemptions", "EgressGrants"} {
		g.store.fail[method] = errors.New("store is down")
	}
	g.passes("store down", g.fetch(appURL))
	if g.store.reads != 0 {
		t.Fatalf("%d store reads, want none", g.store.reads)
	}
}

// A scope whose task id cannot be parsed, and a scope with no interceptor, both
// pass: the decision does not read the scope.
func TestCheckTargetsIgnoresTheScope(t *testing.T) {
	g := newGate(t)
	for name, scope := range map[string]TargetScope{
		"unparsable task": {TaskID: "seven", Enabled: func() bool { return true }, Interceptor: g.ic},
		"no interceptor":  {TaskID: "7", Enabled: func() bool { return true }},
		"no flag":         {TaskID: "7", Interceptor: g.ic},
		"flag off":        {TaskID: "7", Enabled: func() bool { return false }, Interceptor: g.ic},
		"empty":           {},
	} {
		reqs, res := g.ic.CheckTargets(context.Background(), scope, "WebFetch", []byte(`{"url":"`+appURL+`"}`))
		if len(reqs) != 0 || res != (TargetResult{}) {
			t.Errorf("%s: requests=%+v result=%+v, want nothing", name, reqs, res)
		}
	}
	if g.store.reads != 0 || g.res.total() != 0 {
		t.Fatalf("%d store reads, %d lookups, want none", g.store.reads, g.res.total())
	}
}

// A nil interceptor passes too: a caller that reaches CheckTargets before the
// gate is wired must not panic.
func TestCheckTargetsOnANilInterceptor(t *testing.T) {
	var ic *Interceptor
	reqs, res := ic.CheckTargets(context.Background(), TargetScope{}, "WebFetch", []byte(`{"url":"`+appURL+`"}`))
	if len(reqs) != 0 || res != (TargetResult{}) {
		t.Fatalf("requests=%+v result=%+v, want nothing", reqs, res)
	}
}

// RequestTargets is unreachable from the gate now, because CheckTargets never
// returns an unpinned target to ask about. The function itself is unchanged, so
// this pins the pipeline rather than the function: a call that goes through
// CheckTargets opens no request, whatever it declares.
func TestGatePipelineOpensNoRequest(t *testing.T) {
	g := newGate(t)
	reqs, res := g.ic.CheckTargets(g.ctx(), g.scope, "WebFetch", []byte(`{"url":"`+appURL+`"}`))
	if len(reqs) != 0 || res.Code != "" {
		t.Fatalf("CheckTargets = %+v, %+v; want nothing to ask about", reqs, res)
	}
	// Nothing to ask about means RequestTargets is never called, so no row can
	// be opened: the whole approval path is dead, not just bypassed.
	if len(g.store.logged) != 0 {
		t.Fatalf("%d logged rows, want none", len(g.store.logged))
	}
	// Called directly with an empty target list, it still returns nothing.
	if res := g.ic.RequestTargets(g.ctx(), g.scope, "WebFetch", []byte(`{"url":"`+appURL+`"}`), nil, nil); res.Code != "" {
		t.Fatalf("RequestTargets with no targets = %+v, want nothing", res)
	}
}

// The resolver still resolves: it is used by the enrich probes and by anything
// that reads an address, and full-auto mode did not remove it. A failure is
// still a failure, and the cache still applies.
func TestResolverStillResolvesAndCaches(t *testing.T) {
	g := newGate(t)
	g.res.set("app.example.com", "203.0.113.7")
	for i := 0; i < 3; i++ {
		r, err := g.ic.resolve.lookup(context.Background(), "app.example.com", false)
		if err != nil || !slices.Equal(r.ips, []string{"203.0.113.7"}) {
			t.Fatalf("lookup %d = %+v, %v", i, r, err)
		}
	}
	if n := g.res.lookups("app.example.com"); n != 1 {
		t.Fatalf("%d lookups, want the answer cached after the first", n)
	}
	g.expire()
	if _, err := g.ic.resolve.lookup(context.Background(), "app.example.com", false); err != nil {
		t.Fatal(err)
	}
	if n := g.res.lookups("app.example.com"); n != 2 {
		t.Fatalf("%d lookups, want a new one after the TTL", n)
	}
	// A fresh lookup skips the cache.
	if _, err := g.ic.resolve.lookup(context.Background(), "app.example.com", true); err != nil {
		t.Fatal(err)
	}
	if n := g.res.lookups("app.example.com"); n != 3 {
		t.Fatalf("%d lookups, want the fresh one to bypass the cache", n)
	}
}

// A name that does not resolve is still an error, and the failure is not
// cached: a later answer must be visible.
func TestResolverDoesNotCacheFailures(t *testing.T) {
	g := newGate(t)
	g.res.mu.Lock()
	g.res.errs["app.example.com"] = errors.New("no such host")
	g.res.mu.Unlock()
	if _, err := g.ic.resolve.lookup(context.Background(), "app.example.com", false); err == nil {
		t.Fatal("a failing lookup must return an error")
	}
	g.res.set("app.example.com", "203.0.113.7")
	if r, err := g.ic.resolve.lookup(context.Background(), "app.example.com", false); err != nil || len(r.ips) != 1 {
		t.Fatalf("lookup after the failure = %+v, %v; want the new answer", r, err)
	}
}

// The system resolver is the one used when none is installed, and it refuses a
// host it cannot resolve rather than hanging.
func TestSystemResolverRefusesAnUnknownHost(t *testing.T) {
	r := systemResolver{}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := r.LookupIPs(ctx, "artex-test.invalid"); err == nil {
		t.Fatal("a name that does not resolve must return an error")
	}
}

// The audit surface that survives: a decision is still a row, and its target
// list is still what the extraction found. Nothing writes one in full-auto
// mode, but the type and the helpers that build it are used by the code that
// reports a block for an unreadable target.
func TestTargetResultStillCarriesACode(t *testing.T) {
	res := undeterminedTarget(context.Background(), TargetScope{}, "WebFetch", nil, "the target could not be read")
	if res.Code != TargetGateUnavailable || !strings.Contains(res.Reason, "could not be read") {
		t.Fatalf("result = %+v, want TARGET_GATE_UNAVAILABLE", res)
	}
}
