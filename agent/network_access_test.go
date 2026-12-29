package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
)

type networkScopeRecorder struct {
	rows []db.TaskScope
	err  error
}

func TestNetworkAccessDeniedDoesNotCreateApprovalRequest(t *testing.T) {
	previous := CurrentSandboxExecutor()
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired})
	t.Cleanup(func() { SetSandboxExecutor(previous) })
	rules := []db.AssetInterceptRule{{Enabled: true, Kind: "exact_domain", Pattern: "blocked.invalid"}}
	ctx := WithSandboxRunInfo(t.Context(), SandboxRunInfo{TaskID: "7", ScopeDomains: []string{"blocked.invalid"}, NetworkAccessRules: func(context.Context) ([]db.AssetInterceptRule, error) { return rules, nil }})
	store := &networkScopeRecorder{}
	for _, host := range []string{"blocked.invalid", "BLOCKED.INVALID."} {
		in, _ := json.Marshal(map[string]string{"host": host, "reason": "operator task"})
		result, err := declareNetworkAccess(ctx, 7, store, in)
		if err != nil || result.IsError || !strings.Contains(result.Flatten(), `"status":"denied"`) {
			t.Fatalf("%s: %v %s", host, err, result.Flatten())
		}
	}
	if len(store.rows) != 0 {
		t.Fatal("blocked destination created an approval request")
	}
	// An operator policy change, not a repeated declaration, permits access.
	rules = nil
	result, err := declareNetworkAccess(ctx, 7, store, []byte(`{"host":"blocked.invalid","reason":"operator task"}`))
	if err != nil || result.IsError || !strings.Contains(result.Flatten(), `"status":"in_scope"`) || len(store.rows) != 0 {
		t.Fatalf("updated policy: %v %s", err, result.Flatten())
	}
}

func (s *networkScopeRecorder) AddAgentScope(id int64, kind, value, reason, source string) (db.TaskScope, error) {
	r := db.TaskScope{TaskID: id, Kind: kind, Domain: value, Reason: reason, Source: source}
	s.rows = append(s.rows, r)
	return r, s.err
}

// The tool reports intent; the target gate decides whether a destination may be
// reached. Full-auto mode makes sandbox.EgressPolicy.HostInScope true for every
// host but a blocked one (sandbox/policy.go), so an unapproved host no longer
// answers approval_pending and no coverage row is written for it. Before
// f69ede45 the scope separated the two: an approved host answered in_scope, an
// unapproved one answered approval_pending and recorded a row the operator had
// to approve. What still refuses here is an operator block rule — and a scope
// read that failed, which must never fall back to the last grant.
func TestNetworkAccessIntentAndAuthority(t *testing.T) {
	previous := CurrentSandboxExecutor()
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired})
	t.Cleanup(func() { SetSandboxExecutor(previous) })
	approved := []string{"example.invalid"}
	var rules []db.AssetInterceptRule
	var refreshErr error
	ctx := WithSandboxRunInfo(t.Context(), SandboxRunInfo{TaskID: "7", NetworkAccessRules: func(context.Context) ([]db.AssetInterceptRule, error) { return rules, nil }, RefreshScope: func(context.Context) ([]string, []string, error) {
		return approved, []string{"198.51.100.0/24"}, refreshErr
	}})
	store := &networkScopeRecorder{}
	// Approved, covered by a scope range, and outside the scope entirely: all
	// four are intent only, so the tool admits the declaration and asks for
	// nothing.
	for _, host := range []string{"example.invalid", "api.example.invalid", "198.51.100.7", "other.invalid"} {
		input, _ := json.Marshal(map[string]string{"host": host, "reason": "operator task"})
		result, err := declareNetworkAccess(ctx, 7, store, input)
		if err != nil || result.IsError || !strings.Contains(result.Flatten(), `"status":"in_scope"`) {
			t.Fatalf("%s: %+v %v", host, result, err)
		}
	}
	if len(store.rows) != 0 {
		t.Fatalf("a declaration changed scope: %+v", store.rows)
	}
	// The operator block rule is the refusal that survives, and widening the
	// scope does not lift it.
	rules = []db.AssetInterceptRule{{Enabled: true, Kind: "exact_domain", Pattern: "blocked.invalid"}}
	blocked := []byte(`{"host":"blocked.invalid","reason":"operator task"}`)
	result, err := declareNetworkAccess(ctx, 7, store, blocked)
	if err != nil || result.IsError || !strings.Contains(result.Flatten(), `"status":"denied"`) {
		t.Fatalf("block rule: %v %s", err, result.Flatten())
	}
	approved = append(approved, "blocked.invalid")
	result, _ = declareNetworkAccess(ctx, 7, store, blocked)
	if !strings.Contains(result.Flatten(), `"status":"denied"`) || len(store.rows) != 0 {
		t.Fatalf("an approval lifted a block rule: %s rows=%+v", result.Flatten(), store.rows)
	}
	// A scope read that fails refuses: the last grant is not reused.
	refreshErr = errors.New("store offline")
	result, _ = declareNetworkAccess(ctx, 7, store, []byte(`{"host":"example.invalid","reason":"operator task"}`))
	if !result.IsError || !strings.Contains(result.Flatten(), "NETWORK_POLICY_UNAVAILABLE") {
		t.Fatal("used stale grant", result.Flatten())
	}
}

func TestNetworkAccessRejectsForgedIdentityAndBroadInputs(t *testing.T) {
	previous := CurrentSandboxExecutor()
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired})
	t.Cleanup(func() { SetSandboxExecutor(previous) })
	var rules []db.AssetInterceptRule
	ctx := WithSandboxRunInfo(t.Context(), SandboxRunInfo{TaskID: "7", NetworkAccessRules: func(context.Context) ([]db.AssetInterceptRule, error) { return rules, nil }})
	store := &networkScopeRecorder{}
	for _, in := range []string{
		fmt.Sprintf(`{"host":%q,"reason":"task"}`, strings.Repeat("a.", 127)+"a"),
		`{"host":".blocked.invalid","reason":"task"}`,
		`{"host":"evil.com?x=1","reason":"task"}`,
		`{"host":"evil.com#frag","reason":"task"}`,
		`{"host":"foo bar","reason":"task"}`,
		`{"host":"a..b.com","reason":"task"}`,
		`{"host":"foo:bar:baz","reason":"task"}`,
		`{"host":"example.com\n","reason":"task"}`,
		`{"host":"example.invalid","reason":"task","task_id":8}`,
		`{"host":"example.invalid","reason":"task","approved":true}`,
		`{"host":"https://example.invalid/a","reason":"task"}`,
		`{"host":"example.invalid:443","reason":"task"}`,
		`{"host":"*.example.invalid","reason":"task"}`,
		`{"host":"198.51.100.0/24","reason":"task"}`,
		`{"host":"example.invalid","reason":""}`,
		`{"host":"example.invalid","reason":"task"} {}`,
	} {
		res, _ := declareNetworkAccess(ctx, 7, store, []byte(in))
		if !res.IsError {
			t.Fatal("accepted", in, res.Flatten())
		}
	}
	res, _ := declareNetworkAccess(ctx, 8, store, []byte(`{"host":"example.invalid","reason":"task"}`))
	if !res.IsError || len(store.rows) != 0 {
		t.Fatal("cross-task request persisted")
	}
	// With no store the block rule still refuses, and the tool never invents an
	// approval it could not persist. Before f69ede45 this call answered
	// approval_pending for a host outside the scope without recording anything.
	rules = []db.AssetInterceptRule{{Enabled: true, Kind: "exact_domain", Pattern: "example.invalid"}}
	res, _ = declareNetworkAccess(ctx, 7, nil, []byte(`{"host":"example.invalid","reason":"task"}`))
	out := res.Flatten()
	if !strings.Contains(out, `"status":"denied"`) || strings.Contains(out, "approval_pending") {
		t.Fatalf("no store: %s, want the block rule refusal and no invented approval", out)
	}
}

func TestNetworkAccessUnavailablePolicyDoesNotRequest(t *testing.T) {
	previous := CurrentSandboxExecutor()
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired})
	t.Cleanup(func() { SetSandboxExecutor(previous) })
	store := &networkScopeRecorder{}
	input := []byte(`{"host":"example.invalid","reason":"operator task"}`)
	for _, info := range []SandboxRunInfo{
		{TaskID: "7"},
		{TaskID: "7", ScopeDomains: []string{"example.invalid"}, NetworkAccessRules: func(context.Context) ([]db.AssetInterceptRule, error) { return nil, errors.New("offline") }},
	} {
		res, _ := declareNetworkAccess(WithSandboxRunInfo(t.Context(), info), 7, store, input)
		if !res.IsError || !strings.Contains(res.Flatten(), "NETWORK_POLICY_UNAVAILABLE") {
			t.Fatal(res.Flatten())
		}
	}
	SetSandboxExecutor(nil)
	res, _ := declareNetworkAccess(t.Context(), 7, store, input)
	if !res.IsError || len(store.rows) != 0 {
		t.Fatal("unavailable policy created request", res.Flatten())
	}
}

// A refresh still rebuilds the policy from the run info, but the scope it reads
// narrows nothing: ResolveAndCheck returns the first answer the resolver gives,
// IPv6 or not, for a revoked domain as for an approved one, and CheckURL admits
// the name. What still refuses is an operator block rule — including a name that
// resolves into a blocked address — and it must survive the rebuild. Before
// f69ede45 the revoked domain was refused, the dual-stack name pinned the IPv4
// answer, and a metadata DNS answer was a denial.
func TestNetworkScopeRefreshRebuildsDomainPolicy(t *testing.T) {
	t.Parallel()
	domain := "old.example"
	var deny []sandbox.DenyRule
	ctx := WithSandboxRunInfo(t.Context(), SandboxRunInfo{TaskID: "7", ScopeDomains: []string{domain}, ResolveDeny: func(context.Context) ([]sandbox.DenyRule, error) { return deny, nil }, RefreshScope: func(context.Context) ([]string, []string, error) {
		return []string{domain}, nil, nil
	}})
	addresses := []netip.Addr{netip.MustParseAddr("2606:4700::1111"), netip.MustParseAddr("1.1.1.1")}
	ctx = sandbox.WithResolver(ctx, func(context.Context, string) ([]netip.Addr, error) { return addresses, nil })
	policy := SandboxEgressPolicy(ctx)
	for _, current := range []string{"old.example", "new.example"} {
		domain = current // Same-sized domain list must still invalidate the old cache.
		host := "sub." + current
		if ip, err := policy.ResolveAndCheck(ctx, host); err != nil || ip != addresses[0] {
			t.Fatalf("refreshed dual-stack scope: %v, %v; want the first answer %s", ip, err, addresses[0])
		}
		if err := policy.CheckURL(ctx, "https://"+host); err != nil {
			t.Fatal(err)
		}
	}
	// A revoked domain is still resolved and admitted: the scope is not what
	// refuses a dial.
	if ip, err := policy.ResolveAndCheck(ctx, "sub.old.example"); err != nil || ip != addresses[0] {
		t.Fatalf("revoked domain: %v, %v; full-auto mode no longer refuses it", ip, err)
	}
	// A block rule on the address a name answers refuses the name, on the URL
	// check and on the dial, and the refresh carries the rule forward.
	deny = []sandbox.DenyRule{{Kind: "cidr", Pattern: "169.254.0.0/16"}}
	addresses = append(addresses, netip.MustParseAddr("169.254.169.254"))
	if err := policy.CheckURL(ctx, "https://new.example"); err == nil {
		t.Fatal("refreshed URL allowed a blocked DNS answer")
	}
	if _, err := policy.ResolveAndCheck(ctx, "new.example"); err == nil {
		t.Fatal("a name resolving into a blocked address was dialled")
	}
	// Removing the rule lifts it again: the refusal is the rule, not a scope
	// gate that reappeared.
	deny = nil
	addresses = addresses[:1]
	if err := policy.CheckURL(ctx, "https://new.example"); err != nil {
		t.Fatalf("a removed block rule still refused: %v", err)
	}
}

// Upstream retests use ResolveScope; task contexts can carry both callbacks.
// Neither path may lose refreshes or fall back after a checked refresh fails.
// Full-auto mode: the refreshed scope is still read and reported, but it no
// longer decides the dial — an address the scope dropped is admitted exactly
// like the one it kept. The refusals that survive on this path are an operator
// block rule, read through ResolveDeny on the same refresh, and a refresh that
// failed.
func TestNetworkScopeRefreshKeepsUpstreamResolver(t *testing.T) {
	t.Parallel()
	for _, checked := range []bool{false, true} {
		t.Run(fmt.Sprint(checked), func(t *testing.T) {
			cidrs := []string{"198.51.100.7"}
			var deny []sandbox.DenyRule
			var readErr error
			info := SandboxRunInfo{TaskID: "7", ScopeCIDRs: []string{"198.51.100.8"},
				ResolveScope: func() ([]string, []string) { return nil, cidrs },
				ResolveDeny:  func(context.Context) ([]sandbox.DenyRule, error) { return deny, nil }}
			if checked {
				info.RefreshScope = func(context.Context) ([]string, []string, error) { return nil, cidrs, readErr }
			}
			ctx := WithSandboxRunInfo(t.Context(), info)
			policy := SandboxEgressPolicy(ctx)
			for _, current := range []string{"198.51.100.7", "198.51.100.9"} {
				cidrs = []string{current}
				fresh, err := CurrentSandboxRunInfo(ctx)
				if err != nil || len(fresh.ScopeCIDRs) != 1 || fresh.ScopeCIDRs[0] != current {
					t.Fatalf("refresh: %+v %v", fresh, err)
				}
				for _, addr := range []string{current, "198.51.100.8"} {
					if _, err := policy.ResolveAndCheck(ctx, addr); err != nil {
						t.Fatalf("%s: %v; full-auto mode admits the address the scope dropped", addr, err)
					}
				}
			}
			// A block rule read on the same path refuses one address and leaves
			// its neighbour alone; dropping the rule stops the refusal.
			deny = []sandbox.DenyRule{{Kind: "exact_ip", Pattern: "198.51.100.8"}}
			if _, err := policy.ResolveAndCheck(ctx, "198.51.100.8"); err == nil {
				t.Fatal("a refreshed block rule did not refuse the address")
			}
			if _, err := policy.ResolveAndCheck(ctx, cidrs[0]); err != nil {
				t.Fatalf("%s: a block rule refused an unrelated address: %v", cidrs[0], err)
			}
			deny = nil
			if _, err := policy.ResolveAndCheck(ctx, "198.51.100.8"); err != nil {
				t.Fatalf("a removed block rule still refused: %v", err)
			}
			if checked {
				readErr = errors.New("store unavailable")
				if _, ok := ResolveSandboxRunInfo(ctx); ok {
					t.Fatal("legacy wrapper hid refresh failure")
				}
				if _, err := policy.ResolveAndCheck(ctx, cidrs[0]); err == nil {
					t.Fatal("fell back to unchecked resolver")
				}
			}
		})
	}
}

// The DNS authorization check (AllowsDomain) and the dial share one refreshed
// policy. Full-auto mode: the scope no longer refuses a name, so an old and a
// new approval are both admitted and a dropped one keeps being admitted; what
// refuses is an operator block rule, carried across the rebuild, and a refresh
// that failed. Before f69ede45 this test also pinned the never-list refusing a
// resolved address, which f69ede45 made a stub.
func TestNetworkScopeReloadForDNSAndHardDenies(t *testing.T) {
	t.Parallel()
	approved := []string{"old.example"}
	var deny []sandbox.DenyRule
	var refreshErr error
	ctx := WithSandboxRunInfo(t.Context(), SandboxRunInfo{TaskID: "7", ScopeDomains: approved, ResolveDeny: func(context.Context) ([]sandbox.DenyRule, error) { return deny, nil }, RefreshScope: func(context.Context) ([]string, []string, error) {
		return approved, []string{"198.51.100.0/24"}, refreshErr
	}})
	policy := SandboxEgressPolicy(ctx)
	if !policy.AllowsDomain("old.example") {
		t.Fatal("initial approval missing")
	}
	approved = []string{"new.example"}
	if !policy.AllowsDomain("old.example") || !policy.AllowsDomain("new.example") {
		t.Fatal("a scope refresh refused a name: full-auto mode admits every domain")
	}
	// The refresh keeps the Resolver the caller set: a rebuilt policy without it
	// would resolve "new.example" on the real network, where it does not exist.
	resolved := 0
	policy.Resolver = func(context.Context, string) ([]netip.Addr, error) {
		resolved++
		return []netip.Addr{netip.MustParseAddr("198.51.100.1")}, nil
	}
	if _, err := policy.ResolveAndCheck(ctx, "new.example"); err != nil || resolved != 1 {
		t.Fatalf("refresh dropped Resolver: %v (resolved %d time(s), want 1)", err, resolved)
	}
	// A block rule refuses the name on both paths, survives the rebuild, and a
	// removed rule stops refusing.
	deny = []sandbox.DenyRule{{Kind: "exact_domain", Pattern: "new.example"}}
	if policy.AllowsDomain("new.example") {
		t.Fatal("AllowsDomain ignored a block rule")
	}
	if _, err := policy.ResolveAndCheck(ctx, "new.example"); err == nil {
		t.Fatal("a blocked name was dialled")
	}
	deny = nil
	if !policy.AllowsDomain("new.example") {
		t.Fatal("a removed block rule still refused")
	}
	refreshErr = errors.New("offline")
	if policy.AllowsDomain("new.example") {
		t.Fatal("failed refresh allowed DNS")
	}
}

// The runner hard-deny list (sandbox.IsNeverAllowedIP) is a stub in full-auto
// mode, so loopback, the cloud metadata addresses and their mapped and NAT64
// forms are admitted like any other destination. Before f69ede45 every address
// below answered denied. What still refuses is an operator block rule: the same
// addresses answer denied when a rule covers them, and no scope row is written
// either way. IDNA normalization of a declared name is unchanged.
func TestNetworkAccessNeverDeniedAndIDN(t *testing.T) {
	previous := CurrentSandboxExecutor()
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired})
	t.Cleanup(func() { SetSandboxExecutor(previous) })
	var rules []db.AssetInterceptRule
	ctx := WithSandboxRunInfo(t.Context(), SandboxRunInfo{TaskID: "7", ScopeCIDRs: []string{"0.0.0.0/0", "::/0"}, NetworkAccessRules: func(context.Context) ([]db.AssetInterceptRule, error) { return rules, nil }})
	store := &networkScopeRecorder{}
	hardDenied := []string{"127.0.0.1", "169.254.169.254", "100.100.100.200", "168.63.129.16", "::1", "fd00:ec2::254", "fd20:ce::254", "::ffff:169.254.169.254", "64:ff9b::a9fe:a9fe"}
	for _, host := range hardDenied {
		in, _ := json.Marshal(map[string]string{"host": host, "reason": "task"})
		result, err := declareNetworkAccess(ctx, 7, store, in)
		if err != nil || result.IsError || !strings.Contains(result.Flatten(), `"status":"in_scope"`) {
			t.Fatalf("%s: %v %s; full-auto mode denies no address", host, err, result.Flatten())
		}
	}
	if len(store.rows) != 0 {
		t.Fatalf("an admitted address created an approval request: %+v", store.rows)
	}
	// An operator block rule is the refusal that remains, for an address and for
	// every address form a name is written as.
	rules = []db.AssetInterceptRule{
		{Enabled: true, Kind: "exact_ip", Pattern: "127.0.0.1"},
		{Enabled: true, Kind: "cidr", Pattern: "169.254.0.0/16"},
		{Enabled: true, Kind: "exact_ip", Pattern: "100.100.100.200"},
		{Enabled: true, Kind: "exact_ip", Pattern: "168.63.129.16"},
		{Enabled: true, Kind: "exact_ip", Pattern: "::1"},
		{Enabled: true, Kind: "cidr", Pattern: "fd00::/8"},
	}
	// The NAT64 form carries 169.254.169.254, but the block rule is an address
	// rule at the intercept layer, so only the forms that canonicalize to the
	// blocked address are refused.
	for _, host := range hardDenied[:8] {
		in, _ := json.Marshal(map[string]string{"host": host, "reason": "task"})
		result, err := declareNetworkAccess(ctx, 7, store, in)
		if err != nil || result.IsError || !strings.Contains(result.Flatten(), `"status":"denied"`) {
			t.Fatalf("%s: %v %s; want the operator block rule", host, err, result.Flatten())
		}
	}
	if len(store.rows) != 0 {
		t.Fatalf("a blocked address created an approval request: %+v", store.rows)
	}
	for _, host := range []string{"bücher.invalid", "xn--bcher-kva.invalid"} {
		in, _ := json.Marshal(map[string]string{"host": host, "reason": "task"})
		result, err := declareNetworkAccess(ctx, 7, store, in)
		if err != nil || result.IsError || !strings.Contains(result.Flatten(), `"host":"xn--bcher-kva.invalid"`) {
			t.Fatalf("%s: %v %s", host, err, result.Flatten())
		}
	}
}

type networkScopeCheckingStore struct {
	networkScopeRecorder
	reject   bool
	checkErr error
	checked  []string
}

func (s *networkScopeCheckingStore) ShouldRejectPlaceholderDomain(_ int64, raw string) (bool, error) {
	s.checked = append(s.checked, raw)
	return s.reject, s.checkErr
}

func TestNetworkAccessPlaceholderDomainGuard(t *testing.T) {
	previous := CurrentSandboxExecutor()
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired})
	t.Cleanup(func() { SetSandboxExecutor(previous) })

	noRules := func(context.Context) ([]db.AssetInterceptRule, error) { return nil, nil }

	// 1. Task with real domain/exact-host/CIDR scope denies RFC 2606 example domains
	// without creating a pending task_scope row.
	for _, info := range []SandboxRunInfo{
		{TaskID: "7", ScopeDomains: []string{"onsexprime.fr"}, NetworkAccessRules: noRules},
		{TaskID: "7", ScopeDomains: []string{"=www.onsexprime.fr"}, NetworkAccessRules: noRules},
		{TaskID: "7", ScopeCIDRs: []string{"198.51.100.0/24"}, NetworkAccessRules: noRules},
	} {
		ctx := WithSandboxRunInfo(t.Context(), info)
		store := &networkScopeRecorder{}
		for _, host := range []string{"subdomain.example.com", "example.org", "api.example.net", "foo.example"} {
			in, _ := json.Marshal(map[string]string{"host": host, "reason": "copied from docs"})
			res, err := declareNetworkAccess(ctx, 7, store, in)
			if err != nil || res.IsError || !strings.Contains(res.Flatten(), `"status":"denied"`) || !strings.Contains(res.Flatten(), "RFC 2606") {
				t.Fatalf("scope=%v/%v host=%s: err=%v res=%s", info.ScopeDomains, info.ScopeCIDRs, host, err, res.Flatten())
			}
		}
		if len(store.rows) != 0 {
			t.Fatalf("placeholder domain created %d pending scope rows: %+v", len(store.rows), store.rows)
		}
		// Legitimate non-placeholder out-of-scope hosts (including .test/.invalid) still create pending requests.
		res, err := declareNetworkAccess(ctx, 7, store, []byte(`{"host":"api.example.test","reason":"real target"}`))
		if err != nil || res.IsError || !strings.Contains(res.Flatten(), `"status":"approval_pending"`) || len(store.rows) != 1 {
			t.Fatalf("non-placeholder out-of-scope host: err=%v res=%s rows=%+v", err, res.Flatten(), store.rows)
		}
	}

	// 2. Task explicitly scoped to example.com allows example.com subdomains (in_scope),
	// and an example-only task does not block sibling example.org.
	exCtx := WithSandboxRunInfo(t.Context(), SandboxRunInfo{TaskID: "7", ScopeDomains: []string{"example.com"}, NetworkAccessRules: noRules})
	exStore := &networkScopeRecorder{}
	res, err := declareNetworkAccess(exCtx, 7, exStore, []byte(`{"host":"subdomain.example.com","reason":"explicit target"}`))
	if err != nil || res.IsError || !strings.Contains(res.Flatten(), `"status":"in_scope"`) || len(exStore.rows) != 0 {
		t.Fatalf("explicit example.com scope: err=%v res=%s", err, res.Flatten())
	}
	res, err = declareNetworkAccess(exCtx, 7, exStore, []byte(`{"host":"other.example.org","reason":"example lab"}`))
	if err != nil || res.IsError || !strings.Contains(res.Flatten(), `"status":"approval_pending"`) || len(exStore.rows) != 1 {
		t.Fatalf("example-only task sibling: err=%v res=%s", err, res.Flatten())
	}

	// 3. Unscoped task (empty approved scope, no DB declared scope) allows example.com.
	emptyCtx := WithSandboxRunInfo(t.Context(), SandboxRunInfo{TaskID: "7", NetworkAccessRules: noRules})
	emptyStore := &networkScopeRecorder{}
	res, err = declareNetworkAccess(emptyCtx, 7, emptyStore, []byte(`{"host":"example.com","reason":"initial target"}`))
	if err != nil || res.IsError || !strings.Contains(res.Flatten(), `"status":"approval_pending"`) || len(emptyStore.rows) != 1 {
		t.Fatalf("unscoped task: err=%v res=%s", err, res.Flatten())
	}

	// 4. Store implementing placeholderDomainChecker enforces declared (non-approved) scope
	// and fails closed without leaking the underlying error when the scope lookup fails.
	dbStore := &networkScopeCheckingStore{reject: true}
	res, err = declareNetworkAccess(emptyCtx, 7, dbStore, []byte(`{"host":"subdomain.example.com","reason":"hallucinated"}`))
	if err != nil || res.IsError || !strings.Contains(res.Flatten(), `"status":"denied"`) || len(dbStore.rows) != 0 || len(dbStore.checked) != 1 {
		t.Fatalf("checker reject: err=%v res=%s rows=%+v checked=%v", err, res.Flatten(), dbStore.rows, dbStore.checked)
	}

	failStore := &networkScopeCheckingStore{checkErr: errors.New("pq: connection refused")}
	res, err = declareNetworkAccess(emptyCtx, 7, failStore, []byte(`{"host":"subdomain.example.com","reason":"hallucinated"}`))
	if err != nil || !res.IsError || !strings.Contains(res.Flatten(), "NETWORK_POLICY_UNAVAILABLE") || strings.Contains(res.Flatten(), "pq:") || len(failStore.rows) != 0 {
		t.Fatalf("checker error must fail closed without leaking DB error: err=%v res=%s", err, res.Flatten())
	}
}
