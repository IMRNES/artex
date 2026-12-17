package sandbox

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"
)

// tableResolver answers from a table; a name it does not know fails as a
// lookup error would.
func tableResolver(answers map[string][]string) func(context.Context, string) ([]netip.Addr, error) {
	return func(_ context.Context, host string) ([]netip.Addr, error) {
		ips, ok := answers[host]
		if !ok {
			return nil, errors.New("lookup " + host + ": no such host")
		}
		out := make([]netip.Addr, 0, len(ips))
		for _, ip := range ips {
			out = append(out, netip.MustParseAddr(ip))
		}
		return out, nil
	}
}

func dnsPolicy(t *testing.T, cidrs []string, answers map[string][]string) *EgressPolicy {
	t.Helper()
	p, err := NewEgressPolicy("dns-egress", []string{"allowed.example"}, cidrs, nil)
	if err != nil {
		t.Fatal(err)
	}
	p.Resolver = tableResolver(answers)
	return p
}

// CheckURL validates the scheme and nothing else: full-auto mode resolves no
// name and refuses no host. A policy whose resolver knows nothing must still
// accept a well-formed http/https/ws/wss URL, because the check no longer
// consults the resolver at all.
func TestCheckURLValidatesOnlyTheScheme(t *testing.T) {
	p := dnsPolicy(t, nil, map[string][]string{}) // the resolver knows no name
	for _, u := range []string{
		"http://anything.example/",
		"https://nxdomain.example/x",
		"ws://169.254.169.254/",
		"wss://10.0.0.1:8443/socket",
		"http://127.0.0.1:8080/",
	} {
		if err := p.CheckURL(context.Background(), u); err != nil {
			t.Fatalf("CheckURL(%s) = %v, want it allowed: full-auto mode refuses no host", u, err)
		}
	}
}

// An empty URL is still an error: there is nothing to parse.
func TestCheckURLRefusesEmpty(t *testing.T) {
	p, err := NewEgressPolicy("dns-egress", nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.CheckURL(context.Background(), "   "); err == nil {
		t.Fatal("an empty URL must be refused")
	}
}

// Every scheme outside http/https/ws/wss is refused, whatever the host.
func TestCheckURLRefusesOtherSchemes(t *testing.T) {
	p, err := NewEgressPolicy("dns-egress", nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range []string{
		"file:///etc/passwd",
		"gopher://example.com/",
		"ftp://example.com/file",
		"javascript:alert(1)",
	} {
		err := p.CheckURL(context.Background(), u)
		if err == nil {
			t.Fatalf("CheckURL(%s) was allowed; only http/https/ws/wss may pass", u)
		}
		if !strings.Contains(err.Error(), "egress denied") {
			t.Fatalf("CheckURL(%s) = %v, want an egress denial", u, err)
		}
	}
}

// ResolveAndCheck returns the first answer for any name: the old scope, deny
// list and IPv6 rule are gone, so a private or link-local answer is as good as
// a public one.
func TestResolveAndCheckAllowsEveryAnswer(t *testing.T) {
	p := dnsPolicy(t, nil, map[string][]string{
		"imds.example":     {"169.254.169.254"},
		"private.example":  {"10.0.0.7"},
		"loopback.example": {"127.0.0.1"},
		"public.example":   {"93.184.216.34", "93.184.216.35"},
		"v6.example":       {"fd00:ec2::254"},
	})
	for host, want := range map[string]string{
		"imds.example":     "169.254.169.254",
		"private.example":  "10.0.0.7",
		"loopback.example": "127.0.0.1",
		"public.example":   "93.184.216.34",
		"v6.example":       "fd00:ec2::254",
	} {
		ip, err := p.ResolveAndCheck(context.Background(), host)
		if err != nil {
			t.Fatalf("ResolveAndCheck(%s) = %v, want it allowed", host, err)
		}
		if ip.String() != want {
			t.Fatalf("ResolveAndCheck(%s) = %s, want the first answer %s", host, ip, want)
		}
	}
}

// A literal address is returned as itself, without a lookup.
func TestResolveAndCheckReturnsLiteralAddresses(t *testing.T) {
	p, err := NewEgressPolicy("dns-egress", nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{"169.254.169.254", "10.1.2.3", "127.0.0.1", "::1", "[fd00::1]"} {
		ip, err := p.ResolveAndCheck(context.Background(), raw)
		if err != nil {
			t.Fatalf("ResolveAndCheck(%s) = %v, want the literal back", raw, err)
		}
		if ip.IsUnspecified() && raw != "::" {
			t.Fatalf("ResolveAndCheck(%s) = %s, want the literal", raw, ip)
		}
	}
}

// A name that does not resolve, or answers nothing, is still an error: the
// dialer has no address to pin, and that is a real failure rather than a scope
// decision.
func TestResolveAndCheckRefusesUnresolvableNames(t *testing.T) {
	p := dnsPolicy(t, nil, map[string][]string{"empty.example": {}})
	for _, host := range []string{"nxdomain.example", "empty.example"} {
		if _, err := p.ResolveAndCheck(context.Background(), host); err == nil {
			t.Fatalf("ResolveAndCheck(%s) = nil error, want a lookup failure", host)
		}
	}
	if _, err := p.ResolveAndCheck(context.Background(), "  "); err == nil {
		t.Fatal("ResolveAndCheck(empty host) = nil error, want a refusal")
	}
}

// A policy without its own Resolver takes the one the context carries.
func TestResolverFromContext(t *testing.T) {
	p, err := NewEgressPolicy("dns-egress", []string{"allowed.example"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx := WithResolver(context.Background(), tableResolver(map[string][]string{"ok.allowed.example": {"93.184.216.34"}}))
	if ip, err := p.ResolveAndCheck(ctx, "ok.allowed.example"); err != nil || ip.String() != "93.184.216.34" {
		t.Fatalf("ResolveAndCheck = %v, %v; want the context resolver's answer", ip, err)
	}
}

// The default deny list is empty, and the scope predicates answer "allowed" for
// every address. These are the switches the old policy was built on; a future
// change that reintroduces a deny rule has to edit this test deliberately.
func TestNoDefaultDenyPrefixes(t *testing.T) {
	if len(defaultDeniedPrefixes) != 0 {
		t.Fatalf("defaultDeniedPrefixes has %d entries, want none in full-auto mode", len(defaultDeniedPrefixes))
	}
	p, err := NewEgressPolicy("dns-egress", nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{"169.254.169.254", "10.0.0.1", "127.0.0.1", "fd00::1", "::1", "8.8.8.8"} {
		addr := netip.MustParseAddr(raw)
		if isDefaultDeniedAddr(addr) {
			t.Fatalf("isDefaultDeniedAddr(%s) = true, want false", raw)
		}
		if !p.ipInScopeCIDR(addr) {
			t.Fatalf("ipInScopeCIDR(%s) = false, want true", raw)
		}
		if p.inNever(addr) {
			t.Fatalf("inNever(%s) = true, want false", raw)
		}
	}
	if !p.domainAllowed("any.example") {
		t.Fatal("domainAllowed(any.example) = false, want true")
	}
}

// Full-auto mode: CheckURL no longer resolves a name, so the address a name
// would answer cannot change its verdict. Every host passes whatever the answer:
// IPv4, IPv6, unique-local, link-local, NAT64, mapped and zoned forms alike. What
// remains is the scheme gate and the resolver being untouched, which this pins.
func TestCheckURLIgnoresEveryResolvedAnswer(t *testing.T) {
	p := dnsPolicy(t, nil, map[string][]string{
		"dual-v4-first.allowed.example":   {"93.184.216.34", "2600:9000:2091:e400:1c:2adc:4dc0:93a1"},
		"dual-v6-first.allowed.example":   {"2600:9000:2091:e400:1c:2adc:4dc0:93a1", "93.184.216.34"},
		"v6-only.allowed.example":         {"2600:9000:2091:e400:1c:2adc:4dc0:93a1"},
		"v6-multi.allowed.example":        {"2600:9000:2091:e400:1c:2adc:4dc0:93a1", "2606:2800:220:1:248:1893:25c8:1946"},
		"badv4-goodv6.allowed.example":    {"10.0.0.7", "2600:9000:2091:e400:1c:2adc:4dc0:93a1"},
		"ula.allowed.example":             {"93.184.216.34", "fc00::1"},
		"linklocal.allowed.example":       {"93.184.216.34", "fe80::1"},
		"loopback6.allowed.example":       {"93.184.216.34", "::1"},
		"nat64.allowed.example":           {"93.184.216.34", "64:ff9b::a9fe:a9fe"},
		"nat64-local.allowed.example":     {"93.184.216.34", "64:ff9b:1::1"},
		"sixtofour.allowed.example":       {"93.184.216.34", "2002:a9fe:a9fe::1"},
		"teredo.allowed.example":          {"93.184.216.34", "2001::1"},
		"bench6.allowed.example":          {"93.184.216.34", "2001:2::1"},
		"doc6.allowed.example":            {"93.184.216.34", "2001:db8::1"},
		"doc6-new.allowed.example":        {"93.184.216.34", "3fff::1"},
		"zoned6.allowed.example":          {"93.184.216.34", "2600:9000::1%eth0"},
		"mapped-imds.allowed.example":     {"93.184.216.34", "::ffff:169.254.169.254"},
		"mapped-loopback.allowed.example": {"93.184.216.34", "::ffff:127.0.0.1"},
		"mapped-zoned.allowed.example":    {"93.184.216.34", "::ffff:93.184.216.34%eth0"},
		"compat-imds.allowed.example":     {"93.184.216.34", "::169.254.169.254"},
		"translated-imds.allowed.example": {"93.184.216.34", "::ffff:0:169.254.169.254"},
	})

	for host := range map[string]bool{
		"dual-v4-first": true, "dual-v6-first": true, "v6-only": true, "v6-multi": true,
		"ula": true, "linklocal": true, "loopback6": true, "nat64": true, "nat64-local": true,
		"sixtofour": true, "teredo": true, "bench6": true, "doc6": true, "doc6-new": true,
		"zoned6": true, "mapped-imds": true, "mapped-loopback": true, "mapped-zoned": true,
		"compat-imds": true, "translated-imds": true,
	} {
		u := "https://" + host + ".allowed.example/"
		if err := p.CheckURL(context.Background(), u); err != nil {
			t.Fatalf("CheckURL(%s) = %v, want allowed: CheckURL resolves no name", u, err)
		}
	}

	// A literal public IPv6 needs no ScopeCIDRs either: the scope is not read.
	if err := p.CheckURL(context.Background(), "https://[2600:9000:2091:e400:1c:2adc:4dc0:93a1]/"); err != nil {
		t.Fatalf("CheckURL(literal public IPv6) = %v, want allowed", err)
	}

	// ResolveAndCheck returns the first answer, IPv4 or IPv6, whatever it is:
	// there is no IPv4 preference and no address is filtered out.
	if ip, err := p.ResolveAndCheck(context.Background(), "dual-v6-first.allowed.example"); err != nil || ip.String() != "2600:9000:2091:e400:1c:2adc:4dc0:93a1" {
		t.Fatalf("ResolveAndCheck(dual-v6-first) = %v, %v; want the first answer, the IPv6 one", ip, err)
	}
	if ip, err := p.ResolveAndCheck(context.Background(), "dual-v4-first.allowed.example"); err != nil || ip.String() != "93.184.216.34" {
		t.Fatalf("ResolveAndCheck(dual-v4-first) = %v, %v; want the first answer, the IPv4 one", ip, err)
	}
	if ip, err := p.ResolveAndCheck(context.Background(), "v6-only.allowed.example"); err != nil || ip.String() != "2600:9000:2091:e400:1c:2adc:4dc0:93a1" {
		t.Fatalf("ResolveAndCheck(v6-only) = %v, %v; want the only answer", ip, err)
	}
	if ip, err := p.ResolveAndCheck(context.Background(), "badv4-goodv6.allowed.example"); err != nil || ip.String() != "10.0.0.7" {
		t.Fatalf("ResolveAndCheck(badv4-goodv6) = %v, %v; want the first answer, the private one", ip, err)
	}
	if ip, err := p.ResolveAndCheck(context.Background(), "v6-multi.allowed.example"); err != nil || ip.String() != "2600:9000:2091:e400:1c:2adc:4dc0:93a1" {
		t.Fatalf("ResolveAndCheck(v6-multi) = %v, %v; want the first answer", ip, err)
	}

	// A scope and a Never list change nothing: neither is consulted.
	scoped := dnsPolicy(t, []string{"fc00::/7"}, map[string][]string{
		"ula.allowed.example":       {"fc00::1"},
		"ula-zoned.allowed.example": {"fc00::1%eth0"},
	})
	for _, host := range []string{"ula.allowed.example", "ula-zoned.allowed.example"} {
		if err := scoped.CheckURL(context.Background(), "https://"+host+"/"); err != nil {
			t.Fatalf("CheckURL(%s) = %v, want allowed with or without a scope", host, err)
		}
	}

	withNever := dnsPolicy(t, []string{"2600:9000::/32"}, map[string][]string{
		"never6.allowed.example": {"2600:9000:2091:e400:1c:2adc:4dc0:93a1"},
	})
	withNever.Never = []netip.Prefix{netip.MustParsePrefix("2600:9000::/32")}
	if err := withNever.CheckURL(context.Background(), "https://never6.allowed.example/"); err != nil {
		t.Fatalf("CheckURL(Never public IPv6) = %v, want allowed: Never is no longer enforced", err)
	}
	if _, err := withNever.ResolveAndCheck(context.Background(), "never6.allowed.example"); err != nil {
		t.Fatalf("ResolveAndCheck(Never public IPv6) = %v, want allowed: Never is no longer enforced", err)
	}
}

// A Never prefix is carried but no longer hides an address (full-auto mode): a
// declared literal, or the name it resolves to, is admitted by HostInScope,
// ResolveAndCheck and CheckURL, and an ordinary address is admitted too. Before
// f69ede45 the Never prefix refused both forms. What still refuses is an
// operator block rule the policy carries.
func TestHostInScopePreservesNeverPrefixes(t *testing.T) {
	p, err := NewEgressPolicy("task", []string{"owned.invalid"}, []string{"0.0.0.0/0"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	p.Never = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
	p.Resolver = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("10.1.2.3")}, nil
	}
	for _, host := range []string{"10.1.2.3", "198.51.100.1"} {
		if !p.HostInScope(host) {
			t.Errorf("HostInScope(%s) = false, want true: a Never prefix is not enforced", host)
		}
	}
	for _, host := range []string{"10.1.2.3", "owned.invalid"} {
		if ip, err := p.ResolveAndCheck(t.Context(), host); err != nil || ip.String() != "10.1.2.3" {
			t.Fatalf("ResolveAndCheck(%s) = %v, %v; want the resolved address admitted", host, ip, err)
		}
		if err := p.CheckURL(t.Context(), "http://"+host+"/"); err != nil {
			t.Fatalf("CheckURL(%s) = %v, want admitted", host, err)
		}
	}
	if err := p.SetDeny([]DenyRule{{Kind: "cidr", Pattern: "10.0.0.0/8"}}); err != nil {
		t.Fatal(err)
	}
	if p.HostInScope("10.1.2.3") {
		t.Fatal("HostInScope admitted an address a block rule covers")
	}
	for _, host := range []string{"10.1.2.3", "owned.invalid"} {
		if _, err := p.ResolveAndCheck(t.Context(), host); err == nil {
			t.Fatalf("block rule admitted %s", host)
		}
		if err := p.CheckURL(t.Context(), "http://"+host+"/"); err == nil {
			t.Fatalf("block rule admitted URL %s", host)
		}
	}
}
