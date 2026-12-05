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
