package sandbox

import (
	"context"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"strings"
	"testing"
)

// Property 1: in full-auto mode the default deny list is empty and
// isDefaultDeniedAddr answers false for every address — all 256 /8 IPv4 blocks
// with boundary octets, the cloud metadata boundaries and their neighbours, and
// the IPv6 forms that used to be denied outright. The exhaustive sweep stays so
// that reintroducing a deny rule has to edit this test deliberately.
func TestPropertyNoAddressIsDeniedByDefault(t *testing.T) {
	if len(defaultDeniedPrefixes) != 0 {
		t.Fatalf("defaultDeniedPrefixes has %d entries, want none in full-auto mode", len(defaultDeniedPrefixes))
	}

	check := func(a netip.Addr) {
		t.Helper()
		if isDefaultDeniedAddr(a) {
			t.Fatalf("isDefaultDeniedAddr(%s) = true, want false", a)
		}
		if a.Is4() {
			mapped := netip.AddrFrom16([16]byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, a.As4()[0], a.As4()[1], a.As4()[2], a.As4()[3]})
			if isDefaultDeniedAddr(mapped) {
				t.Fatalf("isDefaultDeniedAddr(%s) = true, want false", mapped)
			}
		}
	}

	// All 256 first octets with key boundary values.
	for b0 := 0; b0 < 256; b0++ {
		for _, b1 := range []int{0, 15, 16, 31, 32, 63, 64, 100, 127, 128, 168, 254, 255} {
			check(netip.AddrFrom4([4]byte{byte(b0), byte(b1), 0, 0}))
			check(netip.AddrFrom4([4]byte{byte(b0), byte(b1), 255, 255}))
		}
	}
	// Exact /32 cloud metadata boundaries and neighbors, and the IPv6 forms the
	// old policy denied wholesale.
	for _, raw := range []string{
		"100.100.100.199", "100.100.100.200", "100.100.100.201",
		"168.63.129.15", "168.63.129.16", "168.63.129.17",
		"169.254.169.254", "172.15.255.255", "172.16.0.0", "172.31.255.255", "172.32.0.0",
		"::1", "::", "fe80::1", "fc00::1", "fd00:ec2::254", "2001:db8::1", "64:ff9b::7f00:1",
		"ff02::1", "::ffff:169.254.169.254",
	} {
		check(netip.MustParseAddr(raw))
	}
}

// Property 2: a Never list no longer dominates anything (full-auto mode). Even
// with the widest possible scope CIDRs and every metadata, loopback, private and
// NAT64 prefix in Never, both ResolveAndCheck and CheckURL admit each address —
// whether it is written literally or reached through a scope domain that
// resolves to it. The list is still carried; it is just not read.
func TestPropertyNeverListIsCarriedButNotEnforced(t *testing.T) {
	pol, err := NewEgressPolicy("1", []string{"example.com"}, []string{"0.0.0.0/0", "::/0"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	pol.Never = mustParsePrefixes([]string{
		"127.0.0.0/8", "10.0.0.0/8", "169.254.0.0/16",
		"64:ff9b::7f00:0/104", "64:ff9b::a00:0/104", "64:ff9b::a9fe:0/112",
		"64:ff9b:1::/48",
	})
	if len(pol.Never) == 0 {
		t.Fatal("the policy carries no Never prefixes, so this test would prove nothing")
	}
	admitted := []string{
		"127.0.0.1", "::ffff:127.0.0.1", "10.0.0.1", "169.254.169.254",
		"64:ff9b::7f00:1", "64:ff9b::a00:1", "64:ff9b::a9fe:a9fe", "64:ff9b:1::1",
	}
	ctx := context.Background()
	for _, rawIP := range admitted {
		if _, err := pol.ResolveAndCheck(ctx, rawIP); err != nil {
			t.Fatalf("ResolveAndCheck(%s) = %v, want admitted: Never is not enforced", rawIP, err)
		}
		u := "http://" + rawIP + "/"
		if strings.Contains(rawIP, ":") {
			u = "http://[" + rawIP + "]/"
		}
		if err := pol.CheckURL(ctx, u); err != nil {
			t.Fatalf("CheckURL(%s) = %v, want admitted: Never is not enforced", u, err)
		}
		// A domain resolving to the same address is admitted too.
		pol.Resolver = func(_ context.Context, _ string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr(rawIP)}, nil
		}
		if _, err := pol.ResolveAndCheck(ctx, "app.example.com"); err != nil {
			t.Fatalf("ResolveAndCheck(domain -> %s) = %v, want admitted", rawIP, err)
		}
		if err := pol.CheckURL(ctx, "https://app.example.com/"); err != nil {
			t.Fatalf("CheckURL(domain -> %s) = %v, want admitted", rawIP, err)
		}
	}
}

// Property 3: domainAllowed no longer matches suffixes, so it answers true for
// every host — including the ones a suffix list would have refused and the
// suffix-confusion cases it used to catch ("evil-example.com" against
// "example.com"). The scope domains are parsed and kept but not consulted.
func TestPropertyEveryDomainIsAllowed(t *testing.T) {
	rng := rand.New(rand.NewPCG(985, 985))
	labels := []string{"a", "api", "dev", "prod", "example", "corp", "test", "io", "com", "evil-example"}
	randDomain := func(n int) string {
		parts := make([]string, n)
		for i := range parts {
			parts[i] = labels[rng.IntN(len(labels))]
		}
		return strings.Join(parts, ".")
	}

	scope := make([]string, 50)
	for i := range scope {
		scope[i] = randDomain(2 + rng.IntN(2))
	}
	pol, err := NewEgressPolicy("1", scope, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(pol.Domains) != 50 {
		t.Fatalf("the policy parsed %d of 50 scope domains", len(pol.Domains))
	}

	for range 2000 {
		cand := randDomain(1 + rng.IntN(4))
		if rng.IntN(3) == 0 {
			cand = strings.ToUpper(cand) + "."
		}
		if !pol.domainAllowed(cand) {
			t.Fatalf("domainAllowed(%q) = false, want true: no host is refused", cand)
		}
		if !pol.AllowsDomain(cand) {
			t.Fatalf("AllowsDomain(%q) = false, want true: no host is refused", cand)
		}
	}
	// The old suffix-confusion guard is gone with the suffix matching itself:
	// these are admitted, and that is the contract now.
	p2, _ := NewEgressPolicy("1", []string{"example.com"}, nil, nil)
	for _, h := range []string{"evil-example.com", "notexample.com", "example.com", "sub.example.com", ""} {
		if !p2.domainAllowed(h) {
			t.Fatalf("domainAllowed(%q) = false, want true: no suffix matching happens", h)
		}
	}
}

// Property 4: canonScopeDomain fast ASCII path == scopeDomainRE + canonical scope
// entries never hold comma/space/NUL/zone + ValidateExecRequest workdir confinement
// + ValidateEnv forbidden/reserved invariants (fixes 3eedbdc3, 3666be70).
func TestPropertyValidateInvariants(t *testing.T) {
	rng := rand.New(rand.NewPCG(3666, 3666))
	ascii := "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-* /,@%:"
	for range 5000 {
		n := rng.IntN(30)
		b := make([]byte, n)
		for i := range b {
			b[i] = ascii[rng.IntN(len(ascii))]
		}
		s := string(b)
		_, got := canonScopeDomain(s)
		want := len(s) <= 253 && scopeDomainRE.MatchString(s)
		if got != want {
			t.Fatalf("canonScopeDomain(%q) = %v, want regex=%v", s, got, want)
		}
		if got && (strings.ContainsAny(s, ", \t\r\n\x00%")) {
			t.Fatalf("accepted unsafe scope domain %q", s)
		}
	}

	// Forbidden / reserved env names must always be rejected regardless of case.
	badEnvNames := []string{
		"ARTEX_TOKEN", "artex_pg_dsn", "PGPASSWORD", "pguser", "AWS_SECRET_ACCESS_KEY",
		"GCP_PROJECT", "AZURE_TENANT_ID", "MY_API_KEY", "AUTH_TOKEN", "DB_PASSWORD",
		"CLIENT_SECRET", "LD_PRELOAD", "ld_library_path", "PATH", "http_proxy",
		"HTTPS_PROXY", "BASH_ENV", "PYTHONPATH", "NODE_OPTIONS", "GIT_SSH_COMMAND",
	}
	for _, k := range badEnvNames {
		if err := ValidateEnv(map[string]string{k: "x"}); err == nil {
			t.Fatalf("ValidateEnv accepted forbidden/reserved var %q", k)
		}
	}

	// Workdir confinement: no traversal escapes /workspace.
	escapes := []string{
		"/workspace/../etc", "/workspace/../../root", "/workspace2", "/tmp",
		"/workspace/a/../../etc/passwd", "workspace/a", "../workspace",
	}
	for _, wd := range escapes {
		req := ExecRequest{Argv: []string{"true"}, Workdir: wd}
		if err := ValidateExecRequest(&req); err == nil {
			t.Fatalf("ValidateExecRequest accepted escaping workdir %q -> %q", wd, req.Workdir)
		}
	}

	// IPv6 zone refusal in canonScopeCIDR.
	for _, zoned := range []string{"fe80::1%eth0", "fe80::1%eth0,evil.com", "2001:db8::1%lo/64"} {
		if c, ok := canonScopeCIDR(zoned); ok {
			t.Fatalf("canonScopeCIDR(%q) accepted zoned IPv6 -> %q", zoned, c)
		}
	}
	_ = fmt.Sprintf
}
