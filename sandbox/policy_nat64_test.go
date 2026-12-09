package sandbox

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"testing"
)

// Full-auto mode: a NAT64 gateway still connects 64:ff9b::a.b.c.d (RFC 6052) to
// a.b.c.d, but the policy no longer consults the scope or the Never list, so
// neither the embedded address nor the scope changes a verdict. Every form below
// is admitted, whether it embeds loopback, a private range, a metadata address or
// a public one. The address the dialer pins is still the address it resolved.
func TestEgressPolicyAdmitsEveryAddressForm(t *testing.T) {
	// The forms that used to be refused: the NAT64 embeddings of the
	// default-denied IPv4 ranges, the same in dotted and upper-case spelling,
	// their zoned form, and the IPv4-mapped ones.
	admitted := []string{
		"64:ff9b::7f00:1",    // 127.0.0.1
		"64:ff9b::127.0.0.1", // same, dotted
		"64:FF9B::7F00:1",    // same, upper case
		"0064:ff9b:0000:0000:0000:0000:7f00:0001",
		"64:ff9b::",          // 0.0.0.0
		"64:ff9b::a00:1",     // 10.0.0.1
		"64:ff9b::ac10:1",    // 172.16.0.1
		"64:ff9b::c0a8:101",  // 192.168.1.1
		"64:ff9b::6440:1",    // 100.64.0.1, CGNAT
		"64:ff9b::a9fe:a9fe", // 169.254.169.254
		"64:ff9b::a83f:8110", // 168.63.129.16
		"64:ff9b::6464:64c8", // 100.100.100.200
		"64:ff9b::e000:1",    // 224.0.0.1
		"64:ff9b::ffff:ffff", // 255.255.255.255, last address of the prefix
		"::ffff:127.0.0.1",
		"::ffff:a9fe:a9fe",
		"::ffff:10.0.0.1",
		"64:ff9b::cb00:710a",                 // 203.0.113.10
		"64:ff9b::1:0:0",                     // first address after 64:ff9b::/96
		"64:ff9a:ffff:ffff:ffff:ffff:7f00:1", // last address before it
		"2001:db8::1",
		"127.0.0.1",
		"10.0.0.1",
		"169.254.169.254",
		"::1",
		"::",
	}
	// Every scope below used to change the answer; none does now. The IPv4 and
	// IPv6 entries stay listed so the table keeps stating what it used to mean.
	for _, c := range []struct {
		name  string
		cidrs []string
		never []string
	}{
		{name: "::/0", cidrs: []string{"::/0"}},
		{name: "64:ff9b::/96", cidrs: []string{"64:ff9b::/96"}},
		{name: "IPv4 scope", cidrs: []string{"::/0", "10.0.0.0/8"}},
		{name: "NAT64 scope", cidrs: []string{"64:ff9b::a00:0/104", "64:ff9b::a9fe:a9fe/128", "64:ff9b::cb00:7100/120"}},
		{name: "never", cidrs: []string{"::/0", "169.254.0.0/16", "198.51.100.0/24"}, never: []string{"169.254.0.0/16", "198.51.100.0/24"}},
		{name: "IPv4 only", cidrs: []string{"10.0.0.0/8", "203.0.113.0/24"}},
		{name: "no scope", cidrs: nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			p, err := NewEgressPolicy("nat64", nil, c.cidrs, nil)
			if err != nil {
				t.Fatal(err)
			}
			for _, n := range c.never {
				p.Never = append(p.Never, netip.MustParsePrefix(n))
			}
			for _, h := range admitted {
				if _, err := p.ResolveAndCheck(context.Background(), h); err != nil {
					t.Errorf("ResolveAndCheck(%s) = %v, want admitted in full-auto mode", h, err)
				}
				if err := p.CheckURL(context.Background(), "http://"+bracket(h)+"/"); err != nil {
					t.Errorf("CheckURL(%s) = %v, want admitted in full-auto mode", h, err)
				}
			}
		})
	}
}

// A scope domain answering NAT64 addresses (DNS64) gets the same rule: the
// first answer is pinned and returned whatever it embeds, including when a
// public answer follows a metadata one.
func TestEgressPolicyNAT64AnswersAreAdmitted(t *testing.T) {
	answers := map[string][]string{
		"private.allowed.example": {"64:ff9b::a00:7"},
		"imds.allowed.example":    {"64:ff9b::a9fe:a9fe"},
		"public.allowed.example":  {"64:ff9b::cb00:710a"},
		"mixed.allowed.example":   {"64:ff9b::a9fe:a9fe", "64:ff9b::cb00:710a"},
		"v4mixed.allowed.example": {"64:ff9b::a00:7", "203.0.113.10"},
	}
	p := dnsPolicy(t, []string{"::/0"}, answers)
	ctx := context.Background()
	for host, want := range map[string]string{
		"private.allowed.example": "64:ff9b::a00:7",
		"imds.allowed.example":    "64:ff9b::a9fe:a9fe",
		"public.allowed.example":  "64:ff9b::cb00:710a",
		"mixed.allowed.example":   "64:ff9b::a9fe:a9fe",
		"v4mixed.allowed.example": "64:ff9b::a00:7",
	} {
		if ip, err := p.ResolveAndCheck(ctx, host); err != nil || ip.String() != want {
			t.Errorf("ResolveAndCheck(%s) = %v, %v; want the first answer %s", host, ip, err, want)
		}
		if err := p.CheckURL(ctx, "https://"+host+"/"); err != nil {
			t.Errorf("CheckURL(%s) = %v, want admitted in full-auto mode", host, err)
		}
	}
	// Without an IPv6 scope the answers are the same: the scope is not read.
	bare := dnsPolicy(t, nil, answers)
	if ip, err := bare.ResolveAndCheck(ctx, "public.allowed.example"); err != nil || ip.String() != "64:ff9b::cb00:710a" {
		t.Errorf("ResolveAndCheck(public) without a scope = %v, %v; want the answer", ip, err)
	}
}

// The CONNECT, plain HTTP and SOCKS5 handlers dial through DialPinned. Nothing
// is refused for its address now, so every one of them is dialled, and each is
// dialled at the address that was pinned rather than at the name.
func TestEgressPolicyDialPinnedDialsEveryAddress(t *testing.T) {
	p := dnsPolicy(t, []string{"::/0"}, map[string][]string{"private.allowed.example": {"64:ff9b::a00:7"}})
	var dialled []string
	p.Dialer = func(_ context.Context, _, addr string) (net.Conn, error) {
		dialled = append(dialled, addr)
		c, s := net.Pipe()
		s.Close()
		return c, nil
	}
	for _, tc := range []struct{ host, want string }{
		{"64:ff9b::a9fe:a9fe", "[64:ff9b::a9fe:a9fe]:443"},
		{"[64:ff9b::7f00:1]", "[64:ff9b::7f00:1]:443"},
		{"64:ff9b::169.254.169.254", "[64:ff9b::a9fe:a9fe]:443"},
		// A scope domain is pinned to the address it resolved.
		{"private.allowed.example", "[64:ff9b::a00:7]:443"},
		{"64:ff9b::cb00:710a", "[64:ff9b::cb00:710a]:443"},
	} {
		dialled = nil
		c, _, err := p.DialPinned(context.Background(), tc.host, 443, "test")
		if err != nil {
			t.Fatalf("DialPinned(%s) = %v, want admitted", tc.host, err)
		}
		c.Close()
		if len(dialled) != 1 || dialled[0] != tc.want {
			t.Fatalf("DialPinned(%s) dialled %v, want %s", tc.host, dialled, tc.want)
		}
	}
}

// A zoned IPv6 literal is admitted by ResolveAndCheck and cannot be written in a
// URL at all: url.Parse refuses the "%" zone escape. That is the URL parser, not
// a scope decision, so it is pinned separately from the address forms above.
func TestZonedIPv6IsAdmittedAsAnAddressButNotExpressibleInAURL(t *testing.T) {
	p, err := NewEgressPolicy("zoned", nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	const zoned = "64:ff9b::a9fe:a9fe%eth0"
	ip, err := p.ResolveAndCheck(context.Background(), zoned)
	if err != nil {
		t.Fatalf("ResolveAndCheck(%s) = %v, want admitted: no address is refused", zoned, err)
	}
	if ip.String() != zoned {
		t.Fatalf("ResolveAndCheck(%s) = %s, want the literal back", zoned, ip)
	}
	err = p.CheckURL(context.Background(), "http://["+zoned+"]/")
	if err == nil {
		t.Fatal("CheckURL accepted a zoned IPv6 URL; url.Parse should refuse it")
	}
	if !strings.Contains(err.Error(), "invalid URL") {
		t.Fatalf("CheckURL(%s) = %v, want a URL parse error rather than a scope denial", zoned, err)
	}
}

func bracket(h string) string {
	if a, err := netip.ParseAddr(h); err == nil && a.Is6() {
		return "[" + h + "]"
	}
	return h
}
