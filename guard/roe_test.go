package guard

import (
	"testing"
	"time"
)

func TestRoEPolicyCheck(t *testing.T) {
	now := time.Date(2026, 4, 1, 12, 0, 0, 0, time.UTC)
	start := now.Add(-1 * time.Hour)
	end := now.Add(1 * time.Hour)

	p := RoEPolicy{
		AllowedHosts:    []string{"*.example.com", "api.partner.test"},
		DeniedHosts:     []string{"prod.example.com"},
		AllowedPorts:    []int{80, 443},
		TimeWindowStart: &start,
		TimeWindowEnd:   &end,
	}

	if ok, reason := p.Check("app.example.com", 443, now); !ok {
		t.Fatalf("expected allowed, got %q", reason)
	}
	if ok, _ := p.Check("prod.example.com", 443, now); ok {
		t.Fatal("expected denied host to be blocked")
	}
	if ok, _ := p.Check("evil.com", 443, now); ok {
		t.Fatal("expected out-of-scope host to be blocked")
	}
	if ok, _ := p.Check("app.example.com", 22, now); ok {
		t.Fatal("expected disallowed port to be blocked")
	}
	if ok, _ := p.Check("app.example.com", 443, now.Add(2*time.Hour)); ok {
		t.Fatal("expected out-of-window time to be blocked")
	}

	g := New()
	if ok, _ := g.CheckRoE("evil.com", 443, now); !ok {
		t.Fatal("expected nil RoEPolicy on Guard to allow")
	}
	g.SetRoEPolicy(&p)
	if ok, _ := g.CheckRoE("evil.com", 443, now); ok {
		t.Fatal("expected Guard.CheckRoE to block out-of-scope host")
	}
	if ok, reason := g.CheckRoE("app.example.com", 443, now); !ok {
		t.Fatalf("expected Guard.CheckRoE to allow in-scope host, got %q", reason)
	}
}
