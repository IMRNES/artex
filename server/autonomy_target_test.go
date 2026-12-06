package server

import (
	"context"
	"testing"

	"github.com/Autumn-27/artex/intercept"
)

func TestResolveAutoTarget(t *testing.T) {
	t.Run("inactive_when_autonomy_off", func(t *testing.T) {
		s := &Server{}
		handled, _, _ := s.resolveAutoTarget(context.Background(), intercept.TargetScope{TaskID: "33"}, "Bash", []byte(`{"command":"curl https://crt.sh"}`), []intercept.TargetRequest{{Host: "crt.sh", Port: 443, Kind: intercept.TargetDomain}}, nil)
		if handled {
			t.Fatal("expected handled=false when autonomy is nil/inactive")
		}
	})

	s := &Server{
		autonomy: &AutonomyManager{
			cfg: AutonomyConfig{Enabled: true, AutoApprove: true},
		},
	}

	t.Run("fast_allows_passive_osint_crt_sh", func(t *testing.T) {
		handled, allowed, _ := s.resolveAutoTarget(
			context.Background(),
			intercept.TargetScope{TaskID: "33"},
			"Bash",
			[]byte(`{"command":"curl -s https://crt.sh/?q=%.uniku.ac.id"}`),
			[]intercept.TargetRequest{{Host: "crt.sh", Port: 443, Kind: intercept.TargetDomain}},
			nil,
		)
		if !handled || !allowed {
			t.Fatalf("expected handled=true, allowed=true for crt.sh; got handled=%v allowed=%v", handled, allowed)
		}
	})

	t.Run("denies_private_and_metadata_ip_outside_scope", func(t *testing.T) {
		for _, ip := range []string{"169.254.169.254", "127.0.0.1", "10.0.0.5"} {
			handled, allowed, reason := s.resolveAutoTarget(
				context.Background(),
				intercept.TargetScope{TaskID: "33"},
				"Bash",
				[]byte(`{"command":"curl http://`+ip+`"}`),
				[]intercept.TargetRequest{{Host: ip, Port: 80, Kind: intercept.TargetIP, ResolvedIPs: []string{ip}}},
				nil,
			)
			if !handled || allowed {
				t.Fatalf("expected handled=true, allowed=false for %s; got handled=%v allowed=%v reason=%q", ip, handled, allowed, reason)
			}
		}
	})

	t.Run("denies_hard_destructive_even_on_osint_host", func(t *testing.T) {
		handled, allowed, _ := s.resolveAutoTarget(
			context.Background(),
			intercept.TargetScope{TaskID: "33"},
			"Bash",
			[]byte(`{"command":"curl https://crt.sh && rm -rf /"}`),
			[]intercept.TargetRequest{{Host: "crt.sh", Port: 443, Kind: intercept.TargetDomain}},
			nil,
		)
		if !handled || allowed {
			t.Fatalf("expected handled=true, allowed=false for hard destructive command; got handled=%v allowed=%v", handled, allowed)
		}
	})
}
