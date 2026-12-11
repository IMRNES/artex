package server

import (
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
)

func TestAIAutoScopeAllowsPublicAndSyncsRoE(t *testing.T) {
	task := &Task{
		ID:          "1",
		Description: "Assess example.edu",
		Goal:        "Find vulnerabilities on example.edu and related campuses",
		Guard:       guard.NewWithInterceptor(nil),
		TargetGuard: guard.NewTargetOnly(nil),
	}
	roe := &guard.RoEPolicy{
		AllowedHosts: []string{"example.edu"},
		DeniedHosts:  []string{"forbidden.edu"},
	}
	task.ApplyPolicies(roe, nil)

	s := &Server{
		m: &Manager{
			tasks: map[string]*Task{"1": task},
		},
	}

	ok, err := s.approveAIAutoScope(1, "root_domain", "osu.edu", "discovered related org")
	if err != nil || !ok {
		t.Fatalf("expected public root_domain osu.edu auto-approved, got ok=%v err=%v", ok, err)
	}
	now := time.Now()
	if allowed, reason := task.Guard.CheckRoE("portal.osu.edu", 443, now); !allowed {
		t.Fatalf("expected Guard to allow portal.osu.edu after AI auto-scope, got: %s", reason)
	}
	if allowed, reason := task.TargetGuard.CheckRoE("portal.osu.edu", 443, now); !allowed {
		t.Fatalf("expected TargetGuard to allow portal.osu.edu after AI auto-scope, got: %s", reason)
	}

	if ok, err := s.approveAIAutoScope(1, "root_domain", "forbidden.edu", "attempt"); err == nil || ok {
		t.Fatalf("expected explicit RoE DeniedHosts to block forbidden.edu, got ok=%v err=%v", ok, err)
	}
	if ok, err := s.approveAIAutoScope(1, "ip", "127.0.0.1", "ssrf"); err == nil || ok {
		t.Fatalf("expected loopback IP blocked, got ok=%v err=%v", ok, err)
	}
	if ok, err := s.approveAIAutoScope(1, "ip", "169.254.169.254", "metadata"); err == nil || ok {
		t.Fatalf("expected metadata IP blocked, got ok=%v err=%v", ok, err)
	}
}

func TestHostInTaskScopeRows(t *testing.T) {
	scopes := []db.TaskScope{
		{Kind: "root_domain", Domain: "osu.edu"},
		{Kind: "subdomain", Domain: "calendar.smu.edu"},
	}
	if !hostInTaskScopeRows("portal.osu.edu", scopes) {
		t.Fatal("expected portal.osu.edu to match root_domain osu.edu")
	}
	if !hostInTaskScopeRows("calendar.smu.edu", scopes) {
		t.Fatal("expected calendar.smu.edu to match subdomain calendar.smu.edu")
	}
	if hostInTaskScopeRows("other.com", scopes) {
		t.Fatal("expected unrelated other.com to return false")
	}
}

func TestPlannerRecoveryPromptHonorsExpandedScope(t *testing.T) {
	if !strings.Contains(plannerRecoverySystemPrompt, "Active task scope") {
		t.Fatal("plannerRecoverySystemPrompt must instruct honoring Active task scope")
	}
}
