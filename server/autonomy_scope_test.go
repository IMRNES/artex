package server

import (
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
)

// autonomyWithApprove builds an AutonomyManager with the master switch and the
// approve layer on, the state the AI auto-scope path is allowed to run in.
func autonomyWithApprove(t *testing.T) *AutonomyManager {
	t.Helper()
	am := NewAutonomyManager(nil)
	if err := am.SetConfig(AutonomyConfig{Enabled: true, AutoApprove: true}); err != nil {
		t.Fatalf("SetConfig failed: %v", err)
	}
	return am
}

// With Full-Auto off the AI must not approve a scope entry on its own: that
// grants the agent a target the operator never enabled. The caller falls back
// to AddAgentScope, which is not operator scope.
func TestAIAutoScopeRefusedWithoutFullAuto(t *testing.T) {
	task := &Task{
		ID:          "1",
		Description: "Assess example.edu",
		Goal:        "Find vulnerabilities on example.edu",
		Guard:       guard.NewWithInterceptor(nil),
		TargetGuard: guard.NewTargetOnly(nil),
	}
	// A non-empty allowlist makes the RoE check meaningful: an empty policy
	// allows every host, so it could not show that the scope stayed unwidened.
	task.ApplyPolicies(&guard.RoEPolicy{AllowedHosts: []string{"example.edu"}}, nil)
	s := &Server{m: &Manager{tasks: map[string]*Task{"1": task}}}

	ok, err := s.approveAIAutoScope(1, "root_domain", "osu.edu", "discovered related org")
	if err != nil {
		t.Fatalf("expected no error while Full-Auto is off, got %v", err)
	}
	if ok {
		t.Fatal("scope was auto-approved while Full-Auto is off")
	}
	if allowed, _ := task.Guard.CheckRoE("portal.osu.edu", 443, time.Now()); allowed {
		t.Fatal("Guard must not allow portal.osu.edu when Full-Auto is off")
	}

	// The approve layer alone is not enough: the master switch gates it.
	am := NewAutonomyManager(nil)
	if err := am.SetConfig(AutonomyConfig{Enabled: false, AutoApprove: true}); err != nil {
		t.Fatalf("SetConfig failed: %v", err)
	}
	s.autonomy = am
	if ok, _ := s.approveAIAutoScope(1, "root_domain", "osu.edu", "discovered related org"); ok {
		t.Fatal("scope was auto-approved while the Full-Auto master switch is off")
	}

	// An explicit environment override still wins for a deployment that wants it.
	t.Setenv("ARTEX_AI_AUTO_SCOPE", "1")
	if ok, err := s.approveAIAutoScope(1, "root_domain", "osu.edu", "discovered related org"); err != nil || !ok {
		t.Fatalf("ARTEX_AI_AUTO_SCOPE=1 must approve, got ok=%v err=%v", ok, err)
	}
}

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
		autonomy: autonomyWithApprove(t),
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
