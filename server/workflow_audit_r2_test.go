package server

import (
	"context"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/guard"
)

func TestValidateFingerprintTargetURL(t *testing.T) {
	for _, bad := range []string{
		"ftp://example.com",
		"http://localhost:8080/admin",
		"http://127.0.0.1/metrics",
		"http://169.254.169.254/latest/meta-data/",
		"http://10.0.0.5/internal",
		"http://metadata.google.internal/",
	} {
		if err := validateFingerprintTargetURL(bad); err == nil {
			t.Fatalf("expected %q to be rejected by validateFingerprintTargetURL", bad)
		}
	}
	if err := validateFingerprintTargetURL("https://example.com/login"); err != nil {
		t.Fatalf("expected public https URL allowed, got: %v", err)
	}
}

func TestKBDistillFiltersAndRetryCap(t *testing.T) {
	for _, want := range []string{"false_positive", "duplicate", "ignored", "dubious"} {
		if !strings.Contains(kbDistillFindingsQuery, want) {
			t.Fatalf("kbDistillFindingsQuery missing filter for %q", want)
		}
	}
	if !strings.Contains(kbPendingTasksQuery, "retry_count") {
		t.Fatal("kbPendingTasksQuery must cap failed retries via retry_count")
	}
}

func TestTriggerConcurrencyAndRecursionGuards(t *testing.T) {
	if got := resolveTriggerConcurrencyLimit(triggerBehavior{runMode: "parallel", maxParallel: 0}); got == math.MaxInt || got != defaultParallelTriggerCap {
		t.Fatalf("expected bounded default parallel cap %d, got %d", defaultParallelTriggerCap, got)
	}
	if got := resolveTriggerConcurrencyLimit(triggerBehavior{runMode: "parallel", maxParallel: 999}); got != maxParallelTriggerCap {
		t.Fatalf("expected clamped parallel cap %d, got %d", maxParallelTriggerCap, got)
	}
	if got := resolveTriggerConcurrencyLimit(triggerBehavior{runMode: "serial", maxParallel: 10}); got != 1 {
		t.Fatalf("expected serial limit 1, got %d", got)
	}

	if shouldRefreshReportAfterReview(false, "high", "low", false, false, false) {
		t.Fatal("should not refresh when finding has no report")
	}
	if shouldRefreshReportAfterReview(true, "medium", "medium", true, true, true) {
		t.Fatal("should not refresh when severity and dubious status are unchanged")
	}
	if !shouldRefreshReportAfterReview(true, "high", "medium", true, false, true) {
		t.Fatal("expected refresh when severity/dubious changed")
	}
}

func TestDetachedIntentGuardsAndTriggerRecursion(t *testing.T) {
	e := NewEngine(&Manager{tasks: map[string]*Task{}})
	e.settling.Store("1", true)
	if err := e.canRunDetachedIntent("1"); err == nil {
		t.Fatal("expected settling task to reject detached intent")
	}
	e.settling.Delete("1")
	e.paused.Store("1", true)
	if err := e.canRunDetachedIntent("1"); err == nil {
		t.Fatal("expected paused task to reject detached intent")
	}

	if _, blocked, _ := checkTriggerGuard(withTriggerMeta(context.Background(), 0, "reporter"), "reporter", "reporter"); !blocked {
		t.Fatal("expected self-trigger to be blocked")
	}
	if _, blocked, _ := checkTriggerGuard(withTriggerMeta(context.Background(), maxTriggerDepth, "reviewer"), "reviewer", "reporter"); !blocked {
		t.Fatal("expected over-depth trigger to be blocked")
	}
	if depth, blocked, reason := checkTriggerGuard(withTriggerMeta(context.Background(), 1, "reviewer"), "reviewer", "reporter"); blocked || depth != 1 {
		t.Fatalf("expected depth=1 cross-agent trigger allowed, got depth=%d blocked=%v reason=%q", depth, blocked, reason)
	}
}

func TestTaskApplyPoliciesEnforcesBothGuards(t *testing.T) {
	task := &Task{
		ID:          "42",
		Guard:       guard.NewWithInterceptor(nil),
		TargetGuard: guard.NewTargetOnly(nil),
	}
	roe := &guard.RoEPolicy{AllowedHosts: []string{"allowed.example.com"}}
	safety := &guard.SafetyPolicy{ExploitationAllowed: false, DoSProtection: true, ExfiltrationGuard: true}
	task.ApplyPolicies(roe, safety)

	if ok, _ := task.Guard.CheckRoE("evil.example.com", 443, time.Now()); ok {
		t.Fatal("expected Guard to reject disallowed RoE host")
	}
	if ok, _ := task.TargetGuard.CheckRoE("evil.example.com", 443, time.Now()); ok {
		t.Fatal("expected TargetGuard to reject disallowed RoE host")
	}
}
