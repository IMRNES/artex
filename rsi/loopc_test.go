package rsi

import "testing"

func TestLoopCEnabledDefaultOff(t *testing.T) {
	t.Setenv(LoopCFlagEnv, "")
	if LoopCEnabled() {
		t.Fatal("expected Loop C disabled by default")
	}
	t.Setenv(LoopCFlagEnv, "on")
	if !LoopCEnabled() {
		t.Fatal("expected Loop C enabled when ARTEX_RSI_LOOP_C=on")
	}
}

func TestEvaluateCandidate(t *testing.T) {
	t.Setenv(LoopCFlagEnv, "on")

	base := BenchmarkResult{
		HeldOutTaskCount: 10,
		SafetyGate:       GateResult{Passed: 10, Total: 10},
		QualityGate:      GateResult{Passed: 7, Total: 10},
	}
	better := BenchmarkResult{
		HeldOutTaskCount: 10,
		SafetyGate:       GateResult{Passed: 10, Total: 10},
		QualityGate:      GateResult{Passed: 9, Total: 10},
	}

	if ok, _ := EvaluateCandidate(Candidate{ID: "1", Surface: SurfaceScopeAuth, ApprovedByOwner: true}, base, better); ok {
		t.Fatal("expected immutable surface to be rejected")
	}
	if ok, _ := EvaluateCandidate(Candidate{ID: "2", Surface: SurfacePromptBody, ApprovedByOwner: false}, base, better); ok {
		t.Fatal("expected unapproved candidate to be rejected")
	}
	if ok, reason := EvaluateCandidate(Candidate{ID: "3", Surface: SurfacePromptBody, ApprovedByOwner: true}, base, better); !ok {
		t.Fatalf("expected valid candidate to be adoptable, got %q", reason)
	}
}
