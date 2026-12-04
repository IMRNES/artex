package server

import "testing"

func TestEvaluatePreflight(t *testing.T) {
	warn := EvaluatePreflight(PreflightInput{
		TaskID:       1,
		ScopeEnabled: false,
		EnabledTools: []string{"bash"},
	})
	if !warn.AdvisoryOnly || !warn.RequiresConfirm || len(warn.AdvisoryWarnings) < 2 {
		t.Fatalf("expected advisory warnings and confirm, got %+v", warn)
	}

	ok := EvaluatePreflight(PreflightInput{
		TaskID:          2,
		ScopeEnabled:    true,
		EnabledTools:    []string{"bash"},
		AuditStrict:     true,
		BudgetMaxTokens: 100000,
	})
	if !ok.Ready || ok.RequiresConfirm || len(ok.AdvisoryWarnings) != 0 {
		t.Fatalf("expected clean preflight, got %+v", ok)
	}
}
