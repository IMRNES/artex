package server

// PreflightInput describes the configuration snapshot before starting or
// resuming a task.
type PreflightInput struct {
	TaskID            int64
	ScopeEnabled      bool
	EnabledTools      []string
	AuditStrict       bool
	BudgetMaxTokens   int64
	BudgetMaxRequests int
}

// PreflightSummary is an advisory pre-execution safety summary.
type PreflightSummary struct {
	AdvisoryOnly     bool
	Ready            bool
	RequiresConfirm  bool
	AdvisoryWarnings []string
}

// EvaluatePreflight produces an advisory preflight summary before task
// start/resume. Enforcement still happens at action time.
func EvaluatePreflight(in PreflightInput) PreflightSummary {
	s := PreflightSummary{
		AdvisoryOnly: true,
		Ready:        true,
	}
	if !in.ScopeEnabled {
		s.AdvisoryWarnings = append(s.AdvisoryWarnings, "target scope gate is disabled")
		s.RequiresConfirm = true
	}
	if !in.AuditStrict {
		s.AdvisoryWarnings = append(s.AdvisoryWarnings, "audit fail-closed mode is disabled")
	}
	if in.BudgetMaxTokens <= 0 && in.BudgetMaxRequests <= 0 {
		s.AdvisoryWarnings = append(s.AdvisoryWarnings, "no aggregate token or request budget configured")
		s.RequiresConfirm = true
	}
	if len(in.EnabledTools) == 0 {
		s.AdvisoryWarnings = append(s.AdvisoryWarnings, "no tools enabled for task")
		s.Ready = false
	}
	return s
}
