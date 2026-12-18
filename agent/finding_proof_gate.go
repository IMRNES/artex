package agent

// finding_proof_gate.go — code-enforced proof gate for report_finding.
//
// The prompt-level adversarial gate (finding_gates.go) asks the model to try to
// disprove a candidate before reporting it. On engagement modes that allow
// exploitation (auto-planned tasks with a persisted safety profile), the server
// also enforces the minimum proof bar in code: report_finding refuses a finding
// that carries neither a bound traffic_ref nor a PoC (poc_description +
// poc_script_code). A missing resolver (tests / standalone) leaves the gate off.

var findingProofGateResolver func(taskID int64) bool

// SetFindingProofGateResolver is injected by the server at startup.
func SetFindingProofGateResolver(f func(taskID int64) bool) { findingProofGateResolver = f }

// taskFindingProofGate reports whether report_finding must carry proof for taskID.
func taskFindingProofGate(taskID int64) bool {
	if findingProofGateResolver == nil {
		return false
	}
	return findingProofGateResolver(taskID)
}
