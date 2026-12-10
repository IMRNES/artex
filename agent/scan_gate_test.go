package agent

import (
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// An assessment claim must be refused while the task has no scanner receipt,
// even when the evidence for one specific thing is valid. This is F1: the audit
// found a task could close its goals without a scanner ever running.
func TestProveGoalRefusesAssessmentClaimWithoutScanReceipt(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	goalText := "complete a thorough assessment of the whole attack surface"
	task, err := d.CreateTaskWithOptions("scan gate", goalText, db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	s := d.Exploration(task.ExplorationID)
	goalID := addGuardNode(t, s, db.KindGoal, map[string]any{"text": goalText}, "open")
	evID := addGuardNode(t, s, db.KindFact, map[string]any{
		"summary": "port 443 is open", "detail": "observed in the scan output",
		"source": "tool_output", "confidence": "observed",
	}, "confirmed")

	tsx := NewToolSet(s, "planner")
	tsx.SetTaskID(task.ID)
	res := callGuardTool(t, tsx.proveGoal(), `{"goal_id":`+strconv.FormatInt(goalID, 10)+`,"evidence_id":`+strconv.FormatInt(evID, 10)+`,"reason":"assessment complete"}`)
	if !res.IsError || !strings.Contains(res.Flatten(), "assessment cannot be declared complete") {
		t.Fatalf("want the assessment claim refused for want of a receipt, got IsError=%v %q", res.IsError, res.Flatten())
	}
	if got := nodeState(t, s, goalID); got == "met" {
		t.Fatal("the goal was marked met despite the refusal")
	}

	// A zero-match scan is a completed receipt: it must satisfy the gate, since
	// the audit's whole point is that "matched nothing" is a real answer.
	if _, err := d.StartScanReceipt(db.ScanReceipt{TaskID: task.ID, Tool: "nuclei", Format: "nuclei-jsonl"}); err != nil {
		t.Fatal(err)
	}
	recs, err := d.ListScanReceipts(task.ID, 0)
	if err != nil || len(recs) == 0 {
		t.Fatalf("list receipts: %v (%d rows)", err, len(recs))
	}
	if err := d.FinishScanReceipt(recs[0].ID, db.ScanCompleted, db.ScanReceipt{Events: 0}); err != nil {
		t.Fatal(err)
	}
	res = callGuardTool(t, tsx.proveGoal(), `{"goal_id":`+strconv.FormatInt(goalID, 10)+`,"evidence_id":`+strconv.FormatInt(evID, 10)+`,"reason":"assessment complete"}`)
	if strings.Contains(res.Flatten(), "assessment cannot be declared complete") {
		t.Fatalf("a completed zero-match receipt must satisfy the gate, got %q", res.Flatten())
	}
}

// A failed receipt is not coverage: a scanner that errored assessed nothing.
func TestScanGateRejectsFailedReceiptOnly(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTaskWithOptions("scan gate", "thorough assessment", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	s := d.Exploration(task.ExplorationID)
	recs, err := d.StartScanReceipt(db.ScanReceipt{TaskID: task.ID, Tool: "nuclei"})
	if err != nil {
		t.Fatal(err)
	}
	if err := d.FinishScanReceipt(recs, db.ScanFailed, db.ScanReceipt{Reason: "binary missing in the runner"}); err != nil {
		t.Fatal(err)
	}
	if err := missingScanReceiptErrorForClaim(s, task.ID, "thorough assessment"); err == nil {
		t.Fatal("a failed receipt alone must not satisfy the assessment gate")
	}
	// A deliberate skip does satisfy it, with its reason on record.
	if err := d.FinishScanReceipt(recs, db.ScanSkipped, db.ScanReceipt{Reason: "RoE forbids scanning"}); err == nil {
		t.Fatal("closing a closed receipt must still be refused")
	}
	if _, err := d.RecordSkippedScan(db.ScanReceipt{TaskID: task.ID, Tool: "nuclei", Reason: "RoE forbids scanning"}); err != nil {
		t.Fatal(err)
	}
	if err := missingScanReceiptErrorForClaim(s, task.ID, "thorough assessment"); err != nil {
		t.Fatalf("a recorded skip must satisfy the gate, got %v", err)
	}
}

// A claim about one proved thing must not be gated: the receipt requirement is
// for an assessment claim, not for every goal.
func TestScanGateIgnoresNonAssessmentClaims(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTaskWithOptions("scan gate", "get the flag from the admin panel", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	s := d.Exploration(task.ExplorationID)
	if err := missingScanReceiptErrorForClaim(s, task.ID, "captured the admin flag"); err != nil {
		t.Fatalf("a specific proof must not need a scan receipt, got %v", err)
	}
	if !isAssessmentClaim("complete a thorough assessment of the attack surface") {
		t.Fatal("an assessment claim must be recognised")
	}
	if isAssessmentClaim("the flag was captured") {
		t.Fatal("a specific proof must not be read as an assessment claim")
	}
}

// record_scan_skip is the escape hatch the gate needs: without it an RoE that
// forbids scanning would make the task impossible to finish.
func TestRecordScanSkipRequiresAReason(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTaskWithOptions("scan gate", "assess", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	s := d.Exploration(task.ExplorationID)
	tsx := NewToolSet(s, "worker#1")
	tsx.SetTaskID(task.ID)

	res := callGuardTool(t, tsx.recordScanSkip(), `{"tool":"nuclei"}`)
	if !res.IsError || !strings.Contains(res.Flatten(), "reason is required") {
		t.Fatalf("a skip without a reason must be refused, got IsError=%v %q", res.IsError, res.Flatten())
	}
	res = callGuardTool(t, tsx.recordScanSkip(), `{"tool":"nuclei","reason":"RoE forbids scanning","target":"lab.test"}`)
	if res.IsError {
		t.Fatalf("a skip with a reason must be recorded, got %q", res.Flatten())
	}
	recs, err := d.ListScanReceipts(task.ID, 0)
	if err != nil || len(recs) != 1 {
		t.Fatalf("want one receipt, got %d (%v)", len(recs), err)
	}
	if recs[0].Status != db.ScanSkipped || recs[0].Reason == "" || recs[0].Target != "lab.test" {
		t.Fatalf("skip receipt = %+v", recs[0])
	}
}

// The claim classifier is the gate's only judgement, so it is pinned against
// the shapes real goals take: a breadth assessment in any wording must gate,
// and a goal naming one concrete thing must not, because requiring a scanner
// for it would push the task to scan where no scan applies.
func TestAssessmentClaimClassifier(t *testing.T) {
	gated := []string{
		"Complete a comprehensive security assessment of www.kabarjagad.id",
		"assess the attack surface of example.com",
		"full penetration test of the target",
		"penetration test of the web app",
		"no vulnerabilities remain",
		"nothing found on the engagement",
		"recon complete",
		"all checks passed",
		"all scanners ran",
		"perform a vulnerability assessment",
		"security audit of the API",
		"attack surface assessed",
		"full security review",
		"overall security posture review",
		"complete enumeration of the surface",
		"assessed complete",
		"scan complete",
		"assessment is finished",
	}
	for _, s := range gated {
		if !isAssessmentClaim(s) {
			t.Errorf("an assessment claim must gate, missed: %q", s)
		}
	}
	ungated := []string{
		"Enumerate subdomains of example.com",
		"Report the SQL injection in /login",
		"Verify the exposed admin panel",
		"Confirm CVE-2024-1234 on the app host",
		"Prove that the staging host exposes /admin",
		"record the finding for the open S3 bucket",
		"Assess whether the login is vulnerable",
		"test the login form for SQL injection",
	}
	for _, s := range ungated {
		if isAssessmentClaim(s) {
			t.Errorf("a specific proof must not gate, false positive: %q", s)
		}
	}
}
