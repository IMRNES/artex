package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// assessmentClaimRe matches a claim that the target's attack surface was
// assessed, as opposed to a claim that one specific thing was proved. The audit
// found the difference is exactly what let a task close without a scanner ever
// running: "the goals are met" was accepted while nothing had scanned anything.
//
// The shapes are deliberately broad about wording and narrow about meaning.
// A breadth qualifier before an assessment noun ("complete a comprehensive
// security assessment of X", "full penetration test") and the bare deliverable
// nouns ("vulnerability assessment", "attack surface") both name the whole
// surface; a claim that nothing was found, or that the work finished, is the
// same claim after the fact. What must not match is a goal naming one concrete
// thing to do ("enumerate subdomains", "report the SQL injection in /login"):
// those are proven by their own evidence, and requiring a scanner for them
// would push a task to scan where no scan applies.
var assessmentClaimRe = regexp.MustCompile(`(?i)(?:` +
	// breadth qualifier + assessment noun, up to two words between
	`\b(?:full|complete|comprehensive|thorough|entire|whole|overall)\s+(?:\w+\s+){0,2}(?:assessment|audit|review|scan|test|testing|pentest|penetration|reconnaissance|enumeration)` +
	// the bare deliverable nouns, which name the surface on their own
	`|\b(?:security|vulnerability|attack)\s+(?:assessment|audit|review|scan|surface)` +
	`|\bpenetration\s+test|\bpentest\b` +
	// claims that nothing was found
	`|\bno\s+(?:vulnerabilit|issue|finding|weakness|exposure)` +
	`|\bnothing\s+(?:found|to\s+report)` +
	`|\ball\s+(?:checks?|tests?|scanners?)\s+(?:ran|completed|passed|are\s+green)` +
	// completion claims on the assessment itself
	`|\bassess(?:ed|ment)?\s+(?:is\s+)?(?:complete|done|finished)` +
	`|\bscan(?:ned|ning)?\s+(?:is\s+)?(?:complete|done|finished)` +
	`|\brecon(?:naissance)?\s+(?:is\s+)?(?:complete|done|finished)` +
	`)`)

// goalText is a goal node's text, which is what names the deliverable being
// claimed. An unreadable payload yields "" so the gate falls back to the
// claim's own words rather than silently passing.
func goalText(n *db.Node) string {
	if n == nil {
		return ""
	}
	var p struct {
		Text string `json:"text"`
	}
	_ = json.Unmarshal(n.Payload, &p)
	return p.Text
}

func isAssessmentClaim(text string) bool {
	return assessmentClaimRe.MatchString(text)
}

// scanReceiptGate is what a completion claim is checked against: the task's
// receipts, read at claim time. A nil summary means "no receipts exist".
type scanReceiptGate struct {
	completed int
	skipped   int
	failed    int
	running   int
	// skipReasons lists why scanners were skipped, so a refusal can quote them.
	skipReasons []string
}

func loadScanReceiptGate(ts *db.ExplorationStore, taskID int64) (scanReceiptGate, error) {
	var g scanReceiptGate
	if ts == nil {
		return g, nil
	}
	d := ts.DB()
	if d == nil {
		return g, fmt.Errorf("scan receipts unavailable: no database handle")
	}
	if taskID == 0 {
		// A task-less exploration (tests, maintenance) has nothing to gate.
		return g, nil
	}
	sum, err := d.ScanReceiptsForTask(taskID)
	if err != nil {
		return g, fmt.Errorf("scan receipts unavailable: %w", err)
	}
	g.completed = len(sum.Completed)
	g.skipped = len(sum.Skipped)
	g.failed = len(sum.Failed)
	g.running = len(sum.Running)
	for _, r := range sum.Skipped {
		g.skipReasons = append(g.skipReasons, r.Tool+": "+r.Reason)
	}
	return g, nil
}

// satisfied reports whether the task recorded a scanner run or a deliberate
// skip. A failed receipt does not satisfy it: a scanner that errored did not
// assess anything, and the audit's criterion is that the failure is visible,
// not that it counts as coverage.
func (g scanReceiptGate) satisfied() bool { return g.completed > 0 || g.skipped > 0 }

// describe renders the state for a refusal message.
func (g scanReceiptGate) describe() string {
	if g.completed+g.skipped+g.failed+g.running == 0 {
		return "no scanner receipt exists for this task"
	}
	parts := []string{fmt.Sprintf("%d completed", g.completed), fmt.Sprintf("%d skipped", g.skipped)}
	if g.failed > 0 {
		parts = append(parts, fmt.Sprintf("%d failed", g.failed))
	}
	if g.running > 0 {
		parts = append(parts, fmt.Sprintf("%d still running", g.running))
	}
	return "receipts: " + strings.Join(parts, ", ")
}

// missingScanReceiptErrorForClaim is the completion gate for F1/F6. A claim that
// the target was assessed is refused until the task has either ingested a
// scanner's output or recorded why the scanner did not run. The check reads
// receipts, never finding counts: a zero-match scan is a completed receipt, and
// a scanner that never ran has no receipt at all, which is the distinction the
// audit found missing.
func missingScanReceiptErrorForClaim(ts *db.ExplorationStore, taskID int64, claimText string) error {
	if !isAssessmentClaim(claimText) {
		return nil
	}
	g, err := loadScanReceiptGate(ts, taskID)
	if err != nil {
		// Fail closed: an unreadable receipt table must not read as "assessed".
		return fmt.Errorf("assessment cannot be declared complete (fail-closed): %v", err)
	}
	if g.satisfied() {
		return nil
	}
	msg := fmt.Sprintf("assessment cannot be declared complete: %s, so nothing shows a scanner ran on this task. A scanner that ran leaves a receipt even when it matched nothing (a zero-match scan is a completed receipt); a scanner deliberately not run leaves a skipped receipt with the reason (RoE forbids scanning, target is not HTTP, no relevant template). Run the scan and ingest its output with ingest_scan_output, or record the skip with record_scan_skip. Current state: %s.", g.describe(), g.describe())
	if len(g.skipReasons) > 0 {
		msg += " Skips on record: " + strings.Join(g.skipReasons, "; ") + "."
	}
	return fmt.Errorf("%s", msg)
}

// recordScanSkip lets an agent declare that a scanner was deliberately not run,
// with the reason. It is the other half of the receipt gate: without it, a
// legitimate skip (RoE forbids scanning, non-HTTP target) could never satisfy a
// completion claim, and the gate would push the agent to scan anyway.
func (t *ToolSet) recordScanSkip() actool.CoreTool {
	return writeTool("record_scan_skip",
		"Record that a scanner was deliberately NOT run for this task, with the reason, so a completion claim that the target was assessed can be judged on the record instead of on silence. Use it when the RoE forbids scanning, the target is not HTTP, no template applies, or the tool is unavailable in the runner — not to avoid a scan you could run. A skip is a closed receipt: it satisfies the assessment gate, a failed scan does not.",
		obj(map[string]any{
			"tool":   str("the scanner that was not run, e.g. nuclei, httpx, ffuf, nmap"),
			"reason": str("why it was not run, in your own words (required)"),
			"target": str("optional: the target the skip applies to"),
		}, "tool", "reason"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.ts == nil || t.taskID <= 0 {
				return actool.Errorf("record_scan_skip requires a task context"), nil
			}
			var a struct {
				Tool   string `json:"tool"`
				Reason string `json:"reason"`
				Target string `json:"target"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			tool := strings.ToLower(strings.TrimSpace(a.Tool))
			reason := strings.TrimSpace(a.Reason)
			if tool == "" {
				return actool.Errorf("tool is required"), nil
			}
			if reason == "" {
				return actool.Errorf("reason is required: a skip with no reason is indistinguishable from a scanner nobody considered"), nil
			}
			d := t.ts.DB()
			if d == nil {
				return actool.Errorf("record_scan_skip requires a database store"), nil
			}
			id, err := d.RecordSkippedScan(db.ScanReceipt{
				TaskID:        t.taskID,
				ExplorationID: t.ts.ID(),
				Tool:          tool,
				Target:        strings.TrimSpace(a.Target),
				Reason:        reason,
			})
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{"receipt_id": id, "tool": tool, "status": db.ScanSkipped, "reason": reason})
		})
}
