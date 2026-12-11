package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"runtime/debug"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent/intel"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/llmrec"
)

type postFindingDecision struct {
	Action      string `json:"action"` // retest|deepen|none
	Description string `json:"description"`
	Rationale   string `json:"rationale"`
}

const postFindingSystemPrompt = `You are the autonomous vulnerability triage coordinator for ARTEX.
A finding was just reviewed by the CVSS auditor. Decide the optimal automated follow-up action.

Output strictly ONE JSON object (no markdown fence):
{"action":"retest|deepen|none","description":"concrete follow-up instructions or retest notes (required for retest/deepen)","rationale":"1-sentence rationale"}

Policy:
- If dubious=true: choose "retest" with concrete notes describing what gap or control check must be verified independently.
- If dubious=false and severity is critical/high (or medium with pivot/privilege-escalation potential): choose "deepen" with a specific non-destructive exploitation/chaining/impact-proof instruction.
- If dubious=false and severity is low/info or impact is already fully proven with no worthwhile pivot: choose "none".`

func (s *Server) onFindingReviewed(findingID int64, rev db.FindingReview, severity string, score float64) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("[autonomy] post-finding %d panic: %v\n%s", findingID, r, debug.Stack())
		}
	}()
	if s.autonomy == nil || !s.autonomy.Active("post_finding") || s.m == nil || s.m.pg == nil {
		return
	}
	if !s.autonomy.ClaimFindingAction(findingID) {
		return
	}
	f, err := s.m.pg.GetFinding(findingID)
	if err != nil || f == nil || f.TaskID == nil {
		return
	}
	taskID := i64s(*f.TaskID)
	dec := s.decidePostFindingAction(s.ctx, f, rev, severity, score)
	if dec.Action == "none" {
		s.autonomy.RecordDecision(AutonomyDecision{
			Kind:      "post_finding",
			TaskID:    taskID,
			FindingID: findingID,
			Action:    "none",
			Summary:   fmt.Sprintf("No post-finding action for finding #%d: retest/deepen reserves exhausted or severity below threshold", findingID),
			Rationale: dec.Rationale,
		})
		log.Printf("[autonomy] post-finding #%d: no action taken (retest/deepen reserves exhausted or severity below threshold): %s", findingID, dec.Rationale)
		return
	}

	if dec.Action == "retest" {
		if s.autonomy.TryReserveTaskRetest(taskID) {
			notes := clipText(strings.TrimSpace(dec.Description), 3800)
			if notes == "" {
				notes = "Autonomy auto-retest: independently verify finding evidence and close gaps noted by reviewer: " + rev.Reason
			}
			_, created, code, err := s.startFindingRetestInternal(s.ctx, findingID, notes)
			if err == nil {
				s.autonomy.RecordDecision(AutonomyDecision{
					Kind:      "post_finding",
					TaskID:    taskID,
					FindingID: findingID,
					Action:    "retest",
					Summary:   fmt.Sprintf("Auto-retest queued for finding #%d (created=%v)", findingID, created),
					Rationale: dec.Rationale,
				})
				if t, ok := s.m.Task(taskID); ok && s.engine != nil {
					s.engine.emitActivity(t, db.Activity{
						Worker:  "autonomy",
						Kind:    "text",
						Summary: fmt.Sprintf("Auto-retest triggered for finding #%d (%s)", findingID, severity),
						Detail:  notes,
					})
				}
				return
			}
			// If retester agent is unconfigured/disabled (409/503), fall through to deepen verification.
			log.Printf("[autonomy] auto-retest finding #%d unavailable (%d: %v), falling back to deepen", findingID, code, err)
			dec.Action = "deepen"
			if strings.TrimSpace(dec.Description) == "" {
				dec.Description = fmt.Sprintf("Independently verify and reproduce finding #%d (%s). Reviewer flagged: %s", findingID, orDefault(f.Name, f.VulnClass), rev.Reason)
			}
		} else {
			s.recordPostFindingExhausted(taskID, findingID, "retest", dec.Rationale)
			return
		}
	}

	if dec.Action == "deepen" {
		if !s.autonomy.TryReserveTaskDeepen(taskID) {
			s.recordPostFindingExhausted(taskID, findingID, "deepen", dec.Rationale)
			return
		}
		desc := clipText(strings.TrimSpace(dec.Description), maxFindingFollowUpRunes)
		if desc == "" {
			desc = fmt.Sprintf("Deepen exploitation and impact proof for finding #%d (%s, severity=%s, cvss=%.1f): test privilege escalation, lateral/chaining paths, or additional affected endpoints.", findingID, orDefault(f.Name, f.VulnClass), severity, score)
		}
		_, intentID, state, _, _, err := s.deepenFindingInternal(findingID, desc, "autonomy automatically queued vulnerability deep-exploitation intent")
		if err != nil {
			log.Printf("[autonomy] auto-deepen finding #%d failed: %v", findingID, err)
			return
		}
		s.autonomy.RecordDecision(AutonomyDecision{
			Kind:      "post_finding",
			TaskID:    taskID,
			FindingID: findingID,
			Action:    "deepen",
			Summary:   fmt.Sprintf("Auto-deepen intent #%d (%s) for finding #%d", intentID, state, findingID),
			Rationale: dec.Rationale,
		})
	}
}

// recordPostFindingExhausted records a post-finding decision that could not run
// because the per-task retest/deepen reserve was already spent. Without it the
// drop is invisible: the finding is claimed (ClaimFindingAction) and no later
// pass retries it, so an operator would never learn why nothing happened.
func (s *Server) recordPostFindingExhausted(taskID string, findingID int64, action, rationale string) {
	s.autonomy.RecordDecision(AutonomyDecision{
		Kind:      "post_finding",
		TaskID:    taskID,
		FindingID: findingID,
		Action:    action + "_exhausted",
		Summary:   fmt.Sprintf("Skipped auto-%s for finding #%d: per-task %s reserve exhausted", action, findingID, action),
		Rationale: rationale,
	})
	log.Printf("[autonomy] post-finding #%d: %s reserve exhausted, no action taken", findingID, action)
}

func (s *Server) decidePostFindingAction(ctx context.Context, f *db.DBFinding, rev db.FindingReview, severity string, score float64) postFindingDecision {
	fallback := fallbackPostFindingDecision(f, rev, severity, score)
	var sb strings.Builder
	fmt.Fprintf(&sb, "Finding #%d: %s\nClass: %s\nSeverity: %s (CVSS %.1f)\nDubious: %v\nReviewer reason: %s\nSummary: %s\n",
		f.ID, orDefault(f.Name, f.VulnClass), f.VulnClass, severity, score, rev.Dubious, rev.Reason, clipText(f.Summary, 800))
	if chains := intel.MatchAttackChains(orDefault(f.Name, f.VulnClass) + " " + f.VulnClass + " " + f.Summary); len(chains) > 0 {
		c := chains[0]
		fmt.Fprintf(&sb, "\nMatched attack chain (%s, %s):\n", c.Name, c.Severity)
		for _, st := range c.Steps {
			fmt.Fprintf(&sb, "  %d. %s (tool: %s)\n", st.Order, st.Description, st.ToolHint)
		}
	}

	lctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	lctx = llmrec.WithWorker(lctx, "autonomy")
	text, err := s.llmGenerate(lctx, s.autonomyProfileID(), postFindingSystemPrompt, sb.String(), 2048)
	if err != nil {
		return fallback
	}
	parsed, ok := parsePostFindingDecision(text)
	if !ok {
		return fallback
	}
	return parsed
}

func parsePostFindingDecision(text string) (postFindingDecision, bool) {
	var d postFindingDecision
	s := strings.TrimSpace(stripCodeFence(text))
	if i := strings.Index(s, "{"); i >= 0 {
		if j := strings.LastIndex(s, "}"); j > i {
			s = s[i : j+1]
		}
	}
	if err := json.Unmarshal([]byte(s), &d); err != nil {
		return postFindingDecision{}, false
	}
	d.Action = strings.ToLower(strings.TrimSpace(d.Action))
	switch d.Action {
	case "retest", "deepen", "none":
		return d, true
	default:
		return postFindingDecision{}, false
	}
}

func fallbackPostFindingDecision(f *db.DBFinding, rev db.FindingReview, severity string, score float64) postFindingDecision {
	title := f.VulnClass
	if f.Name != "" {
		title = f.Name
	}
	if rev.Dubious {
		return postFindingDecision{
			Action:      "retest",
			Description: fmt.Sprintf("Verify dubious finding #%d (%s): reproduce with independent control request and address reviewer gap (%s).", f.ID, title, rev.Reason),
			Rationale:   "Finding was marked dubious by CVSS reviewer; triggering independent retest.",
		}
	}
	switch strings.ToLower(severity) {
	case "critical", "high", "medium":
		desc := fmt.Sprintf("Deepen finding #%d (%s, %s, CVSS %.1f): prove full downstream impact, test related endpoints/parameters, and chain with other findings if possible.", f.ID, title, severity, score)
		if chains := intel.MatchAttackChains(title + " " + f.VulnClass + " " + f.Summary); len(chains) > 0 {
			c := chains[0]
			var stepHints []string
			for _, st := range c.Steps {
				stepHints = append(stepHints, fmt.Sprintf("%d) %s [%s]", st.Order, st.Description, st.ToolHint))
			}
			desc = fmt.Sprintf("Deepen finding #%d (%s) following attack chain %q: %s", f.ID, title, c.Name, strings.Join(stepHints, "; "))
		}
		return postFindingDecision{
			Action:      "deepen",
			Description: desc,
			Rationale:   "Confirmed medium+ finding warrants automated impact deepening.",
		}
	default:
		return postFindingDecision{
			Action:    "none",
			Rationale: "Low/informational confirmed finding requires no further automated deepening.",
		}
	}
}
