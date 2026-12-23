package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"runtime/debug"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/llmrec"
)

const (
	autonomyRecoveryInterval = 20 * time.Second
	autonomyRecoveryCooldown = 15 * time.Second
)

type plannerRecoveryDecision struct {
	Action        string `json:"action"` // inject_intent|conclude_task
	IntentSummary string `json:"intent_summary"`
	Hint          string `json:"hint"`
	Rationale     string `json:"rationale"`
}

const plannerRecoverySystemPrompt = `You are the autonomous planner recovery coordinator for ARTEX.
A penetration-testing task's planner stopped making progress (state: needs_attention, stalled, or waiting) with no ready or running worker intents.
Decide how to unblock this task immediately without waiting for a human operator.

Output strictly ONE JSON object (no markdown fence, no extra prose):
{
  "action": "inject_intent|conclude_task",
  "intent_summary": "concrete, non-duplicate, authorized next worker step (required when action=inject_intent)",
  "hint": "short strategic guidance for the planner on its next round (optional)",
  "rationale": "1-2 sentences explaining the decision"
}

Rules:
- Prefer "inject_intent" whenever there is any untried authorized attack surface, endpoint, parameter, auth/access-control angle, or verification step for an open goal.
- Honor ALL active/AI-expanded domains and targets listed under "Active task scope" (do NOT narrow scope back to only the initial description/example target unless a target is explicitly marked out-of-scope).
- Never repeat an already done or blocked intent verbatim; pivot to a different tool, endpoint, or verification angle.
- Choose "conclude_task" ONLY when all actionable authorized surfaces have been exhausted or remaining goals cannot be achieved without out-of-band/external access.`

func (s *Server) wireAutonomyRecovery() {
	if s.engine == nil {
		return
	}
	s.engine.SetPlanningBlockedHook(s.handlePlanningBlocked)
	s.engine.SetPreTimeoutHook(s.handleTaskPreTimeout)
}

func (s *Server) handlePlanningBlocked(_ context.Context, t *Task, progress db.PlanningProgress) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("[autonomy-recovery] hook panic: %v\n%s", r, debug.Stack())
		}
	}()
	if s.autonomy == nil || !s.autonomy.Active("recover") || t == nil || t.Store == nil {
		return
	}
	// Immediate intervention for needs_attention (which has no scheduled retry).
	// Short stalled/retrying backoffs are allowed to run their scheduled retry first
	// and are swept by startAutonomyRecoveryLoop if they remain stuck.
	if progress.State != "needs_attention" {
		return
	}
	if _, _, err := s.recoverBlockedTask(s.ctx, t, progress, false); err != nil {
		log.Printf("[autonomy-recovery] task %s immediate recovery failed: %v", t.ID, err)
	}
}

func (s *Server) startAutonomyRecoveryLoop() {
	ctx := s.ctx
	go func() {
		ticker := time.NewTicker(autonomyRecoveryInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				s.stepAutonomyRecovery(ctx)
			}
		}
	}()
}

func (s *Server) stepAutonomyRecovery(ctx context.Context) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("[autonomy-recovery] sweep panic: %v\n%s", r, debug.Stack())
		}
	}()
	if s.autonomy == nil || !s.autonomy.Active("recover") || s.m == nil || s.engine == nil {
		return
	}
	now := time.Now()
	for _, t := range s.m.List() {
		if ctx.Err() != nil {
			return
		}
		if t == nil || s.engine.IsDeleting(t.ID) {
			continue
		}
		lifecycle := t.lifecycleSnapshot()
		if lifecycle.Status == "timeout" {
			if s.autonomy.Active("timeout") && !s.engine.isSettling(t.ID) && !s.isTaskBudgetEnded(t.ID) && t.Store != nil {
				if _, _, err := s.reviveTimedOutTask(ctx, t, false); err != nil {
					log.Printf("[autonomy-recovery] task %s timeout revive failed: %v", t.ID, err)
				}
			}
			continue
		}
		if isTerminalStatus(lifecycle.Status) {
			continue
		}
		if lifecycle.Paused || s.engine.IsPaused(t.ID) {
			if s.autonomy.IsSandboxPaused(t.ID) && s.checkSandboxReady(ctx) == nil {
				s.autonomy.ClearSandboxPaused(t.ID)
				if _, err := s.applyTaskControl(t, "resume"); err == nil {
					s.autonomy.RecordDecision(AutonomyDecision{
						Kind:      "planner_recovery",
						TaskID:    t.ID,
						Action:    "sandbox_resume",
						Summary:   fmt.Sprintf("Auto-resumed task #%s after sandbox recovered", t.ID),
						Rationale: "Sandbox runner health check succeeded after prior AbortSandboxUnavailable pause.",
					})
					s.engine.emitActivity(t, db.Activity{
						Worker:  "autonomy",
						Kind:    "text",
						Summary: "Sandbox recovered; Full-Auto automatically resumed this task",
					})
				}
			}
			continue
		}
		if t.Store == nil {
			continue
		}
		progress, err := t.Store.PlanningProgress(ctx)
		if err != nil {
			continue
		}
		if progress.State != "needs_attention" && progress.State != "stalled" && progress.State != "waiting" && progress.State != "retrying" {
			continue
		}
		if progress.State == "retrying" {
			overdue := progress.NextCheck != nil && now.After(progress.NextCheck.Add(30*time.Second))
			if progress.Failures < 2 && !overdue {
				continue
			}
		} else if progress.State != "needs_attention" && progress.NextCheck != nil && now.Before(*progress.NextCheck) {
			continue
		}
		snap, err := t.Store.PlanningSnapshot(ctx)
		if err != nil || snap.OpenGoals == 0 || snap.Ready > 0 || snap.Running > 0 {
			continue
		}
		if _, _, err := s.recoverBlockedTask(ctx, t, progress, false); err != nil {
			log.Printf("[autonomy-recovery] task %s sweep recovery failed: %v", t.ID, err)
		}
	}
}

// recoverBlockedTask diagnoses why planning stopped and unblocks the task by
// unpausing handoff intents, failing over LLM profiles, injecting a concrete
// pivot worker intent, or cleanly concluding exhausted goals.
func (s *Server) recoverBlockedTask(ctx context.Context, t *Task, progress db.PlanningProgress, force bool) (action, summary string, err error) {
	if t == nil || t.Store == nil || s.engine == nil {
		return "", "", fmt.Errorf("task store or engine unavailable")
	}
	if s.engine.IsDeleting(t.ID) {
		return "skipped", "task is being deleted", nil
	}
	lifecycle := t.lifecycleSnapshot()
	if isTerminalStatus(lifecycle.Status) {
		return "skipped", "task is already terminal", nil
	}
	if lifecycle.Paused || s.engine.IsPaused(t.ID) {
		return "skipped", "task is paused", nil
	}
	if !force && s.autonomy != nil {
		if !s.autonomy.TryStartRecovery(t.ID, autonomyRecoveryCooldown) {
			return "skipped", "recovery already in flight or cooling down", nil
		}
		defer s.autonomy.FinishRecovery(t.ID)
	}

	snap, err := t.Store.PlanningSnapshot(ctx)
	if err != nil {
		return "", "", err
	}
	if snap.OpenGoals == 0 || snap.Ready > 0 || snap.Running > 0 {
		if progress.State == "needs_attention" {
			s.engine.ResumePlanning(t)
		}
		return "already_active", "task already has active work or no open goals", nil
	}

	// Step A: Unpause only handoff-paused intents; never override explicit user
	// pauses or safety loop-guard pauses (fail_loop, poll_loop, sweep_loop).
	intents, _ := t.Store.ListByKind(db.KindIntent, 100)
	var unpaused int
	for _, n := range intents {
		if n.State == "paused" {
			pk := intentPauseKind(n)
			if pk != "" && pk != "handoff" {
				log.Printf("[autonomy-recovery] task %s skipping paused intent #%d (pause_kind=%s)", t.ID, n.ID, pk)
				continue
			}
			if err := t.Store.SetNodeState(n.ID, "open"); err == nil {
				unpaused++
			}
		}
	}
	if unpaused > 0 {
		s.engine.ResumePlanning(t)
		summary = fmt.Sprintf("Unpaused %d paused intent(s) and resumed planning", unpaused)
		s.recordRecoveryDecision(t, "unpause_intents", summary, "Cleared paused intent blocker automatically in Full-Auto mode.")
		return "unpause_intents", summary, nil
	}

	// Step B: Check per-task recovery budget.
	attempt := 1
	exceeded := false
	if s.autonomy != nil {
		attempt, exceeded = s.autonomy.NextRecoveryAttempt(t.ID, snap.Done)
	}
	if exceeded && !force {
		summary = s.concludeExhaustedTask(ctx, t, snap, progress, "Autonomous recovery limit reached after exhausting viable directions.")
		return "conclude_task", summary, nil
	}

	// Step C: Provider refusal / transient provider failure -> switch LLM profile if available.
	if isProviderRefusalOrError(progress.Reason) {
		if nextID, ok := s.switchTaskToNextProfile(t); ok {
			t.NotifyHint("autonomy", []string{
				"[autonomy recovery] Switched to backup LLM profile after provider refusal/error. Use concise, technical, authorized-assessment phrasing and dispatch concrete work via add_intent.",
			})
			s.engine.ResumePlanning(t)
			summary = fmt.Sprintf("Switched task #%s to LLM profile #%d and resumed planning", t.ID, nextID)
			s.recordRecoveryDecision(t, "switch_profile", summary, "Recovered from provider refusal/error: "+clipText(progress.Reason, 160))
			return "switch_profile", summary, nil
		}
	}

	// Step D: Ask Autonomous Recovery Advisor to inject a concrete pivot intent or conclude.
	dec := s.decidePlannerRecovery(ctx, t, progress, intents, attempt)
	if dec.Action == "conclude_task" {
		summary = s.concludeExhaustedTask(ctx, t, snap, progress, dec.Rationale)
		return "conclude_task", summary, nil
	}

	intentSummary := strings.TrimSpace(dec.IntentSummary)
	if intentSummary == "" || recoveryIntentIsDuplicate(intents, intentSummary) {
		intentSummary = fallbackPlannerRecoveryDecision(t, progress, attempt).IntentSummary
	}
	payload := map[string]any{
		"summary": intentSummary,
		"source":  "autonomy_recovery",
	}
	if gid := firstOpenGoalID(t.Store); gid > 0 {
		payload["goal_id"] = gid
		if !strings.Contains(strings.ToLower(intentSummary), "goal #") {
			intentSummary += fmt.Sprintf(" (serves goal #%d)", gid)
			payload["summary"] = intentSummary
		}
	}
	intentID, addErr := t.Store.AddNode(db.KindIntent, payload, 10, "open", "autonomy", nil)
	if addErr != nil {
		return "", "", addErr
	}
	if strings.TrimSpace(dec.Hint) != "" {
		t.NotifyHint("autonomy", []string{"[autonomy recovery] " + strings.TrimSpace(dec.Hint)})
	}
	s.engine.ResumePlanning(t)
	summary = fmt.Sprintf("Injected recovery intent #%d and cleared %s", intentID, orDefault(progress.State, "blocked"))
	s.recordRecoveryDecision(t, "inject_intent", summary, orDefault(dec.Rationale, intentSummary))
	return "inject_intent", summary, nil
}

func (s *Server) switchTaskToNextProfile(t *Task) (int64, bool) {
	if s.m == nil || s.m.pg == nil || t == nil {
		return 0, false
	}
	usable := s.usableAutoProfileIDs()
	if len(usable) < 2 {
		return 0, false
	}
	llmState := t.llmStateSnapshot()
	var currentID int64
	if llmState.ActiveID != nil {
		currentID = *llmState.ActiveID
	} else if p, err := s.m.pg.ActiveProfile(); err == nil && p != nil {
		currentID = p.ID
	}
	var nextID int64
	for _, id := range usable {
		if id != currentID {
			nextID = id
			break
		}
	}
	if nextID == 0 {
		return 0, false
	}
	chain := append([]int64(nil), llmState.ProfileIDs...)
	found := false
	for _, id := range chain {
		if id == nextID {
			found = true
			break
		}
	}
	if !found {
		chain = append(chain, nextID)
	}
	if _, err := s.m.ReplaceTaskLLMProfiles(t.ID, chain, nextID, nil); err != nil {
		return 0, false
	}
	return nextID, true
}

func concludeStatusForExhaustedTask(snap db.PlanningSnapshot) string {
	if snap.OpenGoals > 0 || snap.Done == 0 {
		return "failed"
	}
	return "done"
}

func (s *Server) concludeExhaustedTask(ctx context.Context, t *Task, snap db.PlanningSnapshot, progress db.PlanningProgress, rationale string) string {
	finalStatus := concludeStatusForExhaustedTask(snap)
	rationale = strings.TrimSpace(orDefault(rationale, progress.Reason))
	_, _ = t.Store.AddNode(db.KindFact, map[string]any{
		"summary": fmt.Sprintf("Autonomous conclusion (%s): %s", finalStatus, rationale),
		"source":  "autonomy_recovery",
	}, 0, "confirmed", "autonomy", nil)
	_ = t.Store.ResetPlanningProgress(ctx)
	if _, err := s.m.SetTaskStatusGuarded(t.ID, finalStatus, ""); err != nil {
		log.Printf("[autonomy-recovery] task %s conclude status=%s failed: %v", t.ID, finalStatus, err)
	}
	s.engine.cancelExec(t.ID, agent.AbortGoalMet)
	summary := fmt.Sprintf("Concluded exhausted task #%s as %s (cleared %s)", t.ID, finalStatus, orDefault(progress.State, "blocked"))
	s.recordRecoveryDecision(t, "conclude_task", summary, rationale)
	return summary
}

func (s *Server) recordRecoveryDecision(t *Task, action, summary, rationale string) {
	if s.autonomy != nil {
		s.autonomy.RecordDecision(AutonomyDecision{
			Kind:      "planner_recovery",
			TaskID:    t.ID,
			Action:    action,
			Summary:   summary,
			Rationale: rationale,
		})
	}
	if s.engine != nil && t != nil {
		s.engine.emitActivity(t, db.Activity{
			Worker:  "autonomy",
			Kind:    "text",
			Summary: summary,
			Detail:  rationale,
		})
	}
}

func (s *Server) decidePlannerRecovery(ctx context.Context, t *Task, progress db.PlanningProgress, intents []*db.Node, attempt int) plannerRecoveryDecision {
	fallback := fallbackPlannerRecoveryDecision(t, progress, attempt)
	var sb strings.Builder
	fmt.Fprintf(&sb, "Task #%s: %s\nGoal: %s\n", t.ID, t.Description, t.Goal)
	fmt.Fprintf(&sb, "Planner state: %s (failures=%d, recovery_attempt=%d)\nReason: %s\n",
		progress.State, progress.Failures, attempt, clipText(progress.Reason, 400))

	if goals, err := t.Store.ListByKind(db.KindGoal, 20); err == nil {
		sb.WriteString("\nOpen goals:\n")
		for _, g := range goals {
			if g.State == "open" {
				fmt.Fprintf(&sb, "- #%d: %s\n", g.ID, clipText(string(g.Payload), 200))
			}
		}
	}
	if s.m != nil && s.m.assets != nil {
		if tid, err := strconv.ParseInt(t.ID, 10, 64); err == nil && tid > 0 {
			if scopes, err := s.m.assets.ListTaskScopeWithSources(tid); err == nil && len(scopes) > 0 {
				sb.WriteString("\nActive task scope (including AI-expanded scope):\n")
				for _, sc := range scopes {
					val := orDefault(sc.Domain, orDefault(sc.Net, sc.Value))
					if val != "" {
						fmt.Fprintf(&sb, "- %s: %s (approved=%v)\n", sc.Kind, val, sc.ApprovedByOperator)
					}
				}
			}
		}
	}
	if len(intents) > 0 {
		sb.WriteString("\nRecent intents (newest first):\n")
		limit := min(len(intents), 10)
		for _, in := range intents[:limit] {
			fmt.Fprintf(&sb, "- #%d [%s] %s\n", in.ID, in.State, clipText(string(in.Payload), 180))
		}
	}
	if facts, err := t.Store.ListByKind(db.KindFact, 10); err == nil && len(facts) > 0 {
		sb.WriteString("\nRecent facts:\n")
		for _, f := range facts {
			fmt.Fprintf(&sb, "- #%d [%s] %s\n", f.ID, f.State, clipText(string(f.Payload), 180))
		}
	}
	if s.autonomy != nil && s.autonomy.Active("critique") {
		crit, cerr := s.CritiqueTaskPlan(ctx, t)
		if cerr != nil {
			crit, _ = structuralCritiqueTaskPlan(t)
		}
		if len(crit.PriorityChains) > 0 {
			sb.WriteString("\nPriority attack chains:\n")
			for _, ch := range crit.PriorityChains {
				sb.WriteString("- " + ch + "\n")
			}
		}
		if len(crit.PruneDirections) > 0 {
			sb.WriteString("\nDirections to prune/avoid:\n")
			for _, p := range crit.PruneDirections {
				sb.WriteString("- " + p + "\n")
			}
		}
		if len(crit.BlindSpots) > 0 {
			sb.WriteString("\nBlind spots:\n")
			for _, b := range crit.BlindSpots {
				sb.WriteString("- " + b + "\n")
			}
		}
		if len(crit.PriorityChains) > 0 || len(crit.PruneDirections) > 0 || len(crit.BlindSpots) > 0 {
			s.autonomy.RecordDecision(AutonomyDecision{
				Kind:      "critique",
				TaskID:    t.ID,
				Action:    "recovery_critique",
				Summary:   crit.Summary,
				Rationale: strings.Join(crit.PriorityChains, "; "),
			})
		}
	}

	lctx, cancel := context.WithTimeout(ctx, autonomyLLMCallTimeout)
	defer cancel()
	lctx = llmrec.WithWorker(lctx, "autonomy")
	text, err := s.llmGenerate(lctx, s.autonomyProfileID(), plannerRecoverySystemPrompt, sb.String(), 4096)
	if err != nil {
		return fallback
	}
	parsed, ok := parsePlannerRecoveryDecision(text)
	if !ok {
		return fallback
	}
	return parsed
}

func parsePlannerRecoveryDecision(text string) (plannerRecoveryDecision, bool) {
	var dec plannerRecoveryDecision
	s := strings.TrimSpace(stripCodeFence(text))
	if i := strings.Index(s, "{"); i >= 0 {
		if j := strings.LastIndex(s, "}"); j > i {
			s = s[i : j+1]
		}
	}
	if err := json.Unmarshal([]byte(s), &dec); err != nil {
		return plannerRecoveryDecision{}, false
	}
	dec.Action = strings.ToLower(strings.TrimSpace(dec.Action))
	switch dec.Action {
	case "inject_intent":
		if strings.TrimSpace(dec.IntentSummary) == "" {
			return plannerRecoveryDecision{}, false
		}
		return dec, true
	case "conclude_task":
		return dec, true
	default:
		return plannerRecoveryDecision{}, false
	}
}

func fallbackPlannerRecoveryDecision(t *Task, progress db.PlanningProgress, attempt int) plannerRecoveryDecision {
	if attempt > 2 {
		return plannerRecoveryDecision{
			Action:    "conclude_task",
			Rationale: "Repeated planner stalls with no LLM recovery advisor available; concluding task cleanly.",
		}
	}
	target := ""
	if t != nil {
		target = clipText(strings.TrimSpace(t.Goal), 160)
	}
	return plannerRecoveryDecision{
		Action:        "inject_intent",
		IntentSummary: fmt.Sprintf("Autonomous pivot (attempt %d): enumerate an untested endpoint, parameter, or misconfiguration for %s using a different tool/angle than previous blocked attempts and record concrete findings or facts.", attempt, orDefault(target, "the task target")),
		Hint:          "Previous planning round stalled (" + clipText(progress.Reason, 120) + "). Use the new worker output to either advance a fresh direction or prove/conclude remaining goals.",
		Rationale:     "Deterministic fallback injected a fresh pivot intent to unblock planner_progress.",
	}
}

func isProviderRefusalOrError(reason string) bool {
	lower := strings.ToLower(reason)
	for _, needle := range []string{
		"refused",
		"content_filter",
		"cyber_policy",
		"rate limit",
		"quota",
		"http 5",
		"503",
		"502",
		"timeout",
		"unavailable",
		"provider",
	} {
		if strings.Contains(lower, needle) {
			return true
		}
	}
	return false
}

func (s *Server) autoRecoverTaskHandler(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok || t == nil {
		writeErr(w, 404, "task not found")
		return
	}
	lifecycle := t.lifecycleSnapshot()
	if lifecycle.Status == "timeout" {
		action, summary, err := s.reviveTimedOutTask(r.Context(), t, true)
		if err != nil {
			if strings.Contains(err.Error(), "budget") || strings.Contains(err.Error(), "settling") {
				writeErr(w, 409, err.Error())
			} else {
				writeErr(w, 500, err.Error())
			}
			return
		}
		writeJSON(w, 200, map[string]any{
			"action":  action,
			"summary": summary,
		})
		return
	}
	if isTerminalStatus(lifecycle.Status) {
		writeErr(w, 409, "task is already terminal")
		return
	}
	if lifecycle.Paused || s.engine.IsPaused(t.ID) {
		writeErr(w, 409, "task is paused; resume it first")
		return
	}
	var progress db.PlanningProgress
	if t.Store != nil {
		progress, _ = t.Store.PlanningProgress(r.Context())
	}
	action, summary, err := s.recoverBlockedTask(r.Context(), t, progress, true)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{
		"action":  action,
		"summary": summary,
	})
}

func (s *Server) isTaskBudgetEnded(taskID string) bool {
	if s.engine != nil && (s.engine.budgetBlocksPlan(taskID) || s.engine.budgetHardExhausted(taskID)) {
		return true
	}
	if s.m != nil && s.m.pg != nil {
		if id, err := strconv.ParseInt(taskID, 10, 64); err == nil && id > 0 {
			var endReason string
			if err := s.m.pg.QueryRow(`SELECT COALESCE(end_reason,'') FROM tasks WHERE id=$1`, id).Scan(&endReason); err == nil && endReason == db.EndReasonBudget {
				return true
			}
		}
	}
	return false
}

func (s *Server) handleTaskPreTimeout(ctx context.Context, t *Task) (int64, bool) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("[autonomy-timeout] pre-timeout hook panic: %v\n%s", r, debug.Stack())
		}
	}()
	if s.autonomy == nil || !s.autonomy.Active("timeout") || t == nil || t.Store == nil || s.m == nil || s.m.pg == nil || s.engine == nil {
		return 0, false
	}
	if s.engine.IsDeleting(t.ID) || s.isTaskBudgetEnded(t.ID) {
		return 0, false
	}
	snap, err := t.Store.PlanningSnapshot(ctx)
	if err != nil || snap.OpenGoals == 0 {
		return 0, false
	}
	count, ok := s.autonomy.TryReserveTaskExtension(t.ID, snap.Done, snap.Ready > 0 || snap.Running > 0)
	if !ok {
		return 0, false
	}
	extSec := s.autonomy.GetConfig().AutoExtendSeconds
	if extSec <= 0 {
		extSec = 1800
	}
	newTimeout, dlUnix, err := s.m.ExtendTaskTimeout(t.ID, extSec)
	if err != nil || dlUnix <= 0 {
		return 0, false
	}
	summary := fmt.Sprintf("Auto-extended task #%s by +%ds (total=%ds, ext=%d)", t.ID, extSec, newTimeout, count)
	rationale := fmt.Sprintf("Task had %d open goal(s) with active/progressing work at deadline.", snap.OpenGoals)
	s.autonomy.RecordDecision(AutonomyDecision{
		Kind:      "timeout_recovery",
		TaskID:    t.ID,
		Action:    "auto_extend",
		Summary:   summary,
		Rationale: rationale,
	})
	s.engine.emitActivity(t, db.Activity{
		Worker:  "autonomy",
		Kind:    "text",
		Summary: summary,
		Detail:  rationale,
	})
	return dlUnix, true
}

func (s *Server) reviveTimedOutTask(ctx context.Context, t *Task, force bool) (action, summary string, err error) {
	if t == nil || t.Store == nil || s.engine == nil {
		return "", "", fmt.Errorf("task store or engine unavailable")
	}
	if s.engine.IsDeleting(t.ID) {
		return "skipped", "task is being deleted", nil
	}
	if s.engine.isSettling(t.ID) {
		if force {
			return "", "", fmt.Errorf("task is currently settling")
		}
		return "skipped", "task is currently settling", nil
	}
	if s.isTaskBudgetEnded(t.ID) {
		if force {
			return "", "", fmt.Errorf("task ended due to run budget exhaustion and cannot be revived")
		}
		return "skipped", "task ended due to run budget exhaustion", nil
	}
	snap, err := t.Store.PlanningSnapshot(ctx)
	if err != nil {
		return "", "", err
	}
	if !force && snap.OpenGoals == 0 {
		return "skipped", "no open goals remaining", nil
	}
	count := 1
	if !force && s.autonomy != nil {
		if !s.autonomy.TryStartRecovery(t.ID, autonomyRecoveryCooldown) {
			return "skipped", "recovery already in flight or cooling down", nil
		}
		defer s.autonomy.FinishRecovery(t.ID)
		var ok bool
		count, ok = s.autonomy.TryReserveTimeoutRevive(t.ID)
		if !ok {
			return "skipped", "autonomous timeout revive limit reached", nil
		}
	}
	if t.TimeoutSeconds > 0 && s.m != nil && s.m.pg != nil {
		extSec := 1800
		if s.autonomy != nil && s.autonomy.GetConfig().AutoExtendSeconds > 0 {
			extSec = s.autonomy.GetConfig().AutoExtendSeconds
		}
		if t.TimeoutSeconds < extSec {
			_, _, _ = s.m.ExtendTaskTimeout(t.ID, extSec-t.TimeoutSeconds)
		}
	}
	if intents, err := t.Store.ListByKind(db.KindIntent, 100); err == nil {
		for _, n := range intents {
			if n.State == "paused" {
				_ = t.Store.SetNodeState(n.ID, "open")
			}
		}
	}
	_ = t.Store.ResetPlanningProgress(ctx)
	queued, err := s.admitTask(t, "resume")
	if err != nil {
		return "", "", err
	}
	stateWord := "running"
	if queued {
		stateWord = "queued"
	}
	summary = fmt.Sprintf("Auto-revived timed-out task #%s (%s, attempt=%d)", t.ID, stateWord, count)
	rationale := fmt.Sprintf("Task had %d open goal(s) remaining after timeout.", snap.OpenGoals)
	if s.autonomy != nil {
		s.autonomy.RecordDecision(AutonomyDecision{
			Kind:      "timeout_recovery",
			TaskID:    t.ID,
			Action:    "auto_revive",
			Summary:   summary,
			Rationale: rationale,
		})
	}
	s.engine.emitActivity(t, db.Activity{
		Worker:  "autonomy",
		Kind:    "text",
		Summary: summary,
		Detail:  rationale,
	})
	return "auto_revive", summary, nil
}

func intentPauseKind(n *db.Node) string {
	if n == nil || len(n.Payload) == 0 {
		return ""
	}
	var p struct {
		PauseKind string `json:"pause_kind"`
	}
	_ = json.Unmarshal(n.Payload, &p)
	return strings.TrimSpace(p.PauseKind)
}

func recoveryIntentIsDuplicate(intents []*db.Node, summary string) bool {
	norm := strings.ToLower(strings.Join(strings.Fields(summary), " "))
	if norm == "" {
		return false
	}
	for _, n := range intents {
		if n == nil {
			continue
		}
		var p struct {
			Summary string `json:"summary"`
		}
		if json.Unmarshal(n.Payload, &p) == nil {
			existing := strings.ToLower(strings.Join(strings.Fields(p.Summary), " "))
			if existing != "" && existing == norm {
				return true
			}
		}
	}
	return false
}

func firstOpenGoalID(ts *db.ExplorationStore) int64 {
	if ts == nil {
		return 0
	}
	goals, err := ts.ListByKind(db.KindGoal, 20)
	if err != nil {
		return 0
	}
	for _, g := range goals {
		if g != nil && g.State == "open" {
			return g.ID
		}
	}
	return 0
}
