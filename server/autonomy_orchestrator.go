package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"runtime/debug"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/llmrec"
)

const autonomyOrchestratorInterval = 30 * time.Second

type orchestratorFollowUpDecision struct {
	Action      string `json:"action"` // complete|spawn_followup
	TargetInput string `json:"target_input"`
	Rationale   string `json:"rationale"`
}

const orchestratorFollowUpPrompt = `You are the autonomous multi-task engagement orchestrator for ARTEX.
A penetration-testing task just completed ("done"). Review its goal, confirmed findings, and untested discovered assets, and decide whether a follow-up child task should be spawned automatically (e.g. a newly discovered high-value subdomain/API/pivot host that was not tested yet, or a deep post-exploitation / secondary surface follow-up).

Output strictly ONE JSON object (no markdown fence):
{"action":"complete|spawn_followup","target_input":"concise target URL/host and concrete assessment objective for the child task (required if spawn_followup)","rationale":"1-2 sentences"}

Rules:
- Choose "complete" unless there is a clear, concrete, unaddressed target/surface or high-value pivot discovered during this task.
- Never spawn a duplicate of the parent task's already-tested target or goal.
- target_input must explicitly name the target host/URL/IP and what to assess.`

func (s *Server) startAutonomyOrchestratorLoop() {
	ctx := s.ctx
	go func() {
		t := time.NewTicker(autonomyOrchestratorInterval)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				s.stepAutonomyOrchestrator(ctx)
			}
		}
	}()
}

func (s *Server) stepAutonomyOrchestrator(ctx context.Context) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("[autonomy-orchestrator] panic: %v\n%s", r, debug.Stack())
		}
	}()
	if s.autonomy == nil || !s.autonomy.Active("orchestrate") || s.m == nil || s.m.pg == nil {
		return
	}
	cfg := s.autonomy.GetConfig()
	if cfg.MaxAutoChildren <= 0 {
		return
	}

	rows, err := s.m.pg.Query(`
		SELECT id, description, goal, COALESCE(parent_ref, ''), exploration_id
		FROM tasks
		WHERE status = 'done' AND COALESCE(end_reason, '') = ''
		ORDER BY updated_at DESC
		LIMIT 10`)
	if err != nil {
		return
	}
	defer rows.Close()

	type candidate struct {
		id        int64
		desc      string
		goal      string
		parentRef string
		expID     int64
	}
	var candidates []candidate
	for rows.Next() {
		var c candidate
		if rows.Scan(&c.id, &c.desc, &c.goal, &c.parentRef, &c.expID) == nil {
			candidates = append(candidates, c)
		}
	}
	if len(candidates) == 0 {
		return
	}

	for _, c := range candidates {
		if ctx.Err() != nil {
			return
		}
		if s.autonomy.IsTaskOrchestrated(c.id) {
			continue
		}
		// Skip tasks that already spawned children (across restarts too).
		if s.taskHasSpawnedChildren(c.id) {
			s.autonomy.MarkTaskOrchestrated(c.id)
			continue
		}
		depth, rootID := s.taskLineageStats(c.id)
		if depth >= cfg.MaxOrchestrationDepth {
			s.autonomy.MarkTaskOrchestrated(c.id)
			continue
		}
		if s.countDescendantTasks(rootID) >= cfg.MaxAutoChildren {
			s.autonomy.MarkTaskOrchestrated(c.id)
			continue
		}
		if !s.autonomy.MarkTaskOrchestrated(c.id) {
			continue
		}
		// The marker is a claim, not a verdict: if the evaluation fails for a
		// transient reason (LLM timeout, planner error), release it so a later tick
		// retries instead of silently skipping the task forever now that the marker
		// is persisted rather than process-local. The retry budget stops a
		// persistent failure from re-running the evaluation on every tick.
		if s.evaluateFollowUpForTask(ctx, c.id, c.desc, c.goal, c.expID) {
			s.autonomy.ResetOrchestrationRetries(c.id)
			continue
		}
		if !s.autonomy.RetryTaskOrchestration(c.id) {
			log.Printf("[autonomy-orchestrator] task #%d: follow-up evaluation failed %d times; leaving it marked", c.id, maxOrchestrationRetries)
			continue
		}
		s.autonomy.ClearTaskOrchestrated(c.id)
	}
}

func (s *Server) taskHasSpawnedChildren(taskID int64) bool {
	if s.m == nil || s.m.pg == nil {
		return false
	}
	var cnt int
	_ = s.m.pg.QueryRow(`
		SELECT COUNT(1) FROM tasks t
		WHERE t.parent_ref = $1
		   OR EXISTS (SELECT 1 FROM task_relations r WHERE r.task_id = t.id AND r.source_task_id = $2)`,
		strconv.FormatInt(taskID, 10), taskID).Scan(&cnt)
	return cnt > 0
}

func (s *Server) taskLineageStats(taskID int64) (depth int, rootID int64) {
	rootID = taskID
	if s.m == nil || s.m.pg == nil {
		return 0, rootID
	}
	visited := map[int64]bool{taskID: true}
	cur := taskID
	for depth < 10 {
		var parentRef string
		if err := s.m.pg.QueryRow(`SELECT COALESCE(parent_ref,'') FROM tasks WHERE id=$1`, cur).Scan(&parentRef); err != nil {
			break
		}
		pid, err := strconv.ParseInt(strings.TrimSpace(parentRef), 10, 64)
		if err != nil || pid <= 0 {
			if err := s.m.pg.QueryRow(`SELECT source_task_id FROM task_relations WHERE task_id=$1 ORDER BY created_at ASC LIMIT 1`, cur).Scan(&pid); err != nil || pid <= 0 {
				break
			}
		}
		if visited[pid] {
			break
		}
		visited[pid] = true
		depth++
		rootID = pid
		cur = pid
	}
	return depth, rootID
}

func (s *Server) countDescendantTasks(rootID int64) int {
	if s.m == nil || s.m.pg == nil || rootID <= 0 {
		return 0
	}
	var cnt int
	_ = s.m.pg.QueryRow(`
		WITH RECURSIVE tree AS (
			SELECT id FROM tasks WHERE id = $1
			UNION
			SELECT t.id FROM tasks t
			JOIN tree tr ON t.parent_ref = tr.id::text
			   OR EXISTS (SELECT 1 FROM task_relations r WHERE r.task_id = t.id AND r.source_task_id = tr.id)
		)
		SELECT GREATEST(COUNT(*) - 1, 0) FROM tree`, rootID).Scan(&cnt)
	return cnt
}

func (s *Server) evaluateFollowUpForTask(ctx context.Context, taskID int64, desc, goal string, expID int64) bool {
	taskIDStr := strconv.FormatInt(taskID, 10)
	if pt, ok := s.m.Task(taskIDStr); ok && pt != nil && pt.Store != nil {
		if open, err := pt.Store.HasOpenGoal(); err == nil && open {
			return false
		}
	}
	findings, _ := s.m.pg.ListFindingsFiltered(db.FindingFilter{TaskID: taskIDStr}, 20)
	var untested []db.CoverageAsset
	if s.m.Assets() != nil {
		untested, _, _ = s.m.Assets().ListUntestedAssets(taskID, expID, "", 25, 0)
	}
	if len(findings) == 0 && len(untested) == 0 {
		return true
	}

	var sb strings.Builder
	fmt.Fprintf(&sb, "Completed Task #%d: %s\nGoal: %s\n", taskID, desc, goal)
	fmt.Fprintf(&sb, "\nFindings (%d):\n", len(findings))
	for _, f := range findings {
		fmt.Fprintf(&sb, "- [%s] %s (%s)\n", f.Severity, orDefault(f.Name, f.VulnClass), clipText(f.Summary, 160))
	}
	fmt.Fprintf(&sb, "\nUntested discovered assets (%d):\n", len(untested))
	for _, a := range untested {
		fmt.Fprintf(&sb, "- [%s] %s\n", a.Type, a.Label)
	}

	lctx, cancel := context.WithTimeout(ctx, autonomyLLMCallTimeout)
	defer cancel()
	lctx = llmrec.WithWorker(lctx, "autonomy")
	text, err := s.llmGenerate(lctx, s.autonomyProfileID(), orchestratorFollowUpPrompt, sb.String(), 2048)
	if err != nil {
		return false
	}
	dec, ok := parseFollowUpDecision(text)
	if !ok || dec.Action != "spawn_followup" || strings.TrimSpace(dec.TargetInput) == "" {
		return true
	}
	if strings.EqualFold(strings.TrimSpace(dec.TargetInput), strings.TrimSpace(goal)) {
		return true
	}

	plan, err := s.PlanAutoTask(ctx, AutoTaskRequest{
		Input:         dec.TargetInput,
		SourceTaskIDs: []string{taskIDStr},
	})
	if err != nil {
		return false
	}
	if err := goalGateCheck(plan.Goal); err != nil {
		return true
	}

	var companyIDs []int64
	if pt, ok := s.m.Task(taskIDStr); ok && pt != nil {
		companyIDs = append([]int64(nil), pt.CompanyIDs...)
	}
	cov := plan.CoverageEnabled
	rotate := plan.LLMRotate
	child, err := s.m.CreateTaskWithOptions(plan.Description, plan.Goal, db.TaskCreateOptions{
		Name:                 plan.Name,
		SourceTaskIDs:        []int64{taskID},
		CompanyIDs:           companyIDs,
		CompanyScopeByAgent:  true,
		CompanyScopeCallerID: taskID,
		LLMProfileIDs:        plan.LLMProfileIDs,
		TimeoutSeconds:       plan.TimeoutSeconds,
		PlanHeartbeatSeconds: plan.PlanHeartbeatSeconds,
		CoverageEnabled:      &cov,
		LLMRotate:            &rotate,
		Preset:               plan.Preset,
	})
	if err != nil {
		log.Printf("[autonomy-orchestrator] failed to spawn child from task #%d: %v", taskID, err)
		return false
	}
	child.ParentRef = taskIDStr
	if cid, err := strconv.ParseInt(child.ID, 10, 64); err == nil {
		_ = s.m.pg.SetParentRef(cid, taskIDStr)
	}
	s.autonomy.SetTaskStrategy(child.ID, plan.SupervisorStrategy)
	s.launchTask(child, plan.Description+" "+plan.Goal, plan.SeedFirstIntent, false)

	s.autonomy.RecordDecision(AutonomyDecision{
		Kind:      "orchestrate",
		TaskID:    child.ID,
		Action:    "spawn_followup",
		Summary:   fmt.Sprintf("Spawned follow-up task #%s from completed task #%d", child.ID, taskID),
		Rationale: dec.Rationale,
	})
	if pt, ok := s.m.Task(taskIDStr); ok && s.engine != nil {
		s.engine.emitActivity(pt, db.Activity{
			Worker:  "autonomy",
			Kind:    "text",
			Summary: fmt.Sprintf("Autonomous orchestrator spawned follow-up task #%s: %s", child.ID, plan.Name),
			Detail:  dec.Rationale,
		})
	}
	return true
}

func parseFollowUpDecision(text string) (orchestratorFollowUpDecision, bool) {
	var dec orchestratorFollowUpDecision
	s := strings.TrimSpace(stripCodeFence(text))
	if i := strings.Index(s, "{"); i >= 0 {
		if j := strings.LastIndex(s, "}"); j > i {
			s = s[i : j+1]
		}
	}
	if err := json.Unmarshal([]byte(s), &dec); err != nil {
		return orchestratorFollowUpDecision{}, false
	}
	dec.Action = strings.ToLower(strings.TrimSpace(dec.Action))
	if dec.Action != "complete" && dec.Action != "spawn_followup" {
		return orchestratorFollowUpDecision{}, false
	}
	return dec, true
}
