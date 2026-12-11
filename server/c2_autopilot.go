package server

// c2_autopilot.go — C2 AI autopilot: continuous analyze -> decide -> execute loop.
//   POST /api/tools/c2/autopilot/start   start (specify beacon + goal + boundaries)
//   POST /api/tools/c2/autopilot/stop    stop
//   GET  /api/tools/c2/autopilot/status  status (current round / executed actions / graph node count)

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"
)

// AutopilotState is the global autopilot state.
type AutopilotState struct {
	mu        sync.Mutex
	Running   bool              `json:"running"`
	SessionID string            `json:"session_id"`
	Goal      string            `json:"goal"`
	Round     int               `json:"round"`
	MaxRounds int               `json:"max_rounds"`
	CoolDown  int               `json:"cooldown_sec"`
	Actions   []AutopilotAction `json:"actions"`
	StartedAt string            `json:"started_at"`
	cancel    context.CancelFunc
}

// AutopilotAction is one step executed by the AI autopilot.
type AutopilotAction struct {
	Round  int    `json:"round"`
	Cmd    string `json:"cmd"`
	Label  string `json:"label"`
	Output string `json:"output"`
	OK     bool   `json:"ok"`
	Reason string `json:"reason"`
}

var autopilot = &AutopilotState{MaxRounds: 10, CoolDown: 5}

// autopilotPrompt is the AI autopilot system prompt.
const autopilotPrompt = `You are an autonomous red-team AI. The current attack chain graph is as follows:

%s

The goal is: %s

%d rounds executed, %d rounds remaining.

Decide the next action. Output strict JSON:
[{"cmd":"command to execute","label":"short label","reason":"decision rationale","type":"cmd|asset|cred|lateral|ai_insight"}]

Rules:
1. At most 2 commands per round
2. If the graph already contains "information gathering" nodes, do not repeat basic reconnaissance such as uname/id
3. Preferred order: privilege escalation checks -> credential harvesting -> internal network discovery -> lateral movement
4. If root privileges and credentials have already been obtained, move on to lateral movement or data collection
5. If no valuable next step can be identified, output [] and explain why
6. Commands in English, labels and reasons in English

` + c2UntrustedGraphRule + `

` + c2JSONTail

// POST /api/tools/c2/autopilot/start — Start the autopilot.
func (s *Server) autopilotStart(w http.ResponseWriter, r *http.Request) {
	var b struct {
		SessionID string `json:"session_id"`
		Goal      string `json:"goal"`
		MaxRounds int    `json:"max_rounds"`
		CoolDown  int    `json:"cooldown_sec"`
	}
	if err := json.NewDecoder(r.Body).Decode(&b); err != nil || b.SessionID == "" {
		writeErr(w, 400, "session_id is required")
		return
	}
	if b.Goal == "" {
		b.Goal = "Penetrate the internal network as deeply as possible and collect credentials and sensitive data"
	}
	if b.MaxRounds <= 0 || b.MaxRounds > 50 {
		b.MaxRounds = 10
	}
	if b.CoolDown < 3 {
		b.CoolDown = 5
	}

	autopilot.mu.Lock()
	if autopilot.Running {
		autopilot.mu.Unlock()
		writeErr(w, 409, "autopilot already running (session_id="+autopilot.SessionID+") — stop it before starting again")
		return
	}
	autopilot.Running = true
	autopilot.SessionID = b.SessionID
	autopilot.Goal = b.Goal
	autopilot.Round = 0
	autopilot.MaxRounds = b.MaxRounds
	autopilot.CoolDown = b.CoolDown
	autopilot.Actions = nil
	autopilot.StartedAt = time.Now().Format("15:04:05")
	ctx, cancel := context.WithCancel(context.Background())
	autopilot.cancel = cancel
	autopilot.mu.Unlock()

	// Start the loop
	go s.autopilotLoop(ctx, b.SessionID, b.Goal)

	writeJSON(w, 200, map[string]any{"data": map[string]any{
		"running": true, "session_id": b.SessionID, "goal": b.Goal,
		"max_rounds": b.MaxRounds, "cooldown_sec": b.CoolDown,
	}})
}

// POST /api/tools/c2/autopilot/stop — Stop.
func (s *Server) autopilotStop(w http.ResponseWriter, r *http.Request) {
	autopilot.mu.Lock()
	defer autopilot.mu.Unlock()
	if autopilot.cancel != nil {
		autopilot.cancel()
	}
	autopilot.Running = false
	total := len(autopilot.Actions)
	okCount := 0
	for _, a := range autopilot.Actions {
		if a.OK {
			okCount++
		}
	}
	writeJSON(w, 200, map[string]any{"data": map[string]any{
		"running": false, "total_actions": total, "ok_actions": okCount,
		"rounds_completed": autopilot.Round,
	}})
}

// GET /api/tools/c2/autopilot/status — Status.
func (s *Server) autopilotStatus(w http.ResponseWriter, r *http.Request) {
	autopilot.mu.Lock()
	defer autopilot.mu.Unlock()
	writeJSON(w, 200, map[string]any{"data": autopilot})
}

// autopilotLoop is the main autopilot loop.
func (s *Server) autopilotLoop(ctx context.Context, sessionID, goal string) {
	defer func() {
		autopilot.mu.Lock()
		autopilot.Running = false
		autopilot.mu.Unlock()
		s.c2NotifyGraph(sessionID) // Notify the frontend of the graph update
	}()

	for round := 1; round <= autopilot.MaxRounds; round++ {
		select {
		case <-ctx.Done():
			return
		default:
		}

		autopilot.mu.Lock()
		autopilot.Round = round
		autopilot.mu.Unlock()

		// 1) Fetch the graph context
		graphCtx := s.c2GraphContext(sessionID)

		// 2) AI decision
		remaining := autopilot.MaxRounds - round
		// 2) AI decision — the untrusted-data rule is appended to the user prompt
		// here rather than inside the Sprintf format string: the autopilotPrompt
		// must stay free of '%' verbs so a '%' inside the operator's goal cannot
		// become a format verb.
		prompt := fmt.Sprintf(autopilotPrompt, graphCtx, goal, round-1, remaining)

		plan, err := s.autopilotPlan(ctx, prompt)
		if err != nil {
			time.Sleep(time.Duration(autopilot.CoolDown) * time.Second)
			continue
		}

		// Parse the plan
		type planItem struct {
			Cmd    string `json:"cmd"`
			Label  string `json:"label"`
			Reason string `json:"reason"`
			Type   string `json:"type"`
		}
		var items []planItem
		if err := json.Unmarshal([]byte(plan), &items); err != nil || len(items) == 0 {
			// AI had no suggestions — cool down and continue
			time.Sleep(time.Duration(autopilot.CoolDown) * time.Second)
			continue
		}

		// 3) Execute
		rootID := s.c2GetOrCreateRoot(sessionID)
		for _, item := range items {
			select {
			case <-ctx.Done():
				return
			default:
			}
			if item.Cmd == "" {
				continue
			}

			// Create the graph node
			var nodeID int64
			s.m.PG().QueryRow(`INSERT INTO c2_graph_nodes (session_id, parent_id, node_type, label, detail, status)
				VALUES ($1,$2,$3,$4,'','running') RETURNING id`,
				sessionID, &rootID, item.Type, item.Label).Scan(&nodeID)

			// Audit AI-initiated C2 exec and enforce hard-destructive + intercept guardrails.
			if allowed, reason := s.checkC2AutopilotCommand(ctx, item.Cmd); !allowed {
				s.c2Audit(sessionID, "", "ai_exec_blocked", item.Cmd+" | "+reason)
				_, _ = s.m.PG().Exec("UPDATE c2_graph_nodes SET detail=$1, status=$2 WHERE id=$3", "BLOCKED: "+reason, "blocked", nodeID)
				action := AutopilotAction{
					Round: round, Cmd: item.Cmd, Label: item.Label,
					Output: "BLOCKED: " + reason, OK: false, Reason: item.Reason,
				}
				autopilot.mu.Lock()
				autopilot.Actions = append(autopilot.Actions, action)
				autopilot.mu.Unlock()
				s.c2NotifyTaskResult(sessionID, fmt.Sprintf("%d", nodeID), "BLOCKED: "+reason)
				continue
			}
			s.c2Audit(sessionID, "", "ai_exec", item.Cmd)

			// Execute
			output, err := s.c2ExecAndWaitCtx(ctx, sessionID, item.Cmd)

			status := "done"
			out := truncateStr(output, 4000)
			if err != nil {
				status = "failed"
				out = err.Error()
			}
			_, _ = s.m.PG().Exec("UPDATE c2_graph_nodes SET detail=$1, status=$2 WHERE id=$3", out, status, nodeID)

			action := AutopilotAction{
				Round: round, Cmd: item.Cmd, Label: item.Label,
				Output: truncateStr(out, 200), OK: err == nil, Reason: item.Reason,
			}
			autopilot.mu.Lock()
			autopilot.Actions = append(autopilot.Actions, action)
			autopilot.mu.Unlock()

			// Automatic finding analysis
			if err == nil && c2ShouldAnalyze(output) {
				go s.c2AnalyzeAndReport(context.Background(), sessionID, "", item.Cmd, output)
			}

			// SSE notification
			s.c2NotifyTaskResult(sessionID, fmt.Sprintf("%d", nodeID), out)
		}

		// Notify the graph update
		s.c2NotifyGraph(sessionID)

		// Cool down
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Duration(autopilot.CoolDown) * time.Second):
		}
	}
}

// autopilotPlan performs AI planning (reuses the LLM infrastructure).
func (s *Server) autopilotPlan(ctx context.Context, prompt string) (string, error) {
	profileID := s.reviewerProfileID()
	if profileID == 0 {
		if p, err := s.m.pg.ActiveProfile(); err == nil && p != nil {
			profileID = p.ID
		}
	}
	prov, llmCfg, ok := s.providerForProfile(profileID)
	if !ok {
		return "", fmt.Errorf("LLM unavailable")
	}
	ctx2, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	return streamCollectText(ctx2, prov, "You are an autonomous red-team AI commander.", prompt, collectBudget(llmCfg, defaultCollectMaxTokens))
}

// ---- AI exploit chain inference ----

// POST /api/tools/c2/autopilot/chain — AI analyzes combined attack paths across multiple findings.
func (s *Server) autopilotChain(w http.ResponseWriter, r *http.Request) {
	var b struct {
		SessionID string `json:"session_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&b); err != nil || b.SessionID == "" {
		writeErr(w, 400, "session_id is required")
		return
	}

	// Fetch the graph context for this session
	graphCtx := s.c2GraphContext(b.SessionID)

	chainPrompt := `Analyze the following attack chain graph and identify composable attack paths:

` + graphCtx + `

Output JSON:
{
  "chains": [
    {
      "name": "attack chain name",
      "steps": ["step 1", "step 2", "step 3"],
      "impact": "impact description",
      "severity": "critical|high|medium"
    }
  ],
  "next_move": "recommended optimal next action"
}

Rules:
1. Identify vulnerabilities that can be combined (e.g. SQL injection file read + file write = RCE)
2. Identify lateral movement opportunities (credentials + reachable internal network = lateral movement)
3. Every chain must contain an explicit sequence of steps
4. At most 3 chains

Output JSON only.`

	profileID := s.reviewerProfileID()
	if profileID == 0 {
		if p, err := s.m.pg.ActiveProfile(); err == nil && p != nil {
			profileID = p.ID
		}
	}
	prov, llmCfg, ok := s.providerForProfile(profileID)
	if !ok {
		writeErr(w, 502, "LLM unavailable")
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	result, err := streamCollectText(ctx, prov, chainPrompt, "Analyze the attack chain:", collectBudget(llmCfg, defaultCollectMaxTokens))
	if err != nil {
		writeErr(w, 502, "AI failed: "+err.Error())
		return
	}

	// Strip code fences
	result = strings.TrimSpace(result)
	if i := strings.Index(result, "{"); i >= 0 {
		if j := strings.LastIndex(result, "}"); j > i {
			result = result[i : j+1]
		}
	}

	var chainResult map[string]any
	if err := json.Unmarshal([]byte(result), &chainResult); err != nil {
		writeJSON(w, 200, map[string]any{"data": map[string]any{"raw": result}})
		return
	}
	writeJSON(w, 200, map[string]any{"data": chainResult})
}

// ---- Fingerprint -> payload auto-matching ----

// POST /api/tools/c2/autopilot/match — Detect the target environment and recommend the best payload.
func (s *Server) autopilotMatch(w http.ResponseWriter, r *http.Request) {
	var b struct {
		SessionID string `json:"session_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&b); err != nil || b.SessionID == "" {
		writeErr(w, 400, "session_id is required")
		return
	}

	// Detect the target environment through the beacon
	envCheck, err := s.c2ExecAndWaitCtx(r.Context(), b.SessionID,
		"which php java python3 node aspnet 2>/dev/null; php -v 2>/dev/null | head -1; java -version 2>&1 | head -1; uname -m")
	if err != nil {
		writeErr(w, 502, "environment detection failed: "+err.Error())
		return
	}

	// Analyze the environment and recommend
	type recommendation struct {
		ScriptType string `json:"script_type"`
		Encoder    string `json:"encoder"`
		Reason     string `json:"reason"`
	}
	var recs []recommendation
	lower := strings.ToLower(envCheck)

	if strings.Contains(lower, "php") {
		if strings.Contains(lower, "openssl") {
			recs = append(recs, recommendation{ScriptType: "php", Encoder: "aes", Reason: "PHP + OpenSSL detected; recommend the Behinder AES protocol (encrypted traffic)"})
		}
		recs = append(recs, recommendation{ScriptType: "php", Encoder: "raw", Reason: "PHP environment can use the AntSword raw protocol (best compatibility)"})
	}
	if strings.Contains(lower, "java") || strings.Contains(lower, "openjdk") {
		recs = append(recs, recommendation{ScriptType: "jsp", Encoder: "aes", Reason: "Java detected; recommend JSP + AES"})
	}
	if strings.Contains(lower, "python3") {
		recs = append(recs, recommendation{ScriptType: "py", Encoder: "raw", Reason: "Python3 detected"})
	}
	if strings.Contains(lower, "node") {
		recs = append(recs, recommendation{ScriptType: "node", Encoder: "aes", Reason: "Node.js detected"})
	}
	if len(recs) == 0 {
		recs = append(recs, recommendation{ScriptType: "php", Encoder: "raw", Reason: "No specific environment detected; default to PHP + raw"})
	}

	writeJSON(w, 200, map[string]any{"data": map[string]any{
		"env":             truncateStr(envCheck, 300),
		"recommendations": recs,
	}})
}

// ---- AI report enhancement ----

// POST /api/tools/c2/autopilot/report — AI analyzes all findings and generates an executive summary.
func (s *Server) autopilotReport(w http.ResponseWriter, r *http.Request) {
	var b struct {
		SessionID string `json:"session_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&b); err != nil || b.SessionID == "" {
		writeErr(w, 400, "session_id is required")
		return
	}

	// Fetch graph nodes (including all findings)
	graphCtx := s.c2GraphContext(b.SessionID)

	reportPrompt := `Based on the following attack chain graph, generate a professional penetration test report summary.

` + graphCtx + `

Generate a Markdown report containing:

## Executive Summary
(2-3 sentences summarizing the attack outcome and risk level)

## Attack Path
(describe the timeline of how the attacker went from initial access to the final objective)

## Findings
| Severity | Finding | Impact | Recommendation |
|--------|------|------|------|
(list all findings, sorted by severity)

## Remediation Priority
1. [P0] Most urgent...
2. [P1] ...
3. [P2] ...
`

	profileID := s.reviewerProfileID()
	if profileID == 0 {
		if p, err := s.m.pg.ActiveProfile(); err == nil && p != nil {
			profileID = p.ID
		}
	}
	prov, llmCfg, ok := s.providerForProfile(profileID)
	if !ok {
		writeErr(w, 502, "LLM unavailable")
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	report, err := streamCollectText(ctx, prov, reportPrompt, "Generate the report:", collectBudget(llmCfg, defaultCollectMaxTokens))
	if err != nil {
		writeErr(w, 502, "AI report generation failed: "+err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"data": map[string]any{"report": report}})
}

// c2ExecAndWaitCtx is the context-aware exec-and-wait (used inside goroutines).
func (s *Server) c2ExecAndWaitCtx(ctx context.Context, sessionID, cmd string) (string, error) {
	tid, err := c2Client().EnqueueTask(ctx, sessionID, "exec", map[string]any{"cmd": cmd})
	if err != nil {
		return "", err
	}
	if tid == "" {
		return "", fmt.Errorf("no taskId")
	}
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(600 * time.Millisecond):
		}
		tasks, err := c2Client().ListTasks(ctx, sessionID, nil)
		if err != nil {
			continue
		}
		for _, t := range tasks {
			m, ok := t.(map[string]any)
			if !ok {
				continue
			}
			id, _ := m["id"].(string)
			if id != tid {
				continue
			}
			if out, _ := m["output"].(string); out != "" {
				return out, nil
			}
			if st, _ := m["status"].(string); st == "done" || st == "completed" {
				return "", nil
			}
		}
	}
	return "", fmt.Errorf("30s timeout")
}

func (s *Server) checkC2AutopilotCommand(ctx context.Context, cmd string) (bool, string) {
	cmdInput, _ := json.Marshal(map[string]string{"command": cmd})
	if hit, why := matchesHardDestructiveGuard("Bash", cmdInput); hit {
		return false, why
	}
	if s != nil && s.m != nil && s.m.interceptor != nil {
		if dec, ok := s.m.interceptor.MatchBuiltin("Bash", cmdInput); ok {
			return false, dec.Message
		}
		if dec, ok := s.m.interceptor.Match("Bash", cmdInput); ok {
			switch dec.Action {
			case "deny":
				return false, dec.Message
			case "ask":
				if handled, allowed, reason := s.resolveAutoAsk(ctx, dec, "Bash", cmdInput); handled && allowed {
					return true, ""
				} else if handled {
					return false, reason
				}
				return false, "c2 autopilot requires approval for: " + dec.Message
			}
		}
	}
	return true, ""
}
