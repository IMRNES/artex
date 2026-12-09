package server

// c2_graph.go — C2 attack chain graph + AI driving (inspired by oktos GoalManagement + the FORANG exploration graph):
//   nodes=beacon/cmd/asset/cred/lateral/ai_insight, edges=executed/discovered/moved/escalated
//   GET  /api/tools/c2/graph?session_id=     graph data (nodes+edges tree structure)
//   POST /api/tools/c2/graph/node            add a node (AI or manual)
//   POST /api/tools/c2/graph/edge            add an edge
//   DELETE /api/tools/c2/graph/{session_id}  clear the graph
//   POST /api/tools/c2/ai                    AI driving: natural language -> plan -> execute -> create nodes
//   GET  /api/tools/c2/ai/suggestions        AI suggests the next step (based on graph context)

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// ensureC2GraphTables creates tables idempotently (a fallback beyond schema.sql).
func (s *Server) ensureC2GraphTables() {
	_, _ = s.m.PG().Exec(`CREATE TABLE IF NOT EXISTS c2_graph_nodes (
		id BIGSERIAL PRIMARY KEY,
		session_id TEXT NOT NULL DEFAULT '',
		parent_id BIGINT,
		node_type TEXT NOT NULL DEFAULT 'cmd',
		label TEXT NOT NULL DEFAULT '',
		detail TEXT NOT NULL DEFAULT '',
		status TEXT NOT NULL DEFAULT 'done',
		created_at TIMESTAMPTZ NOT NULL DEFAULT now()
	)`)
	_, _ = s.m.PG().Exec(`CREATE TABLE IF NOT EXISTS c2_graph_edges (
		id BIGSERIAL PRIMARY KEY,
		session_id TEXT NOT NULL DEFAULT '',
		from_node BIGINT NOT NULL,
		to_node BIGINT NOT NULL,
		edge_type TEXT NOT NULL DEFAULT 'executed'
	)`)
}

// C2GraphNode is a graph node.
type C2GraphNode struct {
	ID        int64          `json:"id"`
	SessionID string         `json:"session_id"`
	ParentID  *int64         `json:"parent_id"`
	Type      string         `json:"node_type"`
	Label     string         `json:"label"`
	Detail    string         `json:"detail"`
	Status    string         `json:"status"`
	CreatedAt string         `json:"created_at"`
	Children  []*C2GraphNode `json:"children,omitempty"`
}

// GET /api/tools/c2/graph?session_id= — Graph data (tree structure + flat edges).
func (s *Server) c2GraphGet(w http.ResponseWriter, r *http.Request) {
	s.ensureC2GraphTables()
	sid := r.URL.Query().Get("session_id")
	if sid == "" {
		writeErr(w, 400, "session_id is required")
		return
	}
	// Read all nodes
	rows, err := s.m.PG().Query(`SELECT id, session_id, parent_id, node_type, label, detail, status, created_at
		FROM c2_graph_nodes WHERE session_id=$1 ORDER BY id`, sid)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	defer rows.Close()
	nodeMap := map[int64]*C2GraphNode{}
	var roots []*C2GraphNode
	for rows.Next() {
		n := &C2GraphNode{}
		var pid sql.NullInt64
		var ts sql.NullTime
		if err := rows.Scan(&n.ID, &n.SessionID, &pid, &n.Type, &n.Label, &n.Detail, &n.Status, &ts); err != nil {
			continue
		}
		if pid.Valid {
			v := pid.Int64
			n.ParentID = &v
		}
		if ts.Valid {
			n.CreatedAt = ts.Time.Format("15:04:05")
		}
		nodeMap[n.ID] = n
		if n.ParentID == nil {
			roots = append(roots, n)
		}
	}
	// Assemble the tree
	for _, n := range nodeMap {
		if n.ParentID != nil {
			if p, ok := nodeMap[*n.ParentID]; ok {
				p.Children = append(p.Children, n)
			}
		}
	}
	writeJSON(w, 200, map[string]any{"data": roots})
}

// POST /api/tools/c2/graph/node — Add a node (returns the id).
func (s *Server) c2GraphNodeAdd(w http.ResponseWriter, r *http.Request) {
	s.ensureC2GraphTables()
	var b struct {
		SessionID string `json:"session_id"`
		ParentID  *int64 `json:"parent_id"`
		Type      string `json:"node_type"`
		Label     string `json:"label"`
		Detail    string `json:"detail"`
		Status    string `json:"status"`
	}
	if err := json.NewDecoder(r.Body).Decode(&b); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	if b.SessionID == "" {
		writeErr(w, 400, "session_id is required")
		return
	}
	if b.Type == "" {
		b.Type = "cmd"
	}
	if b.Status == "" {
		b.Status = "done"
	}
	var id int64
	err := s.m.PG().QueryRow(`INSERT INTO c2_graph_nodes (session_id, parent_id, node_type, label, detail, status)
		VALUES ($1,$2,$3,$4,$5,$6) RETURNING id`,
		b.SessionID, b.ParentID, b.Type, truncateStr(b.Label, 200), truncateStr(b.Detail, 4000), b.Status).Scan(&id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"data": map[string]any{"id": id}})
}

// POST /api/tools/c2/graph/edge — Add an edge.
func (s *Server) c2GraphEdgeAdd(w http.ResponseWriter, r *http.Request) {
	s.ensureC2GraphTables()
	var b struct {
		SessionID string `json:"session_id"`
		FromNode  int64  `json:"from_node"`
		ToNode    int64  `json:"to_node"`
		EdgeType  string `json:"edge_type"`
	}
	if err := json.NewDecoder(r.Body).Decode(&b); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	if b.EdgeType == "" {
		b.EdgeType = "executed"
	}
	_, err := s.m.PG().Exec(`INSERT INTO c2_graph_edges (session_id, from_node, to_node, edge_type)
		VALUES ($1,$2,$3,$4)`, b.SessionID, b.FromNode, b.ToNode, b.EdgeType)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// DELETE /api/tools/c2/graph/{session_id} — Clear the graph.
func (s *Server) c2GraphClear(w http.ResponseWriter, r *http.Request) {
	sid := r.PathValue("session_id")
	if sid == "" {
		writeErr(w, 400, "bad session_id")
		return
	}
	_, _ = s.m.PG().Exec("DELETE FROM c2_graph_edges WHERE session_id=$1", sid)
	_, _ = s.m.PG().Exec("DELETE FROM c2_graph_nodes WHERE session_id=$1", sid)
	writeJSON(w, 200, map[string]any{"ok": true})
}

// ---- AI driving ----

// c2AISystemPrompt is the system prompt for AI-driven C2.
const c2AISystemPrompt = `You are a C2 post-exploitation AI commander. Based on the current attack chain graph context and the user instruction, plan the next actions.

Rules:
1. Output a strict JSON array, each element being a command to execute plus its graph node info:
[{"cmd":"command to execute","label":"short label","type":"cmd|asset|cred|lateral|ai_insight","reason":"why this command is executed"}]
2. At most 3 commands (execute conservatively, do not run everything at once)
3. Build on existing graph nodes (avoid repeating the same reconnaissance)
4. Labels in English, commands in English
5. If the user is asking an analytical question (not requesting command execution), output an empty array []

` + c2UntrustedGraphRule + `

` + c2JSONTail

// POST /api/tools/c2/ai — AI driving: natural language instruction -> plan -> execute -> create graph nodes.
func (s *Server) c2AIDrive(w http.ResponseWriter, r *http.Request) {
	s.ensureC2GraphTables()
	var b struct {
		SessionID   string `json:"session_id"`
		Instruction string `json:"instruction"` // natural language instruction
	}
	if err := json.NewDecoder(r.Body).Decode(&b); err != nil || b.SessionID == "" || b.Instruction == "" {
		writeErr(w, 400, "session_id and instruction are required")
		return
	}

	// AI planning (injects knowledge base experience + graph context)
	plan, err := s.c2AIPlanWithKB(b.SessionID, b.Instruction)
	if err != nil {
		writeErr(w, 502, "AI planning failed: "+err.Error())
		return
	}

	// 3) Execute and create nodes
	type planItem struct {
		Cmd    string `json:"cmd"`
		Label  string `json:"label"`
		Type   string `json:"type"`
		Reason string `json:"reason"`
	}
	var items []planItem
	if err := json.Unmarshal([]byte(plan), &items); err != nil {
		// AI output is not JSON — return it as-is (analytical question)
		writeJSON(w, 200, map[string]any{"data": map[string]any{"ai_reply": plan, "executed": 0}})
		return
	}

	// Find the root node (beacon node) or create it
	rootID := s.c2GetOrCreateRoot(b.SessionID)

	type execResult struct {
		NodeID int64  `json:"node_id"`
		Cmd    string `json:"cmd"`
		Label  string `json:"label"`
		Output string `json:"output"`
		Reason string `json:"reason"`
		OK     bool   `json:"ok"`
	}
	results := []execResult{}

	for _, item := range items {
		if item.Cmd == "" {
			continue
		}
		// Create the node (pending)
		var nodeID int64
		s.m.PG().QueryRow(`INSERT INTO c2_graph_nodes (session_id, parent_id, node_type, label, detail, status)
			VALUES ($1,$2,$3,$4,'','running') RETURNING id`,
			b.SessionID, &rootID, item.Type, item.Label).Scan(&nodeID)

		// Execute
		output, err := s.c2ExecAndWait(r, b.SessionID, item.Cmd)

		// Update the node
		status := "done"
		out := truncateStr(output, 4000)
		if err != nil {
			status = "failed"
			out = err.Error()
		}
		_, _ = s.m.PG().Exec("UPDATE c2_graph_nodes SET detail=$1, status=$2 WHERE id=$3",
			out, status, nodeID)

		results = append(results, execResult{NodeID: nodeID, Cmd: item.Cmd, Label: item.Label, Output: out, Reason: item.Reason, OK: err == nil})
		s.c2Audit(b.SessionID, "", "ai_exec", fmt.Sprintf("%s → %s", item.Label, item.Cmd))
		// AI analysis output -> automatically identify security issues -> submit to the vulnerability platform
		go s.c2AnalyzeAndReport(context.Background(), b.SessionID, "", item.Cmd, out)
	}

	writeJSON(w, 200, map[string]any{"data": map[string]any{
		"plan": items, "executed": len(results), "results": results,
	}})
}

// c2GraphContext builds a graph context summary (existing node list, for AI decisions).
func (s *Server) c2GraphContext(sessionID string) string {
	rows, err := s.m.PG().Query(`SELECT node_type, label, status, COALESCE(detail,'')
		FROM c2_graph_nodes WHERE session_id=$1 ORDER BY id DESC LIMIT 20`, sessionID)
	if err != nil {
		return "(empty graph)"
	}
	defer rows.Close()
	var sb strings.Builder
	sb.WriteString("Existing attack chain nodes (latest 20):\n")
	for rows.Next() {
		var t, l, st, d string
		if rows.Scan(&t, &l, &st, &d) == nil {
			sb.WriteString(fmt.Sprintf("- [%s/%s] %s: %s\n", t, st, l, truncateStr(d, 100)))
		}
	}
	if sb.Len() < 30 {
		sb.WriteString("(no nodes yet — initial stage)")
	}
	return sb.String()
}

// c2AIPlan calls the LLM to plan commands.
func (s *Server) c2AIPlan(graphCtx, instruction string) (string, error) {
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
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	userPrompt := fmt.Sprintf("Current graph context:\n%s\n\nUser instruction: %s\n\n%s\n\nPlan the commands to execute:", graphCtx, instruction, c2UntrustedGraphRule)
	return streamCollectText(ctx, prov, c2AISystemPrompt, userPrompt, collectBudget(llmCfg, defaultCollectMaxTokens))
}

// c2GetOrCreateRoot gets or creates the beacon root node.
func (s *Server) c2GetOrCreateRoot(sessionID string) int64 {
	var id int64
	err := s.m.PG().QueryRow(`SELECT id FROM c2_graph_nodes WHERE session_id=$1 AND node_type='beacon' LIMIT 1`).Scan(&id)
	if err == nil {
		return id
	}
	s.m.PG().QueryRow(`INSERT INTO c2_graph_nodes (session_id, node_type, label, detail, status)
		VALUES ($1,'beacon','Beacon session','initial access point','done') RETURNING id`, sessionID).Scan(&id)
	return id
}

// c2GraphAction records manual panel actions in the graph (exec/plugin/collection/scheduled task/network probe).
// Previously the graph only recorded AI autopilot paths — manual operations never entered the graph, leaving the chain graph always empty.
func (s *Server) c2GraphAction(sessionID, action, label, output string, ok bool) {
	rootID := s.c2GetOrCreateRoot(sessionID)
	status := "done"
	if !ok {
		status = "failed"
	}
	s.m.PG().QueryRow(`INSERT INTO c2_graph_nodes (session_id, parent_id, node_type, label, detail, status)
		VALUES ($1,$2,$3,$4,$5,$6) RETURNING id`,
		sessionID, rootID, action, truncateStr(label, 120), truncateStr(output, 4000), status)
}

// GET /api/tools/c2/ai/suggestions?session_id= — AI suggests the next step.
func (s *Server) c2AISuggest(w http.ResponseWriter, r *http.Request) {
	s.ensureC2GraphTables()
	sid := r.URL.Query().Get("session_id")
	if sid == "" {
		writeErr(w, 400, "session_id is required")
		return
	}
	ctxText := s.c2GraphContext(sid)
	prompt := fmt.Sprintf("%s\n\n%s\n\nSuggest the 3 most valuable next commands (same format as the rules):", ctxText, c2UntrustedGraphRule)
	result, err := s.c2AIPlan(ctxText, prompt)
	if err != nil {
		writeErr(w, 502, "AI failed: "+err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"data": map[string]any{"suggestions": result}})
}
