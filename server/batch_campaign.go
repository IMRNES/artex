package server

// batch_campaign.go — batch asset penetration testing (integrated into the task module):
//   Switch to "batch mode" in the new-task drawer on the task page → multiple URLs → one standard task per target
//
//   POST /api/batch/create          create a batch (multiple targets → fingerprint → tasks; tasks appear in the standard task list)
//   GET  /api/batch/{id}            campaign detail (task progress + findings summary)

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// ensureBatchTables creates the tables idempotently.
func (s *Server) ensureBatchTables() {
	_, _ = s.m.PG().Exec(`CREATE TABLE IF NOT EXISTS batch_campaigns (
		id BIGSERIAL PRIMARY KEY,
		name TEXT NOT NULL DEFAULT '',
		goal_template TEXT NOT NULL DEFAULT '',
		targets JSONB NOT NULL DEFAULT '[]',
		status TEXT NOT NULL DEFAULT 'pending',
		created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
		updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
	)`)
}

// BatchTarget is one batch target.
type BatchTarget struct {
	URL         string `json:"url"`
	Fingerprint string `json:"fingerprint,omitempty"`
	TaskID      *int64 `json:"task_id,omitempty"`
	Status      string `json:"status"`
}

// POST /api/batch/create — create tasks in bulk (one standard task per target, shown in the task list).
func (s *Server) batchCreate(w http.ResponseWriter, r *http.Request) {
	s.ensureBatchTables()
	var b struct {
		Name            string   `json:"name"`
		Targets         []string `json:"targets"`
		GoalTemplate    string   `json:"goal_template"`
		CompanyIDs      []int64  `json:"company_ids,omitempty"`
		CategoryID      *int64   `json:"category_id,omitempty"`
		Preset          string   `json:"preset,omitempty"`
		TargetGate      *bool    `json:"target_gate,omitempty"`
		TimeoutSeconds  int      `json:"timeout_seconds,omitempty"`
		SkipFingerprint bool     `json:"skip_fingerprint,omitempty"`
	}
	if err := json.NewDecoder(r.Body).Decode(&b); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	if len(b.Targets) == 0 {
		writeErr(w, 400, "targets must not be empty")
		return
	}
	if len(b.Targets) > 100 {
		writeErr(w, 400, "at most 100 targets per batch")
		return
	}
	if err := s.checkSandboxReady(r.Context()); err != nil {
		writeErr(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	companyIDs, err := db.NormalizeTaskCompanyIDs(b.CompanyIDs)
	if err != nil {
		writeErr(w, 400, fmt.Sprintf("invalid linked companies: at most %d valid companies may be selected", db.MaxTaskCompanyCount))
		return
	}
	if b.Name == "" {
		b.Name = fmt.Sprintf("Batch %s (%d targets)", time.Now().Format("01-02 15:04"), len(b.Targets))
	}
	if b.GoalTemplate == "" {
		b.GoalTemplate = `Perform a penetration test against the target {URL} and find as many high-severity vulnerabilities as possible.
Fingerprint: {FINGERPRINT}
Prioritise checking for unauthenticated access / default credentials / known vulnerabilities. Submit findings with report_finding.`
	}

	targets := make([]BatchTarget, 0, len(b.Targets))
	for _, u := range b.Targets {
		u = strings.TrimSpace(u)
		if u != "" {
			targets = append(targets, BatchTarget{URL: u, Status: "pending"})
		}
	}
	if len(targets) == 0 {
		writeErr(w, 400, "targets must not be empty")
		return
	}
	sampleGoal := strings.ReplaceAll(strings.ReplaceAll(b.GoalTemplate, "{URL}", targets[0].URL), "{FINGERPRINT}", "")
	if err := goalGateCheck(sampleGoal); err != nil {
		writeErr(w, 400, err.Error())
		return
	}

	// Only run panel-host fingerprinting when sandbox is not required and target_gate is not enabled.
	runHostFingerprint := !b.SkipFingerprint && !agent.SandboxRequired() && (b.TargetGate == nil || !*b.TargetGate)
	if runHostFingerprint {
		type fpResult struct {
			idx int
			fp  string
		}
		ch := make(chan fpResult, len(targets))
		sem := make(chan struct{}, 10)
		for i, t := range targets {
			go func(i int, url string) {
				sem <- struct{}{}
				defer func() { <-sem }()
				fp, err := s.doFingerprint(r.Context(), url)
				tag := ""
				if err == nil && fp != nil {
					tag = fp.Fingerprint
					// Store the fingerprint in all three places (same as /api/tools/fingerprint):
					// assets + dict(fingerprint) dictionary + KB experience
					_, _ = s.m.PG().Exec(`INSERT INTO assets (type, value, source, metadata)
						VALUES ('service', $1, 'fingerprint', $2) ON CONFLICT DO NOTHING`, url, fp.Fingerprint)
					s.fingerprintToDict(fp)
				}
				ch <- fpResult{idx: i, fp: tag}
			}(i, t.URL)
		}
		for range targets {
			res := <-ch
			targets[res.idx].Fingerprint = res.fp
		}
	}

	// Create tasks: must go through Manager.CreateTaskWithOptions + launchTask (exactly like the task page),
	// a bare SQL INSERT only writes the row without registering it in memory, so the engine never runs it
	// (the root cause of tokens=0, findings=0).
	created := 0
	for i := range targets {
		goal := strings.ReplaceAll(b.GoalTemplate, "{URL}", targets[i].URL)
		goal = strings.ReplaceAll(goal, "{FINGERPRINT}", targets[i].Fingerprint)
		taskName := fmt.Sprintf("%s [%d/%d]", b.Name, i+1, len(targets))

		t, err := s.m.CreateTaskWithOptions(targets[i].URL, goal, db.TaskCreateOptions{
			Name:           taskName,
			CompanyIDs:     companyIDs,
			CategoryID:     b.CategoryID,
			Preset:         b.Preset,
			TargetGate:     b.TargetGate,
			TimeoutSeconds: b.TimeoutSeconds,
		})
		if err != nil {
			log.Printf("[batch] task creation failed %s: %v", targets[i].URL, err)
			targets[i].Status = "failed"
			continue
		}
		// seed + background goal decomposition + engine.Run, the same post-create flow as server.go createTask.
		// admitTask enforces concurrency slots itself; tasks beyond the limit queue automatically.
		s.launchTask(t, targets[i].URL+" "+goal, false, false)

		taskID, _ := strconv.ParseInt(t.ID, 10, 64)
		targets[i].TaskID = &taskID
		targets[i].Status = "running"
		created++
	}

	campaignStatus := "running"
	if created == 0 {
		campaignStatus = "failed"
	}
	// Store the campaign
	targetsJSON, _ := json.Marshal(targets)
	var campaignID int64
	_ = s.m.PG().QueryRow(
		`INSERT INTO batch_campaigns (name, goal_template, targets, status)
		VALUES ($1, $2, $3, $4) RETURNING id`,
		b.Name, b.GoalTemplate, string(targetsJSON), campaignStatus).Scan(&campaignID)

	s.c2AuditHashed("", "", "batch_create", fmt.Sprintf("campaign:%d targets:%d created:%d", campaignID, len(targets), created))

	writeJSON(w, 200, map[string]any{"data": map[string]any{
		"campaign_id": campaignID, "name": b.Name, "targets": targets,
		"created": created,
		"message": fmt.Sprintf("✅ Created %d tasks (out of %d targets)", created, len(targets)),
	}})
}

// GET /api/batch — campaign list (data source for "filter by campaign" on the task page).
// Each campaign carries task_ids plus per-task status counts; capped at 100 rows (enough for filtering).
func (s *Server) batchList(w http.ResponseWriter, r *http.Request) {
	s.ensureBatchTables()
	rows, err := s.m.PG().Query(
		`SELECT id, name, targets, status, created_at FROM batch_campaigns ORDER BY id DESC LIMIT 100`)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	defer rows.Close()
	type campaign struct {
		ID        int64   `json:"id"`
		Name      string  `json:"name"`
		TaskIDs   []int64 `json:"task_ids"`
		Total     int     `json:"total"`
		Done      int     `json:"done"`
		Findings  int     `json:"findings"`
		CreatedAt string  `json:"created_at"`
	}
	out := []campaign{}
	for rows.Next() {
		var cp campaign
		var targetsJSON []byte
		var campStatus string
		var ts time.Time
		if err := rows.Scan(&cp.ID, &cp.Name, &targetsJSON, &campStatus, &ts); err != nil {
			continue
		}
		// The status field inside the targets JSONB shares a name with the column; parse first to get task_ids
		var targets []BatchTarget
		_ = json.Unmarshal(targetsJSON, &targets)
		cp.TaskIDs = []int64{}
		ids := []int64{}
		done := 0
		for _, t := range targets {
			if t.TaskID != nil {
				cp.TaskIDs = append(cp.TaskIDs, *t.TaskID)
				ids = append(ids, *t.TaskID)
				if t.Status == "done" {
					done++
				}
			}
		}
		cp.Total = len(cp.TaskIDs)
		// Live status comes from the tasks table (the status inside the targets JSON is a snapshot from creation time)
		if len(ids) > 0 {
			rows2, err := s.m.PG().Query(
				`SELECT t.id, COALESCE(t.status,''), COUNT(f.id)
				 FROM tasks t LEFT JOIN findings f ON f.task_id = t.id
				 WHERE t.id = ANY($1::bigint[]) GROUP BY t.id, t.status`, ids)
			if err == nil {
				done = 0
				for rows2.Next() {
					var id int64
					var st string
					var fc int
					if err := rows2.Scan(&id, &st, &fc); err == nil {
						if st == "done" {
							done++
						}
						for i := range targets {
							if targets[i].TaskID != nil && *targets[i].TaskID == id {
								cp.Findings += fc
							}
						}
					}
				}
				rows2.Close()
			}
		}
		cp.Done = done
		cp.CreatedAt = ts.Format("01-02 15:04")
		out = append(out, cp)
	}
	writeJSON(w, 200, map[string]any{"data": out})
}

// GET /api/batch/{id} — campaign detail.
func (s *Server) batchDetail(w http.ResponseWriter, r *http.Request) {
	s.ensureBatchTables()
	id := parseID(r.PathValue("id"))
	if id <= 0 {
		writeErr(w, 400, "bad id")
		return
	}
	var name, status string
	var targetsJSON []byte
	var ts sql.NullTime
	if err := s.m.PG().QueryRow(
		`SELECT name, targets, status, created_at FROM batch_campaigns WHERE id=$1`, id).
		Scan(&name, &targetsJSON, &status, &ts); err != nil {
		writeErr(w, 404, "campaign not found")
		return
	}
	var targets []BatchTarget
	_ = json.Unmarshal(targetsJSON, &targets)

	// Task status and findings
	totalFind, totalCrit, done := 0, 0, 0
	taskDetails := map[string]any{}
	for i := range targets {
		if targets[i].TaskID == nil {
			continue
		}
		var taskStatus string
		var fc, cc int
		_ = s.m.PG().QueryRow(`SELECT status FROM tasks WHERE id=$1`, *targets[i].TaskID).Scan(&taskStatus)
		_ = s.m.PG().QueryRow(`SELECT COUNT(*), COALESCE(SUM(CASE WHEN severity='critical' THEN 1 ELSE 0 END),0)
			FROM findings WHERE task_id=$1`, *targets[i].TaskID).Scan(&fc, &cc)
		targets[i].Status = taskStatus
		taskDetails[strconv.FormatInt(*targets[i].TaskID, 10)] = map[string]any{
			"task_id": *targets[i].TaskID, "task_status": taskStatus, "findings": fc, "critical": cc,
		}
		totalFind += fc
		totalCrit += cc
		if taskStatus == "done" {
			done++
		}
	}

	createdAt := ""
	if ts.Valid {
		createdAt = ts.Time.Format("2006-01-02 15:04")
	}
	writeJSON(w, 200, map[string]any{"data": map[string]any{
		"id": id, "name": name, "status": status, "targets": targets, "created_at": createdAt,
		"task_details": taskDetails,
		"summary": map[string]any{"total_targets": len(targets), "done": done,
			"total_findings": totalFind, "critical": totalCrit},
	}})
}
