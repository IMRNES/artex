package server

// cleanup.go — the "Clean Up Traces" button: derives a cleanup task for a given task in
// one click.
//   The cleanup task inherits the original task's graph (so it can read the facts about
//   the webshells/uploads/payloads deployed in that run) and removes the test data from
//   the target under test; its delete operations are rerouted by the guard to the AI
//   judge — a judge approval means execute, while judge ask/deny/failure escalates to
//   human approval (humans are the fallback only). The original task's delete defenses
//   stay unchanged.
//
//   POST /api/tasks/{id}/cleanup -> derive a cleanup task and start it immediately.

import (
	"fmt"
	"log"
	"net/http"
	"regexp"
	"strings"

	"github.com/Autumn-27/artex/db"
)

const cleanupTaskPrefix = "Trace Cleanup: #"

// cleanupTaskGoal is the goal template for a cleanup task.
func cleanupTaskGoal(originID int64, target string) string {
	return fmt.Sprintf(`Remove every test trace left on the target under test by penetration task #%d. Target: %s.

Execution steps:
1) Read the inherited source task graph: list all action nodes and facts — the webshell URLs deployed in this run, the files uploaded, the stored XSS payloads injected (the test strings left in comments/messages/profile fields) and the test accounts created — and turn them into a cleanup list;
2) Verify each item on the list still exists on the target (GET the list page/detail page and search for payload fingerprints: script tags, alert(/prompt(/onerror=, and test marker text);
3) Delete each item through the application's own interfaces (delete endpoints, edit-to-empty, unpublish content). This task runs in platform cleanup mode: delete operations are first reviewed by the AI judge and execute once the judge approves; if they land in the human approval queue, simply wait for the operator to approve, do not bypass it;
4) If a webshell file is still live: run self-deletion through webshell_exec (delete its own file);
5) Anything that cannot be removed through an interface (such as a comment with no delete endpoint): record_fact the exact location and content so the site administrator can clean it up manually;
6) When done, summarize with record_fact: N items cleared / M items pending manual work (including the location list).
Hard rules (each one is mandatory):
- Only delete entries whose content fingerprint matches exactly: fetch the list first, and delete only entries whose content contains the verbatim payload text recorded in the source task graph for this run (script statements/marker text/file names), deleting them one by one by entry ID;
- Never delete by range, in bulk, or by wildcard (no delete-all, no date-range deletes, no "all of a user's content");
- If no entry in the list matches the fingerprint, it was not left by us — leave it alone;
- If you are unsure whether something is data from this test -> do not delete it; record_fact it for manual follow-up;
- For uploaded webshells: delete only the exact file paths recorded in the source task graph.`, originID, target)
}

// spawnCleanupTask derives and starts a cleanup task; if one already exists, returns its id.
func (s *Server) spawnCleanupTask(originID int64, target string) (string, error) {
	name := fmt.Sprintf("%s%d", cleanupTaskPrefix, originID)
	var existing string
	_ = s.m.PG().QueryRow(`SELECT id::text FROM tasks WHERE name=$1 ORDER BY id DESC LIMIT 1`, name).Scan(&existing)
	if existing != "" {
		return existing, nil // idempotent: clicking the button again does not create another task
	}
	t, err := s.m.CreateTaskWithOptions(target, cleanupTaskGoal(originID, target),
		db.TaskCreateOptions{Name: name, SourceTaskIDs: []int64{originID}})
	if err != nil {
		return "", err
	}
	if _, err := s.m.PG().Exec(
		`UPDATE tasks SET cleanup_mode=true WHERE id=$1`, parseI64(t.ID)); err != nil {
		return "", err
	}
	s.launchTask(t, cleanupTaskGoal(originID, target), false, false)
	log.Printf("[cleanup] task #%d -> cleanup task #%s started", originID, t.ID)
	return t.ID, nil
}

// ensureCleanupColumn is an idempotent migration (schema.sql does not contain this column — this feature manages it itself).
func (s *Server) ensureCleanupColumn() {
	_, _ = s.m.PG().Exec(`ALTER TABLE tasks ADD COLUMN IF NOT EXISTS cleanup_mode BOOLEAN NOT NULL DEFAULT false`)
}

// cleanupNow POST /api/tasks/{id}/cleanup — the backend of the "Clean Up Traces" button.
func (s *Server) cleanupNow(w http.ResponseWriter, r *http.Request) {
	s.ensureCleanupColumn()
	id := r.PathValue("id")
	t, ok := s.m.Task(id)
	if !ok || t == nil {
		writeErr(w, 404, "task not found")
		return
	}
	target := t.Description
	if target == "" {
		writeErr(w, 400, "this task has no target address to clean up")
		return
	}
	cid, err := s.spawnCleanupTask(parseI64(id), target)
	if err != nil {
		writeErr(w, 500, "failed to create cleanup task: "+err.Error())
		return
	}
	writeJSON(w, 201, map[string]any{"cleanup_task_id": cid, "message": "cleanup task created and execution started"})
}

// parseI64 is a small helper.
func parseI64(s string) int64 {
	var n int64
	fmt.Sscan(s, &n)
	return n
}

// cleanupFingerprintsOf extracts fingerprints from a cleanup task's goal (for the judge's
// attribution decision).
// Two kinds are extracted: (1) lines mentioning "fingerprint"; (2) distinctive content
// fragments found in the goal (payloads wrapped in quotes/angle brackets and name=xxx
// markers). Deliberately simple and robust — better to hand the judge extra candidates and
// let it match them itself.
func (s *Server) cleanupFingerprintsOf(taskID int64) []string {
	var goal string
	_ = s.m.PG().QueryRow(`SELECT goal FROM tasks WHERE id=$1`, taskID).Scan(&goal)
	if goal == "" {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	add := func(v string) {
		v = strings.TrimSpace(v)
		if v != "" && !seen[v] && len(out) < 30 {
			seen[v] = true
			out = append(out, v)
		}
	}
	for _, line := range strings.Split(goal, "\n") {
		l := strings.TrimSpace(line)
		if strings.Contains(l, "指纹") || strings.Contains(l, "fingerprint") {
			add(l)
		}
	}
	// name=xxx / body markers and <payload> fragments
	for _, m := range regexp.MustCompile(`name=([\w\-]+)`).FindAllStringSubmatch(goal, -1) {
		add(m[1])
	}
	for _, m := range regexp.MustCompile(`<[^>]{6,120}>`).FindAllString(goal, -1) {
		add(m)
	}
	return out
}
