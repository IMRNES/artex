package server

// finding_dedup.go — duplicate-finding governance for the findings hub:
//   The AI often calls report_finding several times for the same vulnerability
//   within one task (task 292 had 4 entries for the same RCE). Grouping by
//   "task + vuln class + host/path signature" flags suspected duplicates
//   (non-destructive, merged only after human confirmation); a merge moves the
//   evidence sub-table/evidence text to the primary entry and sets the duplicate
//   entries to status=duplicate (an existing state), so reports and stats are
//   deduplicated automatically.
//
//   GET  /api/exploration/findings/duplicates  suspected duplicate groups
//   POST /api/exploration/findings/merge       merge {primary_id, duplicate_ids}

import (
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

var reURLHost = regexp.MustCompile(`(?i)https?://([A-Za-z0-9.\-]+(?::\d+)?)(/[A-Za-z0-9_\-./%]{0,80})?`)

// dedupKey computes the grouping key for suspected duplicates: vuln class +
// host + first URL path segment. When no host can be extracted it falls back to
// a normalized title prefix. Same key != definitely duplicate — this only marks
// "suspected", and merging is always confirmed by a human.
func dedupKey(f *db.DBFinding) string {
	class := strings.ToLower(strings.TrimSpace(f.VulnClass))
	text := f.Name + " " + f.Summary + " " + f.Evidence
	m := reURLHost.FindStringSubmatch(text)
	if m != nil {
		path := ""
		if len(m) > 2 {
			path = strings.TrimRight(strings.SplitN(m[2], "?", 2)[0], "/")
		}
		return class + "|" + strings.ToLower(m[1]) + "|" + path
	}
	norm := strings.ToLower(f.Name)
	norm = strings.Join(strings.Fields(norm), " ")
	if len(norm) > 48 {
		norm = norm[:48]
	}
	return class + "||" + norm
}

// dedupActionable only dedups findings that are not yet closed out (already
// marked duplicate/false-positive/fixed etc. never enter a group).
func dedupActionable(status string) bool {
	switch status {
	case "", db.FindingPending, db.FindingInProgress, db.FindingConfirmed:
		return true
	}
	return false
}

var dedupSevOrder = map[string]int{"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

// findingDuplicates GET: returns suspected duplicate groups (members sorted by
// severity/time, groups with >=2 members).
func (s *Server) findingDuplicates(w http.ResponseWriter, r *http.Request) {
	fs, err := s.m.pg.ListFindingsForExport(db.FindingFilter{}, nil)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	groups := map[string][]*db.DBFinding{}
	order := []string{}
	for _, f := range fs {
		if !dedupActionable(f.Status) {
			continue
		}
		k := dedupKey(f)
		if _, ok := groups[k]; !ok {
			order = append(order, k)
		}
		groups[k] = append(groups[k], f)
	}
	out := []map[string]any{}
	for _, k := range order {
		g := groups[k]
		if len(g) < 2 {
			continue
		}
		sort.Slice(g, func(i, j int) bool {
			if dedupSevOrder[g[i].Severity] != dedupSevOrder[g[j].Severity] {
				return dedupSevOrder[g[i].Severity] < dedupSevOrder[g[j].Severity]
			}
			return g[i].CreatedAt.Before(g[j].CreatedAt)
		})
		ids := make([]int64, len(g))
		members := make([]map[string]any, len(g))
		for i, f := range g {
			ids[i] = f.ID
			// DBFinding has no lowercase json tags, so give the frontend explicit
			// lightweight fields
			members[i] = map[string]any{
				"id": f.ID, "task_id": f.TaskID, "vulnclass": f.VulnClass,
				"name": f.Name, "severity": f.Severity, "summary": f.Summary,
				"status": f.Status, "created_at": f.CreatedAt.Format("01-02 15:04"),
			}
		}
		out = append(out, map[string]any{
			"key":        k,
			"count":      len(g),
			"members":    members,
			"member_ids": ids,
			// suggested primary: the earliest of the most severe (the merge target)
			"suggested_primary": g[0].ID,
		})
	}
	// Group ordering: more members and higher severity first
	sort.Slice(out, func(i, j int) bool {
		if out[i]["count"] != out[j]["count"] {
			return out[i]["count"].(int) > out[j]["count"].(int)
		}
		return out[i]["key"].(string) < out[j]["key"].(string)
	})
	writeJSON(w, 200, map[string]any{"data": out})
}

// mergeFindings POST: merges duplicate entries into the primary — migrate the
// evidence sub-table, append evidence text, set duplicates to status=duplicate.
// The primary's evidence_version+1 triggers report regeneration.
func (s *Server) mergeFindings(w http.ResponseWriter, r *http.Request) {
	var b struct {
		PrimaryID    int64   `json:"primary_id"`
		DuplicateIDs []int64 `json:"duplicate_ids"`
	}
	if err := json.NewDecoder(r.Body).Decode(&b); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	if b.PrimaryID <= 0 || len(b.DuplicateIDs) == 0 {
		writeErr(w, 400, "primary_id and duplicate_ids are required")
		return
	}
	pg := s.m.pg
	primary, err := pg.GetFinding(b.PrimaryID)
	if err != nil || primary == nil {
		writeErr(w, 404, "primary entry not found")
		return
	}
	merged, skipped := []string{}, []string{}
	for _, id := range b.DuplicateIDs {
		if id == b.PrimaryID {
			continue
		}
		dup, err := pg.GetFinding(id)
		if err != nil || dup == nil {
			skipped = append(skipped, fmt.Sprintf("#%d not found", id))
			continue
		}
		// 1) Migrate the evidence sub-table (screenshots/command output follow the
		// primary entry into the report)
		evs, err := s.ListFindingEvidence(id)
		if err == nil {
			for _, e := range evs {
				_ = s.AppendFindingEvidence(b.PrimaryID, e)
			}
		}
		// 2) Append evidence text (dedup: skip if the primary already contains it)
		if dup.Evidence != "" && !strings.Contains(primary.Evidence, truncateStr(dup.Evidence, 120)) {
			if _, err := pg.Exec(`UPDATE findings SET evidence = evidence || $1 WHERE id=$2`,
				"\n\n--- merged from duplicate finding #"+fmt.Sprint(id)+" ---\n"+dup.Evidence, b.PrimaryID); err != nil {
				skipped = append(skipped, fmt.Sprintf("#%d failed to append evidence", id))
				continue
			}
		}
		// 3) Set the duplicate entry to duplicate; keep the origin in the summary notes
		if _, err := pg.Exec(`UPDATE findings SET status=$1, summary = summary || $2 WHERE id=$3`,
			db.FindingDuplicate, fmt.Sprintf("(merged into #%d)", b.PrimaryID), id); err != nil {
			skipped = append(skipped, fmt.Sprintf("#%d failed to update status", id))
			continue
		}
		merged = append(merged, fmt.Sprintf("#%d", id))
	}
	if len(merged) > 0 {
		_, _ = pg.Exec(`UPDATE findings SET evidence_version = evidence_version + 1 WHERE id=$1`, b.PrimaryID)
	}
	writeJSON(w, 200, map[string]any{"data": map[string]any{
		"merged": merged, "skipped": skipped,
		"message": fmt.Sprintf("merged %d entries into #%d (duplicates marked as \"duplicate\")", len(merged), b.PrimaryID),
		"at":      time.Now().Format("2006-01-02 15:04:05"),
	}})
}
