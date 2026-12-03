package db

// vulns.go — vulnerability hub storage (ported from the full-chain sentinel's vuln hub, three-table
// layout). State machine: pending (submitted by the agent, awaiting operator review) → confirmed /
// false_positive / fixed; every state change writes a vuln_notes timeline row; LLM review verdicts
// land in the review JSONB.

import (
	"database/sql"
	"encoding/json"
	"strings"
	"time"
)

// VulnStore persists the vulnerability hub.
type VulnStore struct{ db *DB }

// Vulns returns the vuln-hub store.
func (d *DB) Vulns() *VulnStore { return &VulnStore{db: d} }

// Vulns returns the vuln-hub store bound to this asset store's DB.
func (s *AssetStore) Vulns() *VulnStore { return &VulnStore{db: s.db} }

// VulnEvidence is one piece of evidence: a command plus output, or a file in the working directory.
type VulnEvidence struct {
	Kind    string `json:"kind"` // command / file
	Command string `json:"command,omitempty"`
	Output  string `json:"output,omitempty"`
	Path    string `json:"path,omitempty"`
	Note    string `json:"note,omitempty"`
}

// VulnNote is one row of the handling timeline.
type VulnNote struct {
	At         time.Time `json:"at"`
	Author     string    `json:"author"`
	Text       string    `json:"text"`
	StatusFrom string    `json:"status_from,omitempty"`
	StatusTo   string    `json:"status_to,omitempty"`
}

// VulnReview is the LLM reviewer's verdict. State: queued/running/done/failed.
type VulnReview struct {
	State        string            `json:"state"`
	Metrics      map[string]string `json:"metrics,omitempty"`      // av/ac/pr/ui/s/c/i/a
	Capabilities map[string]string `json:"capabilities,omitempty"` // read/write/down/cross
	Dubious      bool              `json:"dubious"`
	Reason       string            `json:"reason,omitempty"`
	Cvss         float64           `json:"cvss,omitempty"`
	Vector       string            `json:"vector,omitempty"`
	At           time.Time         `json:"at,omitempty"`
}

// Vuln is one vulnerability record.
type Vuln struct {
	ID          int64          `json:"id"`
	Label       string         `json:"label"`
	Number      int            `json:"number"`
	TaskID      int64          `json:"task_id"`
	Source      string         `json:"source"`
	Title       string         `json:"title"`
	Severity    string         `json:"severity"`
	Cvss        float64        `json:"cvss"`
	CvssVector  string         `json:"cvss_vector"`
	Status      string         `json:"status"`
	Target      string         `json:"target"`
	Category    string         `json:"category"`
	Platform    string         `json:"platform"`
	AppPackage  string         `json:"app_package,omitempty"`
	AppVersion  string         `json:"app_version,omitempty"`
	Description string         `json:"description"`
	Packet      string         `json:"packet"`
	Repro       string         `json:"repro,omitempty"`
	Remediation string         `json:"remediation,omitempty"`
	Refs        []string       `json:"refs,omitempty"`
	Evidence    []VulnEvidence `json:"evidence,omitempty"`
	Notes       []VulnNote     `json:"notes,omitempty"`
	Review      *VulnReview    `json:"review,omitempty"`
	CreatedAt   time.Time      `json:"created_at"`
	UpdatedAt   time.Time      `json:"updated_at"`
}

// VulnCreate is the submission payload.
type VulnCreate struct {
	TaskID                           int64
	Source                           string
	Title, Severity                  string
	Cvss                             float64
	CvssVector                       string
	Target, Category                 string
	Platform, AppPackage, AppVersion string
	Description, Packet              string
	Repro, Remediation               string
	Refs                             []string
	Evidence                         []VulnEvidence
}

// VulnFilters filters the listing.
type VulnFilters struct {
	TaskID   int64
	Status   string
	Severity string
	Target   string // substring
	Search   string // substring across id/label/title/category/description
}

const vulnCols = `id, label, number, task_id, source, title, severity, cvss, cvss_vector, status, target,
category, platform, app_package, app_version, description, packet, repro, remediation, refs, review, created_at, updated_at`

// VulnSeverityRank is for sorting: a larger value is more severe.
func VulnSeverityRank(s string) int {
	switch s {
	case "critical":
		return 5
	case "high":
		return 4
	case "medium":
		return 3
	case "low":
		return 2
	case "info":
		return 1
	}
	return 0
}

// CreateVuln inserts a record (review starts queued) with its evidence written alongside.
func (s *VulnStore) CreateVuln(v VulnCreate) (*Vuln, error) {
	var number int
	if err := s.db.QueryRow(`SELECT COALESCE(MAX(number),0)+1 FROM vulns WHERE task_id=$1`, v.TaskID).Scan(&number); err != nil {
		return nil, err
	}
	label := "VULN-" + pad4(number)
	refs, _ := json.Marshal(v.Refs)
	if refs == nil {
		refs = []byte("[]")
	}
	rev, _ := json.Marshal(VulnReview{State: "queued"})
	var id int64
	err := s.db.QueryRow(`
INSERT INTO vulns (label, number, task_id, source, title, severity, cvss, cvss_vector, status,
 target, category, platform, app_package, app_version, description, packet, repro, remediation, refs, review)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,'pending',$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19) RETURNING id`,
		label, number, v.TaskID, v.Source, v.Title, v.Severity, v.Cvss, v.CvssVector,
		v.Target, v.Category, plat(v.Platform), v.AppPackage, v.AppVersion,
		v.Description, v.Packet, v.Repro, v.Remediation, string(refs), string(rev)).Scan(&id)
	if err != nil {
		return nil, err
	}
	for i, e := range v.Evidence {
		if _, err := s.db.Exec(`INSERT INTO vuln_evidence (vuln_id, seq, kind, command, output, path, note) VALUES ($1,$2,$3,$4,$5,$6,$7)`,
			id, i, e.Kind, e.Command, e.Output, e.Path, e.Note); err != nil {
			return nil, err
		}
	}
	return s.GetVuln(id)
}

func plat(p string) string {
	if p == "android" {
		return "android"
	}
	return "web"
}

func pad4(n int) string {
	s := "000" + itoa(int64(n))
	return s[len(s)-4:]
}

// GetVuln fetches the full record (evidence and timeline included).
func (s *VulnStore) GetVuln(id int64) (*Vuln, error) {
	row := s.db.QueryRow(`SELECT `+vulnCols+` FROM vulns WHERE id=$1`, id)
	v, err := scanVuln(row)
	if err != nil {
		return nil, err
	}
	ev, err := s.db.Query(`SELECT kind, command, output, path, note FROM vuln_evidence WHERE vuln_id=$1 ORDER BY seq`, id)
	if err == nil {
		defer ev.Close()
		for ev.Next() {
			var e VulnEvidence
			if ev.Scan(&e.Kind, &e.Command, &e.Output, &e.Path, &e.Note) == nil {
				v.Evidence = append(v.Evidence, e)
			}
		}
	}
	nt, err := s.db.Query(`SELECT at, author, text, status_from, status_to FROM vuln_notes WHERE vuln_id=$1 ORDER BY seq`, id)
	if err == nil {
		defer nt.Close()
		for nt.Next() {
			var n VulnNote
			if nt.Scan(&n.At, &n.Author, &n.Text, &n.StatusFrom, &n.StatusTo) == nil {
				v.Notes = append(v.Notes, n)
			}
		}
	}
	return v, nil
}

func scanVuln(row interface{ Scan(...any) error }) (*Vuln, error) {
	var v Vuln
	var refs string
	var rev sql.NullString
	err := row.Scan(&v.ID, &v.Label, &v.Number, &v.TaskID, &v.Source, &v.Title, &v.Severity, &v.Cvss, &v.CvssVector,
		&v.Status, &v.Target, &v.Category, &v.Platform, &v.AppPackage, &v.AppVersion,
		&v.Description, &v.Packet, &v.Repro, &v.Remediation, &refs, &rev, &v.CreatedAt, &v.UpdatedAt)
	if err != nil {
		return nil, err
	}
	_ = json.Unmarshal([]byte(refs), &v.Refs)
	if rev.Valid && rev.String != "" {
		var r VulnReview
		if json.Unmarshal([]byte(rev.String), &r) == nil {
			v.Review = &r
		}
	}
	return &v, nil
}

// ListVulns lists records by filter (without packet/evidence/timeline; the report page fetches details).
func (s *VulnStore) ListVulns(f VulnFilters) ([]*Vuln, error) {
	q := `SELECT ` + strings.Replace(vulnCols, "packet, ", "'' AS packet, ", 1) + `
FROM vulns WHERE 1=1`
	var args []any
	if f.TaskID != 0 {
		args = append(args, f.TaskID)
		q += ` AND task_id=$` + itoa(int64(len(args)))
	}
	if f.Status != "" {
		args = append(args, f.Status)
		q += ` AND status=$` + itoa(int64(len(args)))
	}
	if f.Severity != "" {
		args = append(args, f.Severity)
		q += ` AND severity=$` + itoa(int64(len(args)))
	}
	if f.Target != "" {
		args = append(args, "%"+f.Target+"%")
		q += ` AND target ILIKE $` + itoa(int64(len(args)))
	}
	if f.Search != "" {
		args = append(args, "%"+f.Search+"%")
		q += ` AND (label ILIKE $` + itoa(int64(len(args))) + ` OR title ILIKE $` + itoa(int64(len(args))) +
			` OR category ILIKE $` + itoa(int64(len(args))) + ` OR description ILIKE $` + itoa(int64(len(args))) + `)`
	}
	q += ` ORDER BY cvss DESC, id DESC LIMIT 500`
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Vuln
	for rows.Next() {
		v, err := scanVuln(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, nil
}

// PickQueuedReviews returns ids awaiting review (polled by the review loop).
func (s *VulnStore) PickQueuedReviews(limit int) ([]int64, error) {
	rows, err := s.db.Query(`SELECT id FROM vulns WHERE review->>'state'='queued' ORDER BY id LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []int64
	for rows.Next() {
		var id int64
		if rows.Scan(&id) == nil {
			out = append(out, id)
		}
	}
	return out, nil
}

// SetVulnReview writes back a verdict (score/vector/severity computed by the caller).
func (s *VulnStore) SetVulnReview(id int64, rev VulnReview, severity string, cvss float64, vector string) error {
	b, _ := json.Marshal(rev)
	_, err := s.db.Exec(`UPDATE vulns SET review=$2, severity=$3, cvss=$4, cvss_vector=$5 WHERE id=$1`,
		id, string(b), severity, cvss, vector)
	return err
}

// MarkReviewRunning claims queued→running (prevents duplicate review across instances).
func (s *VulnStore) MarkReviewRunning(id int64) bool {
	tag, _ := json.Marshal(map[string]string{"state": "running"})
	ct, err := s.db.Exec("UPDATE vulns SET review=$2 WHERE id=$1 AND review->>'state'='queued'", id, string(tag))
	if err != nil {
		return false
	}
	n, _ := ct.RowsAffected()
	return n == 1
}

// RequeueReview puts a record back to queued (manual re-review or retry after failure).
func (s *VulnStore) RequeueReview(id int64) error {
	tag, _ := json.Marshal(map[string]string{"state": "queued"})
	_, err := s.db.Exec(`UPDATE vulns SET review=$2 WHERE id=$1`, id, string(tag))
	return err
}

// PatchVulnStatus transitions the state and writes the timeline.
func (s *VulnStore) PatchVulnStatus(id int64, status, author, text string) error {
	var from string
	if err := s.db.QueryRow(`SELECT status FROM vulns WHERE id=$1`, id).Scan(&from); err != nil {
		return err
	}
	if from == status {
		return nil
	}
	if _, err := s.db.Exec(`UPDATE vulns SET status=$2 WHERE id=$1`, id, status); err != nil {
		return err
	}
	_, err := s.db.Exec(`INSERT INTO vuln_notes (vuln_id, seq, author, text, status_from, status_to)
SELECT $1, COALESCE(MAX(seq),0)+1, $2, $3, $4, $5 FROM vuln_notes WHERE vuln_id=$1`,
		id, author, text, from, status)
	return err
}

// AddVulnNote appends a timeline row without changing state.
func (s *VulnStore) AddVulnNote(id int64, author, text string) error {
	_, err := s.db.Exec(`INSERT INTO vuln_notes (vuln_id, seq, author, text)
SELECT $1, COALESCE(MAX(seq),0)+1, $2, $3 FROM vuln_notes WHERE vuln_id=$1`, id, author, text)
	return err
}
