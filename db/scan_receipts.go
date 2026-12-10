package db

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Scan receipt statuses. A receipt is opened when a scanner starts and closed
// when its output has been ingested (completed), when the run failed, or when it
// was deliberately skipped. A run with no receipt at all is the state the audit
// found: indistinguishable from a scanner that was never considered.
const (
	ScanRunning   = "running"
	ScanCompleted = "completed"
	ScanFailed    = "failed"
	ScanSkipped   = "skipped"
)

// ScanReceipt is one scanner run recorded against a task. It is what the
// completion gate reads: a zero-match scan is a completed receipt with zero
// assets and facts, which is a real answer; a scanner that never ran has no
// receipt, which is not.
type ScanReceipt struct {
	ID            int64    `json:"id"`
	TaskID        int64    `json:"task_id"`
	ExplorationID int64    `json:"exploration_id,omitempty"`
	IntentID      int64    `json:"intent_id,omitempty"`
	Tool          string   `json:"tool"`
	Format        string   `json:"format,omitempty"`
	Target        string   `json:"target,omitempty"`
	ScopeDomains  []string `json:"scope_domains,omitempty"`
	ScopeCIDRs    []string `json:"scope_cidrs,omitempty"`
	Status        string   `json:"status"`
	Reason        string   `json:"reason,omitempty"`
	OutputPath    string   `json:"output_path,omitempty"`
	OutputSHA256  string   `json:"output_sha256,omitempty"`
	AssetsWritten int      `json:"assets_written"`
	FactsWritten  int      `json:"facts_written"`
	Events        int      `json:"events"`
	ToolVersion   string   `json:"tool_version,omitempty"`
	TemplateSet   string   `json:"template_set,omitempty"`
	// ExitCode is the scanner's exit status: 0 a clean run, non-zero a run that
	// still produced output worth keeping. Nil when the run never started a
	// process (a skip) or the ingest path cannot see it.
	ExitCode   *int       `json:"exit_code,omitempty"`
	StartedAt  time.Time  `json:"started_at"`
	FinishedAt *time.Time `json:"finished_at,omitempty"`
}

// splitReceiptList turns the comma-joined scope columns back into a slice. The
// values are scope tokens (domains, CIDRs), which never contain a comma.
func splitReceiptList(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	return strings.Split(s, ",")
}

// ErrScanReceiptNotOpen means the receipt was already closed: a second close is
// refused rather than overwriting the first answer.
var ErrScanReceiptNotOpen = errors.New("scan receipt is not open")

// StartScanReceipt opens a receipt for a scanner run and returns its id. The
// scope is frozen here, so a later approval cannot retroactively authorize a
// scan that already ran.
func (d *DB) StartScanReceipt(r ScanReceipt) (int64, error) {
	r.Tool = strings.ToLower(strings.TrimSpace(r.Tool))
	if r.TaskID <= 0 {
		return 0, errors.New("scan receipt needs a task id")
	}
	if r.Tool == "" {
		return 0, errors.New("scan receipt needs a tool name")
	}
	var id int64
	err := d.QueryRow(`
INSERT INTO scan_receipts(task_id, exploration_id, intent_id, tool, format, target,
                          scope_domains, scope_cidrs, status, tool_version, template_set)
VALUES ($1, NULLIF($2,0), NULLIF($3,0), $4, $5, $6,
        $7::text[], $8::text[], 'running', $9, $10)
RETURNING id`,
		r.TaskID, r.ExplorationID, r.IntentID, r.Tool, r.Format, r.Target,
		marshalStringArray(r.ScopeDomains), marshalStringArray(r.ScopeCIDRs),
		r.ToolVersion, r.TemplateSet).Scan(&id)
	return id, err
}

// FinishScanReceipt closes an open receipt. status is ScanCompleted, ScanFailed
// or ScanSkipped; failed and skipped must carry a reason (the table enforces it
// too, but the error here names the field).
func (d *DB) FinishScanReceipt(id int64, status string, r ScanReceipt) error {
	switch status {
	case ScanCompleted, ScanFailed, ScanSkipped:
	default:
		return fmt.Errorf("scan receipt status must be completed, failed or skipped, not %q", status)
	}
	reason := strings.TrimSpace(r.Reason)
	if status != ScanCompleted && reason == "" {
		return fmt.Errorf("a %s scan receipt must say why", status)
	}
	res, err := d.Exec(`
UPDATE scan_receipts
SET status=$2, reason=$3, output_path=$4, output_sha256=$5,
    assets_written=$6, facts_written=$7, events=$8,
    tool_version=COALESCE(NULLIF($9,''), tool_version),
    template_set=COALESCE(NULLIF($10,''), template_set),
    exit_code=COALESCE($11, exit_code),
    finished_at=now()
WHERE id=$1 AND status='running'`,
		id, status, reason, r.OutputPath, r.OutputSHA256,
		r.AssetsWritten, r.FactsWritten, r.Events, r.ToolVersion, r.TemplateSet,
		r.ExitCode)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrScanReceiptNotOpen
	}
	return nil
}

// RecordSkippedScan writes a closed receipt for a scanner the task deliberately
// did not run, with the reason. It is one call because a skip has no open phase.
// The reason is checked before the row is opened: opening first and failing the
// close would leave a receipt stuck in 'running', which reads as a scan that
// started and never reported.
func (d *DB) RecordSkippedScan(r ScanReceipt) (int64, error) {
	if strings.TrimSpace(r.Reason) == "" {
		return 0, errors.New("a skipped scan receipt must say why")
	}
	id, err := d.StartScanReceipt(r)
	if err != nil {
		return 0, err
	}
	if err := d.FinishScanReceipt(id, ScanSkipped, r); err != nil {
		return 0, err
	}
	return id, nil
}

// ListScanReceipts returns a task's receipts, newest first. A limit of 0 means
// the default (100).
func (d *DB) ListScanReceipts(taskID int64, limit int) ([]ScanReceipt, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := d.Query(`
SELECT id, task_id, COALESCE(exploration_id,0), COALESCE(intent_id,0), tool, format, target,
       array_to_string(scope_domains, ','), array_to_string(scope_cidrs, ','),
       status, reason, output_path, output_sha256,
       assets_written, facts_written, events, tool_version, template_set,
       exit_code, started_at, finished_at
FROM scan_receipts
WHERE task_id=$1
ORDER BY started_at DESC, id DESC
LIMIT $2`, taskID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ScanReceipt
	for rows.Next() {
		var r ScanReceipt
		var fin sql.NullTime
		var exitCode sql.NullInt64
		var domains, cidrs string
		if err := rows.Scan(&r.ID, &r.TaskID, &r.ExplorationID, &r.IntentID, &r.Tool, &r.Format, &r.Target,
			&domains, &cidrs, &r.Status, &r.Reason, &r.OutputPath, &r.OutputSHA256,
			&r.AssetsWritten, &r.FactsWritten, &r.Events, &r.ToolVersion, &r.TemplateSet,
			&exitCode, &r.StartedAt, &fin); err != nil {
			return nil, err
		}
		r.ScopeDomains = splitReceiptList(domains)
		r.ScopeCIDRs = splitReceiptList(cidrs)
		if fin.Valid {
			t := fin.Time
			r.FinishedAt = &t
		}
		if exitCode.Valid {
			c := int(exitCode.Int64)
			r.ExitCode = &c
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ScanReceiptSummary is what a completion gate reads: which tools completed a
// run for this task, and which were skipped and why. It carries no judgement —
// whether a completed receipt covers the task is the caller's decision, since
// only the caller knows which scanner the engagement needed.
type ScanReceiptSummary struct {
	Completed []ScanReceipt `json:"completed"`
	Skipped   []ScanReceipt `json:"skipped"`
	Failed    []ScanReceipt `json:"failed"`
	// Running receipts are reported so a task cannot look finished while a
	// scanner is still open.
	Running []ScanReceipt `json:"running"`
}

// ScanReceiptsForTask summarises a task's receipts by status.
func (d *DB) ScanReceiptsForTask(taskID int64) (ScanReceiptSummary, error) {
	all, err := d.ListScanReceipts(taskID, 0)
	if err != nil {
		return ScanReceiptSummary{}, err
	}
	var s ScanReceiptSummary
	for _, r := range all {
		switch r.Status {
		case ScanCompleted:
			s.Completed = append(s.Completed, r)
		case ScanSkipped:
			s.Skipped = append(s.Skipped, r)
		case ScanFailed:
			s.Failed = append(s.Failed, r)
		case ScanRunning:
			s.Running = append(s.Running, r)
		}
	}
	return s, nil
}
