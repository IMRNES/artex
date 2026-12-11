package db

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// WorkerStatus is a point-in-time view of one intent's persisted execution
// state. Heartbeats prove that the worker process is alive; they do not claim
// that the worker has produced useful progress.
type WorkerStatus struct {
	IntentID            int64               `json:"intent_id"`
	State               string              `json:"state"`
	Owner               string              `json:"owner,omitempty"`
	CreatedAt           time.Time           `json:"created_at"`
	HeartbeatAt         *time.Time          `json:"heartbeat_at,omitempty"`
	HeartbeatAgeSeconds *int64              `json:"heartbeat_age_seconds,omitempty"`
	WorkerAlive         bool                `json:"worker_alive"`
	LatestActivity      *WorkerStatusStep   `json:"latest_activity,omitempty"`
	LatestOutput        *WorkerStatusOutput `json:"latest_output,omitempty"`
	PendingTools        []PendingWorkerTool `json:"pending_tools,omitempty"`
	Inherited           bool                `json:"inherited,omitempty"`
	SourceTaskID        int64               `json:"source_task_id,omitempty"`
}

// WorkerStatusStep contains only the public summary of a recorded worker step.
// It intentionally never includes thinking text or tool input.
type WorkerStatusStep struct {
	ID        int64     `json:"id"`
	Kind      string    `json:"kind"`
	Tool      string    `json:"tool,omitempty"`
	Summary   string    `json:"summary,omitempty"`
	CreatedAt time.Time `json:"created_at"`
}

// WorkerStatusOutput is the most recently persisted text or result. While the
// intent is running it is interim output, not a final conclusion.
type WorkerStatusOutput struct {
	Kind      string    `json:"kind"`
	Summary   string    `json:"summary,omitempty"`
	Detail    string    `json:"detail,omitempty"`
	IsError   bool      `json:"is_error"`
	CreatedAt time.Time `json:"created_at"`
}

// PendingWorkerTool is a tool call whose matching tool_result has not yet been
// recorded. The input is deliberately omitted.
type PendingWorkerTool struct {
	Tool      string    `json:"tool"`
	StartedAt time.Time `json:"started_at"`
}

type workerStatusQueryer interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}

// WorkerStatusContext returns local liveness and recent persisted activity for
// an intent. A repeatable-read snapshot keeps state and its activity consistent
// while the worker settles or a claim is reclaimed.
func (s *ExplorationStore) WorkerStatusContext(ctx context.Context, intentID int64) (*WorkerStatus, error) {
	return s.workerStatusContext(ctx, intentID, false)
}

// workerStatusTerminalContext is the inherited-read boundary. The terminal
// state predicate is in the same repeatable-read snapshot as all activity reads,
// so a source intent reopened during a read cannot leak live work to a related task.
func (s *ExplorationStore) workerStatusTerminalContext(ctx context.Context, intentID int64) (*WorkerStatus, error) {
	return s.workerStatusContext(ctx, intentID, true)
}

func (s *ExplorationStore) workerStatusContext(ctx context.Context, intentID int64, terminalOnly bool) (*WorkerStatus, error) {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck
	status, err := readWorkerStatus(ctx, tx, s.expID, intentID, terminalOnly)
	if err != nil || status == nil {
		return status, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return status, nil
}

func readWorkerStatus(ctx context.Context, q workerStatusQueryer, explorationID, intentID int64, terminalOnly bool) (*WorkerStatus, error) {
	query := `SELECT state, COALESCE(owner,''), created_at, last_heartbeat_at, now()
FROM exploration_nodes
WHERE id=$1 AND exploration_id=$2 AND kind='intent'`
	if terminalOnly {
		query += ` AND state IN ('done','blocked','exhausted','stopped')`
	}
	var state, owner string
	var createdAt, observedAt time.Time
	var heartbeat sql.NullTime
	err := q.QueryRowContext(ctx, query, intentID, explorationID).Scan(&state, &owner, &createdAt, &heartbeat, &observedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	status := &WorkerStatus{IntentID: intentID, State: state, Owner: owner, CreatedAt: createdAt}
	if heartbeat.Valid {
		hb := heartbeat.Time
		status.HeartbeatAt = &hb
		age := int64(observedAt.Sub(hb).Seconds())
		if age < 0 {
			age = 0
		}
		status.HeartbeatAgeSeconds = &age
		status.WorkerAlive = state == "running" && observedAt.Sub(hb) <= IntentClaimTTL
	}

	var step WorkerStatusStep
	err = q.QueryRowContext(ctx, `SELECT id, COALESCE(kind,''), COALESCE(tool,''), COALESCE(summary,''), created_at
FROM activity
WHERE exploration_id=$1 AND node_id=$2 AND kind NOT IN ('thinking','usage')
ORDER BY id DESC LIMIT 1`, explorationID, intentID).Scan(&step.ID, &step.Kind, &step.Tool, &step.Summary, &step.CreatedAt)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	if err == nil {
		status.LatestActivity = &step
	}

	var output WorkerStatusOutput
	err = q.QueryRowContext(ctx, `SELECT kind, COALESCE(summary,''), COALESCE(detail,''), is_error, created_at
FROM activity
WHERE exploration_id=$1 AND node_id=$2 AND kind IN ('text','result')
ORDER BY id DESC LIMIT 1`, explorationID, intentID).Scan(&output.Kind, &output.Summary, &output.Detail, &output.IsError, &output.CreatedAt)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	if err == nil {
		status.LatestOutput = &output
	}

	rows, err := q.QueryContext(ctx, `SELECT COALESCE(u.tool,''), u.created_at
FROM activity u
WHERE u.exploration_id=$1 AND u.node_id=$2 AND u.kind='tool_use' AND u.tool_use_id<>''
  AND NOT EXISTS (
    SELECT 1 FROM activity r
    WHERE r.exploration_id=u.exploration_id AND r.node_id=u.node_id
      AND r.kind='tool_result' AND r.tool_use_id=u.tool_use_id AND r.id>u.id
  )
ORDER BY u.id DESC LIMIT 10`, explorationID, intentID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var pending PendingWorkerTool
		if err := rows.Scan(&pending.Tool, &pending.StartedAt); err != nil {
			return nil, err
		}
		status.PendingTools = append(status.PendingTools, pending)
	}
	return status, rows.Err()
}

// WorkerStatusWithSourcesContext resolves only direct source tasks. Local
// intents can be live; inherited worker status is exposed only after the source
// intent is terminal.
func (s *ExplorationStore) WorkerStatusWithSourcesContext(ctx context.Context, intentID int64) (*WorkerStatus, error) {
	status, err := s.WorkerStatusContext(ctx, intentID)
	if err != nil || status != nil {
		return status, err
	}
	sources, err := s.DirectSourceStoresContext(ctx)
	if err != nil {
		return nil, err
	}
	for _, source := range sources {
		status, err = source.Store.workerStatusTerminalContext(ctx, intentID)
		if err != nil {
			return nil, err
		}
		if status != nil {
			status.Inherited = true
			status.SourceTaskID = source.Task.TaskID
			return status, nil
		}
	}
	return nil, nil
}
