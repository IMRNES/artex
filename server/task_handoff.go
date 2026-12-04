package server

import (
	"fmt"
	"sync"
	"time"
)

// TaskOwnership records the active operator and handoff note for a task.
type TaskOwnership struct {
	TaskID    int64
	Operator  string
	Note      string
	UpdatedAt time.Time
}

// TaskOwnershipRegistry tracks active operator claims and handoffs per task.
type TaskOwnershipRegistry struct {
	mu     sync.RWMutex
	owners map[int64]TaskOwnership
}

// NewTaskOwnershipRegistry creates an empty TaskOwnershipRegistry.
func NewTaskOwnershipRegistry() *TaskOwnershipRegistry {
	return &TaskOwnershipRegistry{owners: make(map[int64]TaskOwnership)}
}

// Claim assigns taskID to operator. If another operator currently owns it,
// Claim returns a non-empty conflict warning while still recording the claim.
func (r *TaskOwnershipRegistry) Claim(taskID int64, operator, note string) (conflict string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if cur, ok := r.owners[taskID]; ok && cur.Operator != "" && cur.Operator != operator {
		conflict = fmt.Sprintf("task %d is currently claimed by %q", taskID, cur.Operator)
	}
	r.owners[taskID] = TaskOwnership{
		TaskID:    taskID,
		Operator:  operator,
		Note:      note,
		UpdatedAt: time.Now().UTC(),
	}
	return conflict
}

// Handoff transfers ownership from fromOperator to toOperator with a note.
func (r *TaskOwnershipRegistry) Handoff(taskID int64, fromOperator, toOperator, note string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	cur, ok := r.owners[taskID]
	if ok && cur.Operator != "" && cur.Operator != fromOperator {
		return fmt.Errorf("handoff rejected: task %d owned by %q, not %q", taskID, cur.Operator, fromOperator)
	}
	r.owners[taskID] = TaskOwnership{
		TaskID:    taskID,
		Operator:  toOperator,
		Note:      note,
		UpdatedAt: time.Now().UTC(),
	}
	return nil
}

// Owner returns the current ownership record for taskID, if any.
func (r *TaskOwnershipRegistry) Owner(taskID int64) (TaskOwnership, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	o, ok := r.owners[taskID]
	return o, ok
}
