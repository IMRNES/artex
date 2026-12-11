package server

import (
	"strconv"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// The orchestrator's "already evaluated" marker used to live in a process-local
// map, so every restart re-evaluated every completed task and could spawn a
// duplicate follow-up. It now lives on the task row and survives a new manager.
func TestOrchestratedMarkerSurvivesRestart(t *testing.T) {
	pg := openAutoScopePG(t)
	suffix := strconv.FormatInt(time.Now().UnixNano(), 36)

	task, err := pg.CreateTaskWithOptions("orchestrated-"+suffix, "goal", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(task.ID) })

	am1 := NewAutonomyManager(pg)
	if am1.IsTaskOrchestrated(task.ID) {
		t.Fatal("a fresh task must not be marked orchestrated")
	}
	if !am1.MarkTaskOrchestrated(task.ID) {
		t.Fatal("first mark must win")
	}
	if am1.MarkTaskOrchestrated(task.ID) {
		t.Fatal("second mark in the same process must lose")
	}

	// A restart builds a new manager with empty in-memory state; the marker must
	// still be visible, or the task would be evaluated (and re-spawned) again.
	am2 := NewAutonomyManager(pg)
	if !am2.IsTaskOrchestrated(task.ID) {
		t.Fatal("marker did not survive a restart")
	}
	if am2.MarkTaskOrchestrated(task.ID) {
		t.Fatal("a restarted manager must not re-win an existing marker")
	}
}

// A task that leaves the terminal state (revived/re-run) must be evaluated
// again on its next completion, so SetStatus clears the marker for non-terminal
// statuses.
func TestOrchestratedMarkerClearedOnRevive(t *testing.T) {
	pg := openAutoScopePG(t)
	suffix := strconv.FormatInt(time.Now().UnixNano(), 36)

	task, err := pg.CreateTaskWithOptions("orchestrated-revive-"+suffix, "goal", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(task.ID) })

	am := NewAutonomyManager(pg)
	if !am.MarkTaskOrchestrated(task.ID) {
		t.Fatal("first mark must win")
	}
	if err := pg.SetStatus(task.ID, "running"); err != nil {
		t.Fatal(err)
	}
	if am.IsTaskOrchestrated(task.ID) {
		t.Fatal("marker must be cleared when a task is revived")
	}
	if !am.MarkTaskOrchestrated(task.ID) {
		t.Fatal("a revived task must be markable again")
	}
}
