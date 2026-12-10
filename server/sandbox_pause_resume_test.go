package server

import (
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// A sandbox-caused pause must be distinguishable from an operator pause after a
// restart. Only the recorded reason makes that possible: the in-memory autonomy
// marker is cleared by the restart, so without the column every task a reboot
// interrupted looked like the operator had paused it and stayed paused forever.
func TestSandboxPauseReasonSurvivesReload(t *testing.T) {
	g := newGateServer(t)
	task := g.newTask(t, db.TaskCreateOptions{})
	if err := g.m.SetTaskStatus(task.ID, "running"); err != nil {
		t.Fatal(err)
	}

	if err := g.m.ApplyTaskPauseWithReason(task.ID, agent.AbortSandboxUnavailable.Code); err != nil {
		t.Fatal(err)
	}
	id := taskRef(t, task)
	reloaded, err := g.m.pg.GetTask(id.TaskID)
	if err != nil {
		t.Fatal(err)
	}
	if !reloaded.Paused {
		t.Fatal("reloaded task is not paused")
	}
	if reloaded.PauseReason != agent.AbortSandboxUnavailable.Code {
		t.Fatalf("pause reason = %q, want %q", reloaded.PauseReason, agent.AbortSandboxUnavailable.Code)
	}

	// An operator resume clears it: the next pause must record its own reason
	// rather than inheriting a stale sandbox cause.
	if err := g.m.ApplyTaskAdmission(task.ID, "running", "running", false, "resume", false); err != nil {
		t.Fatal(err)
	}
	reloaded, err = g.m.pg.GetTask(id.TaskID)
	if err != nil {
		t.Fatal(err)
	}
	if reloaded.PauseReason != "" {
		t.Fatalf("admission kept a stale pause reason: %q", reloaded.PauseReason)
	}
}

// An operator pause records the operator cause, so the startup sweep leaves it
// paused instead of "healing" a deliberate decision.
func TestOperatorPauseRecordsItsOwnReason(t *testing.T) {
	g := newGateServer(t)
	task := g.newTask(t, db.TaskCreateOptions{})
	if err := g.m.SetTaskStatus(task.ID, "running"); err != nil {
		t.Fatal(err)
	}
	if code, body := g.do(t, "POST", "/api/tasks/"+task.ID+"/control", `{"action":"pause"}`); code != 200 || body["paused"] != true {
		t.Fatalf("pause: %d %v", code, body)
	}
	id := taskRef(t, task)
	reloaded, err := g.m.pg.GetTask(id.TaskID)
	if err != nil {
		t.Fatal(err)
	}
	if reloaded.PauseReason != agent.AbortPausedByUser.Code {
		t.Fatalf("operator pause reason = %q, want %q", reloaded.PauseReason, agent.AbortPausedByUser.Code)
	}
}

// The resume path itself is unchanged: a task paused for a sandbox failure is
// resumable by the operator, and the engine pause is lifted.
func TestSandboxPausedTaskResumesOnDemand(t *testing.T) {
	g := newGateServer(t)
	task := g.newTask(t, db.TaskCreateOptions{})
	if err := g.m.SetTaskStatus(task.ID, "running"); err != nil {
		t.Fatal(err)
	}
	if _, err := g.s.applyTaskControlWithCause(task, "pause", agent.AbortSandboxUnavailable); err != nil {
		t.Fatal(err)
	}
	if !g.s.engine.IsPaused(task.ID) {
		t.Fatal("engine pause not installed")
	}
	if code, body := g.do(t, "POST", "/api/tasks/"+task.ID+"/control", `{"action":"resume"}`); code != 200 {
		t.Fatalf("resume: %d %v", code, body)
	}
	if g.s.engine.IsPaused(task.ID) {
		t.Fatal("engine pause survived resume")
	}
}
