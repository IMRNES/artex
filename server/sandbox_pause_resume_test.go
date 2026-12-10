package server

import (
	"context"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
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

// A task that cannot start because the runner is not up yet (a reboot that races
// the runner) must reach the server's pause path with the sandbox cause, so the
// pause is persisted as a sandbox pause and the recovery sweep can resume it.
// The engine reports it through the hook; the hook itself is what writes the
// reason (covered by TestSandboxPauseReasonSurvivesReload).
func TestRunnerDownAtStartReportsSandboxCause(t *testing.T) {
	g := newGateServer(t)
	down := &stubSandboxClient{healthEr: sandbox.ErrRunnerUnavailable}
	g.s.sandboxMode = sandbox.ModeRequired
	g.s.engine.SetSandbox(down, sandbox.ModeRequired, t.TempDir())

	var gotID string
	var gotErr error
	g.s.engine.SetSandboxUnavailableHook(func(taskID string, err error) {
		gotID, gotErr = taskID, err
	})

	task := g.newTask(t, db.TaskCreateOptions{})
	if err := g.m.SetTaskStatus(task.ID, "running"); err != nil {
		t.Fatal(err)
	}
	g.s.engine.Run(context.Background(), task)

	if gotID != task.ID {
		t.Fatalf("hook task id = %q, want %q", gotID, task.ID)
	}
	if gotErr == nil {
		t.Fatal("hook reported no error for an unreachable runner")
	}
	if !g.s.engine.IsPaused(task.ID) {
		t.Fatal("engine did not hold the task paused when the runner was down")
	}
}

// The startup sweep is what makes a reboot self-healing: a task paused because
// the runner was unreachable is resumed once the runner answers, while a task the
// operator paused stays paused.
func TestRestoreResumesOnlySandboxPauses(t *testing.T) {
	g := newGateServer(t)
	ready := &stubSandboxClient{health: sandbox.HealthResponse{OK: true, Docker: true, Backend: "daytona"}}
	g.s.sandboxClient = ready
	g.s.sandboxMode = sandbox.ModeRequired
	g.s.engine.SetSandbox(ready, sandbox.ModeRequired, t.TempDir())

	sandboxTask := g.newTask(t, db.TaskCreateOptions{})
	operatorTask := g.newTask(t, db.TaskCreateOptions{})
	for _, task := range []*Task{sandboxTask, operatorTask} {
		if err := g.m.SetTaskStatus(task.ID, "running"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := g.s.applyTaskControlWithCause(sandboxTask, "pause", agent.AbortSandboxUnavailable); err != nil {
		t.Fatal(err)
	}
	if _, err := g.s.applyTaskControlWithCause(operatorTask, "pause", agent.AbortPausedByUser); err != nil {
		t.Fatal(err)
	}

	g.s.restoreTaskRuntimes()

	if sandboxTask.lifecycleSnapshot().Paused || g.s.engine.IsPaused(sandboxTask.ID) {
		t.Fatalf("sandbox-paused task stayed paused after the runner recovered: %+v", sandboxTask.lifecycleSnapshot())
	}
	if !operatorTask.lifecycleSnapshot().Paused {
		t.Fatal("the operator's pause was undone by the sandbox sweep")
	}
}

// A runner that is still down leaves the task paused rather than starting work
// that cannot run.
func TestRestoreKeepsSandboxPauseWhileRunnerDown(t *testing.T) {
	g := newGateServer(t)
	down := &stubSandboxClient{healthEr: sandbox.ErrRunnerUnavailable}
	g.s.sandboxClient = down
	g.s.sandboxMode = sandbox.ModeRequired
	g.s.engine.SetSandbox(down, sandbox.ModeRequired, t.TempDir())

	task := g.newTask(t, db.TaskCreateOptions{})
	if err := g.m.SetTaskStatus(task.ID, "running"); err != nil {
		t.Fatal(err)
	}
	if _, err := g.s.applyTaskControlWithCause(task, "pause", agent.AbortSandboxUnavailable); err != nil {
		t.Fatal(err)
	}

	g.s.restoreTaskRuntimes()

	if !task.lifecycleSnapshot().Paused {
		t.Fatal("task resumed while the runner was still unavailable")
	}
}
