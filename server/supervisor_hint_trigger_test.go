package server

import (
	"testing"

	"github.com/Autumn-27/artex/agent"
)

// Supervisor-panel hints are ephemeral trigger events, not graph nodes, so the
// planner's quiet-mode edge skip must not drain them: a pending hint forces a
// real planning round even when the goals are unchanged and work is in flight.
func TestPendingHintTriggerSurvivesQuietSkip(t *testing.T) {
	task := &Task{ID: "99"}
	if task.hasPendingHintTrigger() {
		t.Fatal("a fresh task has no pending hint")
	}
	task.NotifyHint("supervisor", []string{"[supervisor] suggested next step: validate /api/users IDOR"})
	if !task.hasPendingHintTrigger() {
		t.Fatal("NotifyHint must leave a pending hint trigger")
	}
	// quietSkipEdge returns false before touching the store when a hint waits
	// (with no hint it would dereference task.Store, so this also proves the
	// early return happens first).
	e := &Engine{}
	if e.quietSkipEdge(task) {
		t.Fatal("quiet mode must plan when a supervisor hint is pending")
	}
	evs := task.drainTriggers()
	if len(evs) != 1 || evs[0].Kind != "hint" || evs[0].HintOrigin != "supervisor" {
		t.Fatalf("drained triggers = %+v, want one supervisor hint", evs)
	}
	if task.hasPendingHintTrigger() {
		t.Fatal("a drained hint is no longer pending")
	}

	// Other trigger kinds do not count as hints.
	task.NotifyFinding(7, "finding detail")
	if task.hasPendingHintTrigger() {
		t.Fatal("a finding trigger is not a hint trigger")
	}
	task.drainTriggers()
	if task.hasPendingHintTrigger() {
		t.Fatal("drained triggers must clear the hint state")
	}
}

// The hint origin is what the planner renders; the supervisor panel's hints
// must carry origin "supervisor" so the renderer can label them advisory rather
// than claiming they are attached graph nodes.
func TestNotifyHintKeepsSupervisorOrigin(t *testing.T) {
	task := &Task{ID: "100"}
	task.NotifyHint("supervisor", []string{"[supervisor] do not repeat: retry /login"})
	evs := task.drainTriggers()
	if len(evs) != 1 || evs[0].HintOrigin != "supervisor" || len(evs[0].Hints) != 1 {
		t.Fatalf("trigger = %+v", evs)
	}
	// The trigger type still satisfies the agent contract used by the planner.
	var _ agent.TriggerEvent = evs[0]
}
