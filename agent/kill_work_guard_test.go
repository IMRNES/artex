package agent

import (
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func liveStatus() *db.WorkerStatus {
	age := int64(14)
	return &db.WorkerStatus{IntentID: 33136, State: "running", WorkerAlive: true, HeartbeatAgeSeconds: &age}
}

func staleStatus() *db.WorkerStatus {
	age := int64(300)
	return &db.WorkerStatus{IntentID: 33136, State: "running", WorkerAlive: false, HeartbeatAgeSeconds: &age}
}

// A live worker with a fresh heartbeat is never killed by the planner, and the
// main agent (worker name "human") is refused too unless it passes the explicit
// operator_abort flag reserved for an operator request to abort that intent.
func TestKillWorkGuardRefusesFreshHeartbeat(t *testing.T) {
	cases := []struct {
		name      string
		caller    string
		status    *db.WorkerStatus
		abort     bool
		wantError bool
	}{
		{"planner live", "planner", liveStatus(), false, true},
		{"planner live with operator_abort", "planner", liveStatus(), true, true},
		{"main agent live without operator_abort", "human", liveStatus(), false, true},
		{"main agent live with operator_abort", "human", liveStatus(), true, false},
		{"planner stale heartbeat", "planner", staleStatus(), false, false},
		{"main agent stale heartbeat", "human", staleStatus(), false, false},
		{"nil status", "human", nil, false, false},
	}
	for _, tc := range cases {
		err := killWorkGuard(tc.caller, tc.status, tc.abort)
		if tc.wantError && err == nil {
			t.Errorf("%s: expected refusal, got nil", tc.name)
		}
		if !tc.wantError && err != nil {
			t.Errorf("%s: unexpected refusal: %v", tc.name, err)
		}
		if tc.wantError && err != nil {
			msg := err.Error()
			if !strings.Contains(msg, "fresh worker heartbeat") || !strings.Contains(msg, "refused") {
				t.Errorf("%s: refusal text should explain the fresh heartbeat: %q", tc.name, msg)
			}
			if tc.caller == "human" && !strings.Contains(msg, "operator_abort=true") {
				t.Errorf("%s: main-agent refusal should name operator_abort=true: %q", tc.name, msg)
			}
		}
	}
}

// get_worker_output's liveness line must state the worker is alive so a caller
// never infers "stuck" from an unchanged output or heartbeat timestamp.
func TestWorkerLivenessNote(t *testing.T) {
	note := workerLivenessNote(liveStatus())
	for _, want := range []string{"alive", "fresh heartbeat", "Do not kill or re-dispatch"} {
		if !strings.Contains(note, want) {
			t.Errorf("live note missing %q: %q", want, note)
		}
	}
	stale := workerLivenessNote(staleStatus())
	if !strings.Contains(stale, "stale") {
		t.Errorf("stale note should say stale: %q", stale)
	}
	if got := workerLivenessNote(&db.WorkerStatus{IntentID: 1, State: "done"}); got != "" {
		t.Errorf("terminal state should have no liveness note, got %q", got)
	}
}
