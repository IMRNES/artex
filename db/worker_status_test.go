package db

import (
	"context"
	"testing"
)

func TestWorkerStatusDistinguishesLiveWorkerFromOutput(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })

	expID, err := d.CreateExploration("worker status", "worker liveness")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupExec(t, d, `DELETE FROM explorations WHERE id=$1`, expID) })
	store := d.Exploration(expID)
	intentID, err := store.AddIntent(map[string]any{"summary": "long-running work"}, 1, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	token, err := store.ClaimIntentToken(intentID, "worker-1")
	if err != nil || token == "" {
		t.Fatalf("ClaimIntentToken() = %q, %v", token, err)
	}

	status, err := store.WorkerStatusContext(context.Background(), intentID)
	if err != nil {
		t.Fatal(err)
	}
	if status == nil || status.State != "running" || !status.WorkerAlive {
		t.Fatalf("fresh claim without output should report live: %+v", status)
	}
	if status.LatestOutput != nil || len(status.PendingTools) != 0 {
		t.Fatalf("unexpected initial output or pending tools: %+v", status)
	}

	appendActivity := func(activity Activity) {
		t.Helper()
		activity.NodeID = &intentID
		activity.Worker = "worker-1"
		if _, err := store.AppendActivity(activity); err != nil {
			t.Fatal(err)
		}
	}
	appendActivity(Activity{Kind: "text", Summary: "planner instruction repeated", Detail: "planner instruction repeated"})
	appendActivity(Activity{Kind: "tool_use", Tool: "browser_navigate", ToolUseID: "call-1", Summary: "browser_navigate"})
	status, err = store.WorkerStatusContext(context.Background(), intentID)
	if err != nil {
		t.Fatal(err)
	}
	if !status.WorkerAlive || status.LatestOutput == nil || status.LatestOutput.Detail != "planner instruction repeated" {
		t.Fatalf("active worker with repeated interim text misreported: %+v", status)
	}
	if len(status.PendingTools) != 1 || status.PendingTools[0].Tool != "browser_navigate" {
		t.Fatalf("pending browser call not reported: %+v", status.PendingTools)
	}
	if _, err := d.DB.Exec(`UPDATE exploration_nodes SET last_heartbeat_at=now()-INTERVAL '2 minutes' WHERE id=$1`, intentID); err != nil {
		t.Fatal(err)
	}
	status, err = store.WorkerStatusContext(context.Background(), intentID)
	if err != nil || status.WorkerAlive {
		t.Fatalf("expired heartbeat should be visible as non-live: status=%+v err=%v", status, err)
	}

	appendActivity(Activity{Kind: "tool_result", Tool: "browser_navigate", ToolUseID: "call-1", Summary: "waiting for page"})
	appendActivity(Activity{Kind: "result", Summary: "browser returned", Detail: "browser returned"})
	if err := store.SettleIntentClaim(intentID, token, "done"); err != nil {
		t.Fatal(err)
	}
	status, err = store.WorkerStatusContext(context.Background(), intentID)
	if err != nil {
		t.Fatal(err)
	}
	if status.State != "done" || status.WorkerAlive || status.LatestOutput == nil || status.LatestOutput.Kind != "result" {
		t.Fatalf("settled output should be terminal and not live: %+v", status)
	}
}

func TestInheritedWorkerStatusRequiresTerminalIntent(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })
	source, err := d.CreateTask("worker status source", "source goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	dependent, err := d.CreateTaskWithOptions("worker status dependent", "dependent goal", TaskCreateOptions{SourceTaskIDs: []int64{source.ID}})
	if err != nil {
		t.Cleanup(func() { cleanupErr(t, "source task", d.DeleteTask(source.ID)) })
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanupErr(t, "dependent task", d.DeleteTask(dependent.ID))
		cleanupErr(t, "source task", d.DeleteTask(source.ID))
	})

	sourceStore := d.Exploration(source.ExplorationID)
	dependentStore := d.Exploration(dependent.ExplorationID)
	intentID, err := sourceStore.AddIntent(map[string]any{"summary": "source work"}, 1, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if err := sourceStore.SetIntentState(intentID, "done"); err != nil {
		t.Fatal(err)
	}
	status, err := dependentStore.WorkerStatusWithSourcesContext(context.Background(), intentID)
	if err != nil || status == nil || !status.Inherited || status.SourceTaskID != source.ID || status.State != "done" {
		t.Fatalf("terminal source status = %+v, %v", status, err)
	}
	if err := sourceStore.SetIntentState(intentID, "running"); err != nil {
		t.Fatal(err)
	}
	status, err = dependentStore.WorkerStatusWithSourcesContext(context.Background(), intentID)
	if err != nil || status != nil {
		t.Fatalf("reopened source status leaked into dependent task: %+v, %v", status, err)
	}
}
