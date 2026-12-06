package server

import (
	"context"
	"iter"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

type blockingShutdownProvider struct {
	started chan struct{}
}

func (p *blockingShutdownProvider) Complete(ctx context.Context, _ llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	select {
	case <-p.started:
	default:
		close(p.started)
	}
	<-ctx.Done()
	return llm.Message{}, "", llm.Usage{}, ctx.Err()
}

func (p *blockingShutdownProvider) Stream(ctx context.Context, _ llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		select {
		case <-p.started:
		default:
			close(p.started)
		}
		<-ctx.Done()
		yield(llm.StreamEvent{}, ctx.Err())
	}
}

func TestRunIntentAbortShutdownResetsClaimAndWorkerTranscript(t *testing.T) {
	g := newGateServer(t)
	task := g.newTask(t, db.TaskCreateOptions{})
	intentID, err := task.Store.AddIntent(map[string]any{"summary": "shutdown restart probe"}, 1, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	token, err := task.Store.ClaimIntentToken(intentID, "work#1")
	if err != nil || token == "" {
		t.Fatalf("ClaimIntentToken: token=%q err=%v", token, err)
	}
	intent, err := task.Store.GetNode(intentID)
	if err != nil || intent == nil {
		t.Fatalf("GetNode: %v", err)
	}

	sessionID := agent.WorkerSessionID(task.ExpID, intentID)
	transcriptPath := filepath.Join(g.m.dir, "transcripts", sessionID+".jsonl")
	if err := os.MkdirAll(filepath.Dir(transcriptPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(transcriptPath, []byte(`{"broken":true}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	noaDir := filepath.Join(g.m.dir, "noa", sessionID)
	if err := os.MkdirAll(noaDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(noaDir, "state.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}

	prov := &blockingShutdownProvider{started: make(chan struct{})}
	wk := agent.NewWorker(prov, "test-model", g.m.dir, nil, 0, 2)
	taskCtx, taskCancel := context.WithCancelCause(context.Background())
	defer taskCancel(nil)

	done := make(chan bool, 1)
	go func() {
		done <- g.s.engine.runIntent(taskCtx, task, "work#1", wk, intent, token, "", "")
	}()

	select {
	case <-prov.started:
	case <-time.After(5 * time.Second):
		t.Fatal("worker did not reach provider")
	}

	taskCancel(agent.AbortShutdown)

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("runIntent did not return after AbortShutdown")
	}

	got, err := task.Store.GetNode(intentID)
	if err != nil || got == nil {
		t.Fatalf("GetNode after shutdown: %v", err)
	}
	if got.State != "open" {
		t.Fatalf("intent state after AbortShutdown = %q, want open", got.State)
	}
	if _, err := os.Lstat(transcriptPath); !os.IsNotExist(err) {
		t.Fatalf("transcript %s still exists after shutdown reset: err=%v", transcriptPath, err)
	}
	if _, err := os.Lstat(noaDir); !os.IsNotExist(err) {
		t.Fatalf("noa dir %s still exists after shutdown reset: err=%v", noaDir, err)
	}
}

func TestRunIntentAbortShutdownPreservesChatTranscript(t *testing.T) {
	g := newGateServer(t)
	task := g.newTask(t, db.TaskCreateOptions{})
	intentID, err := task.Store.AddIntent(map[string]any{"summary": "shutdown chat probe"}, 1, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	token, err := task.Store.ClaimIntentToken(intentID, "chat")
	if err != nil || token == "" {
		t.Fatalf("ClaimIntentToken: token=%q err=%v", token, err)
	}
	intent, err := task.Store.GetNode(intentID)
	if err != nil || intent == nil {
		t.Fatalf("GetNode: %v", err)
	}

	sessionID := agent.WorkerSessionID(task.ExpID, intentID)
	transcriptPath := filepath.Join(g.m.dir, "transcripts", sessionID+".jsonl")
	if err := os.MkdirAll(filepath.Dir(transcriptPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(transcriptPath, []byte(`{"keep":true}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	prov := &blockingShutdownProvider{started: make(chan struct{})}
	wk := agent.NewWorker(prov, "test-model", g.m.dir, nil, 0, 2)
	taskCtx, taskCancel := context.WithCancelCause(context.Background())
	defer taskCancel(nil)

	done := make(chan bool, 1)
	go func() {
		done <- g.s.engine.runIntent(taskCtx, task, "chat", wk, intent, token, "req-1", "please check /admin")
	}()

	select {
	case <-prov.started:
	case <-time.After(5 * time.Second):
		t.Fatal("chat worker did not reach provider")
	}

	taskCancel(agent.AbortShutdown)

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("runIntent did not return after AbortShutdown")
	}

	got, err := task.Store.GetNode(intentID)
	if err != nil || got == nil {
		t.Fatalf("GetNode after shutdown: %v", err)
	}
	if got.State != "open" {
		t.Fatalf("chat intent state after AbortShutdown = %q, want open", got.State)
	}
	if _, err := os.Stat(transcriptPath); err != nil {
		t.Fatalf("chat transcript should be preserved on shutdown, got err=%v", err)
	}
}

func TestClaimSweepReclaimsExpiredIntentAndResetsTranscript(t *testing.T) {
	g := newGateServer(t)
	task := g.newTask(t, db.TaskCreateOptions{})
	intentID, err := task.Store.AddIntent(map[string]any{"summary": "expired claim probe"}, 1, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := task.Store.ClaimIntentToken(intentID, "work#1"); err != nil {
		t.Fatal(err)
	}
	if _, err := g.m.pg.Exec(`UPDATE exploration_nodes SET last_heartbeat_at = now() - $2 * INTERVAL '1 second' WHERE id=$1`,
		intentID, (db.IntentClaimTTL + time.Second).Seconds()); err != nil {
		t.Fatal(err)
	}

	sessionID := agent.WorkerSessionID(task.ExpID, intentID)
	transcriptPath := filepath.Join(g.m.dir, "transcripts", sessionID+".jsonl")
	if err := os.MkdirAll(filepath.Dir(transcriptPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(transcriptPath, []byte(`{"corrupt":`), 0o600); err != nil {
		t.Fatal(err)
	}

	ids, err := task.Store.ReclaimRunningIntents()
	if err != nil {
		t.Fatalf("ReclaimRunningIntents: %v", err)
	}
	if len(ids) != 1 || ids[0] != intentID {
		t.Fatalf("ReclaimRunningIntents = %v, want [%d]", ids, intentID)
	}
	for _, id := range ids {
		g.s.engine.resetWorkerSessionForRestart(task, id)
	}

	got, err := task.Store.GetNode(intentID)
	if err != nil || got == nil {
		t.Fatalf("GetNode: %v", err)
	}
	if got.State != "open" {
		t.Fatalf("intent state = %q, want open", got.State)
	}
	if _, err := os.Lstat(transcriptPath); !os.IsNotExist(err) {
		t.Fatalf("corrupt transcript %s still exists after reclaim reset: err=%v", transcriptPath, err)
	}
}
