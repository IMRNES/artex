package server

import (
	"context"
	"errors"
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
		done <- g.s.engine.runIntent(taskCtx, task, "work#1", wk, intent, token, time.Time{}, "", "")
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
		done <- g.s.engine.runIntent(taskCtx, task, "chat", wk, intent, token, time.Time{}, "req-1", "please check /admin")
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

func TestForceShutdownClaimJournalReclaimsImmediatelyAndResetsSession(t *testing.T) {
	g := newGateServer(t)
	if !g.m.holdsDataDirLock {
		t.Fatal("expected test Manager to hold data-dir lock")
	}
	task := g.newTask(t, db.TaskCreateOptions{})
	intentID, err := task.Store.AddIntent(map[string]any{"summary": "force shutdown probe"}, 1, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	// Claimed with a fresh heartbeat (well inside IntentClaimTTL).
	token, err := task.Store.ClaimIntentToken(intentID, "work#1")
	if err != nil || token == "" {
		t.Fatalf("ClaimIntentToken: token=%q err=%v", token, err)
	}
	if err := writeClaimJournal(g.m.dir, localClaimRecord{
		ExpID:    task.ExpID,
		IntentID: intentID,
		Token:    token,
	}); err != nil {
		t.Fatalf("writeClaimJournal: %v", err)
	}

	sessionID := agent.WorkerSessionID(task.ExpID, intentID)
	transcriptPath := filepath.Join(g.m.dir, "transcripts", sessionID+".jsonl")
	if err := os.MkdirAll(filepath.Dir(transcriptPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(transcriptPath, []byte(`{"broken":`), 0o600); err != nil {
		t.Fatal(err)
	}
	noaDir := filepath.Join(g.m.dir, "noa", sessionID)
	if err := os.MkdirAll(noaDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(noaDir, "state.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}

	g.s.recoverLocalClaims([]*Task{task})

	got, err := task.Store.GetNode(intentID)
	if err != nil || got == nil {
		t.Fatalf("GetNode: %v", err)
	}
	if got.State != "open" {
		t.Fatalf("intent state after force-shutdown recovery = %q, want open", got.State)
	}
	if _, err := os.Lstat(transcriptPath); !os.IsNotExist(err) {
		t.Fatalf("corrupt transcript %s still exists: err=%v", transcriptPath, err)
	}
	if _, err := os.Lstat(noaDir); !os.IsNotExist(err) {
		t.Fatalf("noa dir %s still exists: err=%v", noaDir, err)
	}
	if _, err := os.Lstat(claimJournalPath(g.m.dir, task.ExpID, intentID)); !os.IsNotExist(err) {
		t.Fatalf("claim journal still exists: err=%v", err)
	}
}

func TestForceShutdownClaimJournalFencedAgainstOtherInstance(t *testing.T) {
	g := newGateServer(t)
	task := g.newTask(t, db.TaskCreateOptions{})
	intentID, err := task.Store.AddIntent(map[string]any{"summary": "fenced probe"}, 1, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := task.Store.ClaimIntentToken(intentID, "work#2"); err != nil {
		t.Fatal(err)
	}
	if err := writeClaimJournal(g.m.dir, localClaimRecord{
		ExpID:    task.ExpID,
		IntentID: intentID,
		Token:    "stale-token",
	}); err != nil {
		t.Fatalf("writeClaimJournal: %v", err)
	}

	sessionID := agent.WorkerSessionID(task.ExpID, intentID)
	transcriptPath := filepath.Join(g.m.dir, "transcripts", sessionID+".jsonl")
	if err := os.MkdirAll(filepath.Dir(transcriptPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(transcriptPath, []byte(`{"live":true}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	g.s.recoverLocalClaims([]*Task{task})

	got, err := task.Store.GetNode(intentID)
	if err != nil || got == nil {
		t.Fatalf("GetNode: %v", err)
	}
	if got.State != "running" {
		t.Fatalf("fenced intent state = %q, want running", got.State)
	}
	if _, err := os.Stat(transcriptPath); err != nil {
		t.Fatalf("live transcript should not be removed when fenced: %v", err)
	}
	if _, err := os.Lstat(claimJournalPath(g.m.dir, task.ExpID, intentID)); !os.IsNotExist(err) {
		t.Fatalf("stale claim journal should be cleaned up: err=%v", err)
	}
}

func TestForceShutdownClaimJournalPreservesChatSession(t *testing.T) {
	g := newGateServer(t)
	task := g.newTask(t, db.TaskCreateOptions{})
	intentID, err := task.Store.AddIntent(map[string]any{"summary": "force shutdown chat probe"}, 1, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	token, err := task.Store.ClaimIntentToken(intentID, "chat")
	if err != nil || token == "" {
		t.Fatalf("ClaimIntentToken: token=%q err=%v", token, err)
	}
	if err := writeClaimJournal(g.m.dir, localClaimRecord{
		ExpID:           task.ExpID,
		IntentID:        intentID,
		Token:           token,
		PreserveSession: true,
	}); err != nil {
		t.Fatalf("writeClaimJournal: %v", err)
	}

	sessionID := agent.WorkerSessionID(task.ExpID, intentID)
	transcriptPath := filepath.Join(g.m.dir, "transcripts", sessionID+".jsonl")
	if err := os.MkdirAll(filepath.Dir(transcriptPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(transcriptPath, []byte(`{"keep":true}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	g.s.recoverLocalClaims([]*Task{task})

	got, err := task.Store.GetNode(intentID)
	if err != nil || got == nil {
		t.Fatalf("GetNode: %v", err)
	}
	if got.State != "open" {
		t.Fatalf("chat intent state = %q, want open", got.State)
	}
	if _, err := os.Stat(transcriptPath); err != nil {
		t.Fatalf("chat transcript should be preserved: %v", err)
	}
}

func TestPauseTaskForSandboxFailureIgnoredDuringShutdown(t *testing.T) {
	// The cancelled context is installed before New: shutdown guards read s.ctx
	// from background loops, so assigning it after New races with them.
	ctx, cancel := context.WithCancelCause(context.Background())
	cancel(agent.AbortShutdown)
	g := newGateServerFull(t, "", ctx)
	task := g.newTask(t, db.TaskCreateOptions{})
	if err := g.m.SetTaskStatus(task.ID, "running"); err != nil {
		t.Fatal(err)
	}

	g.s.pauseTaskForSandboxFailure(task.ID, errors.New("runner down"))

	if task.lifecycleSnapshot().Paused {
		t.Fatal("task was paused during shutdown")
	}
}
