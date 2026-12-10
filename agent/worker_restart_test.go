package agent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/transcript"
)

func TestResetWorkerSessionClearsTranscriptAndStartsFresh(t *testing.T) {
	f := newSessionFixture(t)
	dataDir := t.TempDir()
	store := transcript.NewStore(filepath.Join(dataDir, "transcripts"))
	sessionID := WorkerSessionID(f.expID, f.intentID)

	first := &sessionProbe{}
	w := NewWorker(first, "test-model", dataDir, store, 0, 3)
	if _, _, err := w.Execute(t.Context(), "work#1", f.expID, nil, f.ts, f.intent, passHooks{}, nil, nil, nil); err != nil {
		t.Fatalf("first Execute: %v", err)
	}

	// Without a reset, a second run resumes the prior transcript and sends "Continue.".
	resumed := &sessionProbe{}
	w2 := NewWorker(resumed, "test-model", dataDir, store, 0, 3)
	if _, _, err := w2.Execute(t.Context(), "work#1", f.expID, nil, f.ts, f.intent, passHooks{}, nil, nil, nil); err != nil {
		t.Fatalf("resumed Execute: %v", err)
	}
	resumed.mu.Lock()
	resumedMsgs := append([][]llm.Message(nil), resumed.msgs...)
	resumed.mu.Unlock()
	if len(resumedMsgs) == 0 {
		t.Fatal("resumed provider was not called")
	}
	lastMsg := resumedMsgs[0][len(resumedMsgs[0])-1]
	if got := msgText(lastMsg); got != "Continue." {
		t.Fatalf("resumed last message = %q, want %q", got, "Continue.")
	}

	// Create sidechain and noa archive artifacts for the same session.
	sidechainDir := filepath.Join(dataDir, "transcripts", sessionID)
	if err := os.MkdirAll(sidechainDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sidechainDir, "sub.jsonl"), []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	noaDir := filepath.Join(dataDir, "noa", sessionID)
	if err := os.MkdirAll(noaDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(noaDir, "archive.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := ResetWorkerSession(dataDir, f.expID, f.intentID); err != nil {
		t.Fatalf("ResetWorkerSession: %v", err)
	}
	for _, p := range []string{store.MainPath(sessionID), sidechainDir, noaDir} {
		if _, err := os.Lstat(p); !os.IsNotExist(err) {
			t.Fatalf("expected %s to be removed, lstat err=%v", p, err)
		}
	}

	fresh := &sessionProbe{}
	w3 := NewWorker(fresh, "test-model", dataDir, store, 0, 3)
	if _, _, err := w3.Execute(t.Context(), "work#1", f.expID, nil, f.ts, f.intent, passHooks{}, nil, nil, nil); err != nil {
		t.Fatalf("fresh Execute: %v", err)
	}
	fresh.mu.Lock()
	freshMsgs := append([][]llm.Message(nil), fresh.msgs...)
	fresh.mu.Unlock()
	if len(freshMsgs) == 0 {
		t.Fatal("fresh provider was not called")
	}
	// A fresh run sends the launch turn and nothing else. The date reminder is
	// not part of the transcript: agentcore prepends it to every request
	// (agentcore.buildSystemReminder -> harness.QueryInput.SystemReminder), so
	// it is one extra message on the wire and never a resumed turn. What must
	// not appear is the resumed "Continue." turn.
	userTurns := freshUserTurns(freshMsgs[0])
	if len(userTurns) != 1 {
		t.Fatalf("fresh run user turns = %d (%q), want 1", len(userTurns), userTurns)
	}
	if got := userTurns[0]; got == "Continue." || !strings.Contains(got, "session probe") {
		t.Fatalf("fresh run input = %q, want fresh intent task prompt", got)
	}
}

// freshUserTurns is the user-authored messages of one provider request, without
// the per-request date reminder agentcore prepends to every call.
func freshUserTurns(msgs []llm.Message) []string {
	var out []string
	for _, m := range msgs {
		text := msgText(m)
		if strings.HasPrefix(text, "<system-reminder>") {
			continue
		}
		out = append(out, text)
	}
	return out
}

func TestResetWorkerSessionRecoversDamagedTranscript(t *testing.T) {
	f := newSessionFixture(t)
	dataDir := t.TempDir()
	store := transcript.NewStore(filepath.Join(dataDir, "transcripts"))
	sessionID := WorkerSessionID(f.expID, f.intentID)
	damageTranscript(t, store, sessionID, false)

	if err := ResetWorkerSession(dataDir, f.expID, f.intentID); err != nil {
		t.Fatalf("ResetWorkerSession: %v", err)
	}
	p := &sessionProbe{}
	w := NewWorker(p, "test-model", dataDir, store, 0, 3)
	if _, _, err := w.Execute(t.Context(), "work#1", f.expID, nil, f.ts, f.intent, passHooks{}, nil, nil, nil); err != nil {
		t.Fatalf("Execute after ResetWorkerSession failed: %v", err)
	}
	if len(p.seen()) == 0 {
		t.Fatal("provider was not called after reset")
	}
}

func TestResetWorkerSessionRefusesSymlink(t *testing.T) {
	dataDir := t.TempDir()
	transcriptsDir := filepath.Join(dataDir, "transcripts")
	if err := os.MkdirAll(transcriptsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(t.TempDir(), "keep.jsonl")
	if err := os.WriteFile(target, []byte("keep\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	linkPath := filepath.Join(transcriptsDir, WorkerSessionID(12, 34)+".jsonl")
	if err := os.Symlink(target, linkPath); err != nil {
		t.Fatal(err)
	}
	if err := ResetWorkerSession(dataDir, 12, 34); err == nil {
		t.Fatal("expected error for symlinked transcript path")
	}
	if _, err := os.Stat(target); err != nil {
		t.Fatalf("symlink target was removed or damaged: %v", err)
	}
}

func msgText(m llm.Message) string {
	var b strings.Builder
	for _, blk := range m.Content {
		if blk.Text != "" {
			b.WriteString(blk.Text)
		}
	}
	return b.String()
}
