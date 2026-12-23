package agent

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
	actool "github.com/Autumn-27/norma/tool"
)

// countHooks counts the calls a spillHooks forwards.
type countHooks struct{ pre, post, stop int }

func (h *countHooks) PreToolUse(context.Context, string, []byte) (bool, string, []byte) {
	h.pre++
	return true, "blocked", nil
}
func (h *countHooks) PostToolUse(context.Context, string, []byte, []byte, bool) { h.post++ }
func (h *countHooks) Stop(context.Context, []llm.Message) (bool, []string, string) {
	h.stop++
	return true, nil, "stop"
}

// Without the privilege drop the spill stays in <run dir>/cmd-output and the hooks
// are not wrapped. With it, a task's agents share <base>/spill/tasks/<taskID> and a
// chat gets <base>/spill/sessions/<sessionID>: outside every run directory, created
// through the server's maker.
func TestToolOutputDir(t *testing.T) {
	base := t.TempDir()
	mainDir := filepath.Join(base, "tasks", "7", "main")
	worker := filepath.Join(base, "tasks", "7", "i12")
	session := filepath.Join(base, "sessions", "conv-3")

	if got, want := TaskToolOutputDir(base, 7, worker), filepath.Join(worker, "cmd-output"); got != want {
		t.Errorf("task ToolOutputDir without the drop = %s, want %s", got, want)
	}
	if got, want := SessionToolOutputDir(base, "conv-3", session), filepath.Join(session, "cmd-output"); got != want {
		t.Errorf("session ToolOutputDir without the drop = %s, want %s", got, want)
	}
	if entries, err := os.ReadDir(base); err != nil || len(entries) != 0 {
		t.Errorf("the data directory holds %v (%v), want nothing created", entries, err)
	}
	inner := &countHooks{}
	if got := SpillHooks(inner, filepath.Join(worker, "cmd-output")); got != harness.HookRunner(inner) {
		t.Errorf("hooks without the drop = %T, want them unchanged", got)
	}
	if got := SpillHooks(nil, filepath.Join(worker, "cmd-output")); got != nil {
		t.Errorf("nil hooks without the drop = %T, want nil", got)
	}

	var made, shared []string
	fail := false
	SetSpillDirMaker(func(b, dir string) error {
		if b != base {
			t.Errorf("maker base = %s, want %s", b, base)
		}
		if fail {
			return errors.New("refused")
		}
		made = append(made, dir)
		return nil
	}, func(dir string) error {
		shared = append(shared, dir)
		return nil
	})
	t.Cleanup(func() { SetSpillDirMaker(nil, nil) })

	task7 := filepath.Join(base, "spill", "tasks", "7")
	task8 := filepath.Join(base, "spill", "tasks", "8")
	conv3 := filepath.Join(base, "spill", "sessions", "conv-3")
	conv4 := filepath.Join(base, "spill", "sessions", "conv-4")
	got := []string{
		TaskToolOutputDir(base, 7, mainDir),
		TaskToolOutputDir(base, 7, worker),
		TaskToolOutputDir(base, 8, filepath.Join(base, "tasks", "8", "main")),
		SessionToolOutputDir(base, "conv-3", session),
		SessionToolOutputDir(base, "conv-4", filepath.Join(base, "sessions", "conv-4")),
	}
	want := []string{task7, task7, task8, conv3, conv4}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("ToolOutputDir with the drop = %v, want %v", got, want)
	}
	if strings.Join(made, "|") != strings.Join(want, "|") {
		t.Errorf("maker calls = %v, want %v", made, want)
	}
	if TaskSpillDir(base, "7") != task7 || SessionSpillDir(base, "conv-3") != conv3 {
		t.Errorf("spill directories: task %s, session %s", TaskSpillDir(base, "7"), SessionSpillDir(base, "conv-3"))
	}
	sep := string(filepath.Separator)
	for _, dir := range got {
		for _, runRoot := range []string{filepath.Join(base, "tasks"), filepath.Join(base, "sessions")} {
			if strings.HasPrefix(dir, runRoot+sep) {
				t.Errorf("spill directory %s is under %s", dir, runRoot)
			}
		}
	}
	// A spill directory that cannot be created is not replaced by the run directory.
	fail = true
	if got := TaskToolOutputDir(base, 9, filepath.Join(base, "tasks", "9", "main")); got != "" {
		t.Errorf("ToolOutputDir after a maker failure = %q, want none", got)
	}
	if got := SpillHooks(inner, ""); got != harness.HookRunner(inner) {
		t.Errorf("hooks of a run without a spill directory = %T, want them unchanged", got)
	}

	// The hooks share the spill files after a tool call whose result Capture spilled,
	// and forward every call. The marker is the one Norma writes.
	out := t.TempDir()
	spilled := actool.Capture(&actool.ToolContext{OutputDir: out}, strings.Repeat("x", actool.MaxOutput(nil)+1))
	entries, err := os.ReadDir(out)
	if err != nil || len(entries) != 1 || !strings.Contains(spilled, filepath.Join(out, entries[0].Name())) {
		t.Fatalf("Capture did not spill to %s: %v %v\n%s", out, entries, err, spilled)
	}
	raw, _ := json.Marshal(spilled)
	small, _ := json.Marshal(actool.Capture(&actool.ToolContext{OutputDir: out}, "small output"))
	ctx := context.Background()
	for _, hooks := range []harness.HookRunner{SpillHooks(inner, task7), SpillHooks(nil, task7)} {
		shared = nil
		hooks.PostToolUse(ctx, "Bash", nil, small, false)
		if len(shared) != 0 {
			t.Errorf("the sharer ran for a result without a spill: %v", shared)
		}
		hooks.PostToolUse(ctx, "Bash", nil, raw, false)
		if len(shared) != 1 || shared[0] != task7 {
			t.Errorf("sharer calls after a spill = %v, want [%s]", shared, task7)
		}
		hooks.PreToolUse(ctx, "Bash", nil)
		hooks.Stop(ctx, nil)
	}
	if block, msg, _ := SpillHooks(inner, task7).PreToolUse(ctx, "Bash", nil); !block || msg != "blocked" {
		t.Errorf("PreToolUse = %v %q, want the inner answer", block, msg)
	}
	if prevent, _, msg := SpillHooks(inner, task7).Stop(ctx, nil); !prevent || msg != "stop" {
		t.Errorf("Stop = %v %q, want the inner answer", prevent, msg)
	}
	if inner.pre != 2 || inner.post != 2 || inner.stop != 2 {
		t.Errorf("forwarded calls: pre %d post %d stop %d, want 2 each", inner.pre, inner.post, inner.stop)
	}
}

func TestSandboxSpillIsSharedWithRunner(t *testing.T) {
	SetSandboxExecutor(&SandboxExecutor{Mode: "required"})
	t.Cleanup(func() { SetSandboxExecutor(nil) })
	base := t.TempDir()
	dir := TaskToolOutputDir(base, 1, filepath.Join(base, "tasks", "1", "main"))
	result := actool.Capture(&actool.ToolContext{OutputDir: dir, MaxOutputChars: 100}, strings.Repeat("x", 1000))
	if !strings.Contains(result, string(spillMarker)) {
		t.Fatal("output was not persisted")
	}
	SpillHooks(nil, dir).PostToolUse(context.Background(), "Bash", nil, []byte(result), false)
	info, err := os.Stat(dir)
	if err != nil || info.Mode().Perm() != 0o770 {
		t.Fatalf("spill directory is not group accessible: %v, %v", info, err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 {
		t.Fatalf("spill entries = %v, error = %v", entries, err)
	}
	info, err = entries[0].Info()
	if err != nil || info.Mode().Perm() != 0o660 {
		t.Fatalf("spill file is not group accessible: %v, %v", info, err)
	}
}

// A foreign-owned file in the spill directory (the runner's own pulls land
// there) must not abort the share loop and leave later 0600 spills owner-only:
// chmod on another user's file fails with EPERM, and an early return turned
// one 0600 spill into a permanent "permission denied" that failed every exec.
func TestShareSpillDirSkipsForeignOwnedFilesAndSharesTheRest(t *testing.T) {
	dir := t.TempDir()
	mk := func(name string, mode os.FileMode) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte("x"), mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil { // drop the umask
			t.Fatal(err)
		}
		return p
	}
	own := mk("a-own.txt", 0o600)
	foreign := mk("b-foreign.body", 0o600)
	already := mk("c-already.txt", 0o660)
	after := mk("d-after.txt", 0o600)
	if err := os.Mkdir(filepath.Join(dir, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(own, filepath.Join(dir, "link")); err != nil {
		t.Skipf("symlink unsupported: %v", err)
	}

	owned := func(fi os.FileInfo) bool { return fi.Name() != "b-foreign.body" }
	if err := shareSpillDir(dir, owned); err != nil {
		t.Fatalf("share: %v", err)
	}
	for _, p := range []string{own, after} {
		fi, err := os.Lstat(p)
		if err != nil || fi.Mode().Perm() != 0o660 {
			t.Errorf("%s mode = %v (%v), want 0660 — the loop did not continue past the foreign file", filepath.Base(p), fi.Mode().Perm(), err)
		}
	}
	if fi, _ := os.Lstat(foreign); fi.Mode().Perm() != 0o600 {
		t.Errorf("foreign file mode = %o, want 0600 (not ours to chmod)", fi.Mode().Perm())
	}
	if fi, _ := os.Lstat(already); fi.Mode().Perm() != 0o660 {
		t.Errorf("already-shared file mode = %o, want 0660", fi.Mode().Perm())
	}
	if fi, _ := os.Lstat(filepath.Join(dir, "link")); fi.Mode()&os.ModeSymlink == 0 {
		t.Errorf("the symlink entry was followed or replaced")
	}
}

// A spill written after the PostToolUse that should have shared it (a
// background task's output, or a spill from another goroutine) is shared by
// the next tool call's PreToolUse, before the model runs a command that reads
// it inside the sandbox.
func TestSpillHooksPreToolUseSharesNewSpills(t *testing.T) {
	SetSandboxExecutor(&SandboxExecutor{Mode: "required"})
	t.Cleanup(func() { SetSandboxExecutor(nil) })
	dir := t.TempDir()
	hooks := SpillHooks(nil, dir)
	// No spill yet: the share finds nothing to do and must not fail the call.
	hooks.PreToolUse(context.Background(), "Bash", nil)
	p := filepath.Join(dir, "output-1-1.txt")
	if err := os.WriteFile(p, []byte("big"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, 0o600); err != nil {
		t.Fatal(err)
	}
	hooks.PreToolUse(context.Background(), "Bash", nil)
	fi, err := os.Lstat(p)
	if err != nil || fi.Mode().Perm() != 0o660 {
		t.Fatalf("spill mode after PreToolUse = %v (%v), want 0660", fi.Mode().Perm(), err)
	}
}
