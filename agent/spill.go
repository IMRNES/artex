package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"

	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
)

// Command-output spills. Norma's tool.Capture writes an oversized tool output to a
// file in ToolOutputDir, from the server process. In <run dir>/cmd-output the
// executor, which can write in the run directory, could turn cmd-output into a
// symlink that root then writes through. When agent processes run as the executor
// the server therefore owns the spill directory: one per task or chat session,
// outside every run directory, that the executor can read and cannot change.

// spillDirMaker creates a spill directory below the data directory, and
// spillFileSharer lets the executor read the spill files in one (Norma writes them
// 0600). The server sets both when agent processes run as the executor
// (server/execpriv_unix.go); nil keeps the spill in <run dir>/cmd-output.
var (
	spillDirMaker   func(base, dir string) error
	spillFileSharer func(dir string) error
)

// SetSpillDirMaker sets how spill directories are created and how the spill files in
// one are shared with the executor. Call it before any agent runs.
func SetSpillDirMaker(mkdir func(base, dir string) error, share func(dir string) error) {
	spillDirMaker, spillFileSharer = mkdir, share
}

// TaskSpillDir is the server-owned spill directory of a task's agents:
// <base>/spill/tasks/<taskID>. It is removed and archived with the task directory.
func TaskSpillDir(base, taskID string) string {
	return filepath.Join(base, "spill", "tasks", taskID)
}

// SessionSpillDir is the server-owned spill directory of a chat session:
// <base>/spill/sessions/<sessionID>.
func SessionSpillDir(base, sessionID string) string {
	return filepath.Join(base, "spill", "sessions", sessionID)
}

// toolOutputDir returns the ToolOutputDir of a run. Without a maker it is
// <run dir>/cmd-output, which Norma creates on the first spill. With one it is
// spillDir, created here; when that fails the run gets no spill directory and
// oversized output is truncated instead.
func toolOutputDir(base, runDir, spillDir string) string {
	if spillDirMaker == nil {
		dir := filepath.Join(runDir, "cmd-output")
		if SandboxRequired() {
			// The systemd runner is a separate user in the panel's group.
			// Norma otherwise creates this directory with mode 0700, which
			// prevents Daytona from mirroring the next command's workspace.
			if err := os.MkdirAll(dir, 0o770); err != nil {
				slog.Warn("[agent] spill directory creation failed", "dir", dir, "err", err)
				return ""
			}
			if err := os.Chmod(dir, 0o770); err != nil {
				slog.Warn("[agent] spill directory sharing failed", "dir", dir, "err", err)
				return ""
			}
		}
		return dir
	}
	if err := spillDirMaker(base, spillDir); err != nil {
		slog.Warn("[agent] spill directory creation failed", "dir", spillDir, "err", err)
		return ""
	}
	return spillDir
}

// TaskToolOutputDir is the ToolOutputDir of a task agent that works in runDir.
func TaskToolOutputDir(base string, taskID int64, runDir string) string {
	return toolOutputDir(base, runDir, TaskSpillDir(base, strconv.FormatInt(taskID, 10)))
}

// SessionToolOutputDir is the ToolOutputDir of a chat that works in runDir.
func SessionToolOutputDir(base, sessionID, runDir string) string {
	return toolOutputDir(base, runDir, SessionSpillDir(base, sessionID))
}

// spillDirCall reports whether a Read, LS or Grep call names a path in the spill
// directory of its own task or chat session, and returns that directory. The id comes
// from the run, never from the path, and only the absolute path of the
// persisted-output message is accepted. Paths are compared as text only: the caller
// opens the directory as an os.Root, which refuses every way out of it.
func spillDirCall(ctx context.Context, base, tool string, in json.RawMessage) (string, bool) {
	var fields struct {
		FilePath string `json:"file_path"`
		Path     string `json:"path"`
	}
	if ctx == nil || json.Unmarshal(in, &fields) != nil {
		return "", false
	}
	var p string
	switch tool {
	case "Read":
		p = fields.FilePath
	case "LS", "Grep":
		p = fields.Path
	default: // never a tool that writes
		return "", false
	}
	var dir string
	switch run := RunInfoFrom(ctx); {
	case run.TaskID > 0:
		dir = TaskSpillDir(base, strconv.FormatInt(run.TaskID, 10))
	case validChatSessionID(run.SessionID):
		dir = SessionSpillDir(base, run.SessionID)
	default:
		return "", false
	}
	dir, err := filepath.Abs(dir)
	if err != nil {
		return "", false
	}
	rel, err := filepath.Rel(dir, p) // fails on a relative p
	return dir, err == nil && filepath.IsLocal(rel)
}

// spillMarker is in every result whose full output Capture wrote to a spill file.
var spillMarker = []byte("persisted-output")

// spillHooks shares the spill files of dir with the executor once the tool call that
// wrote one returns, before the model gets the path. inner may be nil.
type spillHooks struct {
	inner harness.HookRunner
	share func(dir string) error
	dir   string
}

// SpillHooks returns the hooks of a run whose ToolOutputDir is dir. With a sharer
// set they wrap hooks (which may be nil); otherwise hooks is returned as it is.
func SpillHooks(hooks harness.HookRunner, dir string) harness.HookRunner {
	share := spillFileSharer
	if share == nil && SandboxRequired() {
		share = shareSandboxSpillFiles
	}
	if share == nil || dir == "" {
		return hooks
	}
	return spillHooks{inner: hooks, share: share, dir: dir}
}

// shareSandboxSpillFiles shares the spill files of dir with the runner's
// supplementary group. Capture writes them 0600 under the panel's uid, so the
// runner (a separate user in the same group) can only read them once their
// mode carries the group bits; the runner uploads the whole task tree into the
// sandbox before every command, and one unreadable 0600 file failing that push
// takes the task's sandbox down until someone fixes the mode by hand.
//
// Only regular files this user owns are chmod'ed: chmod on a file created by
// another user (the runner's own pulls land in the same directories, e.g.
// cmd-output) fails with EPERM. That failure must not abort the loop — an
// early return left every later 0600 spill unshared, which is exactly how the
// spills below a runner-owned file got stuck. Never follow a workspace symlink.
func shareSandboxSpillFiles(dir string) error {
	return shareSpillDir(dir, spillFileOwnedByCurrentUser)
}

// shareSpillDir chmods every regular file of dir that owned accepts to 0660,
// skipping files already group-readable and group-writable. The ownership test
// is a seam for tests (on Unix a file can only be created under the process's
// own uid).
func shareSpillDir(dir string, owned func(os.FileInfo) bool) error {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if !entry.Type().IsRegular() {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			continue // vanished while listing: nothing to share
		}
		if !owned(info) {
			continue // not ours to chmod; readable by its owner's mode already
		}
		if info.Mode().Perm()&0o660 == 0o660 {
			continue // already shared
		}
		if err := root.Chmod(entry.Name(), 0o660); err != nil {
			slog.Warn("[agent] failed to share spill file", "dir", dir, "file", entry.Name(), "err", err)
		}
	}
	return nil
}

// PreToolUse shares the directory before the tool runs, so a spill written
// since the last tool call — a background task's output, or a spill from a
// goroutine that landed after the PostToolUse that would have shared it — is
// readable by the command the model is about to run.
func (h spillHooks) PreToolUse(ctx context.Context, name string, input []byte) (bool, string, []byte) {
	if err := h.share(h.dir); err != nil && !errors.Is(err, fs.ErrNotExist) {
		slog.Warn("[agent] failed to share spill files", "dir", h.dir, "err", err)
	}
	if h.inner != nil {
		return h.inner.PreToolUse(ctx, name, input)
	}
	return false, "", nil
}

func (h spillHooks) PostToolUse(ctx context.Context, name string, input, result []byte, isErr bool) {
	if bytes.Contains(result, spillMarker) {
		if err := h.share(h.dir); err != nil {
			slog.Warn("[agent] failed to share spill files", "dir", h.dir, "err", err)
		}
	}
	if h.inner != nil {
		h.inner.PostToolUse(ctx, name, input, result, isErr)
	}
}

func (h spillHooks) Stop(ctx context.Context, messages []llm.Message) (bool, []string, string) {
	if h.inner != nil {
		return h.inner.Stop(ctx, messages)
	}
	return false, nil, ""
}
