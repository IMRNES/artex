package agent

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/Autumn-27/norma/agentcore"
	actool "github.com/Autumn-27/norma/tool"
)

// newSession builds every Norma session ARTEX runs. Norma's background-task
// tools (Monitor, TaskOutput, TaskStop, TaskList) start commands in the panel
// process, outside the sandbox that Bash goes through, so no session gets them
// while the sandbox is required. With the sandbox off, a session that has no
// shell tool still must not gain one through Monitor: orchestration agents get
// no background tools at all. A session that does have Bash or the interactive
// shell keeps the task manager when the sandbox is off: Bash backgrounds long
// commands, the pause kill switch ends a command's whole process group, and the
// interactive shell keeps its PTY sessions on the same manager.
// A nil tool list makes Norma install its own unconfined file and shell tools,
// so nil becomes an empty list.
func newSession(opts agentcore.Options) *agentcore.Session {
	if opts.Tools == nil {
		opts.Tools = []actool.CoreTool{}
	}
	if SandboxRequired() || !hasShellTool(opts.Tools) {
		opts.DisableBackgroundTasks = true
	}
	opts.Hooks = httpPrecheckHooks{cutCallHooks{inner: wrapHookRefusalTracking(opts.Hooks)}}
	if opts.Provider != nil {
		opts.Provider = cutCallProvider{inner: opts.Provider}
	}
	return agentcore.NewSession(opts)
}

// hasShellTool reports whether the session offers Bash or the interactive shell
// (shell_open and its companions), the session tools that need the task manager.
func hasShellTool(tools []actool.CoreTool) bool {
	for _, tool := range tools {
		if name := tool.Name(); name == "Bash" || strings.HasPrefix(name, "shell_") {
			return true
		}
	}
	return false
}

// resumeSession reloads the persisted conversation of session id into s. Norma's
// transcript.Store.Load treats a missing file as a fresh session (no records, no
// error); any other failure, such as a corrupt line or an unreadable path, is
// returned so the caller stops before the first model or tool call instead of
// appending a new conversation to the damaged file.
func resumeSession(s *agentcore.Session, id string) error {
	if err := s.Resume(id); err != nil {
		return fmt.Errorf("restore Norma session %q: %w", id, err)
	}
	return nil
}

// ResetWorkerSession removes the persisted LLM session artifacts (Norma main
// transcript, sub-agent sidechain directory, and noa compression archive) for
// one worker intent so its next run starts cleanly from scratch.
//
// Missing paths are ignored; symlinks on the parent or target path are refused
// without following or removing them.
func ResetWorkerSession(dataDir string, expID, intentID int64) error {
	if strings.TrimSpace(dataDir) == "" || expID <= 0 || intentID <= 0 {
		return nil
	}
	sessionID := WorkerSessionID(expID, intentID)
	targets := []struct {
		parent string
		path   string
		isDir  bool
	}{
		{
			parent: filepath.Join(dataDir, "transcripts"),
			path:   filepath.Join(dataDir, "transcripts", sessionID+".jsonl"),
			isDir:  false,
		},
		{
			parent: filepath.Join(dataDir, "transcripts"),
			path:   filepath.Join(dataDir, "transcripts", sessionID),
			isDir:  true,
		},
		{
			parent: filepath.Join(dataDir, "noa"),
			path:   filepath.Join(dataDir, "noa", sessionID),
			isDir:  true,
		},
	}

	var errs []error
	for _, t := range targets {
		if fi, err := os.Lstat(t.parent); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			errs = append(errs, fmt.Errorf("lstat %s: %w", t.parent, err))
			continue
		} else if fi.Mode()&os.ModeSymlink != 0 {
			errs = append(errs, fmt.Errorf("refusing to reset worker session through symlinked parent %s", t.parent))
			continue
		}

		fi, err := os.Lstat(t.path)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			errs = append(errs, fmt.Errorf("lstat %s: %w", t.path, err))
			continue
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			errs = append(errs, fmt.Errorf("refusing to remove symlinked worker session path %s", t.path))
			continue
		}
		if t.isDir && fi.IsDir() {
			if err := os.RemoveAll(t.path); err != nil {
				errs = append(errs, fmt.Errorf("remove %s: %w", t.path, err))
			}
		} else {
			if err := os.Remove(t.path); err != nil && !errors.Is(err, os.ErrNotExist) {
				errs = append(errs, fmt.Errorf("remove %s: %w", t.path, err))
			}
		}
	}
	return errors.Join(errs...)
}
