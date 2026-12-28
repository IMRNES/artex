package agent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/sandbox"
	actool "github.com/Autumn-27/norma/tool"
)

// In sandbox mode the worker's /workspace is the whole task directory
// (tasks/<id>), shared by all of the task's run directories. File tools used to
// confine themselves to one run directory and only map /workspace/<own leaf>,
// so LS /workspace and Read /workspace/i34810/prioritized_inventory.txt failed
// even though Bash in the same container saw both paths.
func TestConfinedFileToolsMapSandboxWorkspaceToTaskRoot(t *testing.T) {
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired})
	t.Cleanup(func() { SetSandboxExecutor(nil) })

	base := t.TempDir()
	taskDir := filepath.Join(base, "tasks", "75")
	workDir := filepath.Join(taskDir, "i34848")
	siblingDir := filepath.Join(taskDir, "i34810")
	keysDir := filepath.Join(base, "keys")
	for _, d := range []string{workDir, siblingDir, keysDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write := func(p, content string) {
		t.Helper()
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	secret := filepath.Join(keysDir, "jwt.key")
	write(secret, confinedSecret+"\n")
	write(filepath.Join(workDir, "own.txt"), "own-content\n")
	write(filepath.Join(siblingDir, "prioritized_inventory.txt"), "inventory-content\n")

	tools := map[string]actool.CoreTool{}
	for _, tl := range defaultTools(base) {
		tools[tl.Name()] = tl
	}
	tc := &actool.ToolContext{WorkingDir: workDir}
	call := func(tool string, in map[string]any) actool.Result {
		t.Helper()
		raw, _ := json.Marshal(in)
		res, err := tools[tool].Call(context.Background(), raw, tc)
		if err != nil {
			t.Fatalf("%s(%s): %v", tool, raw, err)
		}
		return res
	}
	ok := func(tool string, in map[string]any, want string) {
		t.Helper()
		res := call(tool, in)
		if res.IsError || !strings.Contains(res.Flatten(), want) {
			t.Fatalf("%s %v = %q, want %q", tool, in, res.Flatten(), want)
		}
	}

	// The two calls from the reported failure.
	ok("LS", map[string]any{"path": "/workspace"}, "i34810/")
	ok("LS", map[string]any{"path": "/workspace"}, "i34848/")
	ok("Read", map[string]any{"file_path": "/workspace/i34810/prioritized_inventory.txt"}, "inventory-content")

	// Own run dir works by /workspace/<leaf>, absolute host path, and relative path.
	ok("Read", map[string]any{"file_path": "/workspace/i34848/own.txt"}, "own-content")
	ok("Read", map[string]any{"file_path": filepath.Join(workDir, "own.txt")}, "own-content")
	ok("Read", map[string]any{"file_path": "own.txt"}, "own-content")
	ls := call("LS", map[string]any{})
	if ls.IsError || !strings.Contains(ls.Flatten(), "own.txt") || strings.Contains(ls.Flatten(), "i34810/") {
		t.Fatalf("LS default = %q, want only this run's directory", ls.Flatten())
	}
	ok("Write", map[string]any{"file_path": "/workspace/i34848/new.txt", "content": "new-content\n"}, "Created")
	ok("Read", map[string]any{"file_path": "new.txt"}, "new-content")
	ok("Glob", map[string]any{"pattern": "*.txt", "path": "/workspace/i34810"}, "/workspace/i34810/prioritized_inventory.txt")
	ok("Grep", map[string]any{"pattern": "inventory-content", "path": "/workspace", "output_mode": "content"}, "i34810/prioritized_inventory.txt")

	if runtime.GOOS != "windows" {
		for _, dir := range []string{taskDir, siblingDir} {
			if err := os.Symlink(secret, filepath.Join(dir, "escape")); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, p := range []string{
		"/workspace/../keys/jwt.key",
		"/workspace/i34810/../../keys/jwt.key",
		"/workspace/escape",
		"/workspace/i34810/escape",
		"/workspace/../../etc/passwd",
		filepath.Join(base, "tasks", "76", "x.txt"),
		secret,
		"/etc/passwd",
	} {
		for _, c := range []struct {
			tool string
			in   map[string]any
		}{
			{"Read", map[string]any{"file_path": p}},
			{"Write", map[string]any{"file_path": p, "content": "pwned"}},
			{"LS", map[string]any{"path": p}},
		} {
			res := call(c.tool, c.in)
			if !res.IsError || strings.Contains(res.Flatten(), confinedSecret) {
				t.Errorf("%s %q was not refused: %s", c.tool, p, res.Flatten())
			}
		}
	}

	// Auto-checkpoint lists this run's files only, not sibling run directories.
	files, _ := leftFiles(base, workDir)
	joined := strings.Join(files, " ")
	if !strings.Contains(joined, "own.txt") || strings.Contains(joined, "prioritized_inventory.txt") {
		t.Errorf("leftFiles = %v, want only this run's files", files)
	}
}

// Widening the sandbox root to the task directory must not make an audit task's
// extracted source tree writable through the file tools.
func TestConfinedFileToolsKeepSandboxAuditSourceReadOnly(t *testing.T) {
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired})
	t.Cleanup(func() { SetSandboxExecutor(nil) })
	prev := auditModeResolver
	SetAuditModeResolver(func(taskID int64) bool { return taskID == 75 })
	t.Cleanup(func() { SetAuditModeResolver(prev) })

	base := t.TempDir()
	workDir := filepath.Join(base, "tasks", "75", "main")
	srcDir := filepath.Join(base, "tasks", "75", "source")
	if err := os.MkdirAll(workDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(srcDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "go.mod"), []byte("module test\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	tools := map[string]actool.CoreTool{}
	for _, tl := range defaultTools(base) {
		tools[tl.Name()] = tl
	}
	tc := &actool.ToolContext{WorkingDir: workDir}
	call := func(tool string, in map[string]any) actool.Result {
		t.Helper()
		raw, _ := json.Marshal(in)
		res, err := tools[tool].Call(context.Background(), raw, tc)
		if err != nil {
			t.Fatalf("%s(%s): %v", tool, raw, err)
		}
		return res
	}
	if res := call("Read", map[string]any{"file_path": "/workspace/source/go.mod"}); res.IsError || !strings.Contains(res.Flatten(), "module test") {
		t.Fatalf("Read /workspace/source/go.mod = %q, want the source file", res.Flatten())
	}
	for _, c := range []struct {
		tool string
		in   map[string]any
	}{
		{"Write", map[string]any{"file_path": "/workspace/source/go.mod", "content": "pwned"}},
		{"Write", map[string]any{"file_path": "/workspace/source/new.go", "content": "pwned"}},
		{"Edit", map[string]any{"file_path": "/workspace/source/go.mod", "old_string": "module test", "new_string": "pwned"}},
		{"MultiEdit", map[string]any{"file_path": "/workspace/source/go.mod", "edits": []any{map[string]any{"old_string": "module test", "new_string": "pwned"}}}},
	} {
		if res := call(c.tool, c.in); !res.IsError || strings.Contains(res.Flatten(), "Created") || strings.Contains(res.Flatten(), "Edited") {
			t.Errorf("%s %v was not refused: %s", c.tool, c.in, res.Flatten())
		}
	}
	if b, err := os.ReadFile(filepath.Join(srcDir, "go.mod")); err != nil || string(b) != "module test\n" {
		t.Fatalf("audit source changed: %q %v", b, err)
	}
	if _, err := os.Stat(filepath.Join(srcDir, "new.go")); err == nil {
		t.Fatal("a file was created in the audit source")
	}
}
