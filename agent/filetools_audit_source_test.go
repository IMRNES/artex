package agent

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestAuditSourceTarget_ReadOnlyTools(t *testing.T) {
	prev := auditModeResolver
	SetAuditModeResolver(func(taskID int64) bool { return taskID == 70 })
	defer SetAuditModeResolver(prev)

	base := t.TempDir()
	workDir := filepath.Join(base, "tasks", "70", "main")
	srcDir := filepath.Join(base, "tasks", "70", "source")
	if err := os.MkdirAll(workDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(srcDir, "internal"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "go.mod"), []byte("module test\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name     string
		tool     string
		dir      string
		in       string
		wantOK   bool
		wantPath string
		field    string
	}{
		{name: "ls_rel_source", tool: "LS", dir: workDir, in: `{"path":"../source"}`, wantOK: true, wantPath: ".", field: "path"},
		{name: "glob_rel_source", tool: "Glob", dir: workDir, in: `{"pattern":"*.go","path":"../source"}`, wantOK: true, wantPath: ".", field: "path"},
		{name: "grep_abs_source", tool: "Grep", dir: workDir, in: `{"pattern":"func","path":"` + filepath.Join(srcDir, "internal") + `"}`, wantOK: true, wantPath: "internal", field: "path"},
		{name: "read_abs_source_file", tool: "Read", dir: workDir, in: `{"file_path":"` + filepath.Join(srcDir, "go.mod") + `"}`, wantOK: true, wantPath: "go.mod", field: "file_path"},
		{name: "read_workspace_source", tool: "Read", dir: workDir, in: `{"file_path":"/workspace/source/go.mod"}`, wantOK: true, wantPath: "go.mod", field: "file_path"},
		{name: "read_escape_denied", tool: "Read", dir: workDir, in: `{"file_path":"../source/../../etc/passwd"}`, wantOK: false},
		{name: "write_never_allowed", tool: "Write", dir: workDir, in: `{"file_path":"../source/pwn.go","content":"x"}`, wantOK: false},
		{name: "edit_never_allowed", tool: "Edit", dir: workDir, in: `{"file_path":"../source/go.mod"}`, wantOK: false},
		{name: "non_audit_task_denied", tool: "LS", dir: filepath.Join(base, "tasks", "71", "main"), in: `{"path":"../source"}`, wantOK: false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gotSrc, gotIn, ok := auditSourceTarget(tc.tool, base, tc.dir, json.RawMessage(tc.in))
			if ok != tc.wantOK {
				t.Fatalf("ok = %v, want %v", ok, tc.wantOK)
			}
			if !tc.wantOK {
				return
			}
			if gotSrc != srcDir {
				t.Fatalf("sourceDir = %q, want %q", gotSrc, srcDir)
			}
			var m map[string]any
			if err := json.Unmarshal(gotIn, &m); err != nil {
				t.Fatalf("bad rewritten json: %v", err)
			}
			if m[tc.field] != tc.wantPath {
				t.Fatalf("%s = %q, want %q", tc.field, m[tc.field], tc.wantPath)
			}
		})
	}
}
