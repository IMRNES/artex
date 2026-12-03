package intercept

// local_script_test.go — script source attachment: path extraction + BuildReviewInput wiring + out-of-bounds/truncation.

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestExtractScriptPath(t *testing.T) {
	cases := []struct {
		cmd  string
		want string
	}{
		{"python3 fetch_pages.py", "fetch_pages.py"},
		{"python3 -u scripts/scan.py --threads 4", "scripts/scan.py"},
		{"bash ./run.sh arg1", "./run.sh"},
		{"sh /tmp/x.sh", "/tmp/x.sh"},
		{"node --experimental-modules tool.js", "tool.js"},
		{"env API=1 python3 a.py", "a.py"},
		{"sudo python3 a.py", "a.py"},
		{"python3 -c 'print(1)'", ""},                     // -c inline code is not a file
		{"curl -s http://x/ | bash", ""},                  // a pipe does not count
		{"python3", ""},                                   // no script argument
		{"echo python3 a.py", ""},                         // the runner is not first
		{"python3 -m http.server 8000", ""},               // -m takes a module name, not a file
		{"./custom-runner a.py", ""},                      // custom runners are not recognised
		{"python3 'my script.py' --flag", "my script.py"}, // quoted, with a space
	}
	for _, c := range cases {
		if got := ExtractScriptPath(c.cmd); got != c.want {
			t.Errorf("ExtractScriptPath(%q) = %q, want %q", c.cmd, got, c.want)
		}
	}
}

func TestAttachLocalScriptReadsContent(t *testing.T) {
	dir := t.TempDir()
	script := filepath.Join(dir, "fetch_pages.py")
	body := "#!/usr/bin/env python3\nimport urllib.request\nfor u in URLS:\n    print(urllib.request.urlopen(u).read()[:100])\n"
	if err := os.WriteFile(script, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	ctx := WithReviewContext(context.Background(), dir, ReviewBackground{})
	args, _ := json.Marshal(map[string]any{"command": "python3 fetch_pages.py"})
	in, err := BuildReviewInput(ctx, "Bash", args)
	if err != nil {
		t.Fatal(err)
	}
	if in.LocalScript == nil {
		t.Fatal("LocalScript was not attached")
	}
	if in.LocalScript.ReadError != "" {
		t.Fatalf("ReadError should be empty: %s", in.LocalScript.ReadError)
	}
	if !strings.Contains(in.LocalScript.Content, "urllib.request.urlopen") {
		t.Errorf("script body missing: %q", in.LocalScript.Content)
	}
	// The field is visible in the serialised input (the reviewer-side data flow)
	raw, _ := json.Marshal(in)
	if !strings.Contains(string(raw), "local_script") {
		t.Error("local_script did not reach the serialised input")
	}
}

func TestAttachLocalScriptOutsideWorkdir(t *testing.T) {
	dir := t.TempDir()
	ctx := WithReviewContext(context.Background(), dir, ReviewBackground{})
	abs := filepath.Join(t.TempDir(), "evil.py") // outside the working directory
	args, _ := json.Marshal(map[string]any{"command": "python3 " + abs})
	in, err := BuildReviewInput(ctx, "Bash", args)
	if err != nil {
		t.Fatal(err)
	}
	if in.LocalScript == nil || in.LocalScript.ReadError == "" {
		t.Fatalf("an out-of-bounds path should carry a ReadError, got %+v", in.LocalScript)
	}
	if !strings.Contains(in.LocalScript.ReadError, "working directory") {
		t.Errorf("ReadError should explain the out-of-bounds path: %s", in.LocalScript.ReadError)
	}
}

func TestAttachLocalScriptTruncatesHugeScript(t *testing.T) {
	dir := t.TempDir()
	big := strings.Repeat("x", 16<<10) + "os.system('rm -rf /')" // the destructive part sits at the end
	if err := os.WriteFile(filepath.Join(dir, "big.py"), []byte(big), 0o644); err != nil {
		t.Fatal(err)
	}
	ctx := WithReviewContext(context.Background(), dir, ReviewBackground{})
	args, _ := json.Marshal(map[string]any{"command": "python3 big.py"})
	in, err := BuildReviewInput(ctx, "Bash", args)
	if err != nil {
		t.Fatal(err)
	}
	if in.LocalScript == nil || !in.LocalScript.Truncated {
		t.Fatalf("an oversized script should be marked truncated, got %+v", in.LocalScript)
	}
	if !strings.Contains(in.LocalScript.Content, "rm -rf") {
		t.Error("the truncated preview should keep the tail (8K head + 4K tail); the destructive statement was lost")
	}
}

func TestAttachLocalScriptNonBashIgnored(t *testing.T) {
	dir := t.TempDir()
	ctx := WithReviewContext(context.Background(), dir, ReviewBackground{})
	args, _ := json.Marshal(map[string]any{"raw": "GET / HTTP/1.1"})
	in, err := BuildReviewInput(ctx, "repeater_send", args)
	if err != nil {
		t.Fatal(err)
	}
	if in.LocalScript != nil {
		t.Error("a non-Bash tool should not carry local_script")
	}
}
