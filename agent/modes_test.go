package agent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	actool "github.com/Autumn-27/norma/tool"
)

func TestEngagementModesAndSkillBridge(t *testing.T) {
	cases := []struct {
		target string
		want   string
	}{
		{"https://app.example.com", "bug-bounty"},
		{"10.0.0.1/24", "red-team"},
		{"hackthebox machine challenge", "ctf"},
		{"analyze memdump.vmem forensic", "forensic"},
		{"app-release.apk android", "mobile-pentest"},
		{"reverse engineering elf binary ghidra", "reverse-engineering"},
	}
	for _, tc := range cases {
		m, _ := DetectEngagementMode(tc.target)
		if m.ID != tc.want {
			t.Fatalf("DetectEngagementMode(%q) = %q, want %q", tc.target, m.ID, tc.want)
		}
	}

	if m, ok := GetEngagementMode("forensic"); !ok || m.Safety.ExploitationAllowed {
		t.Fatalf("forensic mode must disable exploitation, got %+v ok=%v", m, ok)
	}
	if m, ok := GetEngagementMode("blue-team"); !ok || m.Safety.ExploitationAllowed {
		t.Fatalf("blue-team mode must disable exploitation, got %+v ok=%v", m, ok)
	}

	// Verify all 12 new skill playbooks exist on disk under ../skills relative to agent/.
	recs := RecommendSkills("bug-bounty", []string{"nextjs", "graphql"}, []int{445, 22}, nil, filepath.Join("..", "skills"))
	wantSkills := map[string]bool{
		"framework-nextjs": false,
		"proto-graphql":    false,
		"proto-smb":        false,
		"proto-ssh":        false,
		"pentest-browser":  false,
	}
	for _, r := range recs {
		if _, ok := wantSkills[r.Name]; ok && r.Available {
			wantSkills[r.Name] = true
		}
	}
	for name, seen := range wantSkills {
		if !seen {
			t.Fatalf("expected skill %q to be recommended and available on disk; recs=%+v", name, recs)
		}
	}
}

func TestNativeOfflineSecurityTools(t *testing.T) {
	ts := NewToolSet(nil, "")

	// jwt_inspect
	// header: {"alg":"none","typ":"JWT"} -> eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0
	// payload: {"sub":"123","role":"admin"} -> eyJzdWIiOiIxMjMiLCJyb2xlIjoiYWRtaW4ifQ
	res, err := ts.jwtInspectTool().Call(context.Background(), json.RawMessage(`{"token":"Bearer eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiIxMjMiLCJyb2xlIjoiYWRtaW4ifQ."}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("jwt_inspect failed: %v %s", err, res.Flatten())
	}
	if !strings.Contains(res.Flatten(), "none") {
		t.Fatalf("expected alg=none finding in %s", res.Flatten())
	}

	// secret_scan
	res, err = ts.secretScanTool().Call(context.Background(), json.RawMessage(`{"text":"AWS_ACCESS_KEY=AKIAIOSFODNN7EXAMPLE"}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("secret_scan failed: %v %s", err, res.Flatten())
	}
	if !strings.Contains(res.Flatten(), "aws_access_key") || strings.Contains(res.Flatten(), "AKIAIOSFODNN7EXAMPLE") {
		t.Fatalf("expected redacted aws_access_key match, got %s", res.Flatten())
	}

	// secret_scan path traversal rejection
	res, err = ts.secretScanTool().Call(context.Background(), json.RawMessage(`{"path":"../etc/passwd"}`), nil)
	if err != nil || !res.IsError {
		t.Fatalf("expected path traversal error, got err=%v res=%s", err, res.Flatten())
	}

	// artifact_hash
	tmp := t.TempDir()
	tc := &actool.ToolContext{WorkingDir: tmp}
	if err := os.WriteFile(filepath.Join(tmp, "sample.pdf"), []byte("%PDF-1.7\nhello"), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err = ts.artifactHashTool().Call(context.Background(), json.RawMessage(`{"path":"sample.pdf"}`), tc)
	if err != nil || res.IsError {
		t.Fatalf("artifact_hash failed: %v %s", err, res.Flatten())
	}
	if !strings.Contains(res.Flatten(), "PDF document") || !strings.Contains(res.Flatten(), "sha256") {
		t.Fatalf("unexpected artifact_hash output: %s", res.Flatten())
	}

	// intel_lookup & tool_catalog_lookup
	res, err = ts.intelLookupTool().Call(context.Background(), json.RawMessage(`{"kind":"tech","query":"spring"}`), nil)
	if err != nil || res.IsError || !strings.Contains(res.Flatten(), "actuator") {
		t.Fatalf("intel_lookup failed: %v %s", err, res.Flatten())
	}
	res, err = ts.toolCatalogLookupTool().Call(context.Background(), json.RawMessage(`{"phase":"recon","query":"dns"}`), nil)
	if err != nil || res.IsError || !strings.Contains(res.Flatten(), "dns_lookup") {
		t.Fatalf("tool_catalog_lookup failed: %v %s", err, res.Flatten())
	}
}
