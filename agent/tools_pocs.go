package agent

// The POC loop's read-only and controlled-write tools (ported from the AI-PENTEST platform):
//   - match_poc       fingerprint → batch-match POC candidates (read-only)
//   - run_poc_verify  run a nuclei template against one target (a write: real requests are sent,
//                     so it goes through intercept approval)
//   - save_poc        store the AI-drafted template after successful verification (a write)
// save_poc is permitted only for a POC that verified successfully; never store an unverified one.

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	pgdb "github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// SetPocStore wires the POC store (nil = poc tools unavailable).
func (t *ToolSet) SetPocStore(ps *pgdb.PocStore) { t.pocs = ps }

func (t *ToolSet) needPocs(name string, run func(context.Context, json.RawMessage) (actool.Result, error)) func(context.Context, json.RawMessage) (actool.Result, error) {
	return func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
		if t.pocs == nil {
			return actool.Errorf("POC storage is unavailable (this agent has no poc store wired up)"), nil
		}
		return run(ctx, in)
	}
}

func (t *ToolSet) matchPocTool() actool.CoreTool {
	return readTool("match_poc",
		"Batch-match the POC library: input [{target, component}] (component is a fingerprint name or keyword, e.g. shiro, ruoyi 4.7.1, thinkphp 5.0.23) and it returns matching POC candidates (id/title/cve/severity/matched keyword). Run port_scan and dir_scan first to get fingerprints and paths, then call this tool once to look them all up; then precisely verify each candidate with run_poc_verify.",
		obj(map[string]any{
			"assets": map[string]any{
				"type": "array",
				"items": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"target":    str("target URL or host"),
						"component": str("fingerprint name or version keyword"),
					},
					"required": []string{"target", "component"},
				},
			},
		}, "assets"),
		t.needPocs("match_poc", func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Assets []pgdb.PocTargetMatchInput `json:"assets"`
			}
			if err := json.Unmarshal(in, &a); err != nil || len(a.Assets) == 0 {
				return actool.Text("ERROR: assets is required ([{target,component}], at most 500 entries per call)"), nil
			}
			if len(a.Assets) > 500 {
				a.Assets = a.Assets[:500]
			}
			matches, total, err := t.pocs.MatchPocs(a.Assets)
			if err != nil {
				return actool.Errorf(fmt.Sprintf("POC matching failed: %v", err)), nil
			}
			if len(matches) == 0 {
				return actool.Text("(No POC candidates matched. You may build a nuclei yaml from the fingerprint and response characteristics, and store it with save_poc once it verifies successfully.)"), nil
			}
			out := make([]map[string]any, 0, len(matches))
			for _, m := range matches {
				out = append(out, map[string]any{
					"target": m.Target, "poc_id": m.Poc.ID, "title": m.Poc.Title,
					"cve": m.Poc.CVE, "severity": m.Poc.Severity,
					"verified": m.Poc.Verified, "matched_on": m.Reason,
				})
			}
			b, _ := json.Marshal(out)
			if total > len(matches) {
				return actool.Text(fmt.Sprintf("(%d candidates, showing the first %d) %s", total, len(matches), string(b))), nil
			}
			return actool.Text(string(b)), nil
		}))
}

func (t *ToolSet) runPocVerifyTool() actool.CoreTool {
	return writeTool("run_poc_verify",
		"Precisely verify a POC: run one library nuclei template against a single target (real requests are sent). target must be a full URL. Returns matched/not_matched; on a hit, immediately report_finding (vulnclass = component name or cve, with the nuclei output in evidence). On failure retry at most 3 payload variants, then give up. A host without nuclei reports a clear error.",
		obj(map[string]any{
			"poc_id": idp("the POC library entry id (the poc_id returned by match_poc)"),
			"target": str("the full target URL, e.g. https://example.com"),
		}, "poc_id", "target"),
		t.needPocs("run_poc_verify", func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				PocID  int64  `json:"poc_id"`
				Target string `json:"target"`
			}
			if err := json.Unmarshal(in, &a); err != nil || a.PocID <= 0 || strings.TrimSpace(a.Target) == "" {
				return actool.Text("ERROR: poc_id and target are required"), nil
			}
			if !strings.HasPrefix(a.Target, "http://") && !strings.HasPrefix(a.Target, "https://") {
				return actool.Text("ERROR: target must be a full URL (starting with http/https)"), nil
			}
			p, err := t.pocs.GetPoc(a.PocID)
			if err != nil {
				return actool.Errorf(fmt.Sprintf("failed to read the POC: %v", err)), nil
			}
			if p == nil {
				return actool.Text(fmt.Sprintf("ERROR: POC #%d does not exist", a.PocID)), nil
			}
			if strings.TrimSpace(p.Template) == "" {
				return actool.Text("ERROR: that POC template is empty"), nil
			}
			if SandboxRequired() {
				return t.runPocVerifySandbox(ctx, p, a.Target)
			}
			nuclei, err := exec.LookPath("nuclei")
			if err != nil {
				return actool.Text("ERROR: nuclei is not installed on the host, so verification is impossible. Tell the user to install it, or use another detection tool on the platform."), nil
			}
			tmp, err := osCreateTempFile("artex-agent-poc-*.yaml", p.Template)
			if err != nil {
				return actool.Errorf(fmt.Sprintf("failed to write the temporary template: %v", err)), nil
			}
			defer osRemoveTempFile(tmp.Name())

			runCtx, cancel := context.WithTimeout(ctx, 120*time.Second)
			defer cancel()
			cmd := exec.CommandContext(runCtx, nuclei, "-u", a.Target, "-t", tmp.Name(), "-silent", "-duc")
			var outBuf, errBuf strings.Builder
			cmd.Stdout = &outBuf
			cmd.Stderr = &errBuf
			runErr := cmd.Run()
			output := strings.TrimSpace(outBuf.String())
			if output != "" && strings.Contains(output, "flag provided but not defined") {
				_ = t.pocs.RecordVerifyResult(p.ID, a.Target, "error: nuclei flags are incompatible: "+truncateRunes(output, 200), false)
				return actool.Text("ERROR: the host nuclei version is too old and its flags are incompatible. Upgrade nuclei and retry."), nil
			}
			if output != "" {
				_ = t.pocs.RecordVerifyResult(p.ID, a.Target, truncateRunes("matched: "+output, 4000), true)
				return actool.Text(fmt.Sprintf("MATCHED: POC #%d hit %s. Call report_finding now (attach the output below as evidence; do not fabricate it):\n%s",
					p.ID, a.Target, truncateRunes(output, 3000))), nil
			}
			if runErr != nil {
				res := fmt.Sprintf("error: nuclei failed to run: %v; stderr: %s", runErr, truncateRunes(errBuf.String(), 300))
				_ = t.pocs.RecordVerifyResult(p.ID, a.Target, res, false)
				return actool.Text("NOT_MATCHED (run error): " + res), nil
			}
			_ = t.pocs.RecordVerifyResult(p.ID, a.Target, "not_matched", false)
			return actool.Text(fmt.Sprintf("NOT_MATCHED: POC #%d did not hit %s. Analyse why (path/parameter variation, or patched), retry at most 3 variants; if it still fails, record the reason and move on — do not keep hammering without evidence.", p.ID, a.Target)), nil
		}))
}

// runPocVerifySandbox runs nuclei inside the task sandbox (ARTEX_SANDBOX=required:
// the panel host has no route to the target). The template is written into the
// task workspace (mirrored to /workspace by the runner) and nuclei runs there
// through the task egress proxy, so the target gate and egress scope apply.
func (t *ToolSet) runPocVerifySandbox(ctx context.Context, p *pgdb.Poc, target string) (actool.Result, error) {
	if SandboxContextMissing(ctx) {
		return actool.Errorf("run_poc_verify needs a task sandbox in ARTEX_SANDBOX=required mode, but this conversation has no sandbox context (no local fallback). Run it as a task."), nil
	}
	info, err := CurrentSandboxRunInfo(ctx)
	if err != nil {
		return actool.Errorf("run_poc_verify: " + err.Error()), nil
	}
	if strings.TrimSpace(info.TaskDir) == "" {
		return actool.Errorf("run_poc_verify: the task sandbox has no workspace directory"), nil
	}
	name := "poc-verify-" + newBashExecID() + ".yaml"
	if err := os.MkdirAll(info.TaskDir, 0o700); err != nil {
		return actool.Errorf(fmt.Sprintf("failed to prepare the workspace: %v", err)), nil
	}
	tplPath := filepath.Join(info.TaskDir, name)
	if err := os.WriteFile(tplPath, []byte(ensureNucleiAuthor(p.Template)), 0o600); err != nil {
		return actool.Errorf(fmt.Sprintf("failed to write the template into the workspace: %v", err)), nil
	}
	defer os.Remove(tplPath)

	// Positional args avoid shell quoting of the target: `bash -c 'script' _ target template`
	script := `nuclei -u "$1" -t "$2" -silent -duc`
	resp, err := ExecInSandbox(ctx, []string{"bash", "-c", script, "_", target, name}, "", 120000+15000, nil)
	if err != nil {
		return actool.Text(fmt.Sprintf("NOT_MATCHED (run error): nuclei could not run inside the task sandbox: %v", err)), nil
	}
	if resp.TimedOut {
		_ = t.pocs.RecordVerifyResult(p.ID, target, "error: nuclei timed out inside the sandbox", false)
		return actool.Text(fmt.Sprintf("NOT_MATCHED (run error): nuclei timed out inside the task sandbox for %s", target)), nil
	}
	output := strings.TrimSpace(resp.Stdout)
	stderr := strings.TrimSpace(resp.Stderr)
	if output != "" && strings.Contains(output, "flag provided but not defined") {
		_ = t.pocs.RecordVerifyResult(p.ID, target, "error: nuclei flags are incompatible: "+truncateRunes(output, 200), false)
		return actool.Text("ERROR: the sandbox nuclei version is too old and its flags are incompatible. Upgrade nuclei and retry."), nil
	}
	if output != "" {
		_ = t.pocs.RecordVerifyResult(p.ID, target, truncateRunes("matched: "+output, 4000), true)
		return actool.Text(fmt.Sprintf("MATCHED: POC #%d hit %s. Call report_finding now (attach the output below as evidence; do not fabricate it):\n%s",
			p.ID, target, truncateRunes(output, 3000))), nil
	}
	if resp.ExitCode != 0 {
		if stderr == "" {
			stderr = fmt.Sprintf("exit code %d", resp.ExitCode)
		}
		res := fmt.Sprintf("error: nuclei failed to run: %s", truncateRunes(stderr, 300))
		_ = t.pocs.RecordVerifyResult(p.ID, target, res, false)
		return actool.Text("NOT_MATCHED (run error): " + res), nil
	}
	_ = t.pocs.RecordVerifyResult(p.ID, target, "not_matched", false)
	return actool.Text(fmt.Sprintf("NOT_MATCHED: POC #%d did not hit %s. Analyse why (path/parameter variation, or patched), retry at most 3 variants; if it still fails, record the reason and move on — do not keep hammering without evidence.", p.ID, target)), nil
}

func (t *ToolSet) savePocTool() actool.CoreTool {
	return writeTool("save_poc",
		"Store a POC: call this only when run_poc_verify has confirmed a hit (or the template comes from a trusted source and has been confirmed by hand). It saves the AI-drafted nuclei yaml plus fingerprint keywords for later batch reuse against other assets. source is always ai.",
		obj(map[string]any{
			"title":     str("POC title (vulnerability name + component)"),
			"component": str("fingerprint keywords, several separated by commas (e.g. ruoyi,若依)"),
			"cve":       str("CVE id (may be empty)"),
			"severity":  str("critical/high/medium/low"),
			"template":  str("the full nuclei yaml template"),
		}, "title", "component", "template"),
		t.needPocs("save_poc", func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Title     string `json:"title"`
				Component string `json:"component"`
				CVE       string `json:"cve"`
				Severity  string `json:"severity"`
				Template  string `json:"template"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Text("ERROR: invalid arguments"), nil
			}
			if strings.TrimSpace(a.Title) == "" || strings.TrimSpace(a.Component) == "" || strings.TrimSpace(a.Template) == "" {
				return actool.Text("ERROR: title / component / template are required"), nil
			}
			p, err := t.pocs.CreatePoc(a.Title, a.Component, a.CVE, a.Severity, a.Template, "ai")
			if err != nil {
				return actool.Errorf(fmt.Sprintf("failed to store the POC: %v", err)), nil
			}
			return actool.Text(fmt.Sprintf("✅ POC #%d stored: %s (component=%s). Later BatchMatchPoc calls and the admin page can reuse it directly.", p.ID, p.Title, p.Component)), nil
		}))
}

// ensureNucleiAuthor injects `author` into the info block when missing.
//
// The guard has to match an indented key: a bare `strings.Contains(tpl,
// "author:")` also hits the `author:` of any other block, and — the actual bug —
// it treated a template that already had `  author: r3Y3r53` as "already
// present" only when written that way, while a template whose info block starts
// with anything else got a second `author:` inserted. nuclei then refuses the
// file with `mapping key "author" already defined`.
func ensureNucleiAuthor(tpl string) string {
	if nucleiAuthorKeyRe.MatchString(tpl) {
		return tpl
	}
	idx := strings.Index(tpl, "info:")
	if idx < 0 {
		return tpl
	}
	rest := tpl[idx+len("info:"):]
	nl := strings.Index(rest, "\n")
	if nl < 0 {
		return tpl + "\n  author: artex\n"
	}
	return tpl[:idx+len("info:")+nl+1] + "  author: artex\n" + rest[nl+1:]
}

// nucleiAuthorKeyRe matches an `author:` key indented at least one level, i.e. a
// field of info: rather than a top-level key.
var nucleiAuthorKeyRe = regexp.MustCompile(`(?m)^[ 	]+author:`)

func osCreateTempFile(pattern, content string) (*os.File, error) {
	f, err := os.CreateTemp("", pattern)
	if err != nil {
		return nil, err
	}
	if _, err := f.WriteString(ensureNucleiAuthor(content)); err != nil {
		f.Close()
		return nil, err
	}
	if err := f.Close(); err != nil {
		return nil, err
	}
	return f, nil
}

func osRemoveTempFile(path string) { os.Remove(path) }
