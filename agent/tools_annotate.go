package agent

// tools_annotate.go — droid_annotate: annotates a tap position on an app or web screenshot (red
// circle + label) to prove which element was tapped. The annotated PNG can be bound into a
// vulnerability report with bind_finding_evidence.

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	actool "github.com/Autumn-27/norma/tool"
)

func (t *ToolSet) annotateTool() actool.CoreTool {
	return writeTool("droid_annotate",
		"Annotate a tap/action position on a screenshot (red circle + crosshair + label) to prove which button or input field was used. Use it when droid_screencap has captured an app page and you want to mark the tapped coordinates (uiautomator dump gives element bounds); web screenshots work too. Input is the path of an existing screenshot; the annotated PNG is written to evidence/repeater/ in the same directory, or beside the original.",
		obj(map[string]any{
			"img":   str("the source screenshot path (absolute, e.g. the path returned by droid_screencap)"),
			"x":     intp("X coordinate of the tap/target (screenshot pixel coordinates; the centre of the uiautomator dump bounds)"),
			"y":     intp("Y coordinate of the tap/target"),
			"label": str("label text (e.g. \"tap the Login button\")"),
			"note":  str("optional: a footer note (e.g. \"privilege-escalation demo, step 2/3\")"),
		}, "img", "x", "y", "label"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if SandboxRequired() {
				if SandboxContextMissing(ctx) {
					return actool.Errorf("droid_annotate needs a task sandbox in ARTEX_SANDBOX=required mode, but this conversation has no sandbox context (no local fallback). Run it as a task."), nil
				}
			}
			var a struct {
				Img   string `json:"img"`
				X     int    `json:"x"`
				Y     int    `json:"y"`
				Label string `json:"label"`
				Note  string `json:"note"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("failed to parse arguments: " + err.Error()), nil
			}
			if strings.TrimSpace(a.Img) == "" || a.X <= 0 || a.Y <= 0 {
				return actool.Errorf("img/x/y are required"), nil
			}
			dir, derr := t.needDroidDir()
			if derr != nil {
				return actool.Errorf(derr.Error()), nil
			}
			f, err := openScanOutput(dir, a.Img)
			if err != nil {
				return actool.Errorf("screenshot path rejected: " + err.Error()), nil
			}
			_ = f.Close()
			// Release the annotation helper script
			helperDir := filepath.Join(dir, "tools")
			_ = os.MkdirAll(helperDir, 0o755)
			helper := filepath.Join(helperDir, "annotate.py")
			if err := os.WriteFile(helper, []byte(annotateScript), 0o644); err != nil {
				return actool.Errorf("failed to release the annotation script: " + err.Error()), nil
			}
			imgAbs := a.Img
			if !filepath.IsAbs(imgAbs) {
				imgAbs = filepath.Join(dir, a.Img)
			}
			out := strings.TrimSuffix(imgAbs, filepath.Ext(imgAbs)) + "-annotated.png"
			args := []string{helper,
				"--img", imgAbs, "--out", out,
				"--x", fmt.Sprintf("%d", a.X), "--y", fmt.Sprintf("%d", a.Y),
			}
			if a.Label != "" {
				args = append(args, "--label", a.Label)
			}
			if a.Note != "" {
				args = append(args, "--note", a.Note)
			}
			if SandboxRequired() {
				info, ierr := CurrentSandboxRunInfo(ctx)
				if ierr != nil {
					return actool.Errorf("droid_annotate: " + ierr.Error()), nil
				}
				relImg, rerr1 := filepath.Rel(info.TaskDir, imgAbs)
				relOut, rerr2 := filepath.Rel(info.TaskDir, out)
				if rerr1 != nil || rerr2 != nil || strings.HasPrefix(relImg, "..") || strings.HasPrefix(relOut, "..") {
					return actool.Errorf("droid_annotate: image paths must stay inside the task workspace"), nil
				}
				sbHelperDir := filepath.Join(info.TaskDir, "tools")
				_ = os.MkdirAll(sbHelperDir, 0o755)
				if err := os.WriteFile(filepath.Join(sbHelperDir, "annotate.py"), []byte(annotateScript), 0o644); err != nil {
					return actool.Errorf("failed to release the annotation script: " + err.Error()), nil
				}
				sbArgs := []string{"python3", "tools/annotate.py",
					"--img", filepath.ToSlash(relImg), "--out", filepath.ToSlash(relOut),
					"--x", fmt.Sprintf("%d", a.X), "--y", fmt.Sprintf("%d", a.Y),
				}
				if a.Label != "" {
					sbArgs = append(sbArgs, "--label", a.Label)
				}
				if a.Note != "" {
					sbArgs = append(sbArgs, "--note", a.Note)
				}
				resp, serr := ExecInSandbox(ctx, sbArgs, "", 30000, nil)
				if serr != nil {
					return actool.Errorf("annotation failed in sandbox: " + serr.Error()), nil
				}
				if resp.ExitCode != 0 {
					return actool.Errorf("annotation failed in sandbox: " + strings.TrimSpace(resp.Stderr+resp.Stdout)), nil
				}
				st, serr := os.Stat(out)
				if serr != nil {
					return actool.Errorf("the annotation artefact is missing"), nil
				}
				return actool.Text(fmt.Sprintf("✅ Annotation complete: %s (%d KB)\nBind it to the vulnerability with bind_finding_evidence and the report embeds it automatically.",
					out, st.Size()/1024)), nil
			}
			probe := execPy(ctx, args...)
			if probe.err != nil {
				return actool.Errorf(fmt.Sprintf("annotation failed: %v; %s", probe.err, probe.out)), nil
			}
			st, serr := os.Stat(out)
			if serr != nil {
				return actool.Errorf("the annotation artefact is missing"), nil
			}
			return actool.Text(fmt.Sprintf("✅ Annotation complete: %s (%d KB)\nBind it to the vulnerability with bind_finding_evidence and the report embeds it automatically.",
				out, st.Size()/1024)), nil
		})
}

type pyResult struct {
	err error
	out string
}

func execPy(ctx context.Context, args ...string) pyResult {
	rctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(rctx, "python3", args...)
	var out strings.Builder
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	return pyResult{err: err, out: strings.TrimSpace(out.String())}
}
