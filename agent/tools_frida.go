package agent

// tools_frida.go — Android frida dynamic instrumentation toolset (ported from Full-Chain-Sentinel's frida-tool.ts, MIT).
// Script sources are embedded from frida_scripts/*.js (the Sentinel originals, unmodified).
// Transport: host-side adb forward tcp:27042 -> device frida-server; the frida CLI runs on the host.
// Output handling is copied as-is: every built-in script gets the prelude parameters injected plus a ===== sentinel: name ===== banner,
// and the tool splits output by banner with a 6000-character budget per script.

import (
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	actool "github.com/Autumn-27/norma/tool"
)

//go:embed frida_scripts/okhttp_log.js
var fsOkhttp string

//go:embed frida_scripts/ssl_pinning_bypass.js
var fsSslPinning string

//go:embed frida_scripts/root_detection_bypass.js
var fsRootBypass string

//go:embed frida_scripts/crypto_log.js
var fsCryptoLog string

//go:embed frida_scripts/native_ssl_bypass.js
var fsNativeSsl string

//go:embed frida_scripts/flutter_bypass.js
var fsFlutter string

//go:embed frida_scripts/anti_frida_bypass.js
var fsAntiFrida string

//go:embed frida_scripts/dex_dump.js
var fsDexDump string

//go:embed frida_scripts/summaries.json
var fridaSummariesRaw string

var fridaSources = map[string]string{
	"okhttp_log":            fsOkhttp,
	"ssl_pinning_bypass":    fsSslPinning,
	"root_detection_bypass": fsRootBypass,
	"crypto_log":            fsCryptoLog,
	"native_ssl_bypass":     fsNativeSsl,
	"flutter_bypass":        fsFlutter,
	"anti_frida_bypass":     fsAntiFrida,
	"dex_dump":              fsDexDump,
}

var fridaSummaries map[string]string

func init() {
	_ = json.Unmarshal([]byte(fridaSummariesRaw), &fridaSummaries)
}

// FridaScriptCatalog is the built-in script inventory (shown to the model).
func FridaScriptCatalog() string {
	var sb strings.Builder
	names := []string{"anti_frida_bypass", "root_detection_bypass", "ssl_pinning_bypass", "native_ssl_bypass",
		"flutter_bypass", "okhttp_log", "crypto_log", "dex_dump"}
	for _, n := range names {
		fmt.Fprintf(&sb, "- %s: %s\n", n, fridaSummaries[n])
	}
	return sb.String()
}

const fridaHost = "127.0.0.1:27042"

// fridaParseSpec parses name / name?key=value&… (Sentinel's parseScriptSpec).
func fridaParseSpec(spec string) (name string, params map[string]string) {
	i := strings.Index(spec, "?")
	if i < 0 {
		return spec, nil
	}
	name = spec[:i]
	params = map[string]string{}
	for _, pair := range strings.Split(spec[i+1:], "&") {
		eq := strings.Index(pair, "=")
		if eq <= 0 {
			continue
		}
		k := strings.TrimSpace(pair[:eq])
		v, err := url.QueryUnescape(strings.TrimSpace(pair[eq+1:]))
		if err != nil {
			v = pair[eq+1:]
		}
		params[k] = v
	}
	return name, params
}

// fridaResolveScript maps a built-in name to prelude+banner+source; anything else is treated as a working-directory path.
func (t *ToolSet) fridaResolveScript(dir, spec string) (string, string, error) {
	name, params := fridaParseSpec(spec)
	src, ok := fridaSources[name]
	if !ok {
		if strings.Contains(spec, "?") {
			return "", "", fmt.Errorf("unknown built-in script: %s (available: %s)", name, strings.Join(fridaNames(), ", "))
		}
		p := spec
		if strings.Contains(p, "..") {
			return "", "", fmt.Errorf("custom script paths may not contain ..: %s", p)
		}
		f, err := openScanOutput(dir, p)
		if err != nil {
			return "", "", fmt.Errorf("custom script rejected (must be a regular non-symlink file inside the task working directory): %w", err)
		}
		defer f.Close()
		b, err := io.ReadAll(io.LimitReader(f, 1024*1024))
		if err != nil {
			return "", "", err
		}
		return name, string(b), nil
	}
	pj, _ := json.Marshal(params)
	prelude := "var SENTINEL_PARAMS = " + string(pj) + ";\nfunction sp(k, d) { return SENTINEL_PARAMS[k] !== undefined ? SENTINEL_PARAMS[k] : d; }\n"
	return name, prelude + "console.log(\"\\n===== sentinel: " + name + " =====\");\n" + src, nil
}

func fridaNames() []string {
	return []string{"anti_frida_bypass", "root_detection_bypass", "ssl_pinning_bypass", "native_ssl_bypass",
		"flutter_bypass", "okhttp_log", "crypto_log", "dex_dump"}
}

// fridaForward runs adb forward 27042 (idempotent).
func fridaForward(device string) error {
	pre, err := droidSerial(device)
	if err != nil {
		return err
	}
	out, err := droidRun(context.Background(), 15, append(append([]string{}, pre...), "forward", "tcp:27042", "tcp:27042")...)
	if err != nil {
		return fmt.Errorf("adb forward failed: %v %s", err, strings.TrimSpace(out))
	}
	return nil
}

// frida-server 17.x crashes on injection; 16.7.19 is verified working, and the CLI and server versions must match).
func fridaBin() string {
	for _, p := range []string{os.Getenv("ARTEX_FRIDA_BIN"), "/opt/frida16/bin/frida", "frida"} {
		if p == "" {
			continue
		}
		if filepath.IsAbs(p) {
			if _, err := os.Stat(p); err == nil {
				return p
			}
			continue
		}
		if _, err := exec.LookPath(p); err == nil {
			return p
		}
	}
	return ""
}

// fridaRun runs the frida CLI on the host (timeout as a final backstop, combined output).
func fridaRun(secs int, args ...string) (string, error) {
	if SandboxRequired() {
		return "", fmt.Errorf("frida host execution is disabled in ARTEX_SANDBOX=required mode")
	}
	bin := fridaBin()
	if bin == "" {
		return "", fmt.Errorf("frida CLI is not installed on the host (for emulator scenarios use /opt/frida16 with frida-server 16.x)")
	}
	if secs < 5 {
		secs = 5
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(secs+5)*time.Second)
	defer cancel()
	pr, pw := io.Pipe()
	go func() {
		defer pw.Close()
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Duration(secs) * time.Second):
			_, _ = io.WriteString(pw, "exit\n")
		}
	}()
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Stdin = pr
	out, _ := cmd.CombinedOutput()
	return string(out), nil
}

// fridaSectionOutput splits and trims output by banner (Sentinel's sectionOutput: 6000 per section, 2000 for pre-section noise, 12000 total).
func fridaSectionOutput(output string) string {
	bannerRe := regexp.MustCompile(`(?m)^===== sentinel: (\S+) =====`)
	locs := bannerRe.FindAllStringSubmatchIndex(output, -1)
	if len(locs) == 0 {
		return vulnPreview(output, 12000)
	}
	var sb strings.Builder
	if locs[0][0] > 200 {
		sb.WriteString(vulnPreview(output[:locs[0][0]], 2000) + "\n")
	}
	for i, loc := range locs {
		name := output[loc[2]:loc[3]]
		end := len(output)
		if i+1 < len(locs) {
			end = locs[i+1][0]
		}
		section := strings.TrimSpace(output[loc[0]:end])
		fmt.Fprintf(&sb, "── %s ──\n%s\n\n", name, vulnPreview(section, 6000))
	}
	return vulnPreview(sb.String(), 12000)
}

func (t *ToolSet) fridaTools() []actool.CoreTool {
	return []actool.CoreTool{t.fridaSetupTool(), t.fridaPsTool(), t.fridaRunTool(), t.fridaUnpackTool()}
}

func (t *ToolSet) fridaSetupTool() actool.CoreTool {
	return writeTool("droid_frida_setup",
		"Initialize the device frida environment: adb forward 27042 -> check/start frida-server on the device -> verify connectivity with frida-ps. local_path is optional (a frida-server binary inside the working directory, pushed to /data/local/tmp/ and started as root); if the device already has a server it is reused as-is.",
		obj(map[string]any{
			"device":     str("Optional, device serial"),
			"local_path": str("Optional, path to a frida-server file inside the host working directory (used to push onto rooted devices)"),
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			device := droidString(in, "device")
			if err := fridaForward(device); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			pre, err := droidSerial(device)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			local := droidString(in, "local_path")
			if local != "" {
				if !filepath.IsAbs(local) {
					local = filepath.Join(t.droidDir, local)
				}
				if _, err := os.Stat(local); err != nil {
					return actool.Errorf("local_path file does not exist: " + local), nil
				}
				if out, err := droidRun(ctx, 300, append(append([]string{}, pre...), "push", local, "/data/local/tmp/frida-server")...); err != nil {
					return actool.Errorf("push failed: " + strings.TrimSpace(out)), nil
				}
				_, _ = droidRun(ctx, 30, append(append([]string{}, pre...), "shell", "su", "-c", "chmod 755 /data/local/tmp/frida-server")...)
			}
			// Already running?
			out, _ := droidRun(ctx, 20, append(append([]string{}, pre...), "shell", "su", "-c", "pgrep -l frida-server | head -2")...)
			if !strings.Contains(out, "frida-server") {
				if local == "" {
					if out2, _ := droidRun(ctx, 20, append(append([]string{}, pre...), "shell", "su", "-c", "ls /data/local/tmp/frida-server")...); strings.Contains(out2, "No such") {
						return actool.Errorf("no frida-server on the device: put the frida-server build for the matching architecture in the working directory and pass local_path (downloads at https://github.com/frida/frida/releases, pick android-arm64), or push it to /data/local/tmp/frida-server yourself"), nil
					}
				}
				_, _ = droidRun(ctx, 30, append(append([]string{}, pre...), "shell", "su", "-c", "nohup /data/local/tmp/frida-server >/dev/null 2>&1 &")...)
				time.Sleep(2 * time.Second)
			}
			ps, err := fridaRun(20, "-H", fridaHost)
			if err != nil {
				return actool.Errorf("frida CLI unavailable: " + err.Error()), nil
			}
			if strings.Contains(ps, "Failed to connect") || strings.Contains(ps, "unable to connect") {
				return actool.Errorf("frida-server is not listening (is root available?): " + vulnPreview(ps, 400)), nil
			}
			return actool.Text("✅ frida environment ready (forward 27042 + server running + frida-ps connected). Available built-in scripts:\n" + FridaScriptCatalog()), nil
		})
}

func (t *ToolSet) fridaPsTool() actool.CoreTool {
	return readTool("droid_frida_ps",
		"List processes on the device (frida-ps -H). With applications=true, list the package names of spawnable apps.",
		obj(map[string]any{"device": str("Optional"), "applications": str("Optional, true = list applications (-ai)")}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if err := fridaForward(droidString(in, "device")); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			args := []string{"-H", fridaHost}
			if strings.EqualFold(droidString(in, "applications"), "true") {
				args = append(args, "-ai")
			}
			out, err := fridaRun(30, args...)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return actool.Text(vulnPreview(out, 8000)), nil
		})
}

func (t *ToolSet) fridaRunTool() actool.CoreTool {
	return writeTool("droid_frida",
		"Inject and run frida scripts against the target app. Each scripts entry is a name, name?key=value (built-in scripts accept parameters), or a custom .js path in the working directory; 1-4 scripts are injected in order. app takes a package name (spawn by default, or mode=attach to attach by process name) or a bare numeric PID. When the app has anti-debugging / frida detection, put anti_frida_bypass first.\nBuilt-in scripts:\n"+FridaScriptCatalog(),
		obj(map[string]any{
			"app":     str("Target: package name (spawn)/process name (mode=attach)/bare numeric PID"),
			"mode":    str("Optional: spawn (default)/ attach"),
			"seconds": intp("Optional, run duration in seconds, default 20, 5-300"),
			"device":  str("Optional"),
		}, "app", "scripts"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if SandboxRequired() {
				return actool.Errorf("droid_unpack is disabled in ARTEX_SANDBOX=required mode (Daytona/Docker/Kubernetes)"), nil
			}
			dir, err := t.needDroidDir()
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			var a struct {
				App     string   `json:"app"`
				Scripts []string `json:"scripts"`
				Mode    string   `json:"mode"`
				Seconds int      `json:"seconds"`
				Device  string   `json:"device"`
			}
			if err := json.Unmarshal(in, &a); err != nil || a.App == "" || len(a.Scripts) == 0 {
				return actool.Errorf("app and scripts are required"), nil
			}
			if len(a.Scripts) > 4 {
				a.Scripts = a.Scripts[:4]
			}
			if a.Seconds < 5 {
				a.Seconds = 20
			}
			if a.Seconds > 300 {
				a.Seconds = 300
			}
			if err := fridaForward(a.Device); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			scriptDir := filepath.Join(dir, "frida")
			if err := os.MkdirAll(scriptDir, 0o755); err != nil {
				return actool.Errorf("failed to create the script directory: " + err.Error()), nil
			}
			var args []string
			for i, spec := range a.Scripts {
				name, src, rerr := t.fridaResolveScript(dir, spec)
				if rerr != nil {
					return actool.Errorf(rerr.Error()), nil
				}
				p := filepath.Join(scriptDir, fmt.Sprintf("%s-%d.js", name, i))
				if err := os.WriteFile(p, []byte(src), 0o644); err != nil {
					return actool.Errorf("failed to write the script: " + err.Error()), nil
				}
				args = append(args, "-l", p)
			}
			// Target form: bare number = PID; mode=attach = -n; default spawn = -f.
			if regexp.MustCompile(`^\d+$`).MatchString(a.App) {
				args = append(args, "--pid", a.App)
			} else if a.Mode == "attach" {
				args = append(args, "-n", strings.Trim(a.App, `"'`))
			} else {
				args = append(args, "-f", a.App)
			}
			args = append(args, "-q")
			out, _ := fridaRun(a.Seconds+5, append([]string{"-H", fridaHost}, args...)...)
			return actool.Text(fridaSectionOutput(out)), nil
		})
}

func (t *ToolSet) fridaUnpackTool() actool.CoreTool {
	return writeTool("droid_unpack",
		"In-memory unpacking: spawn the target app with the dex_dump script to scan memory for DEX files and dump them to disk, then archive /data/local/tmp/sentinel-unpack and pull it back to the working directory (droid/unpack/<package name>.tar, extracted). Suits hardened packers (ijiami/360/Tencent Legu etc.); method bodies dumped from extracting packers may still be nop. If the app has anti-frida protection, probe first with droid_frida plus anti_frida_bypass.",
		obj(map[string]any{
			"app":     str("Target app package name"),
			"seconds": intp("Optional, injection run duration in seconds, default 30, 10-120"),
			"device":  str("Optional"),
		}, "app"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if SandboxRequired() {
				return actool.Errorf("droid_unpack is disabled in ARTEX_SANDBOX=required mode (Daytona/Docker/Kubernetes)"), nil
			}
			dir, err := t.needDroidDir()
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			app := droidString(in, "app")
			if app == "" {
				return actool.Errorf("app is required"), nil
			}
			secs := droidInt(in, "seconds", 30)
			if secs < 10 {
				secs = 10
			}
			if secs > 120 {
				secs = 120
			}
			device := droidString(in, "device")
			if err := fridaForward(device); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			pre, err := droidSerial(device)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			// 1) Clear old artifacts + spawn with dex_dump injected
			_, _ = droidRun(ctx, 20, append(append([]string{}, pre...), "shell", "su", "-c", "rm -rf /data/local/tmp/sentinel-unpack")...)
			_, src, _ := t.fridaResolveScript(dir, "dex_dump")
			scriptDir := filepath.Join(dir, "frida")
			_ = os.MkdirAll(scriptDir, 0o755)
			p := filepath.Join(scriptDir, "dex_dump-run.js")
			if err := os.WriteFile(p, []byte(src), 0o644); err != nil {
				return actool.Errorf("failed to write the script: " + err.Error()), nil
			}
			out, _ := fridaRun(secs+10, "-H", fridaHost, "-f", app, "-l", p, "-q")
			// 2) Archive and pull back
			_, _ = droidRun(ctx, 60, append(append([]string{}, pre...), "shell", "su", "-c",
				"cd /data/local/tmp && tar cf unpack.tar sentinel-unpack 2>/dev/null; chmod 644 unpack.tar; ls sentinel-unpack | wc -l")...)
			dst := filepath.Join(dir, "droid", "unpack")
			_ = os.MkdirAll(dst, 0o755)
			tarPath := filepath.Join(dst, app+".tar")
			if pout, err := droidRun(ctx, 300, append(append([]string{}, pre...), "pull", "/data/local/tmp/unpack.tar", tarPath)...); err != nil {
				return actool.Errorf("failed to pull the unpacked artifacts (did sentinel-unpack get created on the device?): " + vulnPreview(pout, 300) + "\nfrida output:\n" + fridaSectionOutput(out)), nil
			}
			_ = exec.Command("tar", "-xf", tarPath, "-C", dst).Run()
			entries, _ := os.ReadDir(filepath.Join(dst, "sentinel-unpack"))
			return actool.Text(fmt.Sprintf("unpacking complete: %d dex files landed in %s (tar: %s).\nfrida output excerpt:\n%s",
				len(entries), filepath.Join(dst, "sentinel-unpack"), tarPath, fridaSectionOutput(out))), nil
		})
}
