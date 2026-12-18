package agent

// tools_droid.go — mobile device dynamic testing toolset (the execution layer of the APP pentest preset).
//
// The tools mirror Full-Chain-Sentinel's DroidBridge (exec/pull/push/screencap/logcat/packages),
// but the transport changed from "a bridge APK dialing back over WebSocket" to direct adb: install adb on the
// platform host, then `droid_connect` to the emulator (MuMu defaults to 127.0.0.1:16384, LDPlayer 5555, real devices
// over USB/wireless) and it can be driven with nothing installed on the device.
//
// Device selection: every tool accepts an optional device parameter; when omitted, the single online device is
// selected automatically, and with several online the call errors out and lists them so the model can name one.
// Connection state is held by the host adb server, so one connect serves all subsequent tools.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	actool "github.com/Autumn-27/norma/tool"
)

const (
	droidAdbBin     = "adb"
	droidMaxOut     = 64 << 10  // output cap for shell/logcat/packages
	droidMaxFile    = 200 << 20 // size cap for pull/screencap output
	droidTimeoutMax = 600       // shell timeout cap (seconds)
)

// SetDroidDir wires the local scratch dir for screencap/pull/push/install
// (usually the agent workDir). Empty = those file tools report unavailable.
func (t *ToolSet) SetDroidDir(dir string) { t.droidDir = dir }

func (t *ToolSet) needDroidDir() (string, error) {
	if t.droidDir == "" {
		return "", fmt.Errorf("file-based droid tools are unavailable (this agent has no working directory wired up)")
	}
	return t.droidDir, nil
}

// droidSerial resolves the target device to an explicit ["-s", serial] prefix.
func droidSerial(device string) ([]string, error) {
	if SandboxRequired() {
		return nil, fmt.Errorf("droid host adb execution is disabled in ARTEX_SANDBOX=required mode (Daytona/Docker/Kubernetes)")
	}
	if device != "" {
		return []string{"-s", device}, nil
	}
	out, err := exec.Command(droidAdbBin, "devices").CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("host adb is unavailable (please install android platform-tools): %v", err)
	}
	var online []string
	for _, ln := range strings.Split(string(out), "\n")[1:] {
		ln = strings.TrimSpace(ln)
		if ln == "" {
			continue
		}
		parts := strings.Fields(ln)
		if len(parts) >= 2 && parts[1] == "device" {
			online = append(online, parts[0])
		}
	}
	switch len(online) {
	case 1:
		return []string{"-s", online[0]}, nil
	case 0:
		return nil, fmt.Errorf("no online device; run droid_connect first (MuMu defaults to 127.0.0.1:16384)")
	default:
		return nil, fmt.Errorf("multiple devices online; name one with the device parameter: %s", strings.Join(online, ", "))
	}
}

// droidRun runs adb with a per-call timeout and bounded output.
func droidRun(ctx context.Context, secs int, args ...string) (string, error) {
	if SandboxRequired() {
		return "", fmt.Errorf("droid host adb execution is disabled in ARTEX_SANDBOX=required mode (Daytona/Docker/Kubernetes)")
	}
	if secs <= 0 {
		secs = 30
	}
	if secs > droidTimeoutMax {
		secs = droidTimeoutMax
	}
	c, cancel := context.WithTimeout(ctx, time.Duration(secs)*time.Second)
	defer cancel()
	cmd := exec.CommandContext(c, droidAdbBin, args...)
	var buf bytes.Buffer
	cmd.Stdout = &buf
	cmd.Stderr = &buf
	err := cmd.Run()
	out := buf.String()
	if len(out) > droidMaxOut {
		out = out[:droidMaxOut] + "\n…(output truncated)"
	}
	if err != nil {
		if c.Err() == context.DeadlineExceeded {
			return out, fmt.Errorf("adb timed out (%ds)", secs)
		}
		return out, err
	}
	return out, nil
}

func droidString(in json.RawMessage, key string) string {
	var a map[string]any
	if err := json.Unmarshal(in, &a); err != nil {
		return ""
	}
	s, _ := a[key].(string)
	return strings.TrimSpace(s)
}

func droidInt(in json.RawMessage, key string, def int) int {
	var a map[string]any
	if err := json.Unmarshal(in, &a); err != nil {
		return def
	}
	if v, ok := a[key].(float64); ok && v > 0 {
		return int(v)
	}
	return def
}

// ---------- toolset ----------

// droidTools is wired into the Worker / MainAgent tool list (tools_insert.go).
func (t *ToolSet) droidTools() []actool.CoreTool {
	return []actool.CoreTool{
		t.droidDevicesTool(),
		t.droidConnectTool(),
		t.droidShellTool(),
		t.droidListPackagesTool(),
		t.droidScreencapTool(),
		t.droidUiautomatorTool(),
		t.droidPullTool(),
		t.droidPushTool(),
		t.droidInstallTool(),
		t.droidLogcatTool(),
		t.droidProxyTool(),
		t.annotateTool(),
	}
}

func (t *ToolSet) droidDevicesTool() actool.CoreTool {
	return readTool("droid_devices",
		"List the devices adb knows about and their online state (device=online/offline/unauthorized). Call this before any APP dynamic testing to confirm a device; use droid_connect when no device is online.",
		obj(map[string]any{}),
		func(_ context.Context, _ json.RawMessage) (actool.Result, error) {
			if SandboxRequired() {
				return actool.Errorf("droid host adb execution is disabled in ARTEX_SANDBOX=required mode (Daytona/Docker/Kubernetes)"), nil
			}
			out, err := exec.Command(droidAdbBin, "devices", "-l").CombinedOutput()
			if err != nil {
				return actool.Errorf(fmt.Sprintf("host adb is unavailable: %v", err)), nil
			}
			return actool.Text(strings.TrimSpace(string(out))), nil
		})
}

func (t *ToolSet) droidConnectTool() actool.CoreTool {
	return writeTool("droid_connect",
		"Connect an emulator or real device (adb connect host:port). MuMu defaults to 127.0.0.1:16384, LDPlayer to 127.0.0.1:5555, and a real device over network debugging uses IP:5555. Once connected, the other droid tools become usable.",
		obj(map[string]any{"addr": str("Device address host:port, e.g. 127.0.0.1:16384")}, "addr"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			addr := droidString(in, "addr")
			if addr == "" {
				return actool.Errorf("addr is required"), nil
			}
			out, err := droidRun(ctx, 20, "connect", addr)
			if err != nil {
				return actool.Errorf(fmt.Sprintf("connection failed: %v\n%s", err, out)), nil
			}
			return actool.Text("connection result: " + strings.TrimSpace(out)), nil
		})
}

func (t *ToolSet) droidShellTool() actool.CoreTool {
	return writeTool("droid_shell",
		"Run a single shell command on the device (e.g. dumpsys activity top, input tap x y, settings get global http_proxy, dumpsys package <pkg>, su -c id). Output is capped at 64KB; timeout defaults to 30s with a 600s cap.",
		obj(map[string]any{
			"cmd":         str("The shell command to run"),
			"device":      str("Optional, device serial; can be omitted when only one device is online"),
			"timeoutSecs": intp("Optional, default 30, max 600"),
		}, "cmd"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			cmd := droidString(in, "cmd")
			if cmd == "" {
				return actool.Errorf("cmd is required"), nil
			}
			pre, err := droidSerial(droidString(in, "device"))
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			out, err := droidRun(ctx, droidInt(in, "timeoutSecs", 30),
				append(pre, "shell", cmd)...)
			if err != nil && out == "" {
				return actool.Errorf(fmt.Sprintf("execution failed: %v", err)), nil
			}
			text := strings.TrimRight(out, "\n")
			if err != nil {
				text += "\n(adb error: " + err.Error() + ")"
			}
			return actool.Text(text), nil
		})
}

func (t *ToolSet) droidListPackagesTool() actool.CoreTool {
	return readTool("droid_list_packages",
		"List the package names installed on the device. By default only third-party apps are listed (-3); filter narrows by substring (e.g. filter=bank or com.tencent). The starting point for APP testing: list packages first, then pick a target.",
		obj(map[string]any{
			"device": str("Optional, device serial"),
			"filter": str("Optional, package-name substring filter"),
			"system": intp("Optional, 1 = include system packages (third-party only by default)"),
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			pre, err := droidSerial(droidString(in, "device"))
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			args := append(append([]string{}, pre...), "shell", "pm", "list", "packages")
			if droidInt(in, "system", 0) != 1 {
				args = append(args, "-3")
			}
			out, err := droidRun(ctx, 30, args...)
			if err != nil {
				return actool.Errorf(fmt.Sprintf("failed to list packages: %v", err)), nil
			}
			filter := droidString(in, "filter")
			lines := []string{}
			for _, ln := range strings.Split(out, "\n") {
				ln = strings.TrimSpace(strings.TrimPrefix(ln, "package:"))
				if ln == "" {
					continue
				}
				if filter == "" || strings.Contains(strings.ToLower(ln), strings.ToLower(filter)) {
					lines = append(lines, ln)
				}
			}
			sort.Strings(lines)
			if len(lines) == 0 {
				return actool.Text("(no matching packages)"), nil
			}
			return actool.Text(fmt.Sprintf("%d packages in total:\n%s", len(lines), strings.Join(lines, "\n"))), nil
		})
}

func (t *ToolSet) droidScreencapTool() actool.CoreTool {
	return readTool("droid_screencap",
		"Capture the device's current screen as a PNG, save it in the platform working directory (under droid/) and return the path. Pair with droid_uiautomator to see the UI state clearly.",
		obj(map[string]any{"device": str("Optional, device serial")}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if SandboxRequired() {
				return actool.Errorf("droid host adb execution is disabled in ARTEX_SANDBOX=required mode (Daytona/Docker/Kubernetes)"), nil
			}
			dir, err := t.needDroidDir()
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			pre, err := droidSerial(droidString(in, "device"))
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			c, cancel := context.WithTimeout(ctx, 60*time.Second)
			defer cancel()
			var buf bytes.Buffer
			cmd := exec.CommandContext(c, droidAdbBin, append(append([]string{}, pre...), "exec-out", "screencap", "-p")...)
			cmd.Stdout = &buf
			if err := cmd.Run(); err != nil {
				return actool.Errorf(fmt.Sprintf("screenshot failed: %v", err)), nil
			}
			if buf.Len() == 0 || buf.Len() > droidMaxFile {
				return actool.Errorf(fmt.Sprintf("screenshot abnormal (%d bytes)", buf.Len())), nil
			}
			if err := os.MkdirAll(filepath.Join(dir, "droid"), 0o755); err != nil {
				return actool.Errorf(fmt.Sprintf("failed to create directory: %v", err)), nil
			}
			name := "droid/scr-" + time.Now().Format("0102-150405") + ".png"
			path := filepath.Join(dir, name)
			if err := os.WriteFile(path, buf.Bytes(), 0o644); err != nil {
				return actool.Errorf(fmt.Sprintf("failed to save: %v", err)), nil
			}
			return actool.Text(fmt.Sprintf("screenshot saved: %s (%d KB)", path, buf.Len()/1024)), nil
		})
}

var (
	droidNodeRe  = regexp.MustCompile(`<node[^>]*>`)
	droidAttrRe  = regexp.MustCompile(`(\w+)="([^"]*)"`)
	droidBoundRe = regexp.MustCompile(`\[(-?\d+),(-?\d+)\]\[(-?\d+),(-?\d+)\]`)
)

func (t *ToolSet) droidUiautomatorTool() actool.CoreTool {
	return readTool("droid_uiautomator",
		"Dump the current UI control tree (uiautomator dump) and return the text/ID/class/center coordinates of clickable controls. Drive the UI with those coordinates via droid_shell's input tap; add droid_screencap when the screen is hard to read.",
		obj(map[string]any{"device": str("Optional, device serial")}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			pre, err := droidSerial(droidString(in, "device"))
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			out, err := droidRun(ctx, 45, append(append([]string{}, pre...),
				"shell", "uiautomator dump /sdcard/artex_ui.xml")...)
			if err != nil || !strings.Contains(out, "dumped") {
				out2, _ := droidRun(ctx, 45, append(append([]string{}, pre...),
					"shell", "uiautomator dump /sdcard/artex_ui.xml")...)
				if !strings.Contains(out2, "dumped") {
					return actool.Errorf(fmt.Sprintf("uiautomator dump failed (the UI may block accessibility dumps; try droid_screencap instead): %s %s", strings.TrimSpace(out), strings.TrimSpace(out2))), nil
				}
				out = out2
			}
			xml, err := droidRun(ctx, 30, append(append([]string{}, pre...), "shell", "cat", "/sdcard/artex_ui.xml")...)
			_, _ = droidRun(ctx, 15, append(append([]string{}, pre...), "shell", "rm", "-f", "/sdcard/artex_ui.xml")...)
			if err != nil {
				return actool.Errorf(fmt.Sprintf("failed to read the control tree: %v", err)), nil
			}
			var lines []string
			for _, node := range droidNodeRe.FindAllString(xml, -1) {
				attrs := map[string]string{}
				for _, m := range droidAttrRe.FindAllStringSubmatch(node, -1) {
					attrs[m[1]] = m[2]
				}
				clickable := attrs["clickable"] == "true"
				text, id := attrs["text"], attrs["resource-id"]
				if !clickable && text == "" {
					continue
				}
				b := droidBoundRe.FindStringSubmatch(attrs["bounds"])
				if len(b) != 5 {
					continue
				}
				x1, _ := strconv.Atoi(b[1])
				y1, _ := strconv.Atoi(b[2])
				x2, _ := strconv.Atoi(b[3])
				y2, _ := strconv.Atoi(b[4])
				mark := " "
				if clickable {
					mark = "*"
				}
				lines = append(lines, fmt.Sprintf("%s text=%q id=%s class=%s center=(%d,%d)",
					mark, text, id, attrs["class"], (x1+x2)/2, (y1+y2)/2))
				if len(lines) >= 80 {
					lines = append(lines, "…(truncated, 80 entries in total)")
					break
				}
			}
			if len(lines) == 0 {
				return actool.Text("(the UI dumped no interactive controls; use droid_screencap to see the actual screen)"), nil
			}
			return actool.Text("current UI controls (* = clickable, center is the input tap coordinate):\n" + strings.Join(lines, "\n")), nil
		})
}

func (t *ToolSet) droidPullTool() actool.CoreTool {
	return writeTool("droid_file_pull",
		"Pull a file from the device into the platform working directory (under droid/), e.g. /data/app/…/base.apk (pull it back for three-surface carrier parsing / static audit). Capped at 200MB.",
		obj(map[string]any{
			"device_path": str("Absolute path on the device"),
			"device":      str("Optional, device serial"),
		}, "device_path"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if SandboxRequired() {
				return actool.Errorf("droid host adb execution is disabled in ARTEX_SANDBOX=required mode (Daytona/Docker/Kubernetes)"), nil
			}
			dir, err := t.needDroidDir()
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			dp := droidString(in, "device_path")
			if dp == "" || !strings.HasPrefix(dp, "/") {
				return actool.Errorf("device_path must be an absolute path on the device"), nil
			}
			pre, err := droidSerial(droidString(in, "device"))
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if err := os.MkdirAll(filepath.Join(dir, "droid"), 0o755); err != nil {
				return actool.Errorf(fmt.Sprintf("failed to create directory: %v", err)), nil
			}
			name := filepath.Base(dp)
			if name == "" || name == "/" || name == "." {
				return actool.Errorf("device_path must point to a concrete file"), nil
			}
			local := filepath.Join(dir, "droid", name)
			out, err := droidRun(ctx, 300, append(append([]string{}, pre...), "pull", dp, local)...)
			if err != nil {
				return actool.Errorf(fmt.Sprintf("pull failed: %v\n%s", err, strings.TrimSpace(out))), nil
			}
			st, serr := os.Stat(local)
			if serr != nil || st.Size() > droidMaxFile {
				os.Remove(local)
				return actool.Errorf("pull result abnormal (missing or over the 200MB cap)"), nil
			}
			return actool.Text(fmt.Sprintf("pulled: %s (%d KB)", local, st.Size()/1024)), nil
		})
}

func (t *ToolSet) droidPushTool() actool.CoreTool {
	return writeTool("droid_file_push",
		"Push a file from the platform working directory to the device (e.g. a modified config or test data); the destination is usually /data/local/tmp/.",
		obj(map[string]any{
			"local_path":  str("Path inside the platform working directory (droid/…) or an absolute path"),
			"device_path": str("Destination absolute path on the device"),
			"device":      str("Optional, device serial"),
		}, "local_path", "device_path"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if SandboxRequired() {
				return actool.Errorf("droid host adb execution is disabled in ARTEX_SANDBOX=required mode (Daytona/Docker/Kubernetes)"), nil
			}
			dir, err := t.needDroidDir()
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			lp := droidString(in, "local_path")
			dp := droidString(in, "device_path")
			if lp == "" || dp == "" || !strings.HasPrefix(dp, "/") {
				return actool.Errorf("local_path and device_path (an absolute device path) are required"), nil
			}
			f, oerr := openScanOutputInBase(t.workBase, dir, lp)
			if oerr != nil {
				return actool.Errorf("local_path denied: " + oerr.Error()), nil
			}
			lp = f.Name()
			_ = f.Close()
			st, err := os.Stat(lp)
			if err != nil || st.IsDir() {
				return actool.Errorf("local file does not exist: " + lp), nil
			}
			pre, err := droidSerial(droidString(in, "device"))
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			out, err := droidRun(ctx, 300, append(append([]string{}, pre...), "push", lp, dp)...)
			if err != nil {
				return actool.Errorf(fmt.Sprintf("push failed: %v\n%s", err, strings.TrimSpace(out))), nil
			}
			return actool.Text("push complete: " + strings.TrimSpace(out)), nil
		})
}

func (t *ToolSet) droidInstallTool() actool.CoreTool {
	return writeTool("droid_install",
		"Install an APK on the device (adb install -r). apk is a path inside the platform working directory (usually base.apk from a three-surface carrier upload or droid_file_pull).",
		obj(map[string]any{
			"apk":    str("Path to the APK inside the platform working directory"),
			"device": str("Optional, device serial"),
		}, "apk"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if SandboxRequired() {
				return actool.Errorf("droid host adb execution is disabled in ARTEX_SANDBOX=required mode (Daytona/Docker/Kubernetes)"), nil
			}
			dir, err := t.needDroidDir()
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			apk := droidString(in, "apk")
			if apk == "" {
				return actool.Errorf("apk is required"), nil
			}
			f, oerr := openScanOutputInBase(t.workBase, dir, apk)
			if oerr != nil {
				return actool.Errorf("apk path denied: " + oerr.Error()), nil
			}
			apk = f.Name()
			_ = f.Close()
			if st, serr := os.Stat(apk); serr != nil || st.IsDir() {
				return actool.Errorf("APK file does not exist: " + apk), nil
			}
			pre, err := droidSerial(droidString(in, "device"))
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			out, err := droidRun(ctx, 300, append(append([]string{}, pre...), "install", "-r", apk)...)
			if err != nil || strings.Contains(out, "Failure") {
				return actool.Errorf(fmt.Sprintf("install failed: %s", strings.TrimSpace(out))), nil
			}
			return actool.Text("install result: " + strings.TrimSpace(out)), nil
		})
}

func (t *ToolSet) droidLogcatTool() actool.CoreTool {
	return readTool("droid_logcat",
		"Read the device log buffer (logcat -d -t N); filter narrows by substring (package name/tag). Commonly used to find crash stacks, leaked sensitive logs and API errors.",
		obj(map[string]any{
			"device": str("Optional, device serial"),
			"lines":  intp("Optional, default 200, max 2000"),
			"filter": str("Optional, substring filter"),
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			pre, err := droidSerial(droidString(in, "device"))
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			n := droidInt(in, "lines", 200)
			if n > 2000 {
				n = 2000
			}
			out, err := droidRun(ctx, 60, append(append([]string{}, pre...),
				"logcat", "-d", "-t", strconv.Itoa(n))...)
			if err != nil && out == "" {
				return actool.Errorf(fmt.Sprintf("failed to read logs: %v", err)), nil
			}
			filter := droidString(in, "filter")
			if filter != "" {
				var kept []string
				for _, ln := range strings.Split(out, "\n") {
					if strings.Contains(strings.ToLower(ln), strings.ToLower(filter)) {
						kept = append(kept, ln)
					}
				}
				out = strings.Join(kept, "\n")
			}
			if strings.TrimSpace(out) == "" {
				return actool.Text("(no matching log lines)"), nil
			}
			return actool.Text(strings.TrimRight(out, "\n")), nil
		})
}

func (t *ToolSet) droidProxyTool() actool.CoreTool {
	return writeTool("droid_proxy",
		"Manage the device's global HTTP proxy: action=set requires addr (e.g. <platform-host>:8788, pointing at the platform traffic proxy for capture); action=clear restores a direct connection; action=status reports the current proxy. HTTPS capture requires the device to install and trust the proxy CA.",
		obj(map[string]any{
			"action": str("set / clear / status"),
			"addr":   str("Required for action=set, host:port"),
			"device": str("Optional, device serial"),
		}, "action"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			action := droidString(in, "action")
			pre, err := droidSerial(droidString(in, "device"))
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			switch action {
			case "set":
				addr := droidString(in, "addr")
				if addr == "" {
					return actool.Errorf("addr is required for action=set"), nil
				}
				out, err := droidRun(ctx, 30, append(append([]string{}, pre...),
					"shell", "settings", "put", "global", "http_proxy", addr)...)
				if err != nil {
					return actool.Errorf(fmt.Sprintf("failed to set the proxy: %v\n%s", err, strings.TrimSpace(out))), nil
				}
				return actool.Text("device global HTTP proxy set → " + addr), nil
			case "clear":
				out, _ := droidRun(ctx, 30, append(append([]string{}, pre...),
					"shell", "settings", "put", "global", "http_proxy", ":0")...)
				return actool.Text("device global HTTP proxy cleared\n" + strings.TrimSpace(out)), nil
			case "status":
				out, err := droidRun(ctx, 30, append(append([]string{}, pre...),
					"shell", "settings", "get", "global", "http_proxy")...)
				if err != nil {
					return actool.Errorf(fmt.Sprintf("query failed: %v", err)), nil
				}
				v := strings.TrimSpace(out)
				if v == "" || v == "null" || v == ":0" {
					v = "(not set)"
				}
				return actool.Text("current device global HTTP proxy: " + v), nil
			default:
				return actool.Errorf("action only supports set/clear/status"), nil
			}
		})
}
