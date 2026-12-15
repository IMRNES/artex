package server

// wasmdroid.go — Android-in-browser (wasmdroid) as a mobile-pentest target, an alternative to the MuMu/Windows-agent
// path. wasmdroid runs as its own systemd service (/opt/wasmdroid, `node local/run.mjs --adb`): it serves the WASM
// Android page on 127.0.0.1:8497 (fronted by Caddy at the public URL with basic_auth so strangers cannot reach it)
// and runs an adb bridge on 127.0.0.1:5555. An analyst opens the page in their own browser, boots the phone, and runs
// a one-line setup in the phone's root terminal; the phone's adbd then tunnels back through the Wisp relay to the
// bridge, so the device appears to the VM's adb at 127.0.0.1:5555 and the droid_* tools can drive it — no emulator and
// no host agent. The droid tool is transport-agnostic, so the integrated test is the same flow as MuMu, just pointed
// at 127.0.0.1:5555.
//
//   GET  /api/tools/wasmdroid/status   service + serving + device-online state, public URL, access credentials
//   POST /api/tools/wasmdroid/start    ensure the systemd service is running
//   POST /api/tools/wasmdroid/connect  adb connect <target> + devices (on the VM)
//   GET  /api/tools/wasmdroid/config   public URL + basic_auth user/pass + adb target
// All four sit on the authed mux (cors(requireAuth(mux))), so only logged-in platform users can touch them.

import (
	"context"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"time"
)

const (
	settingWasmURL = "wasmdroid_public_url"
	settingWasmAdb = "wasmdroid_adb_target"
	wasmDefaultURL = "https://android.imrnes.team"
	wasmDefaultAdb = "127.0.0.1:5555"
	wasmBasicUser  = "artex"
	wasmPassFile   = "/opt/wasmdroid/.basic-pass"
	wasmService    = "wasmdroid.service"
	wasmLocalURL   = "http://127.0.0.1:8497/"
)

// wasmURL is the public page URL (setting wasmdroid_public_url, default wasmDefaultURL), without a trailing slash.
func (s *Server) wasmURL() string {
	u, ok, _ := s.m.PG().GetSetting(settingWasmURL)
	if !ok || strings.TrimSpace(u) == "" {
		return wasmDefaultURL
	}
	return strings.TrimRight(strings.TrimSpace(u), "/")
}

// wasmAdbTarget is the bridge address on the VM (setting wasmdroid_adb_target, default 127.0.0.1:5555).
func (s *Server) wasmAdbTarget() string {
	t, ok, _ := s.m.PG().GetSetting(settingWasmAdb)
	if !ok || strings.TrimSpace(t) == "" {
		return wasmDefaultAdb
	}
	return strings.TrimSpace(t)
}

// wasmBasicPass reads the basic_auth password that Caddy enforces on the public URL; it is kept in /opt/wasmdroid so
// it is the single source of truth alongside the Caddy block. Shown only through the authed API.
func wasmBasicPass() string {
	b, err := os.ReadFile(wasmPassFile)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

// wasmCmd runs a command with a timeout and returns its combined output, trimmed.
func wasmCmd(timeout time.Duration, name string, args ...string) string {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	out, _ := exec.CommandContext(ctx, name, args...).CombinedOutput()
	return strings.TrimSpace(string(out))
}

// wasmAdbConnect runs adb connect <target> + devices on the VM and reports whether the target is online.
func (s *Server) wasmAdbConnect() map[string]any {
	target := s.wasmAdbTarget()
	adb, _ := exec.LookPath("adb")
	if adb == "" {
		return map[string]any{"error": "adb is not installed on the VM (apt install adb)", "target": target, "online": false}
	}
	cout := wasmCmd(20*time.Second, adb, "connect", target)
	dout := wasmCmd(10*time.Second, adb, "devices")
	online := false
	lines := strings.Split(dout, "\n")
	for i, ln := range lines {
		if i == 0 {
			continue
		}
		f := strings.Fields(ln)
		if len(f) >= 2 && f[0] == target && f[1] == "device" {
			online = true
		}
	}
	return map[string]any{"target": target, "connect": cout, "devices": dout, "online": online}
}

// GET /api/tools/wasmdroid/status
func (s *Server) wasmStatus(w http.ResponseWriter, r *http.Request) {
	active := wasmCmd(5*time.Second, "systemctl", "is-active", wasmService) == "active"
	serving := false
	cli := &http.Client{Timeout: 5 * time.Second}
	if resp, err := cli.Get(wasmLocalURL); err == nil {
		serving = resp.StatusCode == 200
		resp.Body.Close()
	}
	adbOut := s.wasmAdbConnect()
	writeJSON(w, 200, map[string]any{"data": map[string]any{
		"service_active": active,
		"serving":        serving,
		"device_online":  adbOut["online"],
		"adb_target":     adbOut["target"],
		"devices":        adbOut["devices"],
		"page_url":       s.wasmURL(),
		"basic_user":     wasmBasicUser,
		"basic_pass":     wasmBasicPass(),
	}})
}

// POST /api/tools/wasmdroid/start — report/ensure the service is running. The platform runs as an unprivileged
// user and the wasmdroid service is managed by systemd on the host (enabled, Restart=always), so it should already
// be up; if it is down this still tries to start it and reports a clear message when it cannot, rather than a raw
// permission-denied from systemctl.
func (s *Server) wasmStart(w http.ResponseWriter, r *http.Request) {
	if wasmCmd(5*time.Second, "systemctl", "is-active", wasmService) == "active" {
		writeJSON(w, 200, map[string]any{"data": map[string]any{"active": true, "output": "already running (managed by systemd)"}})
		return
	}
	out := wasmCmd(30*time.Second, "systemctl", "start", wasmService)
	active := wasmCmd(5*time.Second, "systemctl", "is-active", wasmService) == "active"
	msg := strings.TrimSpace(out)
	switch {
	case active:
		msg = "started"
	case msg == "":
		msg = "not running yet; it is managed by systemd on the host (enabled, auto-restart) and should recover shortly"
	default:
		msg = "could not start it from the platform (the service is managed by systemd on the host — enabled and auto-restarting; contact an admin if it stays down): " + msg
	}
	writeJSON(w, 200, map[string]any{"data": map[string]any{"active": active, "output": msg}})
}

// POST /api/tools/wasmdroid/connect — adb connect <target> + devices on the VM.
func (s *Server) wasmConnect(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]any{"data": s.wasmAdbConnect()})
}

// GET /api/tools/wasmdroid/config — public URL + basic_auth credentials + adb target.
func (s *Server) wasmConfigGet(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]any{
		"page_url":   s.wasmURL(),
		"basic_user": wasmBasicUser,
		"basic_pass": wasmBasicPass(),
		"adb_target": s.wasmAdbTarget(),
	})
}
