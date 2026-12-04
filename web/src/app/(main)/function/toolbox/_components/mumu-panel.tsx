"use client";

// mumu-panel.tsx — One-click MuMu emulator launch + integrated penetration testing:
//   Configuration: physical host MuMu launch path (user input, stored in server settings) + agent URL/token
//   One-click launch: agent starts MuMu using the path → waits for Android ready → platform runs adb connect
//   Integrated testing: create an APP dynamic testing task once ready (droid tool connects directly to emulator)
import React from "react";

import { PlayIcon, RefreshCw, SettingsIcon, SmartphoneIcon, ZapIcon } from "lucide-react";

import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { api } from "@/lib/api";
import { apiFetch } from "@/lib/api-fetch";

export default function MumuPanel() {
  const [st, setSt] = React.useState<{
    agent_online?: boolean;
    android_started?: boolean;
    process_started?: boolean;
    launch_path?: string;
    manager?: string;
    error?: string;
  } | null>(null);
  const [cfg, setCfg] = React.useState<{ agent_url?: string; token_masked?: string; launch_path?: string }>({});
  const [path, setPath] = React.useState("");
  const [cfgOpen, setCfgOpen] = React.useState(false);
  const [cfgUrl, setCfgUrl] = React.useState("");
  const [cfgToken, setCfgToken] = React.useState("");
  const [busy, setBusy] = React.useState(false);
  const [log, setLog] = React.useState("");

  const load = React.useCallback(async () => {
    try {
      const [s, c] = await Promise.all([api.mumuStatus(), api.mumuConfig()]);
      setSt(s.data || {});
      setCfg(c || {});
      setPath(c?.launch_path || "");
    } catch {
      /* ignore */
    }
  }, []);
  React.useEffect(() => {
    void load();
  }, [load]);

  const append = (s: string) => setLog((o) => `${o}${o ? "\n" : ""}[${new Date().toLocaleTimeString()}] ${s}`);

  const savePath = async () => {
    try {
      await api.mumuConfigSet({ launch_path: path, agent_url: cfgUrl || undefined, token: cfgToken || undefined });
      append(`Launch path saved: ${path || "(empty; agent will use default)"}`);
      await load();
    } catch (e) {
      append(`Failed to save: ${e instanceof Error ? e.message : String(e)}`);
    }
  };

  const launch = async () => {
    if (!path.trim() && !cfg.launch_path)
      return void window.alert(
        "Enter and save the MuMu launch path first (host installation directory or full path to MuMuManager.exe)",
      );
    setBusy(true);
    setLog("");
    append("Starting MuMu: the agent is launching MuMu and waiting for Android to be ready (about 30–60 seconds)…");
    try {
      const r = await api.mumuLaunch();
      const d = r.data as { launch?: Record<string, unknown>; adb?: Record<string, unknown> };
      const L = d.launch || {};
      append(`MuMu: ${String(L.message || "")} (android=${L.android_started})`);
      const A = d.adb || {};
      if (A.error) append(`adb: ${A.error}`);
      else append(`adb connect ${A.target} → ${A.connect}`);
      if (A.devices) append(`Devices: \n${A.devices}`);
      await load();
    } catch (e) {
      append(`Startup failed: ${e instanceof Error ? e.message : String(e)}`);
    } finally {
      setBusy(false);
    }
  };

  const connectAdb = async () => {
    setBusy(true);
    try {
      const r = await api.mumuConnect();
      const A = r.data as Record<string, unknown>;
      if (A.error) append(`adb: ${A.error}`);
      else append(`adb connect ${A.target} → ${A.connect}\n${A.devices}`);
    } finally {
      setBusy(false);
    }
  };

  // Integrated penetration test: create an app dynamic testing task (droid tool connects directly to the emulator)
  const startPentest = async () => {
    const host = (cfg.agent_url || "").replace(/^https?:\/\//, "").split(":")[0] || "192.168.17.1";
    const goal = [
      "Perform dynamic penetration testing on the mobile app in the MuMu emulator (authorized test environment).",
      `Steps: 1) droid_connect to device ${host}:16384 (already launched by the platform and connected via adb);`,
      "2) droid_devices to confirm the device; droid_shell to check installed apps (pm list packages -3) and get the target package name;",
      "3) Based on the target app type, perform: exported component checks (dumpsys package), sensitive data in logs (logcat),",
      "capture network traffic (you can point droid_proxy at the platform proxy 127.0.0.1:8788);",
      "4) Submit each vulnerability with report_finding; attach screenshots/logs with bind_finding_evidence;",
      "5) Summarize the test results. Boundary: the emulator is a self-built test environment; standard dynamic analysis is allowed, but do not perform destructive actions.",
    ].join("\n");
    try {
      const r = await apiFetch("/tasks", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          name: `MuMu app dynamic test (${new Date().toLocaleDateString()})`,
          goal,
          description: `MuMu emulator ${host}:16384`,
          category: "App",
        }),
      });
      const j = (await r.json()) as { id?: number; error?: string };
      if (j.id) {
        append(`Integrated task created: #${j.id}; opening task details…`);
        window.open(`/function/tasks/detail?id=${j.id}`, "_self");
      } else append(`Failed to create task: ${j.error || r.status}`);
    } catch (e) {
      append(`Failed to create task: ${e instanceof Error ? e.message : String(e)}`);
    }
  };

  const ready = st?.android_started;
  let statusText = "Not started";
  if (ready) statusText = "Android ready";
  else if (st?.process_started) statusText = "Starting…";

  return (
    <div className="mx-auto max-w-3xl space-y-3">
      <Card>
        <CardHeader className="flex flex-row items-center justify-between py-3">
          <CardTitle className="flex items-center gap-2 text-base">
            <SmartphoneIcon className="size-5 text-blue-500" /> MuMu Emulator
          </CardTitle>
          <div className="flex items-center gap-2 text-xs">
            <span
              className={`rounded px-2 py-1 ${st?.agent_online ? "bg-green-500/15 text-green-600" : "bg-red-500/15 text-red-500"}`}
            >
              {st?.agent_online ? "Agent online" : "Agent unreachable"}
            </span>
            <span
              className={`rounded px-2 py-1 ${ready ? "bg-green-500/15 text-green-600" : "bg-muted text-muted-foreground"}`}
            >
              {statusText}
            </span>
            <Button variant="outline" size="sm" onClick={() => setCfgOpen(!cfgOpen)}>
              <SettingsIcon className="mr-1 size-3.5" /> Advanced
            </Button>
            <Button variant="outline" size="sm" onClick={load}>
              <RefreshCw className="size-3.5" />
            </Button>
          </div>
        </CardHeader>
        <CardContent className="space-y-3 text-sm">
          <div>
            <div className="mb-1 text-muted-foreground text-xs">
              MuMu launch path (host installation directory or full path to MuMuManager.exe, e.g. D:\Program
              Files\Netease\MuMu Player 12)
            </div>
            <div className="flex gap-2">
              <Input
                placeholder="D:\sectools\app\MuMu Player 12"
                value={path}
                onChange={(e) => setPath(e.target.value)}
              />
              <Button variant="outline" size="sm" onClick={savePath}>
                Save path
              </Button>
            </div>
            {st?.manager && (
              <div className="mt-1 font-mono text-[10px] text-muted-foreground">Agent resolved: {st.manager}</div>
            )}
          </div>

          {cfgOpen && (
            <div className="space-y-2 rounded border bg-muted/30 p-2">
              <div className="font-semibold text-xs">Advanced settings (usually no changes needed)</div>
              <div className="flex gap-2">
                <Input
                  className="font-mono text-xs"
                  placeholder="Agent URL (http://192.168.17.1:18911)"
                  value={cfgUrl}
                  onChange={(e) => setCfgUrl(e.target.value)}
                />
                <Input
                  className="font-mono text-xs"
                  placeholder="Agent token (leave blank to keep unchanged)"
                  value={cfgToken}
                  onChange={(e) => setCfgToken(e.target.value)}
                />
              </div>
              <div className="text-[10px] text-muted-foreground">
                Current: {cfg.agent_url} · token {cfg.token_masked || "default"} (token is stored server-side only)
              </div>
            </div>
          )}

          <div className="flex flex-wrap gap-2">
            <Button onClick={launch} disabled={busy}>
              <PlayIcon className="mr-1 size-4" /> {busy ? "Starting…" : "Start MuMu"}
            </Button>
            <Button variant="outline" onClick={connectAdb} disabled={busy}>
              <RefreshCw className="mr-1 size-4" /> adb connect
            </Button>
            <Button variant="secondary" onClick={startPentest} disabled={!ready || busy}>
              <ZapIcon className="mr-1 size-4" /> Integrated test (create app testing task)
            </Button>
          </div>
          <div className="text-muted-foreground text-xs">
            Start MuMu = the agent launches MuMu using the path above → waits for Android to be ready → runs adb connect
            automatically (emulator port 16384). Once ready, click “Integrated test” to automatically create a droid
            tool task for dynamic testing of apps in the emulator.
          </div>
          {log && (
            <pre className="max-h-52 overflow-auto whitespace-pre-wrap rounded bg-muted/40 p-2 font-mono text-[11px]">
              {log}
            </pre>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
