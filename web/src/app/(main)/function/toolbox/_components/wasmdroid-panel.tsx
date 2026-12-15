"use client";

// wasmdroid-panel.tsx — Android-in-browser target for mobile pentest (no emulator, no Windows agent).
//   The VM runs wasmdroid (systemd): it serves the WASM Android page (fronted by Caddy + basic_auth) and an adb
//   bridge on 127.0.0.1:5555. The analyst opens the page in their browser, boots the phone, and runs a one-line
//   setup in the phone's root terminal; the phone's adbd tunnels back through the Wisp relay to the bridge, so the
//   device shows up to the VM's adb and the droid_* tools can drive it — the same integrated-test flow as MuMu,
//   pointed at 127.0.0.1:5555.
import React from "react";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { copyText } from "@/lib/utils";
import { api } from "@/lib/api";
import { SmartphoneIcon, PlayIcon, RefreshCw, ZapIcon, ExternalLinkIcon, CopyIcon, KeyRoundIcon } from "lucide-react";

type Status = {
  service_active?: boolean;
  serving?: boolean;
  device_online?: boolean;
  adb_target?: string;
  devices?: string;
  page_url?: string;
  basic_user?: string;
  basic_pass?: string;
};

export default function WasmdroidPanel() {
  const [st, setSt] = React.useState<Status | null>(null);
  const [busy, setBusy] = React.useState(false);
  const [log, setLog] = React.useState("");
  const [showPass, setShowPass] = React.useState(false);

  const append = (s: string) => setLog((o) => `${o}${o ? "\n" : ""}[${new Date().toLocaleTimeString()}] ${s}`);

  const load = React.useCallback(async () => {
    try {
      const r = await api.wasmdroidStatus();
      setSt(r.data || {});
    } catch { /* ignore */ }
  }, []);
  React.useEffect(() => {
    load();
    const t = setInterval(load, 8000);
    return () => clearInterval(t);
  }, [load]);

  const start = async () => {
    setBusy(true);
    append("Ensuring the wasmdroid service is running on the server…");
    try {
      const r = await api.wasmdroidStart();
      const d = r.data as { active?: boolean; output?: string };
      append(`Service: ${d.active ? "active" : "not active"}${d.output ? ` (${d.output})` : ""}`);
      load();
    } catch (e) {
      append("Failed: " + (e instanceof Error ? e.message : String(e)));
    } finally { setBusy(false); }
  };

  const connectAdb = async () => {
    setBusy(true);
    try {
      const r = await api.wasmdroidConnect();
      const a = r.data as { target?: string; connect?: string; devices?: string; online?: boolean; error?: string };
      if (a.error) append(`adb: ${a.error}`);
      else append(`adb connect ${a.target} → ${a.connect}\n${a.devices}${a.online ? "" : "\n(device not online yet — open the page, boot the phone, and run the setup line in the phone's terminal)"}`);
      load();
    } finally { setBusy(false); }
  };

  // Integrated penetration test: create an app dynamic testing task (droid tool connects to the in-browser device).
  const startPentest = async () => {
    const target = st?.adb_target || "127.0.0.1:5555";
    const goal = [
      "Perform dynamic penetration testing on the mobile app running in the in-browser Android (wasmdroid, authorized self-built test environment).",
      `Steps: 1) droid_connect to device ${target} (the wasmdroid adb bridge on this host; the analyst has booted the phone and run the setup line);`,
      "2) droid_devices to confirm the device; droid_shell to list installed apps (pm list packages -3) and get the target package name;",
      "3) Based on the target app type, perform: exported component checks (dumpsys package), sensitive data in logs (logcat),",
      "capture network traffic (you can point droid_proxy at the platform proxy 127.0.0.1:8788);",
      "4) Submit each vulnerability with report_finding; attach screenshots/logs with bind_finding_evidence;",
      "5) Summarize the test results. Boundary: this is a self-built in-browser test device; standard dynamic analysis is allowed, but do not perform destructive actions.",
    ].join("\n");
    try {
      const r = await fetch("/api/tasks", {
        method: "POST",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${localStorage.getItem("forang_token") || ""}` },
        body: JSON.stringify({
          name: `wasmdroid app dynamic test (${new Date().toLocaleDateString()})`,
          goal,
          description: `In-browser Android (wasmdroid) ${target}`,
          category: "App",
        }),
      });
      const j = await r.json() as { id?: number; error?: string };
      if (j.id) {
        append(`Integrated task created: #${j.id}; opening task details…`);
        window.open(`/function/tasks/detail?id=${j.id}`, "_self");
      } else append("Failed to create task: " + (j.error || r.status));
    } catch (e) {
      append("Failed to create task: " + (e instanceof Error ? e.message : String(e)));
    }
  };

  const url = st?.page_url || "https://android.imrnes.team";
  const ready = st?.device_online;

  return (
    <div className="mx-auto max-w-3xl space-y-3">
      <Card>
        <CardHeader className="flex flex-row items-center justify-between py-3">
          <CardTitle className="flex items-center gap-2 text-base">
            <SmartphoneIcon className="size-5 text-emerald-500" /> Android in Browser (wasmdroid)
          </CardTitle>
          <div className="flex items-center gap-2 text-xs">
            <span className={`rounded px-2 py-1 ${st?.service_active && st?.serving ? "bg-green-500/15 text-green-600" : "bg-red-500/15 text-red-500"}`}>
              {st?.service_active && st?.serving ? "Service online" : "Service down"}
            </span>
            <span className={`rounded px-2 py-1 ${ready ? "bg-green-500/15 text-green-600" : "bg-muted text-muted-foreground"}`}>
              {ready ? "Device online" : "No device"}
            </span>
            <Button variant="outline" size="sm" onClick={load}><RefreshCw className="size-3.5" /></Button>
          </div>
        </CardHeader>
        <CardContent className="space-y-3 text-sm">
          <div className="rounded border bg-muted/30 p-3 space-y-2">
            <div className="flex items-center gap-2">
              <span className="text-xs text-muted-foreground w-16">Page</span>
              <code className="font-mono text-xs">{url}</code>
              <Button variant="outline" size="sm" onClick={() => window.open(url, "_blank")}><ExternalLinkIcon className="mr-1 size-3.5" /> Open Android</Button>
            </div>
            <div className="flex items-center gap-2">
              <span className="text-xs text-muted-foreground w-16">Login</span>
              <KeyRoundIcon className="size-3.5 text-amber-500" />
              <code className="font-mono text-xs">{st?.basic_user || "artex"}</code>
              <span className="text-muted-foreground">/</span>
              <code className="font-mono text-xs">{showPass ? (st?.basic_pass || "—") : "••••••••"}</code>
              <Button variant="ghost" size="sm" onClick={() => setShowPass((v) => !v)}>{showPass ? "Hide" : "Show"}</Button>
              <Button variant="ghost" size="sm" onClick={() => copyText(st?.basic_pass || "")}><CopyIcon className="size-3.5" /></Button>
            </div>
            <div className="text-[10px] text-muted-foreground">The page is behind basic_auth so strangers cannot reach it. Enter this user/password in the browser prompt. Rotate it on the server if needed.</div>
          </div>

          <ol className="list-decimal space-y-1 pl-5 text-xs text-muted-foreground">
            <li>Click <b>Open Android</b> and sign in with the login above.</li>
            <li>Press <b>Start</b> (or <b>Continue</b>) on the page and wait for the phone to boot.</li>
            <li>Open the phone&apos;s <b>Terminal</b> (beside the phone) and run, once:
              <div className="mt-1 flex items-center gap-2">
                <code className="rounded bg-muted px-1.5 py-0.5 font-mono text-[11px]">nc 192.0.2.1 5554 | sh</code>
                <Button variant="ghost" size="sm" onClick={() => copyText("nc 192.0.2.1 5554 | sh")}><CopyIcon className="size-3.5" /></Button>
              </div>
            </li>
            <li>Back here, click <b>adb connect</b>; the device appears at <code className="font-mono">{st?.adb_target || "127.0.0.1:5555"}</code>.</li>
            <li>Click <b>Integrated test</b> to launch an App dynamic-testing task against it.</li>
          </ol>

          <div className="flex flex-wrap gap-2">
            <Button onClick={start} disabled={busy}>
              <PlayIcon className="mr-1 size-4" /> {busy ? "Working…" : "Start service"}
            </Button>
            <Button variant="outline" onClick={connectAdb} disabled={busy}>
              <RefreshCw className="mr-1 size-4" /> adb connect
            </Button>
            <Button variant="secondary" onClick={startPentest} disabled={!ready || busy}>
              <ZapIcon className="mr-1 size-4" /> Integrated test (create app testing task)
            </Button>
          </div>
          <div className="text-xs text-muted-foreground">
            The heavy Android runs in your browser (2&nbsp;GB RAM, WebGL2); the server only serves the page and relays the
            adb tunnel. Once a device is online, the droid tools drive it exactly like a MuMu/USB device.
          </div>
          {st?.devices && (
            <pre className="max-h-24 overflow-auto whitespace-pre-wrap rounded bg-muted/40 p-2 font-mono text-[11px]">{st.devices}</pre>
          )}
          {log && (
            <pre className="max-h-52 overflow-auto whitespace-pre-wrap rounded bg-muted/40 p-2 font-mono text-[11px]">{log}</pre>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
