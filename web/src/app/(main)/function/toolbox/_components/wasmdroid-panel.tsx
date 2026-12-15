"use client";

// wasmdroid-panel.tsx — Android-in-browser target for mobile pentest (no emulator, no Windows agent).
//   The VM runs wasmdroid (systemd): it serves the WASM Android page (fronted by Caddy + basic_auth) and an adb
//   bridge on 127.0.0.1:5555. The analyst opens the page in their browser, boots the phone, and runs a one-line
//   setup in the phone's root terminal; the phone's adbd tunnels back through the Wisp relay to the bridge, so the
//   device shows up to the VM's adb and the droid_* tools can drive it — the same integrated-test flow as MuMu,
//   pointed at 127.0.0.1:5555. artex is the brain: once a device is online it connects, installs an APK the
//   operator supplies, enumerates and drives installed apps, and captures traffic/logs — fully autonomously.
import React from "react";

import {
  CopyIcon,
  ExternalLinkIcon,
  KeyRoundIcon,
  PlayIcon,
  RefreshCw,
  SmartphoneIcon,
  UploadIcon,
  ZapIcon,
} from "lucide-react";

import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { api } from "@/lib/api";
import { apiFetch } from "@/lib/api-fetch";
import { copyText } from "@/lib/utils";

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

// buildGoal assembles the autonomous "brain" plan the App task runs against the in-browser device.
// apkName !== "" tells the agent an APK was uploaded to uploads/ and should be installed first.
function buildGoal(target: string, apkName: string): string {
  const lines = [
    "Act as the brain driving an in-browser Android device (wasmdroid) for dynamic penetration testing of a mobile app (authorized self-built test environment). Work autonomously end to end.",
    `1) droid_connect to device ${target} (the wasmdroid adb bridge on this host; the analyst has booted the phone and run the setup line), then droid_devices to confirm it is online.`,
  ];
  if (apkName) {
    lines.push(
      `2) An APK has been uploaded to uploads/${apkName}. First carrier_parse uploads/${apkName} for the static surface (package name, version, permissions, exported components, backend domains, API endpoints, hardcoded secrets). Then droid_install uploads/${apkName} onto the device and confirm it installed (droid_list_packages).`,
      "3) Launch the newly installed app (droid_shell: monkey -p <pkg> 1, or am start the main activity) and make it the test target.",
    );
  } else {
    lines.push(
      "2) droid_list_packages to enumerate the third-party apps already installed, and pick the most interesting one as the target (or the app the operator names in chat).",
    );
  }
  lines.push(
    '4) Drive the app like a user: droid_uiautomator to dump the clickable UI tree with center coordinates, droid_screencap to see the screen, and droid_shell "input tap/text/swipe" to navigate. Exercise the real flows — onboarding, login, forms, deep links (am start -d), and any WebView.',
    "5) Instrument while you drive: droid_proxy set addr 127.0.0.1:8788 to route traffic through the platform MITM proxy and capture API calls (import/trust the proxy CA if HTTPS capture needs it); droid_logcat to catch crash stacks, stack traces and sensitive logs; droid_file_pull /data/app/.../base.apk if you need the on-device APK for deeper static audit.",
    "6) For each issue (exported components, insecure storage, cleartext/API auth flaws, secrets in logs, weak crypto, etc.) call report_finding and attach screenshots/logs with bind_finding_evidence; finish with a summary.",
    "Boundary: this is a self-built in-browser test device; standard dynamic analysis is allowed, but do not perform destructive actions.",
  );
  return lines.join("\n");
}

// createAppTask posts an App-category task and returns its id (string), or throws with the server error.
async function createAppTask(name: string, goal: string, description: string): Promise<string> {
  const r = await apiFetch("/tasks", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ name, goal, description, category: "App" }),
  });
  const j = (await r.json()) as { id?: number | string; error?: string };
  if (j.id === undefined || j.id === null) throw new Error(j.error || `HTTP ${r.status}`);
  return String(j.id);
}

export default function WasmdroidPanel() {
  const [st, setSt] = React.useState<Status | null>(null);
  const [busy, setBusy] = React.useState(false);
  const [log, setLog] = React.useState("");
  const [showPass, setShowPass] = React.useState(false);
  const fileRef = React.useRef<HTMLInputElement>(null);

  const append = (s: string) => setLog((o) => `${o}${o ? "\n" : ""}[${new Date().toLocaleTimeString()}] ${s}`);

  const load = React.useCallback(async () => {
    try {
      const r = await api.wasmdroidStatus();
      setSt(r.data || {});
    } catch {
      /* ignore */
    }
  }, []);
  React.useEffect(() => {
    void load();
    const t = setInterval(() => void load(), 8000);
    return () => clearInterval(t);
  }, [load]);

  const start = async () => {
    setBusy(true);
    append("Ensuring the wasmdroid service is running on the server…");
    try {
      const r = await api.wasmdroidStart();
      const d = r.data as { active?: boolean; output?: string };
      append(`Service: ${d.active ? "active" : "not active"}${d.output ? ` (${d.output})` : ""}`);
      await load();
    } catch (e) {
      append(`Failed: ${e instanceof Error ? e.message : String(e)}`);
    } finally {
      setBusy(false);
    }
  };

  const connectAdb = async () => {
    setBusy(true);
    try {
      const r = await api.wasmdroidConnect();
      const a = r.data as { target?: string; connect?: string; devices?: string; online?: boolean; error?: string };
      if (a.error) append(`adb: ${a.error}`);
      else
        append(
          `adb connect ${a.target} → ${a.connect}\n${a.devices}${a.online ? "" : "\n(device not online yet — open the page, boot the phone, and run the setup line in the phone's terminal)"}`,
        );
      await load();
    } finally {
      setBusy(false);
    }
  };

  // Integrated test over the apps already installed on the in-browser device.
  const startPentest = async () => {
    const target = st?.adb_target || "127.0.0.1:5555";
    setBusy(true);
    try {
      const id = await createAppTask(
        `wasmdroid app dynamic test (${new Date().toLocaleDateString()})`,
        buildGoal(target, ""),
        `In-browser Android (wasmdroid) ${target}`,
      );
      append(`Integrated task created: #${id}; opening task details…`);
      window.open(`/function/tasks/detail?id=${id}`, "_self");
    } catch (e) {
      append(`Failed to create task: ${e instanceof Error ? e.message : String(e)}`);
    } finally {
      setBusy(false);
    }
  };

  // Hand artex an APK: upload it into a fresh App task, then tell the agent (in chat, with the file attached) to
  // install it on the device and run full dynamic analysis. artex drives the rest.
  const onApkPicked = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (e.target) e.target.value = ""; // allow re-picking the same file
    if (!file) return;
    const target = st?.adb_target || "127.0.0.1:5555";
    setBusy(true);
    append(`Uploading ${file.name} (${(file.size / 1048576).toFixed(1)} MB) and creating an install+analyze task…`);
    try {
      const id = await createAppTask(
        `wasmdroid install ${file.name} (${new Date().toLocaleDateString()})`,
        buildGoal(target, file.name),
        `In-browser Android (wasmdroid) ${target} — install & analyze ${file.name}`,
      );
      const up = await api.chatUpload("task", id, [file]);
      const name = up.attachments[0]?.name || file.name;
      await api.chat(
        `I uploaded the APK to uploads/${name}. Install it on the wasmdroid device at ${target} and run full dynamic analysis per the task goal.`,
        id,
        up.attachments,
      );
      append(`Task #${id} created, APK uploaded, agent instructed. Opening task details…`);
      window.open(`/function/tasks/detail?id=${id}`, "_self");
    } catch (err) {
      append(`Install task failed: ${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setBusy(false);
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
            <span
              className={`rounded px-2 py-1 ${st?.service_active && st?.serving ? "bg-green-500/15 text-green-600" : "bg-red-500/15 text-red-500"}`}
            >
              {st?.service_active && st?.serving ? "Service online" : "Service down"}
            </span>
            <span
              className={`rounded px-2 py-1 ${ready ? "bg-green-500/15 text-green-600" : "bg-muted text-muted-foreground"}`}
            >
              {ready ? "Device online" : "No device"}
            </span>
            <Button variant="outline" size="sm" onClick={load}>
              <RefreshCw className="size-3.5" />
            </Button>
          </div>
        </CardHeader>
        <CardContent className="space-y-3 text-sm">
          <div className="space-y-2 rounded border bg-muted/30 p-3">
            <div className="flex items-center gap-2">
              <span className="w-16 text-muted-foreground text-xs">Page</span>
              <code className="font-mono text-xs">{url}</code>
              <Button variant="outline" size="sm" onClick={() => window.open(url, "_blank")}>
                <ExternalLinkIcon className="mr-1 size-3.5" /> Open Android
              </Button>
            </div>
            <div className="flex items-center gap-2">
              <span className="w-16 text-muted-foreground text-xs">Login</span>
              <KeyRoundIcon className="size-3.5 text-amber-500" />
              <code className="font-mono text-xs">{st?.basic_user || "artex"}</code>
              <span className="text-muted-foreground">/</span>
              <code className="font-mono text-xs">{showPass ? st?.basic_pass || "—" : "••••••••"}</code>
              <Button variant="ghost" size="sm" onClick={() => setShowPass((v) => !v)}>
                {showPass ? "Hide" : "Show"}
              </Button>
              <Button variant="ghost" size="sm" onClick={() => copyText(st?.basic_pass || "")}>
                <CopyIcon className="size-3.5" />
              </Button>
            </div>
            <div className="text-[10px] text-muted-foreground">
              The page is behind basic_auth so strangers cannot reach it. Enter this user/password in the browser
              prompt. Rotate it on the server if needed.
            </div>
          </div>

          <ol className="list-decimal space-y-1 pl-5 text-muted-foreground text-xs">
            <li>
              Click <b>Open Android</b> and sign in with the login above.
            </li>
            <li>
              Press <b>Start</b> (or <b>Continue</b>) on the page and wait for the phone to boot.
            </li>
            <li>
              Open the phone&apos;s <b>Terminal</b> (beside the phone) and run, once:
              <div className="mt-1 flex items-center gap-2">
                <code className="rounded bg-muted px-1.5 py-0.5 font-mono text-[11px]">nc 192.0.2.1 5554 | sh</code>
                <Button variant="ghost" size="sm" onClick={() => copyText("nc 192.0.2.1 5554 | sh")}>
                  <CopyIcon className="size-3.5" />
                </Button>
              </div>
            </li>
            <li>
              Back here, click <b>adb connect</b>; the device appears at{" "}
              <code className="font-mono">{st?.adb_target || "127.0.0.1:5555"}</code>.
            </li>
            <li>
              <b>Install APK &amp; analyze</b> to hand artex an app to install and drive, or <b>Integrated test</b> to
              drive the apps already installed.
            </li>
          </ol>

          <div className="flex flex-wrap gap-2">
            <Button onClick={start} disabled={busy}>
              <PlayIcon className="mr-1 size-4" /> {busy ? "Working…" : "Start service"}
            </Button>
            <Button variant="outline" onClick={connectAdb} disabled={busy}>
              <RefreshCw className="mr-1 size-4" /> adb connect
            </Button>
            <input
              ref={fileRef}
              type="file"
              accept=".apk,application/vnd.android.package-archive"
              className="hidden"
              onChange={onApkPicked}
            />
            <Button variant="default" onClick={() => fileRef.current?.click()} disabled={!ready || busy}>
              <UploadIcon className="mr-1 size-4" /> Install APK &amp; analyze
            </Button>
            <Button variant="secondary" onClick={startPentest} disabled={!ready || busy}>
              <ZapIcon className="mr-1 size-4" /> Integrated test (installed apps)
            </Button>
          </div>
          <div className="text-muted-foreground text-xs">
            The heavy Android runs in your browser (2&nbsp;GB RAM, WebGL2); the server only serves the page and relays
            the adb tunnel. artex is the brain: pick an APK and it uploads, installs (droid_install), then connects and
            drives the app autonomously — enumerate, tap/type via uiautomator, capture traffic through the MITM proxy,
            read logcat, and report findings — exactly as it does a MuMu/USB device.
          </div>
          {st?.devices && (
            <pre className="max-h-24 overflow-auto whitespace-pre-wrap rounded bg-muted/40 p-2 font-mono text-[11px]">
              {st.devices}
            </pre>
          )}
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
