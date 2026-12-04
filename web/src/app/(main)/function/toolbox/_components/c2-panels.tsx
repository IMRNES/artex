"use client";

// c2-panels.tsx — C2 post-exploitation panels: SysInfo (system info snapshot + sensitive files) / Schedule (scheduled tasks) / Audit (audit log + report + kill switch)
import React from "react";

import { ClockIcon, InfoIcon, RefreshCw, ScrollTextIcon, ZapIcon } from "lucide-react";

import { api } from "@/lib/api";

// ---------- SysInfo ----------
export function SysInfoPanel({ beaconId }: { beaconId: string }) {
  const [report, setReport] = React.useState("");
  const [sensitive, setSensitive] = React.useState("");
  const [busy, setBusy] = React.useState(false);
  const [tab, setTab] = React.useState<"sys" | "sens">("sys");

  const collect = async () => {
    setBusy(true);
    try {
      const r = await api.c2Sysinfo(beaconId);
      setReport(r.data?.report || "");
    } finally {
      setBusy(false);
    }
  };
  const scanSensitive = async () => {
    setBusy(true);
    setTab("sens");
    try {
      const r = await api.c2Sensitive(beaconId);
      setSensitive(r.data?.report || "");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="flex h-full flex-col text-[11px]">
      <div className="flex items-center gap-1 border-border border-b px-2 py-1">
        <button
          type="button"
          className={`flex items-center gap-1 rounded px-2 py-0.5 ${tab === "sys" ? "bg-primary text-primary-foreground" : "text-foreground hover:bg-muted"}`}
          onClick={() => setTab("sys")}
        >
          <InfoIcon className="size-3" /> System Info
        </button>
        <button
          type="button"
          className={`flex items-center gap-1 rounded px-2 py-0.5 ${tab === "sens" ? "bg-primary text-primary-foreground" : "text-foreground hover:bg-muted"}`}
          onClick={scanSensitive}
          disabled={busy}
        >
          <ZapIcon className="size-3" /> Sensitive Files
        </button>
        <button
          type="button"
          className="ml-auto flex items-center gap-1 rounded border border-border bg-muted px-1.5 py-0.5 hover:bg-muted disabled:opacity-40"
          onClick={collect}
          disabled={busy}
        >
          <RefreshCw className={`size-3 ${busy ? "animate-spin" : ""}`} /> Collect
        </button>
      </div>
      <pre className="min-h-0 flex-1 overflow-auto whitespace-pre-wrap px-2 py-1 font-mono text-foreground">
        {(tab === "sys" ? report : sensitive) || "(Click “Collect” or “Sensitive Files” to retrieve)"}
      </pre>
    </div>
  );
}

// ---------- Schedule ----------
export function SchedulePanel({ beaconId }: { beaconId: string }) {
  const [interval, setInterval] = React.useState(60);
  const [cmd, setCmd] = React.useState("id");
  const [output, setOutput] = React.useState("");
  const [busy, setBusy] = React.useState(false);

  const run = async (action: string, opts?: Record<string, unknown>) => {
    setBusy(true);
    try {
      const r = await api.c2Schedule(beaconId, action, opts as never);
      setOutput(r.data?.output || "");
    } catch (e) {
      setOutput(`Error: ${e instanceof Error ? e.message : String(e)}`);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="flex h-full flex-col text-[11px]">
      <div className="flex flex-wrap items-center gap-1 border-border border-b px-2 py-1">
        <input
          type="number"
          className="w-20 rounded border border-border bg-muted px-1.5 py-0.5 text-foreground"
          value={interval}
          onChange={(e) => setInterval(Number(e.target.value) || 60)}
        />
        <span className="text-muted-foreground">sec</span>
        <input
          className="flex-1 rounded border border-border bg-muted px-1.5 py-0.5 font-mono text-foreground"
          value={cmd}
          onChange={(e) => setCmd(e.target.value)}
          placeholder="Command"
        />
        <button
          type="button"
          className="rounded border border-border bg-muted px-1.5 py-0.5 hover:bg-muted disabled:opacity-40"
          onClick={() => run("add", { interval_sec: interval, cmd })}
          disabled={busy}
        >
          <ClockIcon className="mr-0.5 inline size-3" /> Add
        </button>
        <button
          type="button"
          className="rounded border border-border bg-muted px-1.5 py-0.5 hover:bg-muted"
          onClick={() => run("ls")}
          disabled={busy}
        >
          List
        </button>
        <button
          type="button"
          className="rounded border border-destructive/30 bg-destructive/10 px-1.5 py-0.5 text-destructive hover:bg-destructive/20"
          onClick={() => run("clear")}
          disabled={busy}
        >
          Clear
        </button>
      </div>
      <pre className="min-h-0 flex-1 overflow-auto whitespace-pre-wrap px-2 py-1 font-mono text-foreground">
        {output || "(Add a scheduled task or list existing tasks)"}
      </pre>
    </div>
  );
}

// ---------- Audit + Kill Switch + Report ----------
export function AuditPanel() {
  const [entries, setEntries] = React.useState<
    { id: number; session_id: string; hostname: string; action: string; detail: string; created_at: string }[]
  >([]);
  const [busy, setBusy] = React.useState(false);

  const load = React.useCallback(async () => {
    try {
      const r = await api.c2AuditList(50);
      setEntries(r.data || []);
    } catch {
      /* ignore */
    }
  }, []);
  React.useEffect(() => {
    void load();
  }, [load]);

  const killAll = async () => {
    if (!window.confirm("⚠️ Emergency shutdown: send kill to all sessions. Continue?")) return;
    setBusy(true);
    try {
      const r = await api.c2KillSwitch();
      const results = r.data || [];
      window.alert(
        `Sent kill to ${results.length} sessions\n` +
          results
            .map((x: { session_id: string; status: string }) => `${x.session_id.slice(0, 10)}…: ${x.status}`)
            .join("\n"),
      );
      await load();
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="flex h-full flex-col text-[11px]">
      <div className="flex items-center gap-2 border-border border-b px-2 py-1">
        <ScrollTextIcon className="size-3.5 text-muted-foreground" />
        <span className="font-semibold text-foreground">Audit Log</span>
        <button
          type="button"
          className="ml-auto flex items-center gap-1 rounded border border-destructive/30 bg-destructive/10 px-2 py-0.5 text-destructive hover:bg-destructive/20 disabled:opacity-40"
          onClick={killAll}
          disabled={busy}
        >
          <ZapIcon className="size-3" /> Kill Switch (All Sessions)
        </button>
        <button
          type="button"
          className="flex items-center gap-1 rounded border border-border bg-muted px-1.5 py-0.5 hover:bg-muted"
          onClick={load}
        >
          <RefreshCw className="size-3" /> Refresh
        </button>
      </div>
      <div className="min-h-0 flex-1 overflow-auto">
        <table className="w-full">
          <thead className="sticky top-0 bg-card text-muted-foreground">
            <tr className="text-left">
              <th className="px-2 py-1">Time</th>
              <th>Action</th>
              <th>Details</th>
              <th>Session</th>
            </tr>
          </thead>
          <tbody>
            {entries.length === 0 && (
              <tr>
                <td colSpan={4} className="py-4 text-center text-muted-foreground">
                  (No records yet)
                </td>
              </tr>
            )}
            {entries.map((e) => (
              <tr key={e.id} className="border-border/60 border-b hover:bg-muted/40">
                <td className="px-2 py-0.5 text-muted-foreground">{e.created_at}</td>
                <td className="font-mono text-primary">{e.action}</td>
                <td className="truncate text-foreground" title={e.detail}>
                  {e.detail}
                </td>
                <td className="font-mono text-muted-foreground">{e.session_id.slice(0, 12)}…</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
