"use client";

// c2-autopilot-panel.tsx — C2 AI autopilot panel + attack-chain inference + payload matching + AI report
import React from "react";

import { BotIcon, FileTextIcon, LinkIcon, PlayIcon, RefreshCw, SquareIcon, TargetIcon } from "lucide-react";

import { apiFetch } from "@/lib/api-fetch";

interface Action {
  round: number;
  cmd: string;
  label: string;
  output: string;
  ok: boolean;
  reason: string;
}

export default function C2AutopilotPanel({ beaconId }: { beaconId: string }) {
  const [running, setRunning] = React.useState(false);
  const [status, setStatus] = React.useState<{
    running: boolean;
    round: number;
    max_rounds: number;
    actions: Action[];
    goal?: string;
  } | null>(null);
  const [goal, setGoal] = React.useState(
    "Penetrate the internal network as deeply as possible, collecting credentials and sensitive information",
  );
  const [chainResult, setChainResult] = React.useState<{
    chains?: { name: string; steps: string[]; impact: string; severity: string }[];
    next_move?: string;
    raw?: string;
  } | null>(null);
  const [matchResult, setMatchResult] = React.useState<{
    env?: string;
    recommendations?: { script_type: string; encoder: string; reason: string }[];
  } | null>(null);
  const [reportResult, setReportResult] = React.useState("");
  const [busy, setBusy] = React.useState(false);
  const pollRef = React.useRef<ReturnType<typeof setInterval> | null>(null);

  const loadStatus = React.useCallback(async () => {
    try {
      const r = await apiFetch("/tools/c2/autopilot/status", {
        headers: { Authorization: `Bearer ${localStorage.getItem("artex_token") || ""}` },
      });
      const j = (await r.json()) as { data?: typeof status };
      setStatus(j.data || null);
      setRunning(j.data?.running || false);
    } catch {
      /* ignore */
    }
  }, []);

  React.useEffect(() => {
    void loadStatus();
    return () => {
      if (pollRef.current) clearInterval(pollRef.current);
    };
  }, [loadStatus]);

  // Poll status every 3 seconds while autopilot is running
  React.useEffect(() => {
    if (running) {
      pollRef.current = setInterval(loadStatus, 3000);
    } else if (pollRef.current) {
      clearInterval(pollRef.current);
      pollRef.current = null;
    }
    return () => {
      if (pollRef.current) clearInterval(pollRef.current);
    };
  }, [running, loadStatus]);

  const start = async () => {
    setBusy(true);
    try {
      const r = await apiFetch("/tools/c2/autopilot/start", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ session_id: beaconId, goal, max_rounds: 10, cooldown_sec: 5 }),
      });
      const j = await r.json();
      if (j.error) {
        alert(j.error);
        return;
      }
      setRunning(true);
      await loadStatus();
    } finally {
      setBusy(false);
    }
  };

  const stop = async () => {
    setBusy(true);
    try {
      await apiFetch("/tools/c2/autopilot/stop", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: "{}",
      });
      setRunning(false);
      await loadStatus();
    } finally {
      setBusy(false);
    }
  };

  const analyzeChain = async () => {
    setBusy(true);
    setChainResult(null);
    try {
      const r = await apiFetch("/tools/c2/autopilot/chain", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ session_id: beaconId }),
      });
      const j = (await r.json()) as { data?: typeof chainResult };
      setChainResult(j.data || null);
    } finally {
      setBusy(false);
    }
  };

  const matchPayload = async () => {
    setBusy(true);
    setMatchResult(null);
    try {
      const r = await apiFetch("/tools/c2/autopilot/match", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ session_id: beaconId }),
      });
      const j = (await r.json()) as { data?: typeof matchResult };
      setMatchResult(j.data || null);
    } finally {
      setBusy(false);
    }
  };

  const generateReport = async () => {
    setBusy(true);
    setReportResult("");
    try {
      const r = await apiFetch("/tools/c2/autopilot/report", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ session_id: beaconId }),
      });
      const j = (await r.json()) as { data?: { report?: string } };
      setReportResult(j.data?.report || "");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="flex h-full flex-col text-[11px]">
      {/* Toolbar */}
      <div className="flex flex-wrap items-center gap-1 border-border border-b px-2 py-1">
        <BotIcon className="size-3.5 text-purple-700 dark:text-purple-400" />
        <span className="font-semibold text-foreground">AI Autopilot</span>
        <span
          className={`rounded px-1.5 text-[9px] ${running ? "bg-purple-500/20 text-purple-700 dark:text-purple-300" : "bg-muted text-muted-foreground"}`}
        >
          {running ? `Round ${status?.round || 0}/${status?.max_rounds || 10} in progress` : "Not started"}
        </span>
        {!running ? (
          <button
            type="button"
            className="flex items-center gap-1 rounded border border-purple-500 bg-purple-500/10 px-2 py-0.5 font-semibold text-purple-700 hover:bg-purple-500/20 disabled:opacity-40 dark:text-purple-300"
            onClick={start}
            disabled={busy}
          >
            <PlayIcon className="size-3" /> Start Autopilot
          </button>
        ) : (
          <button
            type="button"
            className="flex items-center gap-1 rounded border border-destructive/30 bg-destructive/10 px-2 py-0.5 text-destructive hover:bg-destructive/20"
            onClick={stop}
            disabled={busy}
          >
            <SquareIcon className="size-3" /> Stop
          </button>
        )}
        <div className="ml-auto flex gap-1">
          <button
            type="button"
            className="flex items-center gap-1 rounded border border-primary bg-primary/10 px-1.5 py-0.5 text-primary hover:bg-primary/20 disabled:opacity-40"
            onClick={analyzeChain}
            disabled={busy}
          >
            <LinkIcon className="size-3" /> Attack Chain
          </button>
          <button
            type="button"
            className="flex items-center gap-1 rounded border border-green-500 bg-green-500/10 px-1.5 py-0.5 text-green-700 hover:bg-green-500/20 disabled:opacity-40 dark:text-green-300"
            onClick={matchPayload}
            disabled={busy}
          >
            <TargetIcon className="size-3" /> Payload Matching
          </button>
          <button
            type="button"
            className="flex items-center gap-1 rounded border border-amber-500 bg-amber-500/10 px-1.5 py-0.5 text-amber-700 hover:bg-amber-500/20 disabled:opacity-40 dark:text-amber-300"
            onClick={generateReport}
            disabled={busy}
          >
            <FileTextIcon className="size-3" /> AI Report
          </button>
          <button
            type="button"
            className="rounded border border-border bg-muted px-1.5 py-0.5 hover:bg-muted"
            onClick={loadStatus}
          >
            <RefreshCw className={`size-3 ${busy ? "animate-spin" : ""}`} />
          </button>
        </div>
      </div>

      {/* Goal input */}
      <div className="border-border border-b px-2 py-1.5">
        <input
          className="w-full rounded border border-border bg-muted px-2 py-1 text-foreground placeholder:text-muted-foreground"
          placeholder="Goal (e.g., escalate to root / collect all credentials / move laterally to 192.168.1.0/24)"
          value={goal}
          onChange={(e) => setGoal(e.target.value)}
          disabled={running}
        />
      </div>

      {/* Main content */}
      <div className="min-h-0 flex-1 overflow-auto p-2">
        {/* Autopilot action stream */}
        {status?.actions?.length ? (
          <div className="mb-3">
            <div className="mb-1 font-semibold text-purple-700 dark:text-purple-300">
              {status.actions.length} actions executed
            </div>
            {status.actions.slice(-20).map((a) => (
              <div
                key={`${a.round}-${a.label}-${a.cmd}`}
                className={`mb-1 rounded border p-1.5 ${a.ok ? "border-border" : "border-destructive/30"}`}
              >
                <div className="flex items-center gap-1.5">
                  <span
                    className={`rounded px-1 text-[9px] ${a.ok ? "bg-green-500/15 text-green-700 dark:text-green-400" : "bg-red-500/15 text-destructive"}`}
                  >
                    R{a.round}
                  </span>
                  <span className="font-semibold text-primary">{a.label}</span>
                  <span className="ml-auto text-[9px] text-muted-foreground">{a.reason}</span>
                </div>
                <div className="text-[10px] text-muted-foreground">$ {a.cmd.slice(0, 60)}</div>
                {a.output && (
                  <div className="font-mono text-[10px] text-muted-foreground">{a.output.slice(0, 100)}</div>
                )}
              </div>
            ))}
          </div>
        ) : (
          !running && (
            <div className="py-4 text-center text-muted-foreground">
              <BotIcon className="mx-auto mb-2 size-10 opacity-20" />
              <div className="text-sm">AI Autopilot is not running</div>
              <div className="mt-1 text-[10px] opacity-50">
                Set a goal → Start to have AI continuously analyze the attack graph → Make decisions → Execute
                automatically
                <br />
                5-second cooldown per round, up to 10 rounds. Stop at any time.
              </div>
            </div>
          )
        )}

        {/* Attack Chain Analysis */}
        {chainResult && (
          <div className="mb-3 rounded border border-blue-700/50 bg-blue-950/20 p-2">
            <div className="mb-1 font-semibold text-primary">🔗 Attack Chain Analysis</div>
            {chainResult.chains?.map((c) => {
              let sevClass = "bg-yellow-500/20 text-yellow-300";
              if (c.severity === "critical") sevClass = "bg-red-500/20 text-destructive";
              else if (c.severity === "high") sevClass = "bg-orange-500/20 text-orange-300";
              return (
                <div key={c.name} className="mb-1.5 rounded border border-blue-800/50 p-1.5">
                  <div className="flex items-center gap-1">
                    <span className={`rounded px-1 text-[9px] ${sevClass}`}>{c.severity}</span>
                    <span className="font-semibold text-blue-200">{c.name}</span>
                  </div>
                  <div className="mt-0.5 text-[10px] text-muted-foreground">{c.impact}</div>
                  <div className="mt-0.5 flex flex-wrap gap-0.5">
                    {c.steps.map((s, j) => (
                      <span key={s} className="rounded bg-primary/10 px-1 py-0.5 text-[9px] text-primary">
                        {j + 1}. {s}
                      </span>
                    ))}
                  </div>
                </div>
              );
            })}
            {chainResult.next_move && (
              <div className="rounded bg-green-950/30 p-1.5 text-[10px] text-green-700 dark:text-green-300">
                ⚡ Suggested: {chainResult.next_move}
              </div>
            )}
            {chainResult.raw && <pre className="text-[10px] text-muted-foreground">{chainResult.raw}</pre>}
          </div>
        )}

        {/* Payload Matching */}
        {matchResult && (
          <div className="mb-3 rounded border border-green-700/50 bg-green-950/20 p-2">
            <div className="mb-1 font-semibold text-green-700 dark:text-green-300">🎯 Payload Matching</div>
            <div className="mb-1 font-mono text-[10px] text-muted-foreground">
              Environment: {matchResult.env?.slice(0, 100)}
            </div>
            {matchResult.recommendations?.map((r) => (
              <div key={`${r.script_type}-${r.encoder}`} className="rounded border border-green-800/50 p-1.5">
                <span className="font-bold font-mono text-green-700 dark:text-green-300">
                  {r.script_type}/{r.encoder}
                </span>
                <span className="ml-2 text-muted-foreground">{r.reason}</span>
              </div>
            ))}
          </div>
        )}

        {/* AI Report */}
        {reportResult && (
          <div className="rounded border border-amber-700/50 bg-amber-950/20 p-2">
            <div className="mb-1 font-semibold text-amber-700 dark:text-amber-300">📄 AI Report</div>
            <pre className="max-h-60 overflow-auto whitespace-pre-wrap font-mono text-[10px] text-foreground">
              {reportResult}
            </pre>
          </div>
        )}
      </div>
    </div>
  );
}
