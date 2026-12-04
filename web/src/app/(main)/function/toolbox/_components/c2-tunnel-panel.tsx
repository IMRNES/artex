"use client";

// c2-tunnel-panel.tsx — C2 internal-network tunnelling panel (SOCKS5 + multi-hop chain visualisation):
//   single hop: beacon → socat → platform SOCKS5 → browser into the internal network
//   multi hop: beacon A (DMZ) → beacon B (internal net 1) → beacon C (internal net 2) → chained tunnel
import React from "react";

import { ArrowRightIcon, GlobeIcon, LayersIcon, PlayIcon, RefreshCw, SquareIcon, ZapIcon } from "lucide-react";

import { api } from "@/lib/api";
import { apiFetch } from "@/lib/api-fetch";

interface TunnelEntry {
  session_id: string;
  hostname: string;
  internal_ip: string;
  remote_port: number;
  status: string;
  chain: string[];
  created_at: string;
}

interface TunnelState {
  socks_port: number;
  socks_running: boolean;
  tunnels: TunnelEntry[];
}

export default function C2TunnelPanel({
  beaconId,
  hostname,
  internalIP,
}: {
  beaconId: string;
  hostname: string;
  internalIP: string;
}) {
  const [state, setState] = React.useState<TunnelState | null>(null);
  const [busy, setBusy] = React.useState(false);
  const [msg, setMsg] = React.useState("");
  const [aiResults, setAiResults] = React.useState<{ step: string; detail: string; output?: string; ok: boolean }[]>(
    [],
  );
  const [aiBusy, setAiBusy] = React.useState(false);
  const [socksPort, setSocksPort] = React.useState(11080);

  const load = React.useCallback(async () => {
    try {
      const r = await apiFetch("/tools/c2/tunnel/status", {
        headers: { Authorization: `Bearer ${localStorage.getItem("artex_token") || ""}` },
      });
      const j = (await r.json()) as { data?: TunnelState };
      setState(j.data || null);
    } catch {
      /* ignore */
    }
  }, []);
  React.useEffect(() => {
    load();
  }, [load]);

  const aiAuto = async () => {
    setAiBusy(true);
    setAiResults([]);
    setMsg(
      "Starting AI-assisted tunneling… (collecting information → AI analysis → creating tunnel → probing internal network)",
    );
    try {
      const r = await apiFetch("/tools/c2/tunnel/auto", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ session_id: beaconId, hostname, internal_ip: internalIP }),
      });
      const j = (await r.json()) as { data?: { step: string; detail: string; output?: string; ok: boolean }[] };
      setAiResults(j.data || []);
      const last = (j.data || []).slice(-1)[0];
      if (last?.ok) setMsg(last.detail);
      load();
    } catch (e) {
      setMsg("AI-assisted tunneling failed: " + (e instanceof Error ? e.message : String(e)));
    } finally {
      setAiBusy(false);
    }
  };

  const start = async () => {
    setBusy(true);
    setMsg("Establishing… (SOCKS5 + target-side socat)");
    try {
      const r = await apiFetch("/tools/c2/tunnel/start", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ session_id: beaconId, hostname, internal_ip: internalIP, socks_port: socksPort }),
      });
      const j = (await r.json()) as { data?: { message?: string }; error?: string };
      setMsg(j.data?.message || j.error || "Complete");
      load();
    } catch (e) {
      setMsg("Failed: " + (e instanceof Error ? e.message : String(e)));
    } finally {
      setBusy(false);
    }
  };

  const stop = async () => {
    setBusy(true);
    try {
      await apiFetch("/tools/c2/tunnel/stop", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: "{}",
      });
      setMsg("All tunnels stopped");
      load();
    } finally {
      setBusy(false);
    }
  };

  // Maximum chain depth
  const maxDepth = Math.max(...(state?.tunnels || []).map((t) => t.chain.length), 0);

  return (
    <div className="flex h-full flex-col text-[11px]">
      {/* Toolbar */}
      <div className="flex flex-wrap items-center gap-1 border-b border-zinc-800 px-2 py-1">
        <GlobeIcon className="size-3.5 text-blue-400" />
        <span className="font-semibold text-zinc-300">Internal Network Tunneling</span>
        <span
          className={`rounded px-1.5 text-[9px] ${state?.socks_running ? "bg-green-500/20 text-green-400" : "bg-muted text-zinc-500"}`}
        >
          SOCKS5 {state?.socks_running ? `:${state.socks_port}` : "Not running"}
        </span>
        <span className="text-zinc-500">{state?.tunnels?.length || 0} tunnels</span>
        <input
          type="number"
          className="ml-2 w-16 rounded border border-zinc-700 bg-zinc-800 px-1 py-0.5 text-zinc-200"
          value={socksPort}
          onChange={(e) => setSocksPort(Number(e.target.value) || 11080)}
          placeholder="Port"
        />
        <button
          className="flex items-center gap-1 rounded border border-purple-500 bg-purple-500/10 px-2.5 py-0.5 font-semibold text-purple-300 hover:bg-purple-500/20 disabled:opacity-40"
          onClick={aiAuto}
          disabled={aiBusy}
        >
          <ZapIcon className={`size-3 ${aiBusy ? "animate-pulse" : ""}`} />{" "}
          {aiBusy ? "AI tunneling…" : "⚡ One-click AI Tunneling"}
        </button>
        <button
          className="flex items-center gap-1 rounded border border-blue-500 bg-blue-500/10 px-2 py-0.5 text-blue-300 hover:bg-blue-500/20 disabled:opacity-40"
          onClick={start}
          disabled={busy}
        >
          <PlayIcon className="size-3" /> Create Manually
        </button>
        <button
          className="flex items-center gap-1 rounded border border-red-800 bg-red-950/50 px-2 py-0.5 text-red-300 hover:bg-red-900/50 disabled:opacity-40"
          onClick={stop}
          disabled={busy || !state?.socks_running}
        >
          <SquareIcon className="size-3" /> Stop All
        </button>
        <button
          className="ml-auto rounded border border-zinc-700 bg-zinc-800 px-1.5 py-0.5 hover:bg-zinc-700"
          onClick={load}
        >
          <RefreshCw className="size-3" />
        </button>
      </div>

      {/* Messages */}
      {msg && <div className="border-b border-zinc-800 bg-blue-950/30 px-2 py-1 text-[10px] text-blue-300">{msg}</div>}
      {aiResults.length > 0 && (
        <div className="max-h-40 overflow-auto border-b border-zinc-800 bg-black/30">
          {aiResults.map((r, i) => (
            <div key={i} className={`flex items-start gap-1.5 px-2 py-0.5 ${r.ok ? "text-zinc-300" : "text-red-400"}`}>
              <span className="shrink-0">{r.ok ? "✓" : "✗"}</span>
              <span className="font-semibold text-blue-300">{r.step}</span>
              <span className="text-zinc-400">{r.detail}</span>
              {r.output && <span className="font-mono text-[9px] text-zinc-600">{r.output.slice(0, 80)}</span>}
            </div>
          ))}
        </div>
      )}

      {/* Chain visualisation */}
      <div className="min-h-0 flex-1 overflow-auto p-3">
        {state?.tunnels?.length ? (
          <div className="space-y-3">
            {/* Chain topology graph */}
            <div className="rounded border border-zinc-700 bg-black/30 p-3">
              <div className="mb-2 flex items-center gap-1 text-[10px] font-semibold text-zinc-400">
                <LayersIcon className="size-3" /> Chain Topology
              </div>
              {state.tunnels.map((t, i) => (
                <div key={i} className="mb-2 flex items-center gap-1">
                  <span className="rounded bg-zinc-700 px-1.5 py-0.5 text-[10px]">Browser/Proxy</span>
                  <ArrowRightIcon className="size-3 text-zinc-500" />
                  <span className="rounded bg-blue-900/50 px-1.5 py-0.5 text-[10px] text-blue-300">
                    SOCKS5 :{state.socks_port}
                  </span>
                  {t.chain.map((hop, j) => (
                    <React.Fragment key={j}>
                      <ArrowRightIcon className="size-3 text-zinc-500" />
                      <span
                        className={`rounded px-1.5 py-0.5 text-[10px] ${j === t.chain.length - 1 ? "bg-green-900/50 text-green-300" : "bg-purple-900/50 text-purple-300"}`}
                      >
                        {hop}
                        {j > 0 && <span className="ml-0.5 text-[8px] opacity-60">L{j + 1}</span>}
                      </span>
                    </React.Fragment>
                  ))}
                  <ArrowRightIcon className="size-3 text-zinc-500" />
                  <span className="rounded bg-zinc-800 px-1.5 py-0.5 text-[10px] text-zinc-400">Internal Network</span>
                </div>
              ))}
              {maxDepth > 1 && (
                <div className="mt-1 text-[9px] text-amber-400">
                  ⚡ Multi-layer tunneling ({maxDepth} layers) — access the network containing the deepest beacon
                </div>
              )}
            </div>

            {/* Tunnel details table */}
            <table className="w-full">
              <thead className="text-zinc-500">
                <tr className="text-left border-b border-zinc-800">
                  <th className="py-1 pl-2">Host</th>
                  <th>Internal Network IP</th>
                  <th>Remote port</th>
                  <th>Chain</th>
                  <th>Status</th>
                  <th>Time</th>
                </tr>
              </thead>
              <tbody>
                {state.tunnels.map((t, i) => (
                  <tr key={i} className="border-b border-zinc-800/60">
                    <td className="py-0.5 pl-2 font-semibold text-blue-400">{t.hostname}</td>
                    <td className="font-mono text-zinc-300">{t.internal_ip}</td>
                    <td className="font-mono text-zinc-400">:{t.remote_port}</td>
                    <td className="text-zinc-400">{t.chain.join(" → ")}</td>
                    <td>
                      <span
                        className={`rounded px-1 ${t.status === "active" ? "bg-green-500/15 text-green-400" : "bg-red-500/15 text-red-400"}`}
                      >
                        {t.status}
                      </span>
                    </td>
                    <td className="text-zinc-500">{t.created_at}</td>
                  </tr>
                ))}
              </tbody>
            </table>

            {/* Instructions */}
            <div className="rounded border border-zinc-700 bg-zinc-800/50 p-2 text-[10px] text-zinc-400">
              <div className="mb-1 font-semibold">How to Use</div>
              <div>
                1. Connect using a browser or proxy tool (Burp/curl/browser) to{" "}
                <code className="rounded bg-zinc-900 px-1">socks5://127.0.0.1:{state.socks_port}</code>
              </div>
              <div>2. All traffic will pass through the target machine into its internal network</div>
              <div>
                3. For multi-layer setups, create a tunnel to the DMZ beacon first, then to the internal-network beacon
                (chained)
              </div>
            </div>
          </div>
        ) : (
          <div className="flex h-full items-center justify-center">
            <div className="text-center text-zinc-500">
              <GlobeIcon className="mx-auto mb-2 size-10 opacity-20" />
              <div className="text-sm">No tunnels yet</div>
              <div className="mt-1 text-[10px] opacity-50">
                Click “Establish Tunnel” — SOCKS5 starts on the platform and socat connects back from the target.
                <br />
                When complete, connect your browser to socks5://127.0.0.1:{socksPort} to access the internal network
              </div>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
