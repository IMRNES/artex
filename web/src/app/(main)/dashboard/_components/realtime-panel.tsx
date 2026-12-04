"use client";

// realtime-panel.tsx — Operational status bar (only metrics not already shown on the dashboard: C2/Webshell/tunnels/knowledge base/dictionaries)
// Does not repeat existing metrics: tasks/findings/assets/tokens (already covered by the panels below)
import React from "react";

import Link from "next/link";

import { ActivityIcon, BotIcon, DatabaseIcon, FileTextIcon, GlobeIcon, ShieldIcon, TerminalIcon } from "lucide-react";

import { apiFetch } from "@/lib/api-fetch";
import { setVisibleInterval } from "@/lib/polling";

interface OpsData {
  c2_online: boolean;
  c2_sessions: number;
  c2_autopilot: boolean;
  c2_tunnels: number;
  webshell_alive: number;
  webshell_targets: number;
  kb_total: number;
  dict_total: number;
  c2_ai_calls: number;
  c2_auto_findings: number;
  timestamp: string;
}

function Pill({
  icon,
  label,
  value,
  color,
  href,
  pulse,
}: {
  icon: React.ReactNode;
  label: string;
  value: string | number;
  color: string;
  href?: string;
  pulse?: boolean;
}) {
  const content = (
    <div className="flex items-center gap-1.5 rounded-full border px-2.5 py-1 transition-colors hover:bg-muted/40">
      <span className={`shrink-0 ${pulse ? "animate-pulse" : ""}`} style={{ color }}>
        {icon}
      </span>
      <span className="font-semibold text-xs tabular-nums" style={{ color }}>
        {value}
      </span>
      <span className="text-[10px] text-muted-foreground">{label}</span>
    </div>
  );
  return href ? <Link href={href}>{content}</Link> : content;
}

export default function RealtimePanel() {
  const [data, setData] = React.useState<OpsData | null>(null);
  const [connected, setConnected] = React.useState(false);

  React.useEffect(() => {
    let disposed = false;
    let loading = false;
    const load = async () => {
      if (disposed || loading) return;
      loading = true;
      try {
        const response = await apiFetch("/dashboard/enhanced");
        if (!response.ok) throw new Error(`Dashboard: ${response.status}`);
        const result = (await response.json()) as { data?: OpsData };
        if (!disposed) {
          setData(result.data ?? null);
          setConnected(true);
        }
      } catch {
        if (!disposed) setConnected(false);
      } finally {
        loading = false;
      }
    };
    // One immediate load; subsequent polls pause while the tab is hidden and
    // wait for the current request before scheduling another.
    void load();
    const stop = setVisibleInterval(load, 5000);
    return () => {
      disposed = true;
      stop();
    };
  }, []);

  if (!data) return null;

  return (
    <div className="flex flex-wrap items-center gap-1.5 rounded-lg border bg-muted/20 px-2 py-1.5">
      {/* Live indicators */}
      <span className="flex items-center gap-1 text-[10px] text-muted-foreground">
        <span className={`size-1.5 rounded-full ${connected ? "animate-pulse bg-green-500" : "bg-zinc-400"}`} />
        Operational Status
      </span>

      {/* Only additional metrics (not repeated in the panels below) */}
      <Pill
        icon={<TerminalIcon className="size-3" />}
        label="C2 Sessions"
        value={data.c2_sessions}
        color={data.c2_online ? "#a855f7" : "#71717a"}
        href="/function/toolbox"
      />
      <Pill
        icon={<ShieldIcon className="size-3" />}
        label="Webshell"
        value={`${data.webshell_alive}/${data.webshell_targets}`}
        color="#22c55e"
        href="/function/toolbox"
      />
      {data.c2_tunnels > 0 && (
        <Pill
          icon={<GlobeIcon className="size-3" />}
          label="Tunnels"
          value={data.c2_tunnels}
          color="#06b6d4"
          href="/function/toolbox"
        />
      )}
      {data.c2_autopilot && (
        <Pill
          icon={<BotIcon className="size-3" />}
          label="AI Control"
          value="ON"
          color="#8b5cf6"
          pulse
          href="/function/toolbox"
        />
      )}
      <Pill
        icon={<FileTextIcon className="size-3" />}
        label="Knowledge Base"
        value={data.kb_total}
        color="#60a5fa"
        href="/function/knowledge"
      />
      <Pill
        icon={<DatabaseIcon className="size-3" />}
        label="Dictionaries"
        value={data.dict_total}
        color="#f97316"
        href="/function/knowledge"
      />
      {data.c2_ai_calls > 0 && (
        <Pill
          icon={<ActivityIcon className="size-3" />}
          label="AI Findings"
          value={data.c2_auto_findings}
          color="#ec4899"
        />
      )}
    </div>
  );
}
