"use client";

import { useCallback, useEffect, useMemo, useState } from "react";

import { FileTextIcon, PackageIcon, RefreshCw, ScrollTextIcon, SettingsIcon, TerminalIcon, XIcon } from "lucide-react";

import { api } from "@/lib/api";

import C2Console from "../toolbox/_components/c2-console";
import { C2AgentBuilder } from "../toolbox/_components/c2-shell-panel";
import { ClassicLibrary, ClassicReport, ClassicSettings } from "./_components/classic-panels";

// C2 Command — the FORANG console runs natively here (React), not in an iframe:
//   Console  : the Strike-style session table + every per-session panel
//   Library  : files beacons sent back, stored on the server
//   Report   : the generated operation report for a session
//   Settings : the goc2 teamserver connection
// Library and Report need a session, so the bar carries a beacon picker.

type Tool = "console" | "library" | "report" | "settings";

interface Beacon {
  id: string;
  hostname?: string;
  username?: string;
  osType?: string;
}

const TABS: { key: Tool; label: string; icon: React.ReactNode }[] = [
  { key: "console", label: "Console", icon: <TerminalIcon className="size-3.5" /> },
  { key: "library", label: "Library", icon: <FileTextIcon className="size-3.5" /> },
  { key: "report", label: "Report", icon: <ScrollTextIcon className="size-3.5" /> },
  { key: "settings", label: "Settings", icon: <SettingsIcon className="size-3.5" /> },
];

export default function C2Page() {
  const [tool, setTool] = useState<Tool>("console");
  const [genOpen, setGenOpen] = useState(false);
  const [beacons, setBeacons] = useState<Beacon[]>([]);
  const [agent, setAgent] = useState("");
  const [_reload, setReload] = useState(0);

  const loadBeacons = useCallback(async () => {
    try {
      const r = await api.c2Clients();
      const list = ((r.data || []) as unknown as Beacon[]).filter((b) => b?.id);
      setBeacons(list);
      setAgent((cur) => (list.some((b) => b.id === cur) ? cur : (list[0]?.id ?? "")));
    } catch {
      /* the console surfaces the connection problem itself */
    }
  }, []);

  useEffect(() => {
    if (tool === "console") return;
    void loadBeacons();
  }, [tool, loadBeacons]);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") setGenOpen(false);
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  const selBeacon = useMemo(() => beacons.find((b) => b.id === agent), [beacons, agent]);

  return (
    <div className="flex h-[calc(100vh-56px)] flex-col">
      <div className="flex flex-wrap items-center gap-2 border-zinc-800 border-b px-4 py-2">
        <TerminalIcon className="size-4" />
        <span className="font-semibold text-sm">C2 Command</span>
        <span className="text-xs text-zinc-500">FORANG · goc2 channel</span>
        <div className="ml-3 flex items-center gap-1">
          {TABS.map((t) => (
            <button
              type="button"
              key={t.key}
              className={`flex items-center gap-1 rounded px-2 py-1 text-xs ${
                tool === t.key ? "bg-blue-600 text-white" : "text-zinc-300 hover:bg-zinc-800"
              }`}
              onClick={() => setTool(t.key)}
            >
              {t.icon}
              {t.label}
            </button>
          ))}
        </div>
        {tool !== "console" && tool !== "settings" && (
          <div className="ml-2 flex items-center gap-1">
            <select
              className="rounded border border-zinc-700 bg-zinc-800 px-2 py-1 text-xs text-zinc-200"
              value={agent}
              onChange={(e) => setAgent(e.target.value)}
            >
              {beacons.length === 0 && <option value="">(no sessions)</option>}
              {beacons.map((b) => (
                <option key={b.id} value={b.id}>
                  {b.hostname || b.id.slice(0, 12)} {b.username ? `· ${b.username}` : ""}
                </option>
              ))}
            </select>
            <button
              type="button"
              className="rounded border border-zinc-700 p-1 text-zinc-400 hover:bg-zinc-800"
              title="Reload sessions"
              onClick={() => setReload((n) => n + 1)}
            >
              <RefreshCw className="size-3" />
            </button>
          </div>
        )}
        <button
          type="button"
          className="ml-auto flex items-center gap-1.5 rounded bg-blue-600 px-3 py-1.5 font-medium text-white text-xs hover:bg-blue-500"
          onClick={() => setGenOpen(true)}
        >
          <PackageIcon className="size-3.5" /> Payload Generator
        </button>
      </div>

      <div className="min-h-0 flex-1 overflow-auto p-2">
        {tool === "console" && <C2Console />}

        {tool === "library" &&
          (agent ? <ClassicLibrary agentId={agent} /> : <Empty text="No sessions — deploy a beacon first" />)}

        {tool === "report" &&
          (agent ? <ClassicReport agentId={agent} /> : <Empty text="No sessions — deploy a beacon first" />)}

        {tool === "settings" && <ClassicSettings onSaved={() => setReload((n) => n + 1)} />}

        {tool !== "console" && tool !== "settings" && selBeacon && (
          <div className="mt-2 px-1 text-[11px] text-zinc-600">
            session {selBeacon.id.slice(0, 16)}… · {selBeacon.osType || "unknown os"}
          </div>
        )}
      </div>

      {genOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70">
          <button
            type="button"
            className="absolute inset-0 cursor-default"
            aria-label="Close payload generator"
            onClick={() => setGenOpen(false)}
          />
          <div className="relative max-h-[92vh] w-[min(1100px,94vw)] overflow-auto rounded-lg border border-zinc-700 bg-zinc-900 p-4 shadow-2xl">
            <button
              type="button"
              className="absolute top-3 right-3 rounded p-1 text-zinc-400 hover:bg-zinc-800 hover:text-zinc-200"
              onClick={() => setGenOpen(false)}
              aria-label="Close"
            >
              <XIcon className="size-4" />
            </button>
            <C2AgentBuilder />
          </div>
        </div>
      )}
    </div>
  );
}

function Empty({ text }: { text: string }) {
  return <div className="py-16 text-center text-xs text-zinc-500">{text}</div>;
}
