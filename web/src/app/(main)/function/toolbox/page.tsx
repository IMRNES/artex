// Toolbox · Repeater(faithful raw request replay + saved history) + CyberChef decoding +
// port scanning / directory scanning (native Go jobs). Tool suite ported from the AI-PENTEST tools module.
"use client";

import React from "react";

import Image from "next/image";

import {
  CameraIcon,
  ChefHatIcon,
  FolderSearchIcon,
  HammerIcon,
  PlayIcon,
  RadarIcon,
  SmartphoneIcon,
  SquareIcon,
  StarIcon,
  TrashIcon,
  WandIcon,
} from "lucide-react";

import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { api, type RepHistoryItem, type ScanJob } from "@/lib/api";
import { copyText } from "@/lib/utils";

import MumuPanel from "./_components/mumu-panel";
import WasmdroidPanel from "./_components/wasmdroid-panel";

interface Hop {
  request_sent: string;
  status_line: string;
  headers: string;
  body: string;
  elapsed_ms: number;
  err?: string;
}

interface RepeaterResult {
  scheme: string;
  host: string;
  port: number;
  hops: Hop[];
  final: Hop;
  total_ms: number;
}

interface JobResp {
  job_id: string;
  state: string;
  kind?: string;
  result?: RepeaterResult;
  png?: string;
  html?: string;
  size?: number;
  error?: string;
}

function statusBadgeClass(status: string): string {
  if (status === "done") return "bg-green-500/15 text-green-600";
  if (status === "running") return "bg-amber-500/15 text-amber-500";
  return "bg-red-500/15 text-red-500";
}

function httpStatusBadgeClass(status: number): string {
  if (status < 300) return "bg-green-500/15 text-green-600";
  if (status < 400) return "bg-amber-500/15 text-amber-500";
  return "bg-orange-500/15 text-orange-500";
}

// renderHighlightedRequest: first line method (purple), path (blue), version (purple); header names (green) + values.
function renderHighlightedRequest(text: string): React.ReactNode {
  const lines = text.split("\n");
  const seen = new Map<string, number>();
  return lines.map((line, i) => {
    const count = (seen.get(line) ?? 0) + 1;
    seen.set(line, count);
    const key = `${line}#${count}`;
    const suffix = i < lines.length - 1 ? "\n" : "";
    if (i === 0) {
      const m = line.match(/^([A-Za-z]+) (\S+) (HTTP\/[\d.]+)$/);
      if (m) {
        return (
          <React.Fragment key={key}>
            <span style={{ color: "#c084fc" }}>{m[1]}</span> <span style={{ color: "#60a5fa" }}>{m[2]}</span>{" "}
            <span style={{ color: "#c084fc" }}>{m[3]}</span>
            {suffix}
          </React.Fragment>
        );
      }
    }
    const h = line.match(/^([A-Za-z0-9-]+):(.*)$/);
    if (h) {
      return (
        <React.Fragment key={key}>
          <span style={{ color: "#4ade80" }}>{h[1]}:</span>
          {h[2]}
          {suffix}
        </React.Fragment>
      );
    }
    return `${line}${suffix}`;
  });
}

// renderHighlightedResponse: status line colored by code (2xx green/3xx yellow/4xx orange/5xx red); header names green.
function renderHighlightedResponse(text: string): React.ReactNode {
  const lines = text.split("\n");
  const seen = new Map<string, number>();
  return lines.map((line, i) => {
    const count = (seen.get(line) ?? 0) + 1;
    seen.set(line, count);
    const key = `${line}#${count}`;
    const suffix = i < lines.length - 1 ? "\n" : "";
    if (line.startsWith("HTTP/")) {
      const m = line.match(/HTTP\/[\d.]+ (\d{3})/);
      if (m) {
        const c = Number(m[1]);
        let color = "#f87171";
        if (c < 300) color = "#4ade80";
        else if (c < 400) color = "#fbbf24";
        else if (c < 500) color = "#fb923c";
        return (
          <React.Fragment key={key}>
            <span style={{ color, fontWeight: 700 }}>{line}</span>
            {suffix}
          </React.Fragment>
        );
      }
    }
    const h = line.match(/^([A-Za-z0-9-]+):(.*)$/);
    if (h) {
      return (
        <React.Fragment key={key}>
          <span style={{ color: "#4ade80" }}>{h[1]}:</span>
          {h[2]}
          {suffix}
        </React.Fragment>
      );
    }
    return `${line}${suffix}`;
  });
}

const defaultRaw = "GET / HTTP/1.1\nHost: example.com\nUser-Agent: FORANG-Repeater\nAccept: */*\nConnection: close";

type Tab = "repeater" | "cyberchef" | "portscan" | "dirscan" | "mumu" | "wasmdroid";

export default function ToolboxPage() {
  const [tab, setTab] = React.useState<Tab>("repeater");
  const tabs: { key: Tab; label: string; icon: React.ReactNode }[] = [
    { key: "repeater", label: "Repeater", icon: <HammerIcon className="size-4" /> },
    { key: "cyberchef", label: "Decoder", icon: <ChefHatIcon className="size-4" /> },
    { key: "portscan", label: "Port Scan", icon: <RadarIcon className="size-4" /> },
    { key: "dirscan", label: "Directory Scan", icon: <FolderSearchIcon className="size-4" /> },
    { key: "mumu", label: "MuMu Emulator", icon: <SmartphoneIcon className="size-4" /> },
    { key: "wasmdroid", label: "Android (WASM)", icon: <SmartphoneIcon className="size-4" /> },
  ];
  return (
    <div className="space-y-4 p-4">
      <h1 className="flex items-center gap-2 font-semibold text-xl tracking-tight">
        <HammerIcon className="size-5" /> Toolbox
      </h1>
      <div className="flex flex-wrap gap-1 border-b pb-2">
        {tabs.map((t) => (
          <button
            type="button"
            key={t.key}
            className={`flex items-center gap-1.5 rounded-t px-3 py-1.5 text-sm ${
              tab === t.key ? "bg-muted font-semibold" : "text-muted-foreground hover:bg-muted/50"
            }`}
            onClick={() => setTab(t.key)}
          >
            {t.icon}
            {t.label}
          </button>
        ))}
      </div>
      {tab === "repeater" && <RepeaterTab />}
      {tab === "cyberchef" && <CyberChefTab />}
      {tab === "portscan" && <PortScanTab />}
      {tab === "dirscan" && <DirScanTab />}
      {tab === "mumu" && <MumuPanel />}
      {tab === "wasmdroid" && <WasmdroidPanel />}
    </div>
  );
}

// ==================== Repeater ====================

function RepeaterTab() {
  // Cross-page prefill: “Replay in Repeater” from vulnerability details passes the POC request via sessionStorage.
  const [raw, setRaw] = React.useState(() => {
    try {
      const pre = sessionStorage.getItem("forang_repeater_raw");
      if (pre) {
        sessionStorage.removeItem("forang_repeater_raw");
        return pre;
      }
    } catch (err) {
      console.debug("sessionStorage unavailable:", err);
    }
    return defaultRaw;
  });
  const [forceHTTPS, setForceHTTPS] = React.useState(false);
  const [followRedirect, setFollowRedirect] = React.useState(true);
  const [maxBodyKB, setMaxBodyKB] = React.useState(1024);
  const [timeoutSec, setTimeoutSec] = React.useState(30);
  const [busy, setBusy] = React.useState(false);
  const [capBusy, setCapBusy] = React.useState(false);
  const [jobId, setJobId] = React.useState<string | null>(null);
  const [result, setResult] = React.useState<RepeaterResult | null>(null);
  const [error, setError] = React.useState("");
  const [shot, setShot] = React.useState<{ png: string; size: number } | null>(null);
  const [copied, setCopied] = React.useState(false);
  const preRef = React.useRef<HTMLPreElement>(null);

  // History (ported from AI-PENTEST Repeater)
  const [history, setHistory] = React.useState<RepHistoryItem[]>([]);
  const [histOpen, setHistOpen] = React.useState(true);
  const [histSearch, setHistSearch] = React.useState("");
  const [starOnly, setStarOnly] = React.useState(false);
  const [selectedId, setSelectedId] = React.useState<number | null>(null);
  const [_saveTitle, _setSaveTitle] = React.useState("");
  const searchDeb = React.useRef<ReturnType<typeof setTimeout> | null>(null);

  const running = busy || capBusy;

  const loadHistory = React.useCallback(async (q?: string, starred?: boolean) => {
    try {
      const r = await api.repHistoryList(q, starred);
      setHistory(r.data || []);
    } catch {
      /* Failure to load history does not interrupt the main flow */
    }
  }, []);

  React.useEffect(() => {
    void loadHistory();
  }, [loadHistory]);

  const onHistSearch = (v: string) => {
    setHistSearch(v);
    if (searchDeb.current) clearTimeout(searchDeb.current);
    searchDeb.current = setTimeout(() => loadHistory(v.trim() || undefined, starOnly), 300);
  };

  const waitForJob = (id: string): Promise<JobResp> =>
    new Promise((resolve, reject) => {
      const tick = async () => {
        try {
          const r: JobResp = await api.repeaterJob(id);
          if (r.state === "running") return void setTimeout(tick, 400);
          if (r.state === "error") throw new Error(r.error ?? "Task failed");
          resolve(r);
        } catch (e) {
          reject(e);
        }
      };
      void tick();
    });

  const stop = async () => {
    if (!jobId) return;
    try {
      await api.repeaterStop(jobId);
    } catch {
      /* Finished */
    }
  };

  const startJob = async (kind: "send" | "capture") => {
    setError("");
    setShot(null);
    if (kind === "send") setBusy(true);
    else setCapBusy(true);
    try {
      const payload =
        kind === "send"
          ? {
              raw,
              force_https: forceHTTPS,
              follow_redirect: followRedirect,
              max_body_kb: maxBodyKB,
              timeout: timeoutSec,
            }
          : { raw, note: "", force_https: forceHTTPS, max_body_kb: maxBodyKB };
      const st = await api[kind === "send" ? "repeaterSend" : "repeaterCapture"](payload as never);
      const id = (st as { job_id: string }).job_id;
      setJobId(id);
      const r = await waitForJob(id);
      const res = r.result as RepeaterResult | undefined;
      if (kind === "send") {
        setResult(res || null);
      } else {
        if (!r.png) throw new Error("Screenshot was not generated");
        setShot({ png: r.png, size: r.size || 0 });
      }
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setJobId(null);
      if (kind === "send") setBusy(false);
      else setCapBusy(false);
    }
  };

  const capture = async () => {
    const n = window.prompt(
      "Evidence description (shown in the evidence panel, e.g. evidence of unauthorized access to /admin)",
      "",
    );
    if (n === null) return;
    await startJob("capture");
  };

  // Save/update history
  const onSave = async () => {
    if (!raw.trim()) return void window.alert("Request is empty");
    const guess = raw.split("\n")[0].slice(0, 80);
    const title = window.prompt(
      "Save title",
      selectedId ? history.find((h) => h.id === selectedId)?.title || guess : guess,
    );
    if (title === null) return;
    try {
      if (selectedId) {
        await api.repHistoryUpdate(selectedId, {
          title,
          raw,
          follow_redirect: followRedirect,
          force_https: forceHTTPS,
          max_body_kb: maxBodyKB,
          timeout_sec: timeoutSec,
        });
      } else {
        const r = await api.repHistoryCreate({
          title,
          raw,
          follow_redirect: followRedirect,
          force_https: forceHTTPS,
          max_body_kb: maxBodyKB,
          timeout_sec: timeoutSec,
        });
        setSelectedId(r.data?.id ?? null);
      }
      await loadHistory(histSearch.trim() || undefined, starOnly);
    } catch (e) {
      window.alert(`Save failed: ${e instanceof Error ? e.message : String(e)}`);
    }
  };

  const onSelectHistory = (h: RepHistoryItem) => {
    setRaw(h.raw);
    setFollowRedirect(h.follow_redirect);
    setForceHTTPS(h.force_https);
    setMaxBodyKB(h.max_body_kb);
    setTimeoutSec(h.timeout_sec);
    setSelectedId(h.id);
  };

  const toggleStar = async (h: RepHistoryItem) => {
    await api.repHistoryStar(h.id, !h.starred);
    await loadHistory(histSearch.trim() || undefined, starOnly);
  };

  const removeHistory = async (h: RepHistoryItem) => {
    if (!window.confirm(`Delete “${h.title || h.preview}”?`)) return;
    if (selectedId === h.id) setSelectedId(null);
    await api.repHistoryDelete(h.id);
    await loadHistory(histSearch.trim() || undefined, starOnly);
  };

  // copyURL extracts the target URL from the current request and copies it to the clipboard.
  const copyURL = async () => {
    const CR = String.fromCharCode(13);
    const LF = String.fromCharCode(10);
    const lines = raw.split(LF).map((x) => x.split(CR)[0]);
    const parts = (lines[0] || "").split(" ");
    let path = parts[1] || "/";
    let host = "";
    for (const l of lines.slice(1)) {
      if (l.toLowerCase().startsWith("host:")) {
        host = l.slice(5).trim();
        break;
      }
    }
    let scheme = forceHTTPS ? "https" : "http";
    let port = scheme === "https" ? 443 : 80;
    const absRe = new RegExp(`^https?:${String.fromCharCode(47)}${String.fromCharCode(47)}`, "i");
    if (absRe.test(path)) {
      try {
        const u = new URL(path);
        path = u.pathname + u.search;
        scheme = u.protocol.replace(":", "");
        host = u.hostname;
        port = Number(u.port) || (scheme === "https" ? 443 : 80);
      } catch {
        /* Keep header-based inference */
      }
    } else if (host.includes(":")) {
      const seg = host.split(":");
      host = seg[0];
      const pn = Number(seg[1]);
      if (pn) port = pn;
    }
    if (!host) {
      window.alert("No Host header found in the request; cannot generate URL");
      return;
    }
    const defaultPort = (scheme === "https" && port === 443) || (scheme === "http" && port === 80);
    const url = `${scheme}://${host}${defaultPort ? "" : `:${port}`}${path}`;
    if (await copyText(url)) {
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    } else {
      window.alert(url); // fallback display if copying completely fails , so the user can copy it manually
    }
  };

  const buildFromURL = () => {
    const u = window.prompt("Enter target URL (https://example.com/path)", "http://");
    if (!u) return;
    try {
      const p = new URL(u);
      setRaw(
        `GET ${p.pathname}${p.search || "/"} HTTP/1.1\nHost: ${p.host}\nUser-Agent: FORANG-Repeater\nAccept: */*\nConnection: close`,
      );
      if (p.protocol === "https:") setForceHTTPS(true);
    } catch {
      window.alert("Invalid URL");
    }
  };

  const f = result?.final;
  const respText = f
    ? `${f.status_line}\n${f.headers}\n\n${f.body}${f.err ? `\n\n[Error] ${f.err}` : ""}`
    : "(Response will appear after sending)";
  const redirects = (result?.hops || []).slice(0, -1); // Redirect chain (last hop is the final response)

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <Button variant="outline" size="sm" onClick={() => setHistOpen(!histOpen)}>
            History ({history.length}) {histOpen ? "▸" : "▾"}
          </Button>
          <Button variant="outline" size="sm" onClick={onSave} disabled={running}>
            <StarIcon className="mr-1 size-4" /> {selectedId ? "Update" : "Save"}
          </Button>
        </div>
        <div className="flex items-center gap-2">
          <Button variant="outline" size="sm" onClick={copyURL} disabled={running}>
            {copied ? "Copied ✓" : "Copy URL"}
          </Button>
          <Button variant="outline" size="sm" onClick={buildFromURL} disabled={running}>
            <WandIcon className="mr-1 size-4" /> Build Request
          </Button>
          <Button size="sm" onClick={() => startJob("send")} disabled={running}>
            <PlayIcon className="mr-1 size-4" /> {busy ? "Sending…" : "Send Request"}
          </Button>
          {running ? (
            <Button size="sm" className="bg-amber-400 text-black hover:bg-amber-300" onClick={stop}>
              <SquareIcon className="mr-1 size-4" /> Stop
            </Button>
          ) : (
            <Button variant="secondary" size="sm" onClick={capture}>
              <CameraIcon className="mr-1 size-4" /> Capture Evidence
            </Button>
          )}
        </div>
      </div>

      {error && <div className="rounded border border-red-500/40 bg-red-500/10 p-2 text-red-500 text-sm">{error}</div>}

      <div className="flex gap-3">
        <div className={histOpen ? "w-56 shrink-0 space-y-2" : "hidden"}>
          <Card>
            <CardContent className="space-y-2 p-2">
              <Input
                className="h-7 text-xs"
                placeholder="Search titles/requests…"
                value={histSearch}
                onChange={(e) => onHistSearch(e.target.value)}
              />
              <label className="flex items-center gap-1 text-muted-foreground text-xs">
                <input
                  type="checkbox"
                  checked={starOnly}
                  onChange={(e) => {
                    setStarOnly(e.target.checked);
                    void loadHistory(histSearch.trim() || undefined, e.target.checked);
                  }}
                />
                Show favorites only
              </label>
              <div className="max-h-[560px] space-y-1 overflow-auto">
                {history.length === 0 && (
                  <div className="py-4 text-center text-muted-foreground text-xs">No history</div>
                )}
                {history.map((h) => (
                  <div
                    key={h.id}
                    className={`group rounded border p-1.5 text-xs hover:bg-muted/60 ${
                      selectedId === h.id ? "border-primary bg-muted" : ""
                    }`}
                  >
                    <div className="flex items-center justify-between gap-1">
                      <button
                        type="button"
                        className="min-w-0 flex-1 truncate text-left font-medium"
                        onClick={() => onSelectHistory(h)}
                      >
                        {h.title || h.preview}
                      </button>
                      <span className="hidden shrink-0 gap-0.5 group-hover:flex">
                        <button
                          type="button"
                          title={h.starred ? "Unfavorite" : "Favorite"}
                          onClick={(e) => {
                            e.stopPropagation();
                            void toggleStar(h);
                          }}
                        >
                          <StarIcon className={`size-3.5 ${h.starred ? "fill-amber-400 text-amber-400" : ""}`} />
                        </button>
                        <button
                          type="button"
                          title="Delete"
                          onClick={(e) => {
                            e.stopPropagation();
                            void removeHistory(h);
                          }}
                        >
                          <TrashIcon className="size-3.5 text-red-400" />
                        </button>
                      </span>
                      {h.starred && (
                        <StarIcon className="size-3.5 shrink-0 fill-amber-400 text-amber-400 group-hover:hidden" />
                      )}
                    </div>
                    <div className="truncate text-muted-foreground">{h.preview}</div>
                    <div className="text-[10px] text-muted-foreground">{h.updated_at}</div>
                  </div>
                ))}
              </div>
            </CardContent>
          </Card>
        </div>

        <div className="min-w-0 flex-1 space-y-3">
          <Card>
            <CardContent className="flex flex-wrap items-center gap-4 py-3 text-sm">
              <label className="flex items-center gap-1.5">
                <input
                  type="checkbox"
                  checked={forceHTTPS}
                  onChange={(e) => setForceHTTPS(e.target.checked)}
                  disabled={running}
                />
                Force HTTPS
              </label>
              <label className="flex items-center gap-1.5">
                <input
                  type="checkbox"
                  checked={followRedirect}
                  onChange={(e) => setFollowRedirect(e.target.checked)}
                  disabled={running}
                />
                Follow redirects
              </label>
              <label htmlFor="repeater-max-body-kb" className="flex items-center gap-1.5">
                Response body limit
                <Input
                  id="repeater-max-body-kb"
                  className="h-7 w-24"
                  type="number"
                  value={maxBodyKB}
                  onChange={(e) => setMaxBodyKB(Number(e.target.value) || 1024)}
                  disabled={running}
                />
                KB
              </label>
              <label htmlFor="repeater-timeout-sec" className="flex items-center gap-1.5">
                Timeout
                <Input
                  id="repeater-timeout-sec"
                  className="h-7 w-16"
                  type="number"
                  value={timeoutSec}
                  onChange={(e) => setTimeoutSec(Number(e.target.value) || 30)}
                  disabled={running}
                />
                seconds
              </label>
              <span className="text-muted-foreground text-xs">
                Faithful replay via raw TCP write; binary responses are automatically shown as a hex preview.
              </span>
            </CardContent>
          </Card>

          <div className="grid grid-cols-2 gap-2">
            <Card>
              <CardHeader className="py-2">
                <CardTitle className="text-sm">Request</CardTitle>
              </CardHeader>
              <CardContent className="p-2">
                <div className="relative h-[420px]">
                  <pre
                    aria-hidden
                    ref={preRef}
                    className="pointer-events-none absolute inset-0 overflow-auto whitespace-pre-wrap break-all rounded bg-muted/40 p-3 font-mono text-xs leading-relaxed"
                  >
                    {renderHighlightedRequest(raw)}
                  </pre>
                  <textarea
                    className="absolute inset-0 h-full w-full resize-none rounded bg-transparent p-3 font-mono text-transparent text-xs leading-relaxed caret-foreground outline-none"
                    value={raw}
                    onChange={(e) => setRaw(e.target.value)}
                    onScroll={(e) => {
                      if (preRef.current) {
                        preRef.current.scrollTop = (e.target as HTMLTextAreaElement).scrollTop;
                        preRef.current.scrollLeft = (e.target as HTMLTextAreaElement).scrollLeft;
                      }
                    }}
                    spellCheck={false}
                    disabled={running}
                  />
                </div>
              </CardContent>
            </Card>
            <Card>
              <CardHeader className="py-2">
                <CardTitle className="text-sm">Response{f ? ` · ${f.status_line} (${f.elapsed_ms} ms)` : ""}</CardTitle>
              </CardHeader>
              <CardContent className="p-2">
                <pre className="h-[420px] overflow-auto whitespace-pre-wrap break-all rounded bg-muted/40 p-3 font-mono text-xs leading-relaxed">
                  {renderHighlightedResponse(respText)}
                </pre>
              </CardContent>
            </Card>
          </div>

          {redirects.length > 0 && (
            <Card>
              <CardHeader className="py-2">
                <CardTitle className="text-sm">Redirect chain ({redirects.length} hops)</CardTitle>
              </CardHeader>
              <CardContent className="flex flex-wrap items-center gap-1 p-2 text-xs">
                {result && (
                  <span className="rounded bg-muted px-1.5 py-0.5 font-mono">
                    {result.scheme}://{result.host}:{result.port}
                  </span>
                )}
                {redirects.map((h) => (
                  <React.Fragment key={`${h.status_line}-${h.elapsed_ms}-${h.request_sent}`}>
                    <span className="text-muted-foreground">→</span>
                    <span className="rounded bg-amber-500/15 px-1.5 py-0.5 font-mono text-amber-500" title={h.headers}>
                      {(h.headers.match(/^location:\s*(.+)$/im) || [])[1]?.trim() || "?"} ({h.status_line.split(" ")[1]}
                      )
                    </span>
                  </React.Fragment>
                ))}
                <span className="text-muted-foreground">→</span>
                <span className="rounded bg-green-500/15 px-1.5 py-0.5 font-mono text-green-600">
                  {f?.status_line.split(" ")[1]} Final response
                </span>
              </CardContent>
            </Card>
          )}

          {shot && (
            <Card>
              <CardHeader className="py-2">
                <CardTitle className="text-sm">
                  Evidence screenshot (saved to {shot.png} , {Math.round(shot.size / 1024)} KB — reference this path in
                  vulnerabilities/reports)
                </CardTitle>
              </CardHeader>
              <CardContent className="p-2">
                <Image
                  src={shot.png}
                  alt="Evidence screenshot"
                  width={1200}
                  height={800}
                  unoptimized
                  className="max-h-[520px] w-auto rounded border"
                />
              </CardContent>
            </Card>
          )}
        </div>
      </div>
    </div>
  );
}

// ==================== CyberChef ====================

// CyberChef is GCHQ's own build at gchq.github.io. It is opened in a new tab
// rather than embedded: the upstream page is a full-screen workbench with its
// own toolbar, and a same-origin bundle would have to be re-vendored on every
// upstream release.
const CYBERCHEF_URL = "https://gchq.github.io/CyberChef/";

function CyberChefTab() {
  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-base">
          <ChefHatIcon className="size-4" /> Decoder — CyberChef
        </CardTitle>
      </CardHeader>
      <CardContent className="space-y-3">
        <p className="text-muted-foreground text-sm">
          CyberChef is the GCHQ open-source workbench for encoding, decoding, encryption and data analysis. It opens in
          a new tab, so your recipe survives navigating around ARTEX.
        </p>
        <Button asChild>
          <a href={CYBERCHEF_URL} target="_blank" rel="noopener noreferrer">
            <ChefHatIcon className="size-4" /> Open CyberChef
          </a>
        </Button>
        <p className="text-muted-foreground text-xs">{CYBERCHEF_URL}</p>
      </CardContent>
    </Card>
  );
}

// ==================== Port Scan ====================

function PortScanTab() {
  const [targets, setTargets] = React.useState("");
  const [ports, setPorts] = React.useState("top100");
  const [timeoutSec, setTimeoutSec] = React.useState(300);
  const [jobs, setJobs] = React.useState<ScanJob[]>([]);
  const [cur, setCur] = React.useState<ScanJob | null>(null);
  const [busy, setBusy] = React.useState(false);
  const pollRef = React.useRef<ReturnType<typeof setInterval> | null>(null);

  const loadJobs = React.useCallback(async () => {
    try {
      const r = await api.portScanList();
      setJobs(r.data || []);
    } catch {
      /* ignore */
    }
  }, []);

  React.useEffect(() => {
    void loadJobs();
    return () => {
      if (pollRef.current) clearInterval(pollRef.current);
    };
  }, [loadJobs]);

  const start = async () => {
    if (!targets.trim()) return void window.alert("targets cannot be empty");
    setBusy(true);
    try {
      const r = await api.portScanStart({ targets, ports, timeout_sec: timeoutSec });
      await loadJobs();
      poll(r.data?.job_id ?? 0);
    } catch (e) {
      window.alert(`Failed to start: ${e instanceof Error ? e.message : String(e)}`);
    } finally {
      setBusy(false);
    }
  };

  const poll = (id: number) => {
    if (pollRef.current) clearInterval(pollRef.current);
    if (!id) return;
    pollRef.current = setInterval(async () => {
      try {
        const r = await api.portScanDetail(id);
        setCur(r.data || null);
        if (r.data?.status === "done" || r.data?.status === "error") {
          if (pollRef.current) clearInterval(pollRef.current);
          await loadJobs();
        }
      } catch {
        if (pollRef.current) clearInterval(pollRef.current);
      }
    }, 1500);
  };

  const openJob = (id: number) => {
    if (pollRef.current) clearInterval(pollRef.current);
    void api.portScanDetail(id).then((r) => setCur(r.data || null));
    const j = jobs.find((x) => x.id === id);
    if (j && j.status === "running") poll(id);
  };

  const fin = cur?.findings;
  return (
    <div className="space-y-3">
      <Card>
        <CardContent className="grid gap-2 py-3 text-sm md:grid-cols-4">
          <div className="md:col-span-2">
            <div className="mb-1 text-muted-foreground text-xs">Targets (comma-separated / a-b range / CIDR)</div>
            <Input
              value={targets}
              onChange={(e) => setTargets(e.target.value)}
              placeholder="192.168.1.10-20, 192.168.1.0/24"
            />
          </div>
          <div>
            <div className="mb-1 text-muted-foreground text-xs">Ports (top100 / 80,443 / 8000-8100)</div>
            <Input value={ports} onChange={(e) => setPorts(e.target.value)} />
          </div>
          <div>
            <div className="mb-1 text-muted-foreground text-xs">Total timeout (seconds)</div>
            <Input type="number" value={timeoutSec} onChange={(e) => setTimeoutSec(Number(e.target.value) || 300)} />
          </div>
          <div className="md:col-span-4">
            <Button size="sm" onClick={start} disabled={busy}>
              <PlayIcon className="mr-1 size-4" /> {busy ? "Starting…" : "Start Scan"}
            </Button>
            <span className="ml-2 text-muted-foreground text-xs">
              Native concurrent TCP probing in Go (no nmap dependency); jobs are saved for later review.
            </span>
          </div>
        </CardContent>
      </Card>

      <div className="grid gap-3 md:grid-cols-3">
        <Card className="md:col-span-1">
          <CardHeader className="py-2">
            <CardTitle className="text-sm">Recent Jobs</CardTitle>
          </CardHeader>
          <CardContent className="max-h-[460px] space-y-1 overflow-auto p-2 text-xs">
            {jobs.length === 0 && <div className="py-4 text-center text-muted-foreground">No jobs</div>}
            {jobs.map((j) => (
              <button
                type="button"
                key={j.id}
                className={`w-full cursor-pointer rounded border p-1.5 text-left hover:bg-muted/60 ${cur?.id === j.id ? "border-primary bg-muted" : ""}`}
                onClick={() => openJob(j.id)}
              >
                <div className="flex items-center justify-between">
                  <span className="truncate font-mono">{j.targets}</span>
                  <span className={`shrink-0 rounded px-1 ${statusBadgeClass(j.status)}`}>{j.status}</span>
                </div>
                <div className="text-[10px] text-muted-foreground">
                  #{j.id} · {j.created_at}
                </div>
              </button>
            ))}
          </CardContent>
        </Card>
        <Card className="md:col-span-2">
          <CardHeader className="py-2">
            <CardTitle className="text-sm">
              Scan Results
              {fin?.total ? ` · ${fin.scanned}/${fin.total} hosts · ${fin.open_total || 0} open ports` : ""}
            </CardTitle>
          </CardHeader>
          <CardContent className="max-h-[460px] overflow-auto p-2">
            {!fin && <div className="py-8 text-center text-muted-foreground text-sm">(Shown after starting)</div>}
            {fin && (
              <div className="space-y-1 font-mono text-xs">
                {(fin.hosts || []).length === 0 && (fin.scanned || 0) >= (fin.total || 0) && (
                  <div className="text-muted-foreground">No open ports</div>
                )}
                {(fin.hosts || []).map((h) => (
                  <div key={h.host} className="rounded border p-1.5">
                    <div className="font-semibold text-blue-400">{h.host}</div>
                    <div className="mt-0.5 flex flex-wrap gap-1">
                      {h.ports.map((p) => (
                        <span key={p} className="rounded bg-green-500/15 px-1.5 py-0.5 text-green-400">
                          {p}
                        </span>
                      ))}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </CardContent>
        </Card>
      </div>
    </div>
  );
}

// ==================== Directory Scan ====================

function DirScanTab() {
  const [baseURL, setBaseURL] = React.useState("");
  const [wordlist, setWordlist] = React.useState("");
  const [extensions, setExtensions] = React.useState("");
  const [jobs, setJobs] = React.useState<ScanJob[]>([]);
  const [cur, setCur] = React.useState<ScanJob | null>(null);
  const [busy, setBusy] = React.useState(false);
  const pollRef = React.useRef<ReturnType<typeof setInterval> | null>(null);

  const loadJobs = React.useCallback(async () => {
    try {
      const r = await api.dirScanList();
      setJobs(r.data || []);
    } catch {
      /* ignore */
    }
  }, []);

  React.useEffect(() => {
    void loadJobs();
    return () => {
      if (pollRef.current) clearInterval(pollRef.current);
    };
  }, [loadJobs]);

  const start = async () => {
    if (!baseURL.trim().startsWith("http")) return void window.alert("base_url must start with http(s)://");
    setBusy(true);
    try {
      await api.dirScanStart({ base_url: baseURL, wordlist, extensions });
      await loadJobs();
      const r = await api.dirScanList();
      const j = (r.data || [])[0];
      if (j) poll(j.id);
    } catch (e) {
      window.alert(`Failed to start: ${e instanceof Error ? e.message : String(e)}`);
    } finally {
      setBusy(false);
    }
  };

  const poll = (id: number) => {
    if (pollRef.current) clearInterval(pollRef.current);
    pollRef.current = setInterval(async () => {
      try {
        const r = await api.dirScanDetail(id);
        setCur(r.data || null);
        if (r.data?.status === "done" || r.data?.status === "error") {
          if (pollRef.current) clearInterval(pollRef.current);
          await loadJobs();
        }
      } catch {
        if (pollRef.current) clearInterval(pollRef.current);
      }
    }, 1500);
  };

  const openJob = (id: number) => {
    if (pollRef.current) clearInterval(pollRef.current);
    void api.dirScanDetail(id).then((r) => setCur(r.data || null));
    const j = jobs.find((x) => x.id === id);
    if (j && j.status === "running") poll(id);
  };

  const fin = cur?.findings;
  const hits = fin?.hits || [];
  return (
    <div className="space-y-3">
      <Card>
        <CardContent className="grid gap-2 py-3 text-sm md:grid-cols-4">
          <div className="md:col-span-2">
            <div className="mb-1 text-muted-foreground text-xs">Target Base URL</div>
            <Input
              value={baseURL}
              onChange={(e) => setBaseURL(e.target.value)}
              placeholder="http://target.example.com"
            />
          </div>
          <div>
            <div className="mb-1 text-muted-foreground text-xs">
              Additional extensions (comma-separated, e.g. php,jsp)
            </div>
            <Input value={extensions} onChange={(e) => setExtensions(e.target.value)} placeholder="php,jsp,html" />
          </div>
          <div>
            <div className="mb-1 text-muted-foreground text-xs">
              Custom wordlist (leave blank to use the built-in ~180 entries)
            </div>
            <textarea
              className="h-[52px] w-full rounded border bg-transparent p-1.5 font-mono text-xs"
              value={wordlist}
              onChange={(e) => setWordlist(e.target.value)}
              placeholder={"admin\nbackup\napi/v1\n..."}
            />
          </div>
          <div className="md:col-span-4">
            <Button size="sm" onClick={start} disabled={busy}>
              <PlayIcon className="mr-1 size-4" /> {busy ? "Starting…" : "Start Scan"}
            </Button>
            <span className="ml-2 text-muted-foreground text-xs">
              Any response other than 404 counts as a hit; 301/302 show the redirect location (possibly a directory).
            </span>
          </div>
        </CardContent>
      </Card>

      <div className="grid gap-3 md:grid-cols-3">
        <Card className="md:col-span-1">
          <CardHeader className="py-2">
            <CardTitle className="text-sm">Recent Jobs</CardTitle>
          </CardHeader>
          <CardContent className="max-h-[460px] space-y-1 overflow-auto p-2 text-xs">
            {jobs.length === 0 && <div className="py-4 text-center text-muted-foreground">No jobs</div>}
            {jobs.map((j) => (
              <button
                type="button"
                key={j.id}
                className={`w-full cursor-pointer rounded border p-1.5 text-left hover:bg-muted/60 ${cur?.id === j.id ? "border-primary bg-muted" : ""}`}
                onClick={() => openJob(j.id)}
              >
                <div className="flex items-center justify-between">
                  <span className="truncate font-mono">{j.targets}</span>
                  <span className={`shrink-0 rounded px-1 ${statusBadgeClass(j.status)}`}>{j.status}</span>
                </div>
                <div className="text-[10px] text-muted-foreground">
                  #{j.id} · {j.created_at}
                </div>
              </button>
            ))}
          </CardContent>
        </Card>
        <Card className="md:col-span-2">
          <CardHeader className="py-2">
            <CardTitle className="text-sm">
              Results
              {fin ? ` · ${fin.scanned}/${fin.total} probed · ${hits.length} hits` : ""}
            </CardTitle>
          </CardHeader>
          <CardContent className="max-h-[460px] overflow-auto p-2">
            {!fin && <div className="py-8 text-center text-muted-foreground text-sm">(Shown after starting)</div>}
            {fin && (
              <table className="w-full font-mono text-xs">
                <thead>
                  <tr className="border-b text-left text-muted-foreground">
                    <th className="py-1">Path</th>
                    <th className="w-16">Status</th>
                    <th className="w-20">Size</th>
                    <th>Redirect</th>
                  </tr>
                </thead>
                <tbody>
                  {hits.map((h) => (
                    <tr key={h.path} className="border-border/40 border-b">
                      <td className="py-1">/{h.path}</td>
                      <td>
                        <span className={`rounded px-1 ${httpStatusBadgeClass(h.status)}`}>{h.status}</span>
                      </td>
                      <td className="text-muted-foreground">{h.size > 0 ? `${Math.round(h.size / 1024)}K` : "-"}</td>
                      <td className="truncate text-muted-foreground" title={h.location}>
                        {h.location ? `→ ${h.location}` : ""}
                      </td>
                    </tr>
                  ))}
                  {hits.length === 0 && (fin.scanned || 0) >= (fin.total || 0) && (
                    <tr>
                      <td colSpan={4} className="py-4 text-center text-muted-foreground">
                        No hits
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            )}
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
