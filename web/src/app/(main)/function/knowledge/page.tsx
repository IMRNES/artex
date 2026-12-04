// Knowledge Base — Automatic distillation of completed tasks and cross-task knowledge reuse (ported from the AI-PENTEST knowledge module).
// Left: summary list (search, status, and statistics); right: selected summary in Markdown with regeneration.
// The agent has the same capability through kb_search (search past findings before starting a task).
"use client";

import React from "react";

import { BookOpen, DownloadIcon, PlayIcon, PlusIcon, RefreshCw, TrashIcon } from "lucide-react";

import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { api, type DictEntry, type KBSummary, type KBSummaryDetail } from "@/lib/api";
import { apiFetch } from "@/lib/api-fetch";

export default function KnowledgePage() {
  const [mod, setMod] = React.useState<"summaries" | "dicts">("summaries");
  return (
    <div className="space-y-4 p-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h1 className="flex items-center gap-2 font-semibold text-xl tracking-tight">
          <BookOpen className="size-5" /> Knowledge Base
        </h1>
        <div className="flex gap-1 rounded border p-0.5 text-sm">
          {(
            [
              ["summaries", "Experience Summaries"],
              ["dicts", "Dictionary Center"],
            ] as const
          ).map(([k, label]) => (
            <button
              type="button"
              key={k}
              className={`rounded px-3 py-1 ${mod === k ? "bg-muted font-semibold" : "text-muted-foreground hover:bg-muted/50"}`}
              onClick={() => setMod(k)}
            >
              {label}
            </button>
          ))}
        </div>
      </div>
      {mod === "summaries" ? <SummariesModule /> : <DictsModule />}
    </div>
  );
}

function SummariesModule() {
  const [q, setQ] = React.useState("");
  const [list, setList] = React.useState<KBSummary[]>([]);
  const [ov, setOv] = React.useState<{
    total: number;
    done: number;
    failed: number;
    vulns: number;
    chunks: number;
  } | null>(null);
  const [cur, setCur] = React.useState<KBSummaryDetail | null>(null);
  const [busy, setBusy] = React.useState(false);
  const searchDeb = React.useRef<ReturnType<typeof setTimeout> | null>(null);

  const load = React.useCallback(async (query?: string) => {
    try {
      const [o, l] = await Promise.all([api.kbOverview(), api.kbSummaries(query)]);
      setOv(o);
      setList(l.data || []);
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

  const openDetail = async (taskId: number) => {
    try {
      const r = await api.kbSummaryDetail(taskId);
      setCur(r.data || null);
    } catch (e) {
      window.alert(e instanceof Error ? e.message : "Failed to load");
    }
  };

  const regen = async (taskId: number) => {
    if (
      !window.confirm(
        `Regenerate the knowledge summary for task #${taskId}? (This runs the LLM and takes about 30–120 seconds.)`,
      )
    )
      return;
    setBusy(true);
    try {
      await api.kbRegenerate(taskId);
      window.alert("Regeneration started. Refresh in a moment to check the result.");
      setTimeout(() => load(q.trim() || undefined), 5000);
    } catch (e) {
      window.alert(`Failed: ${e instanceof Error ? e.message : String(e)}`);
    } finally {
      setBusy(false);
    }
  };

  const statusColor = (st: string) => {
    if (st === "done") return "bg-green-500/15 text-green-600";
    if (st === "failed") return "bg-red-500/15 text-red-500";
    return "bg-amber-500/15 text-amber-500";
  };

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center justify-end gap-2">
        <div className="flex items-center gap-2 text-muted-foreground text-xs">
          {ov && (
            <>
              <span className="rounded bg-muted px-2 py-1">
                Summaries {ov.total} (successful {ov.done} / fallback {ov.failed})
              </span>
              <span className="rounded bg-muted px-2 py-1">Recorded vulnerabilities {ov.vulns}</span>
              <span className="rounded bg-muted px-2 py-1">Indexed chunks {ov.chunks}</span>
            </>
          )}
          <Button variant="outline" size="sm" onClick={() => load(q.trim() || undefined)}>
            <RefreshCw className="mr-1 size-4" /> Refresh
          </Button>
        </div>
      </div>

      <div className="rounded border bg-muted/30 p-3 text-muted-foreground text-xs">
        How it works: When a task reaches a terminal state (done/failed/timeout), it is automatically distilled into a
        four-part knowledge summary — execution overview / vulnerabilities and reusable techniques (including targets
        and PoC) / lessons learned / recommendations; if the LLM fails, a template is used instead. Distillation also
        records paths, credentials, and parameter names from findings/facts in the Dictionary Center; the agent can
        retrieve them with kb_search / dict_query.
      </div>

      <div className="grid gap-3 md:grid-cols-3">
        <Card className="md:col-span-1">
          <CardHeader className="py-2">
            <CardTitle className="text-sm">
              <Input
                className="h-7 text-xs"
                placeholder="Search titles or content…"
                value={q}
                onChange={(e) => onSearch(e.target.value)}
              />
            </CardTitle>
          </CardHeader>
          <CardContent className="max-h-[620px] space-y-1 overflow-auto p-2">
            {list.length === 0 && (
              <div className="py-8 text-center text-muted-foreground text-xs">
                No summaries yet. Tasks are distilled automatically within 30 seconds of completion; you can also
                regenerate one from its details.
              </div>
            )}
            {list.map((it) => (
              <button
                type="button"
                key={it.task_id}
                className={`w-full cursor-pointer rounded border p-2 text-left text-xs hover:bg-muted/60 ${cur?.task_id === it.task_id ? "border-primary bg-muted" : ""}`}
                onClick={() => openDetail(it.task_id)}
              >
                <div className="flex items-center justify-between gap-1">
                  <span className="truncate font-medium">{it.title || `Task #${it.task_id}`}</span>
                  <span className={`shrink-0 rounded px-1 ${statusColor(it.status)}`}>{it.status}</span>
                </div>
                <div className="mt-0.5 flex items-center gap-2 text-[10px] text-muted-foreground">
                  <span>#{it.task_id}</span>
                  <span>Vulnerabilities {it.vuln_count}</span>
                  <span>Facts {it.fact_count}</span>
                  <span>{it.updated_at}</span>
                  {it.source === "manual" && <span className="rounded bg-blue-500/15 px-1 text-blue-500">Manual</span>}
                </div>
              </button>
            ))}
          </CardContent>
        </Card>

        <Card className="md:col-span-2">
          <CardHeader className="flex flex-row items-center justify-between py-2">
            <CardTitle className="text-sm">{cur ? cur.title || `Task #${cur.task_id}` : "Summary Details"}</CardTitle>
            {cur && (
              <Button variant="outline" size="sm" onClick={() => regen(cur.task_id)} disabled={busy}>
                <PlayIcon className="mr-1 size-4" /> Regenerate
              </Button>
            )}
          </CardHeader>
          <CardContent className="p-2">
            {!cur && (
              <div className="py-16 text-center text-muted-foreground text-sm">
                (Select a summary on the left to view it.)
                {list.length === 0 ? (
                  <div className="mt-4 rounded-md border border-dashed p-3 text-left text-muted-foreground text-xs">
                    <p className="mb-1.5 font-medium text-foreground">
                      No knowledge recorded yet. Get started in one of three ways:
                    </p>
                    <ol className="list-decimal space-y-1 pl-4">
                      <li>
                        Complete a penetration test task to automatically distill a four-part summary (overview /
                        reusable techniques / lessons learned / recommendations)
                      </li>
                      <li>
                        Ask the agent in chat to use <code className="rounded bg-muted px-1">kb_search</code> to reuse
                        past lessons, and <code className="rounded bg-muted px-1">dict_query</code> to query the growing
                        dictionary
                      </li>
                      <li>
                        After a task report is delivered, these lessons are automatically applied to similar targets,
                        improving with use
                      </li>
                    </ol>
                  </div>
                ) : null}
              </div>
            )}
            {cur && (
              <>
                {cur.status === "failed" && cur.error && (
                  <div className="mb-2 rounded border border-amber-500/40 bg-amber-500/10 p-2 text-amber-600 text-xs">
                    LLM distillation failed; using a fallback template:{cur.error}
                  </div>
                )}
                <pre className="max-h-[580px] overflow-auto whitespace-pre-wrap rounded bg-muted/40 p-3 font-mono text-xs leading-relaxed">
                  {cur.summary_md || "(Empty summary)"}
                </pre>
              </>
            )}
          </CardContent>
        </Card>
      </div>
    </div>
  );
}

// ==================== Dictionary Center ====================

const DICT_KINDS: { key: string; label: string }[] = [
  { key: "path", label: "Paths / Directories / APIs" },
  { key: "user", label: "Username" },
  { key: "pass", label: "Password" },
  { key: "param", label: "Sensitive Parameters" },
  { key: "subdomain", label: "Subdomains" },
];

function DictsModule() {
  const [kind, setKind] = React.useState("path");
  const [q, setQ] = React.useState("");
  const [entries, setEntries] = React.useState<DictEntry[]>([]);
  const [counts, setCounts] = React.useState<Record<string, number>>({});
  const [addOpen, setAddOpen] = React.useState(false);
  const [addValues, setAddValues] = React.useState("");
  const [addNote, setAddNote] = React.useState("");
  const searchDeb = React.useRef<ReturnType<typeof setTimeout> | null>(null);

  const load = React.useCallback(async (k: string, query?: string) => {
    try {
      const r = await api.kbDicts(k, query);
      setEntries(r.data || []);
      setCounts(r.counts || {});
    } catch {
      /* ignore */
    }
  }, []);

  React.useEffect(() => {
    void load(kind);
  }, [kind, load]);

  const onSearch = (v: string) => {
    setQ(v);
    if (searchDeb.current) clearTimeout(searchDeb.current);
    searchDeb.current = setTimeout(() => load(kind, v.trim() || undefined), 300);
  };

  const add = async () => {
    if (!addValues.trim()) return;
    try {
      const r = await api.kbDictCreate({ kind, values: addValues, note: addNote });
      setAddOpen(false);
      setAddValues("");
      setAddNote("");
      await load(kind, q.trim() || undefined);
      window.alert(`Added ${r.added} entries`);
    } catch (e) {
      window.alert(`Failed: ${e instanceof Error ? e.message : String(e)}`);
    }
  };

  const remove = async (id: number) => {
    if (!window.confirm("Delete this entry? (Built-in entries cannot be deleted.)")) return;
    try {
      await api.kbDictDelete(id);
      await load(kind, q.trim() || undefined);
    } catch (e) {
      window.alert(`Failed: ${e instanceof Error ? e.message : String(e)}`);
    }
  };

  const exportDict = async () => {
    try {
      const token = localStorage.getItem("artex_token") || "";
      const resp = await apiFetch(api.kbDictExportUrl(kind).slice(4), {
        headers: { Authorization: `Bearer ${token}` },
      });
      const blob = await resp.blob();
      const a = document.createElement("a");
      a.href = URL.createObjectURL(blob);
      a.download = `dict-${kind}.txt`;
      a.click();
      URL.revokeObjectURL(a.href);
    } catch (e) {
      window.alert(`ExportFailed: ${e instanceof Error ? e.message : String(e)}`);
    }
  };

  return (
    <div className="space-y-3">
      <div className="rounded border bg-muted/30 p-3 text-muted-foreground text-xs">
        Five reusable dictionary categories: <b>Paths / Directories / APIs</b> (directories and APIs share one
        category), Username, Password, Sensitive Parameters, Subdomains. Three ways to populate them: task distillation
        extracts paths and credentials from findings/facts; directory scan matches are added automatically (hit counts
        increase with each match); agent uses dict_add to add entries. Directory scans use this dictionary by default
        (frequently matched paths are tested first). Export the TXT file for use with hydra / dirsearch / Intruder.
      </div>

      <div className="flex flex-wrap items-center gap-2">
        {DICT_KINDS.map((k) => (
          <button
            type="button"
            key={k.key}
            className={`rounded px-2.5 py-1 text-sm ${kind === k.key ? "bg-muted font-semibold" : "text-muted-foreground hover:bg-muted/50"}`}
            onClick={() => setKind(k.key)}
          >
            {k.label} ({counts[k.key] || 0} )
          </button>
        ))}
        <div className="ml-auto flex items-center gap-2">
          <Input
            className="h-8 w-44 text-xs"
            placeholder="Search values, notes, or context…"
            value={q}
            onChange={(e) => onSearch(e.target.value)}
          />
          <Button variant="outline" size="sm" onClick={() => setAddOpen(!addOpen)}>
            <PlusIcon className="mr-1 size-4" /> Add
          </Button>
          <Button variant="outline" size="sm" onClick={exportDict}>
            <DownloadIcon className="mr-1 size-4" /> Export
          </Button>
        </div>
      </div>

      {addOpen && (
        <Card>
          <CardContent className="space-y-2 p-3 text-sm">
            <div className="text-muted-foreground text-xs">
              Add multiple entries to “{DICT_KINDS.find((k) => k.key === kind)?.label}”: one entry per line
            </div>
            <textarea
              className="h-28 w-full rounded border bg-transparent p-2 font-mono text-xs"
              value={addValues}
              onChange={(e) => setAddValues(e.target.value)}
              placeholder={kind === "path" ? "/actuator/env\n/admin/login" : "admin\ntest"}
            />
            <Input
              className="text-xs"
              placeholder="Notes (optional, e.g. default Nacos credentials)"
              value={addNote}
              onChange={(e) => setAddNote(e.target.value)}
            />
            <Button size="sm" onClick={add}>
              Submit
            </Button>
          </CardContent>
        </Card>
      )}

      <Card>
        <CardContent className="p-2">
          <table className="w-full text-xs">
            <thead>
              <tr className="border-b text-left text-muted-foreground">
                <th className="py-1.5">Value</th>
                <th className="w-14">Hits</th>
                {kind === "path" && <th className="w-14">Status</th>}
                <th className="w-20">Source</th>
                <th className="w-32">Context</th>
                <th className="w-28">Notes</th>
                <th className="w-24">Updated</th>
                <th className="w-8" />
              </tr>
            </thead>
            <tbody>
              {entries.length === 0 && (
                <tr>
                  <td colSpan={8} className="py-6 text-center text-muted-foreground">
                    No entries yet
                  </td>
                </tr>
              )}
              {entries.map((e) => (
                <tr key={e.id} className="border-border/40 border-b">
                  <td className="py-1 font-mono">{kind === "path" ? `/${e.value.replace(/^\/+/, "")}` : e.value}</td>
                  <td className={e.hit_count > 1 ? "font-semibold text-green-600" : "text-muted-foreground"}>
                    {e.hit_count}
                  </td>
                  {kind === "path" && (
                    <td>
                      {e.last_status > 0 &&
                        (() => {
                          let statusCls = "bg-orange-500/15 text-orange-500";
                          if (e.last_status < 300) statusCls = "bg-green-500/15 text-green-600";
                          else if (e.last_status < 400) statusCls = "bg-amber-500/15 text-amber-500";
                          return <span className={`rounded px-1 ${statusCls}`}>{e.last_status}</span>;
                        })()}
                    </td>
                  )}
                  <td>
                    <span className="rounded bg-muted px-1 text-[10px] text-muted-foreground">{e.source}</span>
                  </td>
                  <td className="truncate text-muted-foreground" title={e.context}>
                    {e.context || "-"}
                  </td>
                  <td className="truncate text-muted-foreground" title={e.note}>
                    {e.note || "-"}
                  </td>
                  <td className="text-muted-foreground">{e.updated_at}</td>
                  <td>
                    {e.source !== "builtin" && (
                      <button type="button" title="Delete" onClick={() => remove(e.id)}>
                        <TrashIcon className="size-3.5 text-red-400" />
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </CardContent>
      </Card>
    </div>
  );
}
