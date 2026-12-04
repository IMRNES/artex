"use client";

// classic-panels.tsx — native React panels for the FORANG surfaces that the
// /function/c2 page used to reach through an iframe of
// /api/tools/c2/classic/page: the file Library, the operation Report and the
// goc2 connection Settings. They call /api/tools/c2/classic/* directly with the
// session token, so nothing has to be embedded or re-authenticated.

import React from "react";

import { FolderDownIcon, RefreshCw, ScrollTextIcon, SettingsIcon, TrashIcon } from "lucide-react";

import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";
import { apiFetch } from "@/lib/api-fetch";

async function call<T>(path: string, init?: RequestInit): Promise<T> {
  const r = await apiFetch(path, init);
  return (await r.json()) as T;
}

function post<T>(path: string, body: unknown): Promise<T> {
  return call<T>(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
}

function Toolbar({ children }: { children: React.ReactNode }) {
  return <div className="flex flex-wrap items-center gap-2 border-border border-b px-4 py-3">{children}</div>;
}

function Note({ text }: { text: string }) {
  if (!text) return null;
  return <div className="px-2 py-1 text-[11px] text-amber-700 dark:text-amber-400">{text}</div>;
}

function Empty({ text }: { text: string }) {
  return <div className="py-6 text-center text-[12px] text-muted-foreground">{text}</div>;
}

// ── Library ───────────────────────────────────────────────────────────────
// Files the beacon sent back (download tasks), stored per session on the server.

interface LibFile {
  name: string;
  path: string;
  size: number;
  is_text: boolean;
  is_note: boolean;
}

export function ClassicLibrary({ agentId }: { agentId: string }) {
  const [files, setFiles] = React.useState<LibFile[]>([]);
  const [sel, setSel] = React.useState<LibFile | null>(null);
  const [text, setText] = React.useState("");
  const [note, setNote] = React.useState("");

  const load = React.useCallback(async () => {
    try {
      const d = await call<{ files?: LibFile[] }>(`/tools/c2/classic/library/${agentId}`);
      setFiles(d.files || []);
      setNote("");
    } catch (e) {
      setNote(String(e));
    }
  }, [agentId]);

  React.useEffect(() => {
    setFiles([]);
    setSel(null);
    setText("");
    void load();
  }, [load]);

  const open = async (f: LibFile) => {
    setSel(f);
    setText("");
    if (!f.is_text) return;
    try {
      const d = await call<{ content?: string }>(
        `/tools/c2/classic/library/${agentId}/read/${encodeURIComponent(f.path)}`,
      );
      setText(d.content || "");
    } catch (e) {
      setNote(String(e));
    }
  };

  const save = async () => {
    if (!sel) return;
    await post(`/tools/c2/classic/library/${agentId}/write/${encodeURIComponent(sel.path)}`, { content: text });
    setNote(`Saved ${sel.name}`);
    void load();
  };

  const remove = async (f: LibFile) => {
    if (!window.confirm(`Delete ${f.name} from the library?`)) return;
    await apiFetch(`/tools/c2/classic/library/${agentId}/delete/${encodeURIComponent(f.path)}`, { method: "DELETE" });
    if (sel?.path === f.path) {
      setSel(null);
      setText("");
    }
    void load();
  };

  // The download endpoint needs the bearer header, so fetch it and hand over a
  // blob instead of pointing an <a href> at an authenticated URL.
  const download = async (f: LibFile) => {
    try {
      const r = await apiFetch(`/tools/c2/classic/library/${agentId}/get/${encodeURIComponent(f.path)}?dl=1`);
      const url = URL.createObjectURL(await r.blob());
      const a = document.createElement("a");
      a.href = url;
      a.download = f.name;
      a.click();
      URL.revokeObjectURL(url);
    } catch (e) {
      setNote(String(e));
    }
  };

  return (
    <div className="flex min-h-96 flex-col text-sm">
      <Toolbar>
        <ScrollTextIcon className="size-3.5 text-emerald-700 dark:text-emerald-400" />
        <span className="font-semibold text-foreground">Library</span>
        <span className="text-[11px] text-muted-foreground">files the beacon sent back, stored on the server</span>
        <Button variant="outline" size="sm" type="button" className="ml-auto" onClick={() => void load()}>
          <RefreshCw className="size-3" /> Reload
        </Button>
      </Toolbar>
      <Note text={note} />
      <div className="flex min-h-80 flex-1 flex-col sm:flex-row">
        <div className="max-h-64 shrink-0 overflow-auto border-border border-b sm:max-h-none sm:w-64 sm:border-r sm:border-b-0">
          {files.length === 0 && <Empty text="Empty — run `upload <path>` on the beacon" />}
          {files.map((f) => (
            <Button
              variant="ghost"
              type="button"
              key={f.path}
              className={`flex h-auto w-full justify-start gap-2 rounded-none px-3 py-2 text-left hover:bg-muted/60 ${
                sel?.path === f.path ? "bg-accent" : ""
              }`}
              onClick={() => void open(f)}
            >
              <span className="min-w-0 flex-1 truncate font-mono">{f.name}</span>
              <span className="text-[10px] text-muted-foreground">{f.size}</span>
            </Button>
          ))}
        </div>
        <div className="flex min-w-0 flex-1 flex-col">
          {sel ? (
            <>
              <Toolbar>
                <span className="truncate font-mono text-[11px] text-muted-foreground">{sel.name}</span>
                <Button
                  variant="outline"
                  size="sm"
                  type="button"
                  className="ml-auto"
                  onClick={() => void download(sel)}
                >
                  <FolderDownIcon className="size-3" /> Download
                </Button>
                {sel.is_text && (
                  <Button type="button" onClick={() => void save()}>
                    Save
                  </Button>
                )}
                <Button variant="outline" size="sm" type="button" onClick={() => void remove(sel)}>
                  <TrashIcon className="size-3" />
                  <span className="sr-only">Delete file</span>
                </Button>
              </Toolbar>
              {sel.is_text ? (
                <Textarea
                  className="min-h-64 flex-1 resize-none rounded-none border-0 bg-transparent p-4 font-mono text-sm shadow-none focus-visible:ring-inset"
                  value={text}
                  onChange={(e) => setText(e.target.value)}
                />
              ) : (
                <Empty text="Binary file — download to inspect" />
              )}
            </>
          ) : (
            <Empty text="Pick a file" />
          )}
        </div>
      </div>
    </div>
  );
}

// ── Report ────────────────────────────────────────────────────────────────

export function ClassicReport({ agentId }: { agentId: string }) {
  const [md, setMd] = React.useState("");
  const [at, setAt] = React.useState("");
  const [busy, setBusy] = React.useState(false);

  const load = React.useCallback(async () => {
    setBusy(true);
    try {
      const d = await call<{ report?: string; generated_at?: string }>(`/tools/c2/classic/report/${agentId}`);
      setMd(d.report || "");
      setAt(d.generated_at || "");
    } catch (e) {
      setMd(`[!] ${String(e)}`);
    } finally {
      setBusy(false);
    }
  }, [agentId]);

  React.useEffect(() => {
    setMd("");
    void load();
  }, [load]);

  const download = () => {
    const a = document.createElement("a");
    a.href = URL.createObjectURL(new Blob([md], { type: "text/markdown" }));
    a.download = "c2-report.md";
    a.click();
  };

  return (
    <div className="flex min-h-96 flex-col text-sm">
      <Toolbar>
        <ScrollTextIcon className="size-3.5 text-primary" />
        <span className="font-semibold text-foreground">Operation report</span>
        {at && <span className="text-[11px] text-muted-foreground">generated {at}</span>}
        <Button
          variant="outline"
          size="sm"
          type="button"
          className="ml-auto"
          onClick={() => void load()}
          disabled={busy}
        >
          <RefreshCw className={`size-3 ${busy ? "animate-spin" : ""}`} /> Regenerate
        </Button>
        <Button variant="outline" size="sm" type="button" onClick={download} disabled={!md}>
          <FolderDownIcon className="size-3" /> Download
        </Button>
      </Toolbar>
      <pre className="min-h-0 flex-1 overflow-auto whitespace-pre-wrap px-3 py-2 font-mono text-[12px] text-foreground">
        {md || "(generating…)"}
      </pre>
    </div>
  );
}

// ── Settings (goc2 teamserver connection) ─────────────────────────────────

export function ClassicSettings({ onSaved }: { onSaved: () => void }) {
  const [url, setUrl] = React.useState("");
  const [token, setToken] = React.useState("");
  const [msg, setMsg] = React.useState("");

  const save = async () => {
    setMsg("");
    try {
      const r = await post<{ ok: boolean; status: string }>("/settings/c2", {
        ...(url.trim() ? { url: url.trim() } : {}),
        ...(token.trim() ? { token: token.trim() } : {}),
      });
      setMsg(r.ok ? "Saved — the connection check succeeded" : `Saved, connection check returned ${r.status}`);
      setToken("");
      onSaved();
    } catch (e) {
      setMsg(String(e));
    }
  };

  return (
    <div className="flex max-w-2xl flex-col gap-4 p-4 text-sm">
      <div className="flex items-center gap-1 font-semibold text-foreground">
        <SettingsIcon className="size-3.5" /> goc2 teamserver
      </div>
      <div className="text-[11px] text-muted-foreground">
        The address and admin token of the goc2 teamserver the adapter talks to. The token is stored on the server only;
        leave a field blank to keep the current value.
      </div>
      <Label htmlFor="c2-settings-url">Teamserver URL</Label>
      <Input
        id="c2-settings-url"
        className="w-full"
        placeholder="goc2 admin URL (blank = keep current)"
        value={url}
        onChange={(e) => setUrl(e.target.value)}
      />
      <Label htmlFor="c2-settings-token">Admin token</Label>
      <Input
        id="c2-settings-token"
        className="w-full"
        placeholder="Admin token (blank = keep current)"
        type="password"
        value={token}
        onChange={(e) => setToken(e.target.value)}
      />
      <div>
        <Button type="button" onClick={() => void save()}>
          Save and test
        </Button>
      </div>
      <Note text={msg} />
    </div>
  );
}
