"use client";

// c2-plugins.tsx — CS plugin panel (post-exploitation action library): built-in and custom plugins
// run step by step on the target and aggregate their output; custom plugins (command sequences) can be added.
import React from "react";

import { PlayIcon, PlusIcon, PuzzleIcon, RefreshCw, TrashIcon } from "lucide-react";

import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { api } from "@/lib/api";

interface Plugin {
  id: number;
  name: string;
  description: string;
  commands: string[];
  builtin: boolean;
}

export default function C2PluginsPanel({ beaconId }: { beaconId: string }) {
  const [plugins, setPlugins] = React.useState<Plugin[]>([]);
  const [running, setRunning] = React.useState<number | null>(null);
  const [result, setResult] = React.useState<{
    plugin: string;
    steps: { cmd: string; output: string; error?: string; ms: number }[];
  } | null>(null);
  const [addOpen, setAddOpen] = React.useState(false);
  const [form, setForm] = React.useState({ name: "", description: "", commands: "" });

  const load = React.useCallback(async () => {
    try {
      const r = await api.c2Plugins();
      setPlugins(r.data || []);
    } catch {
      /* ignore */
    }
  }, []);
  React.useEffect(() => {
    void load();
  }, [load]);

  const run = async (p: Plugin) => {
    setRunning(p.id);
    setResult(null);
    try {
      const r = await api.c2PluginRun(beaconId, p.id);
      setResult(r.data);
    } catch (e) {
      setResult({
        plugin: p.name,
        steps: [{ cmd: "(Execution failed)", output: "", error: e instanceof Error ? e.message : String(e), ms: 0 }],
      });
    } finally {
      setRunning(null);
    }
  };

  const del = async (p: Plugin) => {
    if (!window.confirm(`Delete plugin “${p.name}”?`)) return;
    await api.c2PluginDelete(p.id);
    await load();
  };

  const save = async () => {
    const cmds = form.commands
      .split("\n")
      .map((x) => x.trim())
      .filter(Boolean);
    if (!form.name.trim() || cmds.length === 0) return void window.alert("Name and commands are required");
    try {
      await api.c2PluginCreate({ name: form.name.trim(), description: form.description, commands: cmds });
      setAddOpen(false);
      setForm({ name: "", description: "", commands: "" });
      await load();
    } catch (e) {
      window.alert(`Failed: ${e instanceof Error ? e.message : String(e)}`);
    }
  };

  return (
    <div className="flex h-full flex-col text-[11px]">
      <div className="flex items-center gap-2 border-border border-b px-2 py-1">
        <PuzzleIcon className="size-3.5 text-destructive" />
        <span className="font-semibold text-foreground">Post-Exploitation Plugins</span>
        <span className="text-muted-foreground">
          Run a command sequence on the target with one click and aggregate the output
        </span>
        <div className="ml-auto flex gap-1">
          <button
            type="button"
            className="flex items-center gap-1 rounded border border-border bg-muted px-1.5 py-0.5 hover:bg-muted"
            onClick={load}
          >
            <RefreshCw className="size-3" /> Refresh
          </button>
          <button
            type="button"
            className="flex items-center gap-1 rounded border border-border bg-muted px-1.5 py-0.5 hover:bg-muted"
            onClick={() => setAddOpen(!addOpen)}
          >
            <PlusIcon className="size-3" /> New Plugin
          </button>
        </div>
      </div>
      {addOpen && (
        <div className="space-y-1 border-border border-b bg-card px-2 py-1.5">
          <div className="flex gap-1">
            <Input
              className="h-6 w-32 border-border bg-muted text-[11px] text-foreground"
              placeholder="Plugin name"
              value={form.name}
              onChange={(e) => setForm({ ...form, name: e.target.value })}
            />
            <Input
              className="h-6 flex-1 border-border bg-muted text-[11px] text-foreground"
              placeholder="Description (optional)"
              value={form.description}
              onChange={(e) => setForm({ ...form, description: e.target.value })}
            />
          </div>
          <textarea
            className="h-20 w-full rounded border border-border bg-muted p-1.5 font-mono text-[11px] text-foreground"
            placeholder={"One command per line (up to 10), e.g.:\nid\nnetstat -antp | head -20"}
            value={form.commands}
            onChange={(e) => setForm({ ...form, commands: e.target.value })}
          />
          <Button size="sm" onClick={save}>
            Save Plugin
          </Button>
        </div>
      )}
      <div className="min-h-0 flex-1 overflow-auto p-2">
        <div className="grid grid-cols-2 gap-1.5 lg:grid-cols-3">
          {plugins.map((p) => (
            <div
              key={p.id}
              className={`group rounded border p-1.5 ${running === p.id ? "border-primary bg-accent" : "border-border bg-muted/60"} hover:border-primary`}
            >
              <div className="flex items-center justify-between">
                <span className="font-semibold text-foreground">{p.name}</span>
                <span className="flex gap-1">
                  <button
                    type="button"
                    title="Run"
                    disabled={running !== null}
                    onClick={() => run(p)}
                    className="text-primary hover:text-primary disabled:opacity-40"
                  >
                    <PlayIcon className={`size-3.5 ${running === p.id ? "animate-pulse" : ""}`} />
                  </button>
                  {!p.builtin && (
                    <button
                      type="button"
                      title="Delete"
                      onClick={() => del(p)}
                      className="text-destructive opacity-0 group-hover:opacity-100"
                    >
                      <TrashIcon className="size-3" />
                    </button>
                  )}
                </span>
              </div>
              <div className="truncate text-[10px] text-muted-foreground" title={p.description}>
                {p.description || `${p.commands.length} commands`}
              </div>
            </div>
          ))}
          {plugins.length === 0 && (
            <div className="col-span-3 py-6 text-center text-muted-foreground">(No plugins yet)</div>
          )}
        </div>
        {result && (
          <div className="mt-2 space-y-1">
            <div className="font-semibold text-primary">Run results for “{result.plugin}”</div>
            {result.steps.map((st) => (
              <div key={st.cmd} className="rounded border border-border bg-background/50">
                <div className="border-border border-b px-2 py-1 font-mono text-[10px] text-amber-700 dark:text-amber-300">
                  $ {st.cmd}{" "}
                  <span className="text-muted-foreground">
                    ({st.ms}ms{st.error ? " · Failed" : ""} )
                  </span>
                </div>
                <pre className="max-h-40 overflow-auto whitespace-pre-wrap px-2 py-1 font-mono text-[10px] text-foreground">
                  {st.error || st.output || "(No output)"}
                </pre>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
