"use client";

import * as React from "react";

import { EyeIcon, RefreshCwIcon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import { api } from "@/lib/api";
import type {
  SupervisorConfig,
  SupervisorLaneStatus,
  SupervisorProfileOption,
  SupervisorTaskStatus,
} from "@/lib/types";

const PANEL_ORDER = ["steady", "validation", "offensive", "stealth", "guarded"];

const STRATEGY_LABELS: Record<string, string> = {
  steady: "Steady",
  validation: "Validation",
  offensive: "Offensive",
  stealth: "Stealth",
  guarded: "Guarded",
  cleanup: "Cleanup",
};

const DEFAULT_CFG: SupervisorConfig = {
  enabled: false,
  single_call: false,
  profile_id: 0,
  interval_sec: 120,
  min_actions: 8,
  max_events: 40,
  strategy: "all",
  strategies: [...PANEL_ORDER],
};

function initialStrategies(
  configured: string[] | undefined,
  defaults: string[] | undefined,
  order: string[],
): string[] {
  if (configured && configured.length > 0) return configured;
  if (defaults && defaults.length > 0) return defaults;
  return order;
}

function laneSuffix(lane: SupervisorLaneStatus): string {
  if (lane.running) return " · analyzing";
  if (lane.phase) return ` · ${lane.phase}`;
  return "";
}

export function SupervisorCard() {
  const [cfg, setCfg] = React.useState<SupervisorConfig>(DEFAULT_CFG);
  const [order, setOrder] = React.useState<string[]>([...PANEL_ORDER]);
  const [profiles, setProfiles] = React.useState<SupervisorProfileOption[]>([]);
  const [guides, setGuides] = React.useState<Record<string, string>>({});
  const [activeTasks, setActiveTasks] = React.useState<SupervisorTaskStatus[]>([]);
  const [loading, setLoading] = React.useState(true);
  const [saving, setSaving] = React.useState(false);

  const load = React.useCallback(async () => {
    setLoading(true);
    try {
      const res = await api.supervisorConfig();
      const nextOrder = res.strategy_order?.length ? res.strategy_order : [...PANEL_ORDER];
      setOrder(nextOrder);
      setCfg({
        enabled: res.enabled,
        single_call: res.single_call ?? false,
        profile_id: res.profile_id,
        interval_sec: res.interval_sec,
        min_actions: res.min_actions,
        max_events: res.max_events,
        strategy: res.strategy || "all",
        strategies: initialStrategies(res.strategies, res.default_strategies, nextOrder),
      });
      setProfiles(res.profiles ?? []);
      setGuides(res.strategy_guides ?? {});
      setActiveTasks(res.active_tasks ?? []);
    } catch {
      // ignore transient errors
    } finally {
      setLoading(false);
    }
  }, []);

  React.useEffect(() => {
    void load();
  }, [load]);

  const persist = async (next: SupervisorConfig, okMsg?: string) => {
    setSaving(true);
    try {
      const saved = await api.setSupervisorConfig(next);
      setCfg({
        ...saved,
        strategies: saved.strategies?.length ? saved.strategies : next.strategies,
      });
      toast.success(okMsg ?? "Supervisor settings saved");
      await load();
    } catch (e) {
      toast.error(`Save failed: ${(e as Error).message}`);
    } finally {
      setSaving(false);
    }
  };

  const toggleEnabled = (enabled: boolean) => {
    const next = { ...cfg, enabled };
    setCfg(next);
    void persist(next, enabled ? "Supervisor mode enabled" : "Supervisor mode disabled");
  };

  const sortByOrder = (names: string[]) => {
    const rank = (name: string) => {
      const i = order.indexOf(name);
      return i < 0 ? order.length : i;
    };
    return [...new Set(names)].sort((a, b) => rank(a) - rank(b));
  };

  const toggleStrategy = (name: string) => {
    const selected = cfg.strategies ?? [];
    let nextStrategies: string[];
    if (selected.includes(name)) {
      if (selected.length <= 1) {
        toast.message("At least one supervisor must stay enabled");
        return;
      }
      nextStrategies = selected.filter((s) => s !== name);
    } else {
      nextStrategies = sortByOrder([...selected, name]);
    }
    const next = { ...cfg, strategies: nextStrategies };
    setCfg(next);
    void persist(next, `Supervisors running together: ${nextStrategies.join(", ")}`);
  };

  const runWholePanel = () => {
    const nextStrategies = sortByOrder(order.filter((s) => s !== "cleanup"));
    const next = { ...cfg, strategies: nextStrategies };
    setCfg(next);
    void persist(next, `All ${nextStrategies.length} supervisors running together`);
  };

  const selected = sortByOrder((cfg.strategies ?? []).filter((s) => s !== "cleanup"));

  return (
    <Card className="mb-4 break-inside-avoid md:mb-6">
      <CardHeader>
        <div className="flex items-center justify-between gap-2">
          <CardTitle className="flex items-center gap-2 text-base">
            <EyeIcon className="size-4" />
            Supervisor Mode (LLM Observer Panel)
          </CardTitle>
          <div className="flex items-center gap-1.5">
            <Badge variant={cfg.enabled ? "default" : "secondary"}>{cfg.enabled ? "Active" : "Off"}</Badge>
            <Button variant="ghost" size="sm" onClick={() => void load()} disabled={loading} className="h-7 px-2">
              <RefreshCwIcon className={`size-3.5 ${loading ? "animate-spin" : ""}`} />
            </Button>
          </div>
        </div>
        <CardDescription>
          Strategy supervisors watch the same redacted tool-activity stream together, each from its own lens (steady,
          validation, offensive, stealth, guarded). They run in parallel, the code merges their verdicts (identical
          advice from two or more supervisors becomes a consensus item, single-lens advice is attributed to its
          supervisor), and the merged advisory is injected into the planner when work stalls or loops.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        <div className="flex items-center justify-between gap-4 rounded-md border p-3">
          <div className="space-y-0.5">
            <div className="font-medium text-sm">Enable Supervisor Mode</div>
            <p className="text-muted-foreground text-xs">
              Periodically analyzes active task events with every selected supervisor and nudges the planner.
            </p>
          </div>
          <Switch checked={cfg.enabled} disabled={loading || saving} onCheckedChange={toggleEnabled} />
        </div>

        <div className="flex items-center justify-between gap-4 rounded-md border p-3">
          <div className="space-y-0.5">
            <div className="font-medium text-sm">Single-Call Multi-Lens Mode</div>
            <p className="text-muted-foreground text-xs">
              Evaluates all active strategy lenses in 1 LLM call (~5x fewer requests and tokens) with the same consensus
              merge.
            </p>
          </div>
          <Switch
            checked={Boolean(cfg.single_call)}
            disabled={loading || saving}
            onCheckedChange={(single_call) => {
              const next = { ...cfg, single_call };
              setCfg(next);
              void persist(next, single_call ? "Single-call mode enabled" : "Single-call mode disabled");
            }}
          />
        </div>

        <div className="space-y-2">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <Label className="text-xs">
              Supervisors running together ({selected.length} of {order.length})
            </Label>
            <Button
              size="sm"
              variant="outline"
              className="h-7 text-xs"
              disabled={loading || saving || selected.length === order.length}
              onClick={runWholePanel}
            >
              Run all {order.length}
            </Button>
          </div>
          <div className="flex flex-wrap gap-1.5">
            {order.map((name) => {
              const on = cfg.strategies?.includes(name);
              return (
                <Button
                  key={name}
                  size="sm"
                  variant={on ? "default" : "outline"}
                  disabled={loading || saving}
                  onClick={() => toggleStrategy(name)}
                  className="h-7 text-xs"
                  title={guides[name] ?? name}
                >
                  {STRATEGY_LABELS[name] ?? name}
                </Button>
              );
            })}
          </div>
          {selected.length > 0 && (
            <div className="space-y-1 rounded-md border bg-muted/40 px-2.5 py-2 text-muted-foreground text-xs leading-relaxed">
              {selected.map((name) => (
                <p key={name}>
                  <span className="font-medium text-foreground">{STRATEGY_LABELS[name] ?? name}:</span>{" "}
                  {guides[name] ?? "No guidance recorded for this strategy."}
                </p>
              ))}
            </div>
          )}
          <p className="text-[11px] text-muted-foreground">
            Cleanup tasks (tasks.cleanup_mode) always run the dedicated Cleanup supervisor instead of the panel.
          </p>
        </div>

        <div className="grid gap-3 sm:grid-cols-2">
          <div className="grid gap-1.5 sm:col-span-2">
            <Label className="text-xs">Supervisor LLM Profile</Label>
            <Select
              value={String(cfg.profile_id || 0)}
              disabled={loading || saving}
              onValueChange={(v) => {
                const next = { ...cfg, profile_id: Number(v) || 0 };
                setCfg(next);
                void persist(next);
              }}
            >
              <SelectTrigger className="h-8 text-xs">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="0">Default active LLM</SelectItem>
                {profiles.map((p) => (
                  <SelectItem key={p.id} value={String(p.id)}>
                    {p.name}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>

          <div className="grid gap-1.5">
            <Label htmlFor="sv-interval" className="text-xs">
              Interval (sec, 30–3600)
            </Label>
            <Input
              id="sv-interval"
              type="number"
              min={30}
              max={3600}
              className="h-8 font-mono text-xs"
              value={cfg.interval_sec}
              disabled={loading || saving}
              onChange={(e) => setCfg({ ...cfg, interval_sec: Number(e.target.value) || 120 })}
            />
          </div>

          <div className="grid gap-1.5">
            <Label htmlFor="sv-min-actions" className="text-xs">
              Min actions (3–100)
            </Label>
            <Input
              id="sv-min-actions"
              type="number"
              min={3}
              max={100}
              className="h-8 font-mono text-xs"
              value={cfg.min_actions}
              disabled={loading || saving}
              onChange={(e) => setCfg({ ...cfg, min_actions: Number(e.target.value) || 8 })}
            />
          </div>

          <div className="grid gap-1.5">
            <Label htmlFor="sv-max-events" className="text-xs">
              Max events / batch (10–120)
            </Label>
            <Input
              id="sv-max-events"
              type="number"
              min={10}
              max={120}
              className="h-8 font-mono text-xs"
              value={cfg.max_events}
              disabled={loading || saving}
              onChange={(e) => setCfg({ ...cfg, max_events: Number(e.target.value) || 40 })}
            />
          </div>

          <div className="flex items-end">
            <Button size="sm" onClick={() => void persist(cfg)} disabled={loading || saving} className="h-8">
              Save tuning
            </Button>
          </div>
        </div>

        <div className="space-y-2 border-t pt-3">
          <div className="flex items-center justify-between">
            <Label className="text-xs">Live Supervised Tasks</Label>
            <span className="text-[11px] text-muted-foreground">{activeTasks.length} tracked</span>
          </div>
          {activeTasks.length > 0 ? (
            <div className="space-y-2">
              {activeTasks.map((st) => (
                <div key={st.task_id} className="space-y-1.5 rounded-md border px-2.5 py-2 text-xs">
                  <div className="flex flex-wrap items-center gap-1.5">
                    <span className="font-medium font-mono">Task #{st.task_id}</span>
                    {st.phase && (
                      <Badge variant="outline" className="text-[10px]">
                        {st.phase}
                      </Badge>
                    )}
                    {st.running && (
                      <Badge variant="default" className="text-[10px]">
                        Analyzing
                      </Badge>
                    )}
                    <span className="ml-auto text-[11px] text-muted-foreground">
                      tested {st.tested_count} · excluded {st.excluded_count}
                    </span>
                  </div>
                  {st.supervisors && st.supervisors.length > 0 && (
                    <div className="grid gap-1">
                      {st.supervisors.map((lane) => (
                        <div
                          key={lane.strategy}
                          className="flex flex-wrap items-center gap-1.5 rounded border px-1.5 py-1 text-[11px]"
                        >
                          <Badge variant={lane.running ? "default" : "outline"} className="text-[10px]">
                            {STRATEGY_LABELS[lane.strategy] ?? lane.strategy}
                            {laneSuffix(lane)}
                          </Badge>
                          {lane.rounds > 0 && (
                            <span className="text-muted-foreground">
                              {lane.rounds} round{lane.rounds === 1 ? "" : "s"} · {lane.last_hints} hint
                              {lane.last_hints === 1 ? "" : "s"}
                            </span>
                          )}
                          {lane.last_error && <span className="text-destructive">error: {lane.last_error}</span>}
                          {lane.last_assessment && (
                            <span className="w-full truncate text-muted-foreground">{lane.last_assessment}</span>
                          )}
                        </div>
                      ))}
                    </div>
                  )}
                  {st.excluded && st.excluded.length > 0 && (
                    <p className="truncate text-[11px] text-muted-foreground">
                      Excluded: {st.excluded.slice(-3).join(", ")}
                    </p>
                  )}
                </div>
              ))}
            </div>
          ) : (
            <p className="text-muted-foreground text-xs">No active tasks tracked by supervisor yet.</p>
          )}
        </div>
      </CardContent>
    </Card>
  );
}
