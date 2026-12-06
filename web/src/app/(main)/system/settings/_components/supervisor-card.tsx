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
import type { SupervisorConfig, SupervisorProfileOption, SupervisorTaskStatus } from "@/lib/types";

const STRATEGIES = [
  { value: "steady", label: "Steady" },
  { value: "validation", label: "Validation" },
  { value: "offensive", label: "Offensive" },
  { value: "stealth", label: "Stealth" },
  { value: "guarded", label: "Guarded" },
  { value: "cleanup", label: "Cleanup" },
];

const DEFAULT_CFG: SupervisorConfig = {
  enabled: false,
  profile_id: 0,
  interval_sec: 120,
  min_actions: 8,
  max_events: 40,
  strategy: "steady",
};

export function SupervisorCard() {
  const [cfg, setCfg] = React.useState<SupervisorConfig>(DEFAULT_CFG);
  const [profiles, setProfiles] = React.useState<SupervisorProfileOption[]>([]);
  const [strategies, setStrategies] = React.useState<Record<string, string>>({});
  const [activeTasks, setActiveTasks] = React.useState<SupervisorTaskStatus[]>([]);
  const [loading, setLoading] = React.useState(true);
  const [saving, setSaving] = React.useState(false);

  const load = React.useCallback(async () => {
    setLoading(true);
    try {
      const res = await api.supervisorConfig();
      setCfg({
        enabled: res.enabled,
        profile_id: res.profile_id,
        interval_sec: res.interval_sec,
        min_actions: res.min_actions,
        max_events: res.max_events,
        strategy: res.strategy || "steady",
      });
      setProfiles(res.profiles ?? []);
      setStrategies(res.strategies ?? {});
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
      setCfg(saved);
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

  const selectStrategy = (strategy: string) => {
    const next = { ...cfg, strategy };
    setCfg(next);
    void persist(next, `Supervisor strategy switched: ${strategy}`);
  };

  return (
    <Card className="mb-4 break-inside-avoid md:mb-6">
      <CardHeader>
        <div className="flex items-center justify-between gap-2">
          <CardTitle className="flex items-center gap-2 text-base">
            <EyeIcon className="size-4" />
            Supervisor Mode (LLM Observer)
          </CardTitle>
          <div className="flex items-center gap-1.5">
            <Badge variant={cfg.enabled ? "default" : "secondary"}>{cfg.enabled ? "Active" : "Off"}</Badge>
            <Button variant="ghost" size="sm" onClick={() => void load()} disabled={loading} className="h-7 px-2">
              <RefreshCwIcon className={`size-3.5 ${loading ? "animate-spin" : ""}`} />
            </Button>
          </div>
        </div>
        <CardDescription>
          A second LLM watches the redacted tool activity stream, maintains rolling tested/excluded lists per task, and
          injects strategic hints into the planner when work stalls or loops.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        <div className="flex items-center justify-between gap-4 rounded-md border p-3">
          <div className="space-y-0.5">
            <div className="font-medium text-sm">Enable Supervisor Mode</div>
            <p className="text-muted-foreground text-xs">
              Periodically analyzes active task events and nudges the planner.
            </p>
          </div>
          <Switch checked={cfg.enabled} disabled={loading || saving} onCheckedChange={toggleEnabled} />
        </div>

        <div className="space-y-2">
          <Label className="text-xs">Operating Strategy</Label>
          <div className="flex flex-wrap gap-1.5">
            {STRATEGIES.map((s) => (
              <Button
                key={s.value}
                size="sm"
                variant={cfg.strategy === s.value ? "default" : "outline"}
                disabled={loading || saving}
                onClick={() => selectStrategy(s.value)}
                className="h-7 text-xs"
              >
                {s.label}
              </Button>
            ))}
          </div>
          {strategies[cfg.strategy] && (
            <p className="rounded-md border bg-muted/40 px-2.5 py-2 text-muted-foreground text-xs leading-relaxed">
              {strategies[cfg.strategy]}
            </p>
          )}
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
                <div key={st.task_id} className="space-y-1 rounded-md border px-2.5 py-2 text-xs">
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
