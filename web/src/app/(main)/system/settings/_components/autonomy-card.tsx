"use client";

import * as React from "react";

import { BotIcon, RefreshCwIcon, ShieldCheckIcon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import type { AutonomyConfig, AutonomyStatus } from "@/lib/types";

const DEFAULT_CONFIG: AutonomyConfig = {
  enabled: false,
  auto_setup: true,
  auto_approve: true,
  auto_post_finding: true,
  auto_orchestrate: true,
  auto_recover_planner: true,
  auto_handle_timeout: true,
  auto_critique: true,
  profile_id: 0,
  max_auto_deepen_per_task: 5,
  max_auto_retest_per_task: 5,
  max_auto_children: 3,
  max_orchestration_depth: 2,
  max_auto_recoveries_per_task: 6,
  auto_extend_seconds: 1800,
  max_auto_extensions_per_task: 4,
};

export function AutonomyCard() {
  const [status, setStatus] = React.useState<AutonomyStatus | null>(null);
  const [cfg, setCfg] = React.useState<AutonomyConfig>(DEFAULT_CONFIG);
  const [loading, setLoading] = React.useState(true);
  const [saving, setSaving] = React.useState(false);

  const load = React.useCallback(async () => {
    try {
      const res = await api.autonomyStatus();
      setStatus(res);
      setCfg(res.config);
    } catch {
      // ignore initial error on uninitialized setups
    } finally {
      setLoading(false);
    }
  }, []);

  React.useEffect(() => {
    void load();
  }, [load]);

  const persist = async (next: AutonomyConfig, message?: string) => {
    setSaving(true);
    try {
      const res = await api.setAutonomyConfig(next);
      setStatus(res);
      setCfg(res.config);
      toast.success(message ?? t("Autonomy settings saved"));
    } catch (e) {
      toast.error(t("Save failed: {error}", { error: (e as Error).message }));
    } finally {
      setSaving(false);
    }
  };

  const toggleMaster = (enabled: boolean) => {
    const next = { ...cfg, enabled };
    setCfg(next);
    void persist(next, enabled ? t("Full-Auto Agent Mode enabled") : t("Full-Auto Agent Mode disabled"));
  };

  const toggleLayer = (
    key:
      | "auto_setup"
      | "auto_approve"
      | "auto_post_finding"
      | "auto_orchestrate"
      | "auto_recover_planner"
      | "auto_handle_timeout"
      | "auto_critique",
    value: boolean,
  ) => {
    const next = { ...cfg, [key]: value };
    setCfg(next);
    void persist(next);
  };

  const stats = status?.stats;
  const decisions = status?.recent_decisions ?? [];
  const profiles = status?.profiles ?? [];

  return (
    <Card className="mb-4 break-inside-avoid md:mb-6">
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-base">
          <BotIcon className="size-4" />
          {t("Full-Auto Agent Mode (AI Guardrails)")}
          <Badge variant={cfg.enabled ? "default" : "secondary"} className="ml-auto">
            {cfg.enabled ? t("Active") : t("Manual")}
          </Badge>
        </CardTitle>
        <CardDescription>
          {t(
            "Lets ARTEX agents autonomously plan task setup, resolve approval gates and operator questions without pausing, trigger post-finding deepening/retests, and adapt strategies or spawn follow-up tasks while enforcing destructive AI guardrails and caps.",
          )}
        </CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-4">
        <div className="flex items-center justify-between gap-4 rounded-md border p-3">
          <div className="space-y-0.5">
            <div className="flex items-center gap-1.5 font-medium text-sm">
              <ShieldCheckIcon className="size-4 text-primary" />
              {t("Enable Full-Auto Agent Mode")}
            </div>
            <p className="text-muted-foreground text-xs">
              {t("Built-in destructive command blocks and budget limits remain strictly enforced.")}
            </p>
          </div>
          <Switch checked={cfg.enabled} disabled={loading || saving} onCheckedChange={toggleMaster} />
        </div>

        <div className="grid gap-2.5 rounded-md border p-3 text-sm">
          <div className="flex items-center justify-between gap-2">
            <span className="text-muted-foreground">{t("Layer 1 · Autonomous task intake & setup")}</span>
            <Switch
              checked={cfg.auto_setup}
              disabled={loading || saving}
              onCheckedChange={(v) => toggleLayer("auto_setup", v)}
            />
          </div>
          <div className="flex items-center justify-between gap-2">
            <span className="text-muted-foreground">{t("Layer 2 · Zero-pause AI guardrail approvals")}</span>
            <Switch
              checked={cfg.auto_approve}
              disabled={loading || saving}
              onCheckedChange={(v) => toggleLayer("auto_approve", v)}
            />
          </div>
          <div className="flex items-center justify-between gap-2">
            <span className="text-muted-foreground">{t("Layer 3 · Auto post-finding deepen & retest")}</span>
            <Switch
              checked={cfg.auto_post_finding}
              disabled={loading || saving}
              onCheckedChange={(v) => toggleLayer("auto_post_finding", v)}
            />
          </div>
          <div className="flex items-center justify-between gap-2">
            <span className="text-muted-foreground">{t("Layer 4 · Adaptive supervisor & follow-up tasks")}</span>
            <Switch
              checked={cfg.auto_orchestrate}
              disabled={loading || saving}
              onCheckedChange={(v) => toggleLayer("auto_orchestrate", v)}
            />
          </div>
          <div className="flex items-center justify-between gap-2">
            <span className="text-muted-foreground">{t("Auto-unblock stuck planner (needs_attention / stalled)")}</span>
            <Switch
              checked={cfg.auto_recover_planner}
              disabled={loading || saving}
              onCheckedChange={(v) => toggleLayer("auto_recover_planner", v)}
            />
          </div>
          <div className="flex items-center justify-between gap-2">
            <span className="text-muted-foreground">{t("Auto-extend & revive timed-out tasks")}</span>
            <Switch
              checked={cfg.auto_handle_timeout}
              disabled={loading || saving}
              onCheckedChange={(v) => toggleLayer("auto_handle_timeout", v)}
            />
          </div>
          <div className="flex items-center justify-between gap-2">
            <span className="text-muted-foreground">{t("Adversarial plan critique & attack-chain guidance")}</span>
            <Switch
              checked={cfg.auto_critique}
              disabled={loading || saving}
              onCheckedChange={(v) => toggleLayer("auto_critique", v)}
            />
          </div>
        </div>

        <div className="grid grid-cols-2 gap-3">
          <div className="grid gap-1.5">
            <Label htmlFor="auto-deepen-cap" className="text-xs">
              {t("Max auto-deepens / task")}
            </Label>
            <Input
              id="auto-deepen-cap"
              type="number"
              min={1}
              max={20}
              className="h-8 font-mono text-xs"
              value={cfg.max_auto_deepen_per_task}
              onChange={(e) => setCfg({ ...cfg, max_auto_deepen_per_task: Number(e.target.value) || 1 })}
            />
          </div>
          <div className="grid gap-1.5">
            <Label htmlFor="auto-retest-cap" className="text-xs">
              {t("Max auto-retests / task")}
            </Label>
            <Input
              id="auto-retest-cap"
              type="number"
              min={1}
              max={20}
              className="h-8 font-mono text-xs"
              value={cfg.max_auto_retest_per_task}
              onChange={(e) => setCfg({ ...cfg, max_auto_retest_per_task: Number(e.target.value) || 1 })}
            />
          </div>
          <div className="grid gap-1.5">
            <Label htmlFor="auto-children-cap" className="text-xs">
              {t("Max follow-up tasks")}
            </Label>
            <Input
              id="auto-children-cap"
              type="number"
              min={0}
              max={10}
              className="h-8 font-mono text-xs"
              value={cfg.max_auto_children}
              onChange={(e) => setCfg({ ...cfg, max_auto_children: Math.max(0, Number(e.target.value) || 0) })}
            />
          </div>
          <div className="grid gap-1.5">
            <Label htmlFor="auto-depth-cap" className="text-xs">
              {t("Max orchestration depth")}
            </Label>
            <Input
              id="auto-depth-cap"
              type="number"
              min={1}
              max={4}
              className="h-8 font-mono text-xs"
              value={cfg.max_orchestration_depth}
              onChange={(e) => setCfg({ ...cfg, max_orchestration_depth: Number(e.target.value) || 1 })}
            />
          </div>
          <div className="grid gap-1.5">
            <Label htmlFor="auto-recoveries-cap" className="text-xs">
              {t("Max auto-recoveries / task")}
            </Label>
            <Input
              id="auto-recoveries-cap"
              type="number"
              min={1}
              max={30}
              className="h-8 font-mono text-xs"
              value={cfg.max_auto_recoveries_per_task}
              onChange={(e) => setCfg({ ...cfg, max_auto_recoveries_per_task: Number(e.target.value) || 1 })}
            />
          </div>
          <div className="grid gap-1.5">
            <Label htmlFor="auto-extend-minutes" className="text-xs">
              {t("Auto-extend step (minutes)")}
            </Label>
            <Input
              id="auto-extend-minutes"
              type="number"
              min={5}
              max={120}
              className="h-8 font-mono text-xs"
              value={Math.round((cfg.auto_extend_seconds || 1800) / 60)}
              onChange={(e) =>
                setCfg({ ...cfg, auto_extend_seconds: Math.max(5, Math.min(120, Number(e.target.value) || 30)) * 60 })
              }
            />
          </div>
          <div className="col-span-2 grid gap-1.5">
            <Label htmlFor="auto-extensions-cap" className="text-xs">
              {t("Max auto-extensions / task")}
            </Label>
            <Input
              id="auto-extensions-cap"
              type="number"
              min={0}
              max={20}
              className="h-8 font-mono text-xs"
              value={cfg.max_auto_extensions_per_task}
              onChange={(e) =>
                setCfg({ ...cfg, max_auto_extensions_per_task: Math.max(0, Number(e.target.value) || 0) })
              }
            />
          </div>
        </div>

        <div className="flex items-end gap-2">
          <div className="grid flex-1 gap-1.5">
            <Label htmlFor="auto-profile" className="text-xs">
              {t("Autonomy decision LLM profile")}
            </Label>
            <Select
              value={String(cfg.profile_id || 0)}
              onValueChange={(v) => setCfg({ ...cfg, profile_id: Number(v) || 0 })}
            >
              <SelectTrigger id="auto-profile" className="h-8 text-xs">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="0">{t("Follow active profile")}</SelectItem>
                {profiles.map((p) => (
                  <SelectItem key={p.id} value={String(p.id)}>
                    {p.name}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>
          <Button size="sm" onClick={() => void persist(cfg)} disabled={loading || saving}>
            {t("Save")}
          </Button>
          <Button size="sm" variant="outline" onClick={() => void load()} disabled={loading}>
            <RefreshCwIcon className="size-3.5" />
          </Button>
        </div>

        {stats ? (
          <div className="grid grid-cols-3 gap-2 rounded-md bg-muted/40 p-2.5 text-center text-xs">
            <div>
              <div className="font-mono font-semibold">{stats.total_approvals}</div>
              <div className="text-muted-foreground">{t("Allowed")}</div>
            </div>
            <div>
              <div className="font-mono font-semibold">{stats.total_denials}</div>
              <div className="text-muted-foreground">{t("Guardrail denied")}</div>
            </div>
            <div>
              <div className="font-mono font-semibold">{stats.total_operator_resolved}</div>
              <div className="text-muted-foreground">{t("Q&A resolved")}</div>
            </div>
            <div>
              <div className="font-mono font-semibold">{stats.total_deepens}</div>
              <div className="text-muted-foreground">{t("Auto-deepens")}</div>
            </div>
            <div>
              <div className="font-mono font-semibold">{stats.total_retests}</div>
              <div className="text-muted-foreground">{t("Auto-retests")}</div>
            </div>
            <div>
              <div className="font-mono font-semibold">{stats.total_spawned_tasks}</div>
              <div className="text-muted-foreground">{t("Spawned tasks")}</div>
            </div>
            <div className="col-span-3 grid grid-cols-2 gap-2 border-t pt-2">
              <div>
                <div className="font-mono font-semibold">{stats.total_planner_recoveries}</div>
                <div className="text-muted-foreground">{t("Planner recoveries")}</div>
              </div>
              <div>
                <div className="font-mono font-semibold">
                  {(stats.total_timeout_extensions ?? 0) + (stats.total_timeout_revives ?? 0)}
                </div>
                <div className="text-muted-foreground">{t("Timeout fixes")}</div>
              </div>
            </div>
          </div>
        ) : null}

        {decisions.length > 0 ? (
          <div className="space-y-1.5">
            <div className="font-medium text-muted-foreground text-xs">{t("Recent autonomous decisions")}</div>
            <div className="max-h-40 space-y-1.5 overflow-y-auto pr-1">
              {decisions.slice(0, 8).map((d) => (
                <div key={`${d.timestamp}-${d.kind}-${d.action}-${d.summary}`} className="rounded border p-2 text-xs">
                  <div className="flex items-center gap-1.5">
                    <Badge variant="outline" className="text-[10px]">
                      {d.kind}
                    </Badge>
                    <span className="font-medium">{d.action}</span>
                    {d.task_id ? <span className="text-muted-foreground">#{d.task_id}</span> : null}
                  </div>
                  <div className="mt-1 truncate text-foreground">{d.summary}</div>
                  {d.rationale ? <div className="mt-0.5 line-clamp-2 text-muted-foreground">{d.rationale}</div> : null}
                </div>
              ))}
            </div>
          </div>
        ) : null}
      </CardContent>
    </Card>
  );
}
