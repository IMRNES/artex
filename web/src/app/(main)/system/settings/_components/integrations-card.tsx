"use client";

// Platform integration cards (sentinel port batch): asset survey (FOFA/Quake/Hunter), webhook
// notifications, Tavily key pool, supervisor strategy, intercept prefix allowlist. Each loads
// independently so none blocks another.
import * as React from "react";

import { BellRingIcon, EyeIcon, FlaskConicalIcon, GlobeIcon, KeySquareIcon, ShieldCheckIcon } from "lucide-react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { api, http } from "@/lib/api";
import type { SurveyPlatform, TavilyKeyRow } from "@/lib/types";

const PLATFORMS: [string, string][] = [
  ["fofa", "FOFA"],
  ["quake", "360 Quake"],
  ["hunter", "QiAnXin Hunter"],
];
const STRATEGIES: [string, string][] = [
  ["steady", "Steady delivery"],
  ["validation", "Vulnerability validation"],
  ["offensive", "Red-team push"],
  ["stealth", "Low noise"],
  ["guarded", "Avoid dangerous endpoints"],
];

function SurveyCard() {
  const [cfg, setCfg] = React.useState<Record<string, SurveyPlatform>>({});
  const [keys, setKeys] = React.useState<Record<string, string>>({});
  const [bases, setBases] = React.useState<Record<string, string>>({});
  const [testing, setTesting] = React.useState("");

  const load = React.useCallback(() => {
    api
      .surveyConfig()
      .then((r) => {
        setCfg(r);
        const k: Record<string, string> = {};
        const b: Record<string, string> = {};
        for (const [p] of PLATFORMS) {
          k[p] = "";
          b[p] = r[p]?.base_url ?? "";
        }
        setKeys(k);
        setBases(b);
      })
      .catch(() => undefined);
  }, []);
  React.useEffect(() => {
    load();
  }, [load]);

  const save = (p: string, enabled: boolean) => {
    api
      .surveySet(p, { enabled, key: keys[p] || undefined, base_url: bases[p] ?? "" })
      .then((v) => {
        setCfg((c) => ({ ...c, [p]: v }));
        setKeys((k) => ({ ...k, [p]: "" }));
        toast.success(`Saved ${p} (verified automatically)`);
      })
      .catch((e) => toast.error(e.message));
  };
  const test = (p: string) => {
    setTesting(p);
    api
      .surveyTest(p, keys[p] ?? "", bases[p] ?? "")
      .then((r) => {
        if (r.ok) toast.success(`${p} verified: ${r.quota}`);
        else toast.error(`${p} verification failed: ${r.error}`);
        load();
      })
      .catch((e) => toast.error(e.message))
      .finally(() => setTesting(""));
  };

  return (
    <Card className="mb-4 break-inside-avoid md:mb-6">
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-base">
          <GlobeIcon className="size-4" />
          Asset survey
        </CardTitle>
        <CardDescription>
          Public asset survey through FOFA / 360 Quake / QiAnXin Hunter. Only a platform that is enabled, has a key and
          passed verification gets its fofa_search / quake_search / hunter_search tool mounted for the agent. Raw
          responses land in evidence/survey/, including failures (a failure still burns quota). BaseURL accepts a
          reverse-proxy prefix.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        {PLATFORMS.map(([p, label]) => {
          const c = cfg[p];
          return (
            <div key={p} className="rounded-md border p-3">
              <div className="mb-2 flex items-center justify-between">
                <div className="flex items-center gap-2 font-medium text-sm">
                  {label}
                  {c && (
                    <span className={`text-xs ${c.usable ? "text-green-600" : "text-muted-foreground"}`}>
                      {(() => {
                        if (c.usable) return `Ready · ${c.status_quota || "verified"}`;
                        if (!c.has_key) return "Not configured";
                        if (c.status_ok) return "Verified (disabled)";
                        return `Not verified${c.status_error ? `: ${c.status_error.slice(0, 40)}` : ""}`;
                      })()}
                    </span>
                  )}
                </div>
                <div className="flex items-center gap-2">
                  <Button variant="outline" size="sm" disabled={testing === p} onClick={() => test(p)}>
                    {testing === p ? "Verifying…" : "Verify"}
                  </Button>
                  <Switch checked={!!c?.enabled} onCheckedChange={(v) => save(p, v)} />
                </div>
              </div>
              <div className="grid gap-2 sm:grid-cols-2">
                <div>
                  <Label className="text-xs">
                    API Key{c?.has_key ? ` (stored …${c.key_tail}; leave blank to keep)` : ""}
                  </Label>
                  <Input
                    type="password"
                    value={keys[p] ?? ""}
                    onChange={(e) => setKeys((k) => ({ ...k, [p]: e.target.value }))}
                    placeholder={c?.has_key ? "Leave blank to keep" : "Paste the platform API key"}
                  />
                </div>
                <div>
                  <Label className="text-xs">
                    BaseURL (optional reverse-proxy prefix; blank uses the official host)
                  </Label>
                  <Input
                    value={bases[p] ?? ""}
                    onChange={(e) => setBases((b) => ({ ...b, [p]: e.target.value }))}
                    placeholder={`https://your-proxy/${p}`}
                  />
                </div>
              </div>
              {c?.syntax && <p className="mt-1 text-muted-foreground text-xs">Syntax: {c.syntax}</p>}
              <Button size="sm" variant="outline" className="mt-2" onClick={() => save(p, !!c?.enabled)}>
                Save
              </Button>
            </div>
          );
        })}
      </CardContent>
    </Card>
  );
}

function NotifyCard() {
  // 2026-11-23: the old DingTalk / Feishu webhook config is retired. It ran parallel to the new
  // notification centre (/system/notify), which caused config drift — a webhook saved here while
  // tests and pushes went through the other system. This card now only points at the new centre;
  // the legacy settings.notify.config key is no longer read.
  return (
    <Card className="mb-4 break-inside-avoid md:mb-6">
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-base">
          <BellRingIcon className="size-4" />
          Notification push
        </CardTitle>
        <CardDescription>
          High-severity finding approvals, pending operations and similar events pushed to DingTalk / Feishu / WeCom /
          Telegram / email
        </CardDescription>
      </CardHeader>
      <CardContent>
        <Button size="sm" onClick={() => (window.location.href = "/system/notify")}>
          Configure channels in the notification centre
        </Button>
      </CardContent>
    </Card>
  );
}

function TavilyPoolCard() {
  const [keys, setKeys] = React.useState<TavilyKeyRow[]>([]);
  const [draft, setDraft] = React.useState({ label: "", key: "" });
  const load = React.useCallback(() => {
    api
      .tavilyPool()
      .then((r) => setKeys(r.keys ?? []))
      .catch(() => undefined);
  }, []);
  React.useEffect(() => {
    load();
  }, [load]);

  const save = (list: { id: string; label: string; key?: string; enabled: boolean }[]) =>
    api
      .tavilyPoolSet(list)
      .then(() => {
        load();
        toast.success("Key pool saved");
      })
      .catch((e) => toast.error(e.message));
  const add = () => {
    if (!draft.key.trim()) return toast.warning("Enter a key");
    const next: { id: string; label: string; key?: string; enabled: boolean }[] = keys.map((k) => ({
      id: k.id,
      label: k.label,
      enabled: k.enabled,
    }));
    next.push({ id: "", label: draft.label || `Key ${keys.length + 1}`, key: draft.key.trim(), enabled: true });
    setDraft({ label: "", key: "" });
    void save(next);
  };

  return (
    <Card className="mb-4 break-inside-avoid md:mb-6">
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-base">
          <KeySquareIcon className="size-4" />
          Tavily key pool
        </CardTitle>
        <CardDescription>
          Multiple keys are picked by remaining quota (60s /usage cache, 401/403 drops the key automatically). Also
          select the tavily backend under "Web search"; a web_extract body-fetch tool is provided alongside. The SDK
          never switches key mid-call.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-2">
        {keys.map((k, i) => (
          <div key={k.id || i} className="flex items-center gap-2 rounded-md border p-2 text-sm">
            <Switch
              checked={k.enabled}
              onCheckedChange={(v) =>
                save(
                  keys.map((x, j) =>
                    j === i
                      ? { id: x.id, label: x.label, enabled: v }
                      : { id: x.id, label: x.label, enabled: x.enabled },
                  ),
                )
              }
            />
            <span className="font-medium">{k.label}</span>
            <span className="text-muted-foreground text-xs">…{k.key_tail}</span>
            {k.usage && (
              <span className={`text-xs ${k.usage.dead ? "text-red-500" : "text-muted-foreground"}`}>
                {(() => {
                  if (k.usage.dead) return "Key invalid";
                  if (k.usage.remaining > 1e12) return "Unlimited";
                  return `${Math.round(k.usage.remaining)} left`;
                })()}
              </span>
            )}
            <Button
              variant="ghost"
              size="sm"
              className="ml-auto text-destructive"
              onClick={() =>
                save(keys.filter((_, j) => j !== i).map((x) => ({ id: x.id, label: x.label, enabled: x.enabled })))
              }
            >
              Delete
            </Button>
          </div>
        ))}
        <div className="grid gap-2 sm:grid-cols-[1fr_2fr_auto]">
          <Input
            placeholder="Label (e.g. primary)"
            value={draft.label}
            onChange={(e) => setDraft({ ...draft, label: e.target.value })}
          />
          <Input
            type="password"
            placeholder="tvly-…"
            value={draft.key}
            onChange={(e) => setDraft({ ...draft, key: e.target.value })}
          />
          <Button size="sm" onClick={add}>
            Add
          </Button>
        </div>
      </CardContent>
    </Card>
  );
}

function SupervisorStrategyCard() {
  const [strategy, setStrategy] = React.useState("steady");
  const [cfg, setCfg] = React.useState<{
    enabled: boolean;
    strategy: string;
    interval_sec: number;
    min_actions: number;
  } | null>(null);
  React.useEffect(() => {
    http<NonNullable<typeof cfg>>("/supervisor/config")
      .then((d) => {
        setStrategy(d.strategy ?? "steady");
        setCfg(d);
      })
      .catch(() => undefined);
  }, []);
  const save = (s: string) => {
    if (!cfg) return;
    return http<NonNullable<typeof cfg>>("/supervisor/config", {
      method: "PUT",
      body: JSON.stringify({ ...cfg, strategy: s }),
    })
      .then((saved) => {
        setCfg(saved);
        setStrategy(saved.strategy);
        toast.success(`Supervisor strategy switched: ${saved.strategy}`);
      })
      .catch((error) => toast.error(error.message));
  };
  return (
    <Card className="mb-4 break-inside-avoid md:mb-6">
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-base">
          <EyeIcon className="size-4" />
          Supervisor strategy
        </CardTitle>
        <CardDescription>
          Operating strategy for supervisor mode (a second LLM watching the tool stream): it keeps a rolling
          tested/excluded list, judges from a redacted digest whether work is spinning, and injects suggestions.
        </CardDescription>
      </CardHeader>
      <CardContent className="flex flex-wrap gap-2">
        {STRATEGIES.map(([v, l]) => (
          <Button
            key={v}
            size="sm"
            variant={strategy === v ? "default" : "outline"}
            onClick={() => save(v)}
            disabled={!cfg}
          >
            {l}
          </Button>
        ))}
      </CardContent>
    </Card>
  );
}

function PrefixCard() {
  const [v, setV] = React.useState("");
  React.useEffect(() => {
    api
      .interceptPrefixes()
      .then((r) => setV(r.prefixes ?? ""))
      .catch(() => undefined);
  }, []);
  const save = () =>
    api
      .interceptPrefixesSet(v)
      .then(() => toast.success("Prefix allowlist saved"))
      .catch((e) => toast.error(e.message));
  return (
    <Card className="mb-4 break-inside-avoid md:mb-6">
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-base">
          <ShieldCheckIcon className="size-4" />
          Command prefix allowlist
        </CardTitle>
        <CardDescription>
          Comma-separated first words (e.g. nmap,nuclei,httpx). When no rule matches and the command is not compound (no
          &amp;&amp;/||/;/pipe/substitution), it runs without AI approval.
        </CardDescription>
      </CardHeader>
      <CardContent className="flex gap-2">
        <Input value={v} onChange={(e) => setV(e.target.value)} placeholder="nmap,nuclei,httpx,subfinder" />
        <Button size="sm" onClick={save}>
          Save
        </Button>
      </CardContent>
    </Card>
  );
}

export function IntegrationsCards() {
  return (
    <>
      <SurveyCard />
      <SupervisorStrategyCard />
      <NotifyCard />
      <TavilyPoolCard />
      <PrefixCard />
    </>
  );
}

export { FlaskConicalIcon };
