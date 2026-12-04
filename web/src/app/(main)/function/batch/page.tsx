"use client";

// batch/page.tsx — Batch asset penetration: multi-target input → automatic fingerprinting → one AI task per target → progress rollup
import React from "react";

import Link from "next/link";

import {
  AlertTriangleIcon,
  BugIcon,
  CheckCircleIcon,
  ChevronRightIcon,
  LayersIcon,
  PlayIcon,
  RefreshCw,
  TargetIcon,
} from "lucide-react";

import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { apiFetch } from "@/lib/api-fetch";

interface BatchTarget {
  url: string;
  fingerprint?: string;
  task_id?: number;
  status: string;
}

interface Campaign {
  id: number;
  name: string;
  status: string;
  targets: BatchTarget[];
  created_at: string;
}

interface CampaignDetail {
  id: number;
  name: string;
  status: string;
  targets: BatchTarget[];
  task_details: Record<string, { task_id: number; task_status: string; findings: number; critical: number }>;
  summary: { total_targets: number; done: number; total_findings: number; critical: number };
}

export default function BatchPage() {
  const [campaigns, setCampaigns] = React.useState<Campaign[]>([]);
  const [sel, setSel] = React.useState<CampaignDetail | null>(null);
  const [name, setName] = React.useState("");
  const [targets, setTargets] = React.useState("");
  const [goalTemplate, setGoalTemplate] = React.useState("");
  const [busy, setBusy] = React.useState(false);
  const [msg, setMsg] = React.useState("");

  const load = React.useCallback(async () => {
    try {
      const r = await apiFetch("/batch", {
        headers: { Authorization: `Bearer ${localStorage.getItem("artex_token") || ""}` },
      });
      const j = (await r.json()) as { data?: Campaign[] };
      setCampaigns(j.data || []);
    } catch {
      /* ignore */
    }
  }, []);
  React.useEffect(() => {
    void load();
  }, [load]);

  const create = async () => {
    const list = targets
      .split("\n")
      .map((t) => t.trim())
      .filter((t) => t.startsWith("http"));
    if (list.length === 0) return void alert("Enter at least one URL starting with http");
    setBusy(true);
    setMsg("");
    try {
      const r = await apiFetch("/batch/create", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${localStorage.getItem("artex_token") || ""}`,
        },
        body: JSON.stringify({ name, targets: list, goal_template: goalTemplate || undefined }),
      });
      const j = (await r.json()) as { data?: { campaign_id: number; message: string }; error?: string };
      setMsg(j.data?.message || j.error || "");
      await load();
    } finally {
      setBusy(false);
    }
  };

  const openDetail = async (id: number) => {
    try {
      const r = await apiFetch(`/batch/${id}`, {
        headers: { Authorization: `Bearer ${localStorage.getItem("artex_token") || ""}` },
      });
      const j = (await r.json()) as { data?: CampaignDetail };
      setSel(j.data || null);
    } catch {
      /* ignore */
    }
  };

  return (
    <div className="space-y-4 p-4">
      <h1 className="flex items-center gap-2 font-semibold text-xl tracking-tight">
        <LayersIcon className="size-5" /> Batch Asset Penetration
      </h1>

      {/* Create */}
      <Card>
        <CardHeader className="pb-2">
          <CardTitle className="text-sm">Create Batch Campaign</CardTitle>
        </CardHeader>
        <CardContent className="space-y-2 text-sm">
          <Input
            placeholder="Campaign name (optional; generated automatically by default)"
            value={name}
            onChange={(e) => setName(e.target.value)}
          />
          <textarea
            className="h-32 w-full rounded border bg-transparent p-2 font-mono text-xs"
            placeholder={
              "One target URL per line:\nhttp://target1.example.com\nhttp://target2.example.com:8080\nhttps://target3.example.com/admin"
            }
            value={targets}
            onChange={(e) => setTargets(e.target.value)}
          />
          <textarea
            className="h-20 w-full rounded border bg-transparent p-2 text-xs"
            placeholder={
              "Goal template (optional; {URL} and {FINGERPRINT} will be replaced):\nPerform a penetration test on {URL}. Fingerprint: {FINGERPRINT}\nPrioritize checking for unauthorized access/default credentials."
            }
            value={goalTemplate}
            onChange={(e) => setGoalTemplate(e.target.value)}
          />
          <Button onClick={create} disabled={busy || !targets.trim()}>
            <PlayIcon className="mr-1 size-4" />{" "}
            {busy ? "Creating… (fingerprinting + task generation)" : "Create Batch Campaign"}
          </Button>
          {msg && <div className="rounded border bg-muted/30 p-2 text-xs">{msg}</div>}
        </CardContent>
      </Card>

      {/* Campaign list */}
      <Card>
        <CardHeader className="flex flex-row items-center justify-between py-2">
          <CardTitle className="text-sm">Campaigns ({campaigns.length})</CardTitle>
          <Button variant="outline" size="sm" onClick={load}>
            <RefreshCw className="size-3.5" />
          </Button>
        </CardHeader>
        <CardContent className="space-y-2">
          {campaigns.length === 0 && (
            <div className="py-6 text-center text-muted-foreground text-sm">No campaigns yet</div>
          )}
          {campaigns.map((c) => {
            let statusCls = "bg-muted text-muted-foreground";
            if (c.status === "done") statusCls = "bg-green-500/15 text-green-600";
            else if (c.status === "created") statusCls = "bg-blue-500/15 text-blue-500";
            return (
              <button
                type="button"
                key={c.id}
                className="flex w-full cursor-pointer items-center gap-2 rounded border p-2 text-left hover:bg-muted/40"
                onClick={() => openDetail(c.id)}
              >
                <span className="font-medium">{c.name}</span>
                <span className="rounded bg-muted px-1.5 text-xs">{(c.targets || []).length} targets</span>
                <span className={`rounded px-1.5 text-xs ${statusCls}`}>{c.status}</span>
                <span className="ml-auto text-muted-foreground text-xs">{c.created_at}</span>
                <ChevronRightIcon className="size-4 opacity-40" />
              </button>
            );
          })}
        </CardContent>
      </Card>

      {/* Campaign detail */}
      {sel && (
        <Card>
          <CardHeader className="flex flex-row items-center justify-between py-2">
            <CardTitle className="text-sm">{sel.name} — Details</CardTitle>
            <Button variant="outline" size="sm" onClick={() => setSel(null)}>
              Collapse
            </Button>
          </CardHeader>
          <CardContent className="space-y-3">
            {/* Rollup */}
            <div className="flex flex-wrap gap-2 text-sm">
              <span className="rounded border px-2 py-1">
                <TargetIcon className="mr-1 inline size-3.5" />
                {sel.summary.total_targets} targets
              </span>
              <span className="rounded border px-2 py-1">
                <CheckCircleIcon className="mr-1 inline size-3.5 text-green-500" />
                {sel.summary.done} completed
              </span>
              <span className="rounded border px-2 py-1">
                <BugIcon className="mr-1 inline size-3.5 text-red-500" />
                {sel.summary.total_findings} findings
              </span>
              {sel.summary.critical > 0 && (
                <span className="rounded border border-red-500/40 bg-red-500/10 px-2 py-1 text-red-600">
                  <AlertTriangleIcon className="mr-1 inline size-3.5" />
                  {sel.summary.critical} critical
                </span>
              )}
            </div>

            {/* Target progress table */}
            <table className="w-full text-xs">
              <thead>
                <tr className="border-b text-left text-muted-foreground">
                  <th className="py-1.5">Target</th>
                  <th>Fingerprint</th>
                  <th>Task</th>
                  <th>Status</th>
                  <th>Findings</th>
                  <th className="w-20">Actions</th>
                </tr>
              </thead>
              <tbody>
                {sel.targets.map((t) => {
                  const td = t.task_id ? sel.task_details[String(t.task_id)] : null;
                  let taskStatusCls = "bg-muted text-muted-foreground";
                  if (td?.task_status === "done") taskStatusCls = "bg-green-500/15 text-green-600";
                  else if (td?.task_status === "running") taskStatusCls = "animate-pulse bg-blue-500/15 text-blue-500";
                  return (
                    <tr key={`${t.url}-${t.task_id ?? ""}`} className="border-border/40 border-b">
                      <td className="py-1 font-mono text-blue-500">{t.url}</td>
                      <td className="text-muted-foreground">{t.fingerprint || "—"}</td>
                      <td>{t.task_id ? `#${t.task_id}` : "—"}</td>
                      <td>
                        <span className={`rounded px-1.5 ${taskStatusCls}`}>{td?.task_status || t.status}</span>
                      </td>
                      <td>
                        {td && td.findings > 0 && <span className="text-red-500">{td.findings}</span>}
                        {td && td.critical > 0 && <span className="ml-1 font-bold text-red-600">⚠{td.critical}</span>}
                      </td>
                      <td>
                        {t.task_id && (
                          <Link
                            href={`/function/tasks/detail?id=${t.task_id}`}
                            className="text-blue-400 hover:underline"
                          >
                            Details <ChevronRightIcon className="inline size-3" />
                          </Link>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </CardContent>
        </Card>
      )}
    </div>
  );
}
