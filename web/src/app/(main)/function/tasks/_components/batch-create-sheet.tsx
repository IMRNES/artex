"use client";

// batch-create-sheet.tsx — batch task creation (plain HTML overlay, zero Radix dependencies)
import React from "react";

import Link from "next/link";

import { LayersIcon, Loader2Icon, XIcon } from "lucide-react";

import { Button } from "@/components/ui/button";
import { apiFetch } from "@/lib/api-fetch";

export function BatchCreateSheet({ onCreated }: { onCreated: () => void }) {
  const [open, setOpen] = React.useState(false);
  const [batchName, setBatchName] = React.useState("");
  const [urls, setUrls] = React.useState("");
  const [goalTemplate, setGoalTemplate] = React.useState("");
  const [busy, setBusy] = React.useState(false);
  const [result, setResult] = React.useState("");
  // Task ids from a successful create: the result panel renders clickable links (it used to show only a count and close after 1.5s).
  const [createdIds, setCreatedIds] = React.useState<number[]>([]);

  const urlCount = urls.split("\n").filter((u) => u.trim().startsWith("http")).length;

  const submit = async () => {
    const list = urls
      .split("\n")
      .map((u) => u.trim())
      .filter((u) => u.startsWith("http"));
    if (list.length === 0) return;
    setBusy(true);
    setResult("");
    try {
      const r = await apiFetch("/batch/create", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${localStorage.getItem("artex_token") || ""}`,
        },
        body: JSON.stringify({ name: batchName || undefined, targets: list, goal_template: goalTemplate || undefined }),
      });
      const j = await r.json();
      setResult(j.data?.message || j.error || "");
      if (j.data?.created) {
        const ids = (j.data.targets ?? [])
          .map((t: { task_id?: number }) => t.task_id)
          .filter((id: number | undefined): id is number => typeof id === "number");
        setCreatedIds(ids);
        setUrls("");
        onCreated(); // Parent refreshes the task list; the panel stays open to show clickable task links
      }
    } finally {
      setBusy(false);
    }
  };

  if (!open) {
    return (
      <button
        type="button"
        onClick={() => setOpen(true)}
        className="inline-flex h-8 items-center gap-1.5 rounded-md border px-3 font-medium text-sm transition-colors hover:bg-muted/50"
      >
        <LayersIcon className="h-4 w-4" />
        Batch create
      </button>
    );
  }

  return (
    <div
      role="dialog"
      aria-modal="true"
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4"
      onClick={(e) => {
        if (e.target === e.currentTarget && !busy) setOpen(false);
      }}
      onKeyDown={(e) => {
        if (e.key === "Escape" && !busy) setOpen(false);
      }}
    >
      <div className="w-full max-w-2xl rounded-lg border bg-background p-6 shadow-2xl">
        <div className="mb-4 flex items-center justify-between">
          <div>
            <h2 className="font-semibold text-lg">Batch create tasks</h2>
            <p className="text-muted-foreground text-sm">
              Enter several target URLs; the system fingerprints each one and creates an independent task per target.
            </p>
          </div>
          <button type="button" onClick={() => setOpen(false)} className="rounded p-1 hover:bg-muted">
            <XIcon className="h-4 w-4" />
          </button>
        </div>

        <div className="space-y-4">
          <div>
            <label htmlFor="batch-name" className="mb-1 block font-medium text-sm">
              Batch name
            </label>
            <input
              id="batch-name"
              type="text"
              className="flex h-9 w-full rounded-md border border-input bg-transparent px-3 py-1 text-sm"
              placeholder={`Batch pentest (${urlCount || "N"} targets)`}
              value={batchName}
              onChange={(e) => setBatchName(e.target.value)}
            />
          </div>

          <div>
            <label htmlFor="batch-urls" className="mb-1 block font-medium text-sm">
              Target URLs (one per line, up to 100)
            </label>
            <textarea
              id="batch-urls"
              className="min-h-32 w-full rounded-md border border-input bg-transparent p-2 font-mono text-xs"
              placeholder="http://target1.example.com&#10;http://target2.example.com:8080"
              value={urls}
              onChange={(e) => setUrls(e.target.value)}
            />
            <p className="mt-1 text-muted-foreground text-xs">
              {urlCount > 0
                ? urlCount + (urlCount === 1 ? " valid URL" : " valid URLs")
                : "Enter URLs starting with http"}
            </p>
          </div>

          <div>
            <label htmlFor="batch-goal-template" className="mb-1 block font-medium text-sm">
              Target template (optional)
            </label>
            <textarea
              id="batch-goal-template"
              className="min-h-24 w-full rounded-md border border-input bg-transparent p-2 font-mono text-xs"
              placeholder="Penetration-test the target {URL}. Fingerprint: {FINGERPRINT}"
              value={goalTemplate}
              onChange={(e) => setGoalTemplate(e.target.value)}
            />
            <p className="mt-1 text-muted-foreground text-xs">
              <code className="rounded bg-muted px-1">{"{URL}"}</code> is replaced with the target address,
              <code className="rounded bg-muted px-1">{"{FINGERPRINT}"}</code> is replaced with the fingerprint result
            </p>
          </div>

          {result && (
            <div
              className={`rounded-md border p-2.5 text-sm${
                result.includes("\u2705")
                  ? "border-green-500/40 bg-green-500/10 text-green-600"
                  : "border-red-500/40 bg-red-500/10 text-red-500"
              }`}
            >
              {result}
              {createdIds.length > 0 && (
                <div className="mt-2 flex flex-wrap items-center gap-1.5">
                  {createdIds.map((id) => (
                    <Link
                      key={id}
                      href={`/function/tasks/detail?id=${id}`}
                      className="rounded border border-green-600/30 px-1.5 py-0.5 font-mono text-xs hover:bg-green-600/10"
                    >
                      #{id}
                    </Link>
                  ))}
                  <Button
                    size="sm"
                    variant="outline"
                    className="ml-auto h-7"
                    onClick={() => {
                      setOpen(false);
                      setCreatedIds([]);
                      setResult("");
                    }}
                  >
                    Close
                  </Button>
                </div>
              )}
            </div>
          )}

          <button
            type="button"
            onClick={submit}
            disabled={busy || urlCount === 0}
            className="flex h-10 w-full items-center justify-center gap-2 rounded-md bg-primary font-medium text-primary-foreground text-sm transition-colors hover:bg-primary/90 disabled:opacity-40"
          >
            {busy ? (
              <>
                <Loader2Icon className="h-4 w-4 animate-spin" />
                Creating… (fingerprinting + task generation)
              </>
            ) : (
              <>
                <LayersIcon className="h-4 w-4" />
                Batch create {urlCount} tasks
              </>
            )}
          </button>
        </div>
      </div>
    </div>
  );
}
