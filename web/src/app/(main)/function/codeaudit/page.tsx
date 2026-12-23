"use client";

// codeaudit/page.tsx — Source code audit: upload a source ZIP (XHR progress bar, large archives supported) → one-click audit task.
// Inside an audit task the agent only reads source (Read/Grep/Glob); the tool surface is narrowed per task: no egress, no command execution.
import * as React from "react";

import Link from "next/link";

import { FileCode2Icon, FolderArchiveIcon, GitBranchIcon, Loader2Icon, Trash2Icon, UploadIcon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { api } from "@/lib/api";
import { apiUpload, errorMessage } from "@/lib/api-fetch";
import type { CodeUpload } from "@/lib/types";
import { cn } from "@/lib/utils";

function fmtSize(n: number): string {
  if (n >= 1 << 30) return `${(n / (1 << 30)).toFixed(2)} GB`;
  if (n >= 1 << 20) return `${(n / (1 << 20)).toFixed(1)} MB`;
  if (n >= 1 << 10) return `${(n / (1 << 10)).toFixed(1)} KB`;
  return `${n} B`;
}

export default function CodeAuditPage() {
  const [uploads, setUploads] = React.useState<CodeUpload[]>([]);
  const [file, setFile] = React.useState<File | null>(null);
  const [progress, setProgress] = React.useState(-1); // -1=idle, 0-100=uploading
  const [repoUrl, setRepoUrl] = React.useState("");
  const [cloning, setCloning] = React.useState(false);
  const [focus, setFocus] = React.useState("");
  const [creating, setCreating] = React.useState("");

  const load = React.useCallback(() => {
    api
      .codeUploadsList()
      .then(setUploads)
      .catch(() => undefined);
  }, []);
  React.useEffect(() => {
    load();
  }, [load]);

  const upload = async () => {
    if (!file) return;
    setProgress(0);
    const fd = new FormData();
    fd.append("file", file);
    try {
      const response = await apiUpload("/codeaudit/upload", fd, setProgress);
      if (!response.ok) throw new Error(await errorMessage(response, `Upload failed (HTTP ${response.status})`));
      const result = (await response.json()) as CodeUpload;
      toast.success(`Extracted ${result.file_count} files (${fmtSize(result.total_bytes)})`);
      setFile(null);
      load();
    } catch (error) {
      toast.error(error instanceof Error ? error.message : "Upload failed");
    } finally {
      setProgress(-1);
    }
  };

  const cloneRepo = async () => {
    const trimmed = repoUrl.trim();
    if (!trimmed) return;
    setCloning(true);
    try {
      const result = await api.codeAuditCloneRepo(trimmed);
      toast.success(`Cloned ${result.filename} (${result.file_count} files / ${fmtSize(result.total_bytes)})`);
      setRepoUrl("");
      load();
    } catch (error) {
      toast.error(error instanceof Error ? error.message : "Clone failed");
    } finally {
      setCloning(false);
    }
  };

  const createTask = (u: CodeUpload) => {
    setCreating(u.id);
    api
      .codeAuditCreateTask(u.id, focus)
      .then((r) => {
        toast.success(`Audit task #${r.task_id} created and started`);
        load();
      })
      .catch((e) => toast.error(e.message))
      .finally(() => setCreating(""));
  };

  const open = uploads.filter((u) => !u.task_id);
  const used = uploads.filter((u) => u.task_id);

  return (
    <div className="flex min-w-0 flex-1 flex-col gap-4 p-4 sm:p-6">
      <div>
        <h1 className="flex items-center gap-2 font-semibold text-lg">
          <FileCode2Icon className="size-5" /> Source Code Audit
        </h1>
        <p className="text-muted-foreground text-sm">
          Upload a source ZIP for an AI-powered static audit: endpoint inventory and authorization checks, SQL injection
          / command execution / unauthorized access / path traversal / hard-coded credentials, Each finding includes a
          file:line reference and code snippet. Audit tasks do not access the network or execute commands; all
          conclusions are supported by source-code evidence.
        </p>
      </div>

      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-base">
            <GitBranchIcon className="size-4" /> Clone Public Git Repository
          </CardTitle>
          <CardDescription>
            Shallow-clone a public HTTPS repository (GitHub, GitLab, Bitbucket, Codeberg, or any HTTPS *.git URL) into
            the local workspace for static code audit / bug bounty research. `.git` metadata and symlinks are stripped.
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-3">
          <div className="flex flex-wrap items-end gap-3">
            <div className="min-w-64 flex-1">
              <Label className="text-xs">Public Repository URL</Label>
              <Input
                className="mt-1"
                placeholder="https://github.com/owner/repo.git"
                value={repoUrl}
                onChange={(e) => setRepoUrl(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === "Enter" && !cloning && repoUrl.trim()) void cloneRepo();
                }}
              />
            </div>
            <Button onClick={cloneRepo} disabled={!repoUrl.trim() || cloning}>
              {cloning ? (
                <Loader2Icon className="mr-1 size-4 animate-spin" />
              ) : (
                <GitBranchIcon className="mr-1 size-4" />
              )}
              {cloning ? "Cloning…" : "Clone Repository"}
            </Button>
          </div>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-base">
            <FolderArchiveIcon className="size-4" /> Upload Source Package
          </CardTitle>
          <CardDescription>
            ZIP only. Limits: 2 GB upload / 6 GB extracted / 300,000 files. Files are extracted immediately and moved
            into the task directory when a task is created.
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-3">
          <div className="flex flex-wrap items-end gap-3">
            <div className="min-w-64 flex-1">
              <Label className="text-xs">Source ZIP</Label>
              <Input
                type="file"
                accept=".zip"
                onChange={(e) => setFile(e.target.files?.[0] ?? null)}
                className="mt-1"
              />
              {file ? (
                <p className="mt-1 text-muted-foreground text-xs">
                  {file.name} · {fmtSize(file.size)}
                </p>
              ) : null}
            </div>
            <Button onClick={upload} disabled={!file || progress >= 0}>
              {progress >= 0 ? (
                <Loader2Icon className="mr-1 size-4 animate-spin" />
              ) : (
                <UploadIcon className="mr-1 size-4" />
              )}
              {progress >= 0 ? `Uploading ${progress}%` : "Upload and Extract"}
            </Button>
          </div>
          {progress >= 0 ? (
            <div className="h-1.5 w-full overflow-hidden rounded-full bg-muted">
              <div className="h-full bg-primary transition-all" style={{ width: `${progress}%` }} />
            </div>
          ) : null}
          <div>
            <Label className="text-xs">Audit focus (optional; leave blank for a full audit)</Label>
            <Input
              className="mt-1"
              placeholder="e.g., Focus on authorization flaws in order endpoints and payment amount tampering"
              value={focus}
              onChange={(e) => setFocus(e.target.value)}
            />
          </div>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle className="text-base">Sources Awaiting Audit ({open.length})</CardTitle>
          <CardDescription>
            Create an audit task at any time after uploading; uploads persist when you refresh the page.
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-2">
          {open.length === 0 ? (
            <p className="py-6 text-center text-muted-foreground text-sm">
              No source packages awaiting audit. Upload a ZIP to get started.
            </p>
          ) : (
            open.map((u) => (
              <div key={u.id} className="flex flex-wrap items-center gap-3 rounded-md border p-3">
                <div className="min-w-0 flex-1">
                  <p className="truncate font-medium text-sm">{u.filename}</p>
                  <p className="text-muted-foreground text-xs">
                    {u.file_count} files · {fmtSize(u.total_bytes)} · {u.created_at}
                    {u.entries?.length
                      ? ` · Top-level: ${u.entries.slice(0, 5).join(", ")}${u.entries.length > 5 ? "…" : ""}`
                      : ""}
                  </p>
                </div>
                <Button size="sm" disabled={creating === u.id} onClick={() => createTask(u)}>
                  {creating === u.id ? (
                    <Loader2Icon className="mr-1 size-3.5 animate-spin" />
                  ) : (
                    <FileCode2Icon className="mr-1 size-3.5" />
                  )}
                  {creating === u.id ? "Creating…" : "Start Audit"}
                </Button>
                <Button
                  size="sm"
                  variant="ghost"
                  onClick={() =>
                    api
                      .codeUploadDelete(u.id)
                      .then(load)
                      .catch((e) => toast.error(e.message))
                  }
                >
                  <Trash2Icon className="size-3.5" />
                </Button>
              </div>
            ))
          )}
        </CardContent>
      </Card>

      {used.length > 0 ? (
        <Card>
          <CardHeader>
            <CardTitle className="text-base">Audited ({used.length})</CardTitle>
          </CardHeader>
          <CardContent className="space-y-2">
            {used.map((u) => (
              <div key={u.id} className="flex items-center gap-3 rounded-md border p-3">
                <div className="min-w-0 flex-1">
                  <p className="truncate text-sm">{u.filename}</p>
                  <p className="text-muted-foreground text-xs">
                    {u.file_count} files · {fmtSize(u.total_bytes)}
                  </p>
                </div>
                {u.task_id ? (
                  <div className="flex items-center gap-2">
                    <Badge
                      variant="outline"
                      className={cn(
                        "text-[10px]",
                        u.task_status === "done"
                          ? "border-green-500/40 text-green-600"
                          : "border-blue-500/40 text-blue-600",
                      )}
                    >
                      {({ done: "Audit complete", running: "Auditing", failed: "Failed" }[u.task_status ?? ""] ??
                        u.task_status) ||
                        "—"}
                    </Badge>
                    <Link
                      href={`/function/tasks/detail?id=${u.task_id}`}
                      className="text-primary text-sm hover:underline"
                    >
                      #{u.task_id} →
                    </Link>
                  </div>
                ) : null}
              </div>
            ))}
          </CardContent>
        </Card>
      ) : null}
    </div>
  );
}
