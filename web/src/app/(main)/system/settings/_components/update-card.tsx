"use client";

import * as React from "react";

import {
  CheckCircle2Icon,
  DownloadIcon,
  ExternalLinkIcon,
  RefreshCwIcon,
  RotateCcwIcon,
  TriangleAlertIcon,
} from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Progress } from "@/components/ui/progress";
import { api, sseConnect } from "@/lib/api";
import { apiFetch } from "@/lib/api-fetch";
import type { UpdateCheck, UpdateProgress } from "@/lib/types";

/** How long to wait for a new version to come up. One upgrade restarts the process three
 *  times (stage → swap → new version), each taking seconds; three minutes covers slow disks
 *  and Docker container recreation. */
const RESTART_TIMEOUT_MS = 180_000;

function humanSize(n?: number): string {
  if (!n || n <= 0) return "";
  const units = ["B", "KB", "MB", "GB"];
  let v = n;
  let i = 0;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i++;
  }
  return `${v.toFixed(i === 0 ? 0 : 1)} ${units[i]}`;
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

export function UpdateCard() {
  const [info, setInfo] = React.useState<UpdateCheck | null>(null);
  const [checking, setChecking] = React.useState(true);
  const [progress, setProgress] = React.useState<UpdateProgress | null>(null);
  // Kept apart from progress: once staging finishes the process is gone and the SSE stream drops, so switch to polling /api/health.
  const [restarting, setRestarting] = React.useState(false);
  const [busy, setBusy] = React.useState(false);

  // quiet also decides whether to bypass the backend cache: the automatic check on page entry uses the cache (the topbar just queried),
  // while a manual "Check for updates" forces a refetch, otherwise a just-published version stays invisible until the cache expires.
  const check = React.useCallback((quiet = false) => {
    setChecking(true);
    api
      .checkUpdate(!quiet)
      .then((r) => {
        setInfo(r);
        if (!quiet) {
          if (r.error) toast.error(`Update check failed: ${r.error}`);
          else if (r.has_update) toast.success(`Version ${r.latest} is available`);
          else if (r.comparable) toast.success("Already up to date");
        }
      })
      .catch((e) => {
        if (!quiet) toast.error(`Update check failed: ${(e as Error).message}`);
      })
      .finally(() => setChecking(false));
  }, []);

  React.useEffect(() => {
    check(true);
  }, [check]);

  // Poll /api/health until the version number changes.
  //
  // The test must be "the version changed", not "it responds": during the swap the old
  // version comes up briefly (only to put forang.new in place, then exits), so connectivity alone reads as false success.
  const waitForNewVersion = React.useCallback(async (fromVersion: string) => {
    setRestarting(true);
    const deadline = Date.now() + RESTART_TIMEOUT_MS;
    while (Date.now() < deadline) {
      await sleep(2000);
      try {
        const r = await apiFetch("/health", { cache: "no-store" });
        if (r.ok) {
          const j = (await r.json()) as { version?: string };
          if (j.version && j.version !== fromVersion) {
            toast.success(`Updated to ${j.version}, reloading the page`);
            await sleep(800);
            window.location.reload();
            return;
          }
        }
      } catch {
        // Unreachable during the restart window is expected; keep polling.
      }
    }
    setRestarting(false);
    toast.error(
      "Timed out waiting for the service to restart. Check the backend log, or confirm forang was started through start.sh / start.bat.",
    );
  }, []);

  // Subscribe to update progress. SSE bypasses Next's /api rewrite (that layer buffers, so events never surface).
  const openStream = React.useCallback(
    (fromVersion: string) => {
      let es: Awaited<ReturnType<typeof sseConnect>> | null = null;
      let cancelled = false;
      void sseConnect("/api/update/stream").then((s) => {
        if (cancelled) {
          s.close();
          return;
        }
        es = s;
        s.onmessage = (ev) => {
          let p: UpdateProgress;
          try {
            p = JSON.parse(ev.data) as UpdateProgress;
          } catch {
            return;
          }
          setProgress(p);
          if (p.phase === "failed") {
            s.close();
            setBusy(false);
            toast.error(`Update failed: ${p.error || p.message}`);
            return;
          }
          if (p.phase === "staged") {
            s.close();
            void waitForNewVersion(fromVersion);
          }
        };
        s.onerror = () => {
          // SSE always drops when the process exits. If we already entered the wait-for-restart
          // phase that is normal; the /api/health poll decides from there.
          s.close();
        };
      });
      return () => {
        cancelled = true;
        es?.close();
      };
    },
    [waitForNewVersion],
  );

  const doUpdate = () => {
    if (!info) return;
    const from = info.current;
    const ok = window.confirm(
      `Update to ${info.latest}?\n\n` +
        "The update restarts the program and interrupts running tasks.\n" +
        (info.mode === "docker"
          ? "\nNote: an in-container update replaces only the program, not the playwright / nmap toolchain baked into the image; " +
            "if the new version needs new tools, use docker compose pull instead."
          : ""),
    );
    if (!ok) return;

    setBusy(true);
    setProgress({ phase: "downloading", percent: 0, message: "Preparing…" });
    const closeStream = openStream(from);
    api.applyUpdate().catch((e) => {
      closeStream();
      setBusy(false);
      setProgress(null);
      toast.error(`Failed to start the update: ${(e as Error).message}`);
    });
  };

  const doRollback = () => {
    if (!info) return;
    if (
      !window.confirm(
        "Roll back to the previous version?\n\nThe program restarts and running tasks are interrupted.\nNote: the database schema does not roll back, so the older version may not understand data written by the newer one.",
      )
    )
      return;
    const from = info.current;
    setBusy(true);
    api
      .rollbackUpdate()
      .then(() => {
        toast.success("Switched to the previous version, restarting…");
        void waitForNewVersion(from);
      })
      .catch((e) => {
        setBusy(false);
        toast.error(`Rollback failed: ${(e as Error).message}`);
      });
  };

  const phase = progress?.phase;
  const showProgress = busy || restarting;
  // Only the download phase yields a real percentage (from Content-Length). Verify, extract and
  // wait-for-restart have unknown duration, so the bar fills and pulses to say "working, ETA unknown".
  const downloading = !restarting && phase === "downloading";
  const pct = downloading ? Math.max(progress?.percent ?? 0, 0) : 100;

  return (
    // The settings page is a multi-column masonry layout, so each card owns its row gap and must not break across columns (see page.tsx).
    <Card className="mb-4 break-inside-avoid md:mb-6">
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-base">
          <DownloadIcon className="size-4" />
          Version &amp; updates
        </CardTitle>
        <CardDescription>
          Check GitHub for a new version and install it. Updating restarts the program and interrupts running tasks.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        <div className="flex flex-wrap items-center gap-2 text-sm">
          <span className="text-muted-foreground">Current version</span>
          <Badge variant="secondary" className="font-mono">
            {info?.current ?? "…"}
          </Badge>
          {info && (
            <>
              <Badge variant="outline" className="font-mono">
                {info.os}/{info.arch}
              </Badge>
              <Badge variant="outline">{info.mode === "docker" ? "Docker" : "Standalone"}</Badge>
            </>
          )}
          {info?.latest && (
            <>
              <span className="text-muted-foreground">Latest version</span>
              <Badge variant={info.has_update ? "default" : "secondary"} className="font-mono">
                {info.latest}
              </Badge>
            </>
          )}
          {info?.html_url && (
            <a
              href={info.html_url}
              target="_blank"
              rel="noreferrer"
              className="inline-flex items-center gap-1 text-muted-foreground text-xs underline-offset-4 hover:underline"
            >
              Release notes <ExternalLinkIcon className="size-3" />
            </a>
          )}
        </div>

        {info?.boot_notice && (
          <p className="flex items-start gap-2 rounded-md border border-amber-500/40 bg-amber-500/10 p-2 text-amber-700 text-xs dark:text-amber-400">
            <TriangleAlertIcon className="mt-0.5 size-3.5 shrink-0" />
            {info.boot_notice}
          </p>
        )}

        {info?.error && (
          <p className="flex items-start gap-2 rounded-md border border-destructive/40 bg-destructive/10 p-2 text-destructive text-xs">
            <TriangleAlertIcon className="mt-0.5 size-3.5 shrink-0" />
            Cannot reach GitHub: {info.error} Configure a global proxy above and retry.
          </p>
        )}

        {info && !info.comparable && info.reason && <p className="text-muted-foreground text-xs">{info.reason}</p>}

        {info?.has_update && info.asset_available === false && (
          <p className="flex items-start gap-2 rounded-md border border-destructive/40 bg-destructive/10 p-2 text-destructive text-xs">
            <TriangleAlertIcon className="mt-0.5 size-3.5 shrink-0" />
            {info.latest} ships no asset for {info.os}/{info.arch} (missing {info.asset}), so it cannot be installed
            automatically.
          </p>
        )}

        {info?.has_update && info.asset_available !== false && (
          <p className="text-muted-foreground text-xs">
            Will download <span className="font-mono">{info.asset}</span>
            {info.size ? ` (${humanSize(info.size)})` : ""}. It is SHA256-verified and smoke-tested before replacing
            anything; on failure the current version is kept.
          </p>
        )}

        {info && !info.has_update && info.comparable && !info.error && (
          <p className="flex items-center gap-2 text-muted-foreground text-xs">
            <CheckCircle2Icon className="size-3.5 text-emerald-600" />
            Already on the latest version.
          </p>
        )}

        {info?.mode === "docker" && info.has_update && (
          <p className="text-muted-foreground text-xs">
            Under Docker an update replaces only the program, not the playwright / nmap toolchain in the image,
            <span className="font-mono"> docker compose up -d </span>
            and recreating the container reverts to the image's bundled version. To upgrade the image too, run
            <span className="font-mono"> docker compose pull artex &amp;&amp; docker compose up -d artex</span>.
          </p>
        )}

        {showProgress && (
          <div className="space-y-1.5">
            <Progress value={pct} className={downloading ? undefined : "animate-pulse"} />
            <p className="text-muted-foreground text-xs">
              {restarting ? "Restarting to apply the new version — the page refreshes itself…" : progress?.message}
            </p>
          </div>
        )}

        <div className="flex flex-wrap gap-2">
          <Button variant="outline" size="sm" onClick={() => check(false)} disabled={checking || busy || restarting}>
            <RefreshCwIcon className={checking ? "size-4 animate-spin" : "size-4"} />
            Check for updates
          </Button>
          <Button
            size="sm"
            onClick={doUpdate}
            disabled={busy || restarting || !info?.has_update || info?.asset_available === false}
          >
            <DownloadIcon className="size-4" />
            {(() => {
              if (info?.has_update) return `Update to ${info.latest}`;
              if (info?.comparable && !info?.error) return "Up to date";
              return "Update now";
            })()}
          </Button>
          {info?.has_backup && (
            <Button variant="ghost" size="sm" onClick={doRollback} disabled={busy || restarting}>
              <RotateCcwIcon className="size-4" />
              Roll back to previous version
            </Button>
          )}
        </div>

        <p className="text-muted-foreground text-xs">
          One-click update relies on a supervisor script to restart the program. Start FORANG through{" "}
          <span className="font-mono">start.sh</span> (<span className="font-mono"> start.bat</span> on Windows); when
          you run the forang binary directly, nothing restarts it after it exits.
        </p>
      </CardContent>
    </Card>
  );
}
