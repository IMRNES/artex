"use client";

import * as React from "react";

import { BoxesIcon, RefreshCwIcon, RotateCcwIcon, ShieldCheckIcon } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { api } from "@/lib/api";
import type { SystemRuntimeStatus } from "@/lib/types";

export function RuntimeArchitectureCard() {
  const [status, setStatus] = React.useState<SystemRuntimeStatus | null>(null);
  const [loading, setLoading] = React.useState(true);

  const load = React.useCallback(async () => {
    setLoading(true);
    try {
      const res = await api.systemRuntime();
      setStatus(res);
    } catch {
      // ignore transient errors
    } finally {
      setLoading(false);
    }
  }, []);

  React.useEffect(() => {
    void load();
  }, [load]);

  const backendName = status?.sandbox.backend || status?.isolation?.backend || "local";
  const sandboxMode = status?.sandbox.mode || "off";

  return (
    <Card className="mb-4 break-inside-avoid md:mb-6">
      <CardHeader>
        <div className="flex items-center justify-between gap-2">
          <CardTitle className="flex items-center gap-2 text-base">
            <BoxesIcon className="size-4" />
            Runtime & Sandbox Architecture
          </CardTitle>
          <Button variant="ghost" size="sm" onClick={() => void load()} disabled={loading} className="h-7 px-2">
            <RefreshCwIcon className={`size-3.5 ${loading ? "animate-spin" : ""}`} />
          </Button>
        </div>
        <CardDescription>
          Live execution isolation, Daytona sandbox runner, and worker auto-restart recovery state.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-3 text-sm">
        <div className="rounded-md border p-3 space-y-2">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="font-medium">Execution Sandbox</span>
            <div className="flex flex-wrap items-center gap-1.5">
              <Badge variant="outline" className="capitalize">
                {backendName}
              </Badge>
              <Badge
                variant="outline"
                className={
                  status?.sandbox.healthy
                    ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-600 dark:text-emerald-400"
                    : "border-amber-500/40 bg-amber-500/10 text-amber-600 dark:text-amber-400"
                }
              >
                {status?.sandbox.healthy
                  ? "Runner Healthy"
                  : sandboxMode === "required"
                    ? "Runner Unavailable"
                    : "Local"}
              </Badge>
            </div>
          </div>
          <div className="grid grid-cols-2 gap-2 text-muted-foreground text-xs">
            <div>
              Mode: <span className="font-mono text-foreground">{sandboxMode}</span>
            </div>
            <div>
              Active workers: <span className="font-mono text-foreground">{status?.sandbox.workers ?? 0}</span>
            </div>
            <div>
              Runner version: <span className="font-mono text-foreground">{status?.sandbox.version || "—"}</span>
            </div>
            <div>
              Daytona egress proxy:{" "}
              <span className="font-mono text-foreground">
                {status?.sandbox.egress_proxy_configured ? "Configured" : "Direct"}
              </span>
            </div>
          </div>
        </div>

        <div className="rounded-md border p-3 space-y-2">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="flex items-center gap-1.5 font-medium">
              <RotateCcwIcon className="size-3.5 text-primary" />
              Worker Auto-Restart & Crash Recovery
            </span>
            <Badge variant="secondary">Clean Restart</Badge>
          </div>
          <p className="text-muted-foreground text-xs leading-relaxed">
            Interrupted workers (deploy SIGTERM or force-shutdown crash) immediately reset to{" "}
            <code className="font-mono">open</code> with a fresh LLM session while preserving PostgreSQL facts, assets,
            and findings.
          </p>
          <div className="flex flex-wrap gap-1.5 text-xs">
            <Badge variant="outline" className="gap-1">
              <ShieldCheckIcon className="size-3 text-emerald-500" />
              Deploy Clean Reset: {status?.worker_recovery.clean_restart_on_deploy ? "Active" : "Off"}
            </Badge>
            <Badge variant="outline" className="gap-1">
              Force-Shutdown Journal:{" "}
              {status?.worker_recovery.force_shutdown_journal ? "Active (flock)" : "TTL Fallback"}
            </Badge>
          </div>
        </div>

        <p className="text-muted-foreground text-xs">
          Recon &amp; scan tools (<code className="font-mono">port_scan</code>,{" "}
          <code className="font-mono">dir_scan</code>, <code className="font-mono">web_screenshot</code>,{" "}
          <code className="font-mono">dns_lookup</code>, <code className="font-mono">tls_inspect</code>,{" "}
          <code className="font-mono">waf_detect</code>) execute inside the sandbox with{" "}
          <code className="font-mono">/workspace</code> confinement.
        </p>
      </CardContent>
    </Card>
  );
}
