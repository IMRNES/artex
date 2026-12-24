"use client";

import * as React from "react";

import Link from "next/link";

import {
  ArrowUpRightIcon,
  BotIcon,
  GlobeIcon,
  HandIcon,
  Loader2Icon,
  PlayIcon,
  RotateCwIcon,
  UndoIcon,
} from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { t } from "@/i18n";
import { api, openSSE } from "@/lib/api";
import { MOCK } from "@/lib/mock/enabled";
import type { SharedBrowserStatus } from "@/lib/types";

const EMPTY_STATUS: SharedBrowserStatus = {
  enabled: true,
  running: false,
  headed: false,
  tabs: [],
  viewed: "",
  operator: false,
  agent: "",
  width: 1280,
  height: 800,
};

export function SharedBrowserCard() {
  const [status, setStatus] = React.useState<SharedBrowserStatus>(EMPTY_STATUS);
  const [frame, setFrame] = React.useState("");
  const [connected, setConnected] = React.useState(false);
  const [busy, setBusy] = React.useState(false);
  const [address, setAddress] = React.useState("");
  const [editingAddress, setEditingAddress] = React.useState(false);

  React.useEffect(() => {
    if (MOCK) return;
    let es: ReturnType<typeof openSSE> | null = null;
    let closed = false;
    const open = () => {
      es = openSSE("/api/browser/stream");
      es.onopen = () => setConnected(true);
      es.onerror = () => setConnected(false);
      es.onmessage = (e) => {
        try {
          const ev = JSON.parse(e.data) as
            | { type: "status"; status: SharedBrowserStatus }
            | { type: "frame"; data: string };
          if (ev.type === "status") setStatus({ ...ev.status, tabs: ev.status.tabs ?? [] });
          else if (ev.type === "frame") setFrame(ev.data);
        } catch {
          /* ignore malformed SSE event */
        }
      };
    };
    api
      .browserStatus()
      .then((s) => {
        if (closed) return;
        setStatus({ ...s, tabs: s.tabs ?? [] });
        if (s.enabled) {
          open();
          if (!s.running) {
            void api
              .browserStart()
              .then((started) => {
                if (!closed && started) setStatus({ ...started, tabs: started.tabs ?? [] });
              })
              .catch(() => {
                /* status error is shown via SSE */
              });
          }
        }
      })
      .catch(() => {
        /* ignore transient dashboard load error */
      });
    return () => {
      closed = true;
      es?.close();
    };
  }, []);

  // Declared before the disabled-early-return below: a hook must run in the same
  // order on every render, and returning null first would skip it.
  const viewedTab = status.tabs.find((tab) => tab.id === status.viewed);
  React.useEffect(() => {
    if (!editingAddress) {
      setAddress(viewedTab?.url ?? "");
    }
  }, [viewedTab?.url, editingAddress]);

  if (!status.enabled && !MOCK) {
    return null;
  }

  const handleControl = async (action: "take" | "release" | "reload" | "goto", target?: string) => {
    setBusy(true);
    try {
      const next = await api.browserControl(action, target);
      if (next) setStatus({ ...next, tabs: next.tabs ?? [] });
    } finally {
      setBusy(false);
    }
  };
  const handleStart = async () => {
    setBusy(true);
    try {
      const next = await api.browserStart();
      if (next) setStatus({ ...next, tabs: next.tabs ?? [] });
    } finally {
      setBusy(false);
    }
  };
  const submitAddress = async (e: React.FormEvent) => {
    e.preventDefault();
    const target = address.trim();
    if (!target || MOCK) return;
    setEditingAddress(false);
    setBusy(true);
    try {
      if (!status.running) {
        await api.browserStart();
      }
      const next = await api.browserControl("goto", target);
      if (next) setStatus({ ...next, tabs: next.tabs ?? [] });
    } finally {
      setBusy(false);
    }
  };

  const connectionBadge = (() => {
    if (status.operator) {
      return {
        variant: "default" as const,
        className: "gap-1 bg-amber-500/15 px-1.5 py-0 text-[10px] text-amber-700 dark:text-amber-300",
        icon: <HandIcon className="size-2.5" />,
        label: t("You have control"),
      };
    }
    if (status.agent) {
      return {
        variant: "secondary" as const,
        className: "gap-1 px-1.5 py-0 text-[10px]",
        icon: <BotIcon className="size-2.5" />,
        label: t("Agent driving: {agent}", { agent: status.agent }),
      };
    }
    if (status.running) {
      return { variant: "outline" as const, className: "px-1.5 py-0 text-[10px]", icon: null, label: t("Idle") };
    }
    return null;
  })();

  return (
    <Card className="gap-2 p-4">
      <CardHeader className="flex flex-row flex-wrap items-center justify-between gap-2 p-0">
        <div className="flex items-center gap-2">
          <GlobeIcon className="size-3.5 text-muted-foreground" />
          <span className="font-semibold text-xs">{t("Shared browser")}</span>
          {status.backend && (
            <Badge variant="outline" className="px-1.5 py-0 text-[10px] uppercase">
              {status.backend}
            </Badge>
          )}
          {connectionBadge && (
            <Badge variant={connectionBadge.variant} className={connectionBadge.className}>
              {connectionBadge.icon}
              {connectionBadge.label}
            </Badge>
          )}
          {status.running && !connected && (
            <Badge variant="outline" className="px-1.5 py-0 text-[10px]">
              {t("Reconnecting…")}
            </Badge>
          )}
        </div>
        <div className="flex items-center gap-1.5">
          {status.running ? (
            <Button
              size="sm"
              variant={status.operator ? "default" : "outline"}
              className="h-7 px-2 text-[11px]"
              disabled={busy}
              onClick={() => void handleControl(status.operator ? "release" : "take")}
            >
              {status.operator ? <UndoIcon className="size-3" /> : <HandIcon className="size-3" />}
              {status.operator ? t("Hand back") : t("Take over")}
            </Button>
          ) : (
            <Button
              size="sm"
              variant="outline"
              className="h-7 px-2 text-[11px]"
              disabled={busy || MOCK}
              onClick={() => void handleStart()}
            >
              {busy ? <Loader2Icon className="size-3 animate-spin" /> : <PlayIcon className="size-3" />}
              {t("Start browser")}
            </Button>
          )}
          <Link
            href="/function/browser"
            className="inline-flex h-7 items-center gap-1 rounded-md border px-2 text-[11px] text-muted-foreground hover:bg-muted/50 hover:text-foreground"
          >
            {t("Browser")}
            <ArrowUpRightIcon className="size-3" />
          </Link>
        </div>
      </CardHeader>
      <CardContent className="p-0">
        <form className="mb-2 flex items-center gap-1.5" onSubmit={(e) => void submitAddress(e)}>
          <Input
            className="h-7 flex-1 font-mono text-[11px]"
            value={address}
            placeholder={t("Address")}
            disabled={MOCK || busy}
            onFocus={() => setEditingAddress(true)}
            onBlur={() => setEditingAddress(false)}
            onChange={(e) => setAddress(e.target.value)}
          />
          <Button
            type="button"
            size="icon"
            variant="outline"
            className="size-7 shrink-0"
            title={t("Reload")}
            disabled={!status.running || busy || MOCK}
            onClick={() => void handleControl("reload")}
          >
            <RotateCwIcon className="size-3" />
          </Button>
        </form>
        <Link href="/function/browser" className="block overflow-hidden rounded-md border bg-muted/20">
          {status.running && frame ? (
            // biome-ignore lint/performance/noImgElement: live JPEG/PNG stream from shared browser.
            <img
              alt={t("Live view of the shared browser")}
              src={frame.startsWith("data:") ? frame : `data:image/jpeg;base64,${frame}`}
              className="block max-h-64 w-full object-contain"
            />
          ) : (
            <div className="flex h-36 flex-col items-center justify-center gap-1.5 text-muted-foreground text-xs">
              <GlobeIcon className="size-6 opacity-40" />
              <span>{status.running ? t("Waiting for the first frame…") : t("Start browser")}</span>
            </div>
          )}
        </Link>
      </CardContent>
    </Card>
  );
}
