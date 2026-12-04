"use client";

// update-banner.tsx — checks for a new version after login and surfaces it:
//   main UI after login → 8s later, silently query /api/update/check (no force, so the server cache answers)
//   → newer version with a usable asset → a non-blocking strip bottom-right (current → latest,
//     "Go update" jumps to system settings, "Later" dismisses; each version is announced once, remembered in localStorage).
//   GitHub unreachable / already latest / dev build not comparable → stay silent, never interrupt.

import * as React from "react";

import Link from "next/link";

import { ArrowUpCircleIcon, XIcon } from "lucide-react";

import { api } from "@/lib/api";

const DISMISS_KEY = "forang.update.dismissed";

export function UpdateBanner() {
  const [update, setUpdate] = React.useState<{ current: string; latest: string } | null>(null);

  React.useEffect(() => {
    // Query once login has settled: avoids competing with first-paint API calls; failures stay silent (offline and intranet deployments are the norm).
    const timer = setTimeout(() => {
      api
        .checkUpdate()
        .then((r) => {
          if (!r || r.error || !r.latest || !r.has_update) return;
          // No prompt when this platform's asset is missing (source-only releases) — clicking would install nothing.
          if (r.asset_available === false) return;
          // One prompt per version; versions the user deferred never pop up again.
          try {
            if (localStorage.getItem(DISMISS_KEY) === r.latest) return;
          } catch {
            /* prompt as usual when localStorage is unavailable */
          }
          setUpdate({ current: r.current || "dev", latest: r.latest });
        })
        .catch(() => undefined);
    }, 8000);
    return () => clearTimeout(timer);
  }, []);

  if (!update) return null;

  return (
    <div className="fixed right-4 bottom-4 z-50 w-80 rounded-lg border border-primary/30 bg-card p-3 shadow-lg">
      <div className="flex items-start gap-2">
        <ArrowUpCircleIcon className="mt-0.5 size-5 shrink-0 text-primary" />
        <div className="min-w-0 flex-1">
          <p className="font-medium text-sm">Version {update.latest} is available</p>
          <p className="mt-0.5 text-muted-foreground text-xs">
            You are on {update.current} → {update.latest}. Update for the latest features and fixes.
          </p>
          <div className="mt-2 flex gap-2">
            <Link
              href="/system/settings"
              className="inline-flex h-7 items-center rounded-md bg-primary px-2.5 font-medium text-primary-foreground text-xs hover:bg-primary/90"
            >
              Go update
            </Link>
            <button
              type="button"
              className="inline-flex h-7 items-center rounded-md border px-2.5 text-xs hover:bg-muted"
              onClick={() => {
                try {
                  localStorage.setItem(DISMISS_KEY, update.latest);
                } catch {
                  /* ignored */
                }
                setUpdate(null);
              }}
            >
              Later
            </button>
          </div>
        </div>
        <button
          type="button"
          aria-label="Dismiss"
          className="shrink-0 rounded p-0.5 text-muted-foreground hover:bg-muted"
          onClick={() => setUpdate(null)}
        >
          <XIcon className="size-3.5" />
        </button>
      </div>
    </div>
  );
}
