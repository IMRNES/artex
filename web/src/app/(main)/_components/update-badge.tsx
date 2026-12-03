"use client";

import * as React from "react";

import Link from "next/link";

import { ArrowUpCircleIcon } from "lucide-react";

import { api } from "@/lib/api";

/**
 * The topbar "update available" hint: one check per full page load, lit beside the version when there is an update,
 * clicking it goes straight to the Version & updates card in system settings.
 *
 * The backend caches its GitHub lookup for 30 minutes, so querying on every mount is safe
 * — the unauthenticated GitHub API allows only 60 requests/hour/IP, and without that cache a few open tabs
 * would exhaust the quota and leave real update checks unable to run.
 *
 * Every failed query stays silent: the topbar is not where errors belong; the settings page's "Check for updates" shows the reason.
 */
export function UpdateBadge() {
  const [latest, setLatest] = React.useState("");

  React.useEffect(() => {
    let alive = true;
    api
      .checkUpdate()
      .then((r) => {
        // has_update already implies the versions are comparable, so a dev build never lights this up.
        if (alive && r.has_update && r.latest) setLatest(r.latest.replace(/^v(?=\d)/, ""));
      })
      .catch(() => {
        // Silent: offline and GitHub rate limits must not raise errors in the topbar.
      });
    return () => {
      alive = false;
    };
  }, []);

  if (!latest) return null;

  return (
    <Link
      href="/system/settings"
      title={`Version ${latest} is available — click to update`}
      className="inline-flex items-center gap-1.5 rounded-full bg-primary px-2.5 py-1 font-medium text-primary-foreground text-xs transition-opacity hover:opacity-90"
    >
      {/* Pulsing dot: the topbar is busy and plain text gets skipped; motion makes it visible at a glance. */}
      <span className="relative flex size-1.5">
        <span className="absolute inline-flex size-full animate-ping rounded-full bg-primary-foreground opacity-75" />
        <span className="relative inline-flex size-1.5 rounded-full bg-primary-foreground" />
      </span>
      <ArrowUpCircleIcon className="size-3.5" />
      <span className="hidden sm:inline">Update {latest}</span>
      <span className="sm:hidden">Update</span>
    </Link>
  );
}
