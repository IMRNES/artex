"use client";

import * as React from "react";

import { GlobeLockIcon, PlusIcon, RefreshCwIcon, Trash2Icon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import { api } from "@/lib/api";
import type { ProxyPoolEntry, VpnWatchdogStatus } from "@/lib/types";

const VPN_REGIONS = [
  { value: "__auto__", label: "Auto (Next Region)" },
  { value: "SG-Singapore", label: "Singapore (SG)" },
  { value: "MY-Kuala Lumpur", label: "Kuala Lumpur (MY)" },
  { value: "ID-Jakarta", label: "Jakarta (ID)" },
  { value: "HK-Hong Kong", label: "Hong Kong (HK)" },
  { value: "JP-Tokyo", label: "Tokyo (JP)" },
  { value: "JP-Osaka", label: "Osaka (JP)" },
  { value: "AU-Sydney", label: "Sydney (AU)" },
  { value: "NL-Amsterdam", label: "Amsterdam (NL)" },
  { value: "DE-Frankfurt", label: "Frankfurt (DE)" },
  { value: "UK-London", label: "London (UK)" },
  { value: "US-San Jose", label: "San Jose (US)" },
];

export function VpnEgressCard() {
  const [vpn, setVpn] = React.useState<VpnWatchdogStatus | null>(null);
  const [pool, setPool] = React.useState<ProxyPoolEntry[]>([]);
  const [region, setRegion] = React.useState("__auto__");
  const [rotating, setRotating] = React.useState(false);
  const [label, setLabel] = React.useState("");
  const [address, setAddress] = React.useState("");
  const [adding, setAdding] = React.useState(false);

  const load = React.useCallback(async () => {
    const [rt, pp] = await Promise.all([
      api.systemRuntime().catch(() => null),
      api.proxyPool().catch(() => ({ entries: [] })),
    ]);
    if (rt) setVpn(rt.vpn_watchdog);
    setPool(pp.entries ?? []);
  }, []);

  React.useEffect(() => {
    void load();
  }, [load]);

  const rotateNow = async () => {
    setRotating(true);
    try {
      const pattern = region === "__auto__" ? "" : region;
      const res = await api.rotateVpnProxy({ pattern, reason: "ui_manual_rotate" });
      if (!res.ok) {
        toast.error(`VPN rotation failed: ${res.error || "unknown error"}`);
      } else {
        toast.success(`VPN rotated: ${res.old_ip || "?"} → ${res.new_ip || "?"}`);
        await load();
      }
    } catch (e) {
      toast.error(`VPN rotation failed: ${(e as Error).message}`);
    } finally {
      setRotating(false);
    }
  };

  const addPoolEntry = async () => {
    if (!label.trim() || !address.trim()) {
      toast.warning("Label and proxy address are required");
      return;
    }
    setAdding(true);
    try {
      await api.createProxyPoolEntry({ label: label.trim(), address: address.trim(), enabled: true });
      setLabel("");
      setAddress("");
      toast.success("Proxy pool entry added");
      await load();
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setAdding(false);
    }
  };

  const togglePoolEntry = async (entry: ProxyPoolEntry, enabled: boolean) => {
    try {
      await api.updateProxyPoolEntry(entry.id, { enabled });
      await load();
    } catch (e) {
      toast.error((e as Error).message);
    }
  };

  const deletePoolEntry = async (entry: ProxyPoolEntry) => {
    try {
      await api.deleteProxyPoolEntry(entry.id);
      toast.success(`Deleted ${entry.label}`);
      await load();
    } catch (e) {
      toast.error((e as Error).message);
    }
  };

  return (
    <Card className="mb-4 break-inside-avoid md:mb-6">
      <CardHeader>
        <div className="flex items-center justify-between gap-2">
          <CardTitle className="flex items-center gap-2 text-base">
            <GlobeLockIcon className="size-4" />
            VPN Egress & Auto-Rotation
          </CardTitle>
          {vpn?.available ? (
            <Badge
              variant="outline"
              className={
                vpn.healthy
                  ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-600 dark:text-emerald-400"
                  : "border-amber-500/40 bg-amber-500/10 text-amber-600 dark:text-amber-400"
              }
            >
              {vpn.healthy ? "Connected" : "Degraded"}
            </Badge>
          ) : (
            <Badge variant="secondary">Watchdog Offline</Badge>
          )}
        </div>
        <CardDescription>
          In-place OpenVPN egress rotation for Daytona sandboxes, recording proxy, and Camoufox. Automatically rotates
          on tunnel failure or target IP ban/429 without changing proxy endpoints.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        {vpn?.available ? (
          <div className="space-y-3 rounded-md border p-3">
            <div className="grid grid-cols-2 gap-2 text-xs">
              <div>
                <span className="text-muted-foreground">Active exit IP: </span>
                <span className="font-medium font-mono">{vpn.exit_ip || "—"}</span>
              </div>
              <div className="truncate">
                <span className="text-muted-foreground">Profile: </span>
                <span className="font-mono">{vpn.profile || "—"}</span>
              </div>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <Select value={region} onValueChange={setRegion} disabled={rotating}>
                <SelectTrigger className="h-8 w-48 text-xs">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {VPN_REGIONS.map((r) => (
                    <SelectItem key={r.value} value={r.value}>
                      {r.label}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
              <Button size="sm" onClick={() => void rotateNow()} disabled={rotating} className="h-8">
                <RefreshCwIcon className={`mr-1.5 size-3.5 ${rotating ? "animate-spin" : ""}`} />
                {rotating ? "Rotating…" : "Rotate IP now"}
              </Button>
            </div>
            {vpn.rotations && vpn.rotations.length > 0 && (
              <div className="space-y-1 border-t pt-2">
                <div className="font-medium text-muted-foreground text-xs">Recent rotations</div>
                {vpn.rotations
                  .slice(-5)
                  .reverse()
                  .map((r) => (
                    <div
                      key={`${r.ts}-${r.new_ip}`}
                      className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-muted-foreground"
                    >
                      <span className="font-mono">
                        {r.old_ip || "?"} → {r.new_ip}
                      </span>
                      <span>{r.reason}</span>
                    </div>
                  ))}
              </div>
            )}
          </div>
        ) : (
          <p className="rounded-md border border-dashed p-3 text-muted-foreground text-xs">
            VPN watchdog is not reachable on this host. Configure <code className="font-mono">artex-vpn-watchdog</code>{" "}
            or use the proxy pool below.
          </p>
        )}

        <div className="space-y-2 border-t pt-3">
          <Label className="text-xs">Proxy Pool Candidates</Label>
          {pool.length > 0 ? (
            <div className="space-y-1.5">
              {pool.map((entry) => (
                <div key={entry.id} className="flex items-center gap-2 rounded-md border px-2.5 py-1.5 text-xs">
                  <span className="font-medium">{entry.label}</span>
                  {entry.active && <Badge variant="default">Active</Badge>}
                  {entry.egress_ip && <span className="font-mono text-muted-foreground">{entry.egress_ip}</span>}
                  <div className="ml-auto flex items-center gap-2">
                    <Switch checked={entry.enabled} onCheckedChange={(v) => void togglePoolEntry(entry, v)} />
                    <Button
                      size="sm"
                      variant="ghost"
                      className="h-7 px-1.5 text-destructive"
                      disabled={entry.active}
                      onClick={() => void deletePoolEntry(entry)}
                    >
                      <Trash2Icon className="size-3.5" />
                    </Button>
                  </div>
                </div>
              ))}
            </div>
          ) : (
            <p className="text-muted-foreground text-xs">No proxy pool entries stored.</p>
          )}
          <div className="flex flex-wrap items-center gap-2 pt-1">
            <Input
              className="h-8 w-32 text-xs"
              placeholder="Label"
              value={label}
              disabled={adding}
              onChange={(e) => setLabel(e.target.value)}
            />
            <Input
              className="h-8 min-w-44 flex-1 font-mono text-xs"
              placeholder="http://host:port or socks5://..."
              value={address}
              disabled={adding}
              onChange={(e) => setAddress(e.target.value)}
            />
            <Button size="sm" variant="outline" className="h-8" onClick={() => void addPoolEntry()} disabled={adding}>
              <PlusIcon className="mr-1 size-3.5" />
              Add
            </Button>
          </div>
        </div>
      </CardContent>
    </Card>
  );
}
