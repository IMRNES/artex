"use client";

// net-exit-card.tsx — test network exits (splitting intranet from internet):
//   cable straight into the intranet test entry → exit type direct (system routing picks the right NIC), hit "Self-check" to confirm;
//   platform outside the intranet → switch the exit to a socks5/http proxy (e.g. an frp reverse SOCKS5 or jump host);
//   subnet rules decide which line a target takes (192.168/10/172.16 → intranet test, everything else → the default internet exit).
//   Native platform tools (port/directory scans, fingerprinting, webshells) pick their exit by rule; agent Bash uses the global proxy setting.
import * as React from "react";

import { CableIcon, PlusIcon, Trash2Icon, ZapIcon } from "lucide-react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { api } from "@/lib/api";
import type { NetExit, NetExitConfig, NetRoute } from "@/lib/types";

const TYPES: [NetExit["type"], string][] = [
  ["direct", "Direct (NIC / system routing)"],
  ["socks5", "SOCKS5 proxy"],
  ["http", "HTTP proxy"],
];

export function NetExitCard() {
  const [cfg, setCfg] = React.useState<NetExitConfig>({ exits: [], routes: [], default_exit: "" });
  const [checking, setChecking] = React.useState("");
  const [result, setResult] = React.useState<Record<string, string>>({});

  const load = React.useCallback(() => {
    api
      .netExitsGet()
      .then(setCfg)
      .catch(() => undefined);
  }, []);
  React.useEffect(() => {
    load();
  }, [load]);

  const patchExit = (i: number, p: Partial<NetExit>) =>
    setCfg((c) => ({ ...c, exits: c.exits.map((e, j) => (j === i ? { ...e, ...p } : e)) }));
  const patchRoute = (i: number, p: Partial<NetRoute>) =>
    setCfg((c) => ({ ...c, routes: c.routes.map((r, j) => (j === i ? { ...r, ...p } : r)) }));

  const save = () => {
    api
      .netExitsSet(cfg)
      .then(() => toast.success("Test network exits saved (effective within 5 seconds)"))
      .catch((e) => toast.error(e.message));
  };

  const check = (name: string) => {
    setChecking(name);
    api
      .netExitCheck(name)
      .then((r) => {
        setResult((s) => ({ ...s, [name]: r.ok ? `✅ ${r.detail ?? "reachable"}` : `❌ ${r.error ?? "failed"}` }));
        if (r.ok) toast.success(`${name} reachable (${r.ms}ms)`);
        else toast.error(`${name} unreachable: ${r.error}`);
      })
      .catch((e) => toast.error(e.message))
      .finally(() => setChecking(""));
  };

  return (
    <Card className="mb-4 break-inside-avoid md:mb-6">
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          <CableIcon className="size-4" /> Test network exits (intranet / internet split)
        </CardTitle>
        <CardDescription>
          Exits are chosen per target subnet: port/directory scans, fingerprinting and webshell connections take
          whichever exit the route matches. When the cable reaches the intranet test entry, "Direct" is enough (system
          routing picks the right NIC); when the platform sits outside the intranet, use a SOCKS5/HTTP proxy exit. The
          agent's Bash tool uses the "global proxy" setting instead; the two complement each other.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        <div>
          <Label className="mb-1 block text-sm">Exits</Label>
          <div className="space-y-2">
            {cfg.exits.map((e, i) => (
              <div
                key={e.name || `${e.type}-${e.addr}`}
                className="flex flex-wrap items-center gap-2 rounded-md border p-2"
              >
                <Input
                  className="h-8 w-32 shrink-0"
                  placeholder="Name"
                  value={e.name}
                  onChange={(ev) => patchExit(i, { name: ev.target.value })}
                />
                <select
                  className="h-8 w-48 shrink-0 rounded-md border bg-transparent px-2 text-sm"
                  value={e.type}
                  onChange={(ev) => patchExit(i, { type: ev.target.value as NetExit["type"] })}
                >
                  {TYPES.map(([v, l]) => (
                    <option key={v} value={v}>
                      {l}
                    </option>
                  ))}
                </select>
                <Input
                  className="h-8 min-w-48 flex-1"
                  placeholder={
                    e.type === "direct" ? "(no address needed for direct)" : "socks5://10.0.0.1:1080 or http://ip:port"
                  }
                  value={e.addr}
                  disabled={e.type === "direct"}
                  onChange={(ev) => patchExit(i, { addr: ev.target.value })}
                />
                <Input
                  className="h-8 w-36 shrink-0"
                  placeholder="Note"
                  value={e.note}
                  onChange={(ev) => patchExit(i, { note: ev.target.value })}
                />
                <label className="flex items-center gap-1 text-xs">
                  <input
                    type="radio"
                    name="default-exit"
                    checked={cfg.default_exit === e.name}
                    onChange={() => setCfg((c) => ({ ...c, default_exit: e.name }))}
                  />
                  Default
                </label>
                <Input
                  className="h-8 w-36 shrink-0"
                  placeholder="Self-check target IP"
                  value={e.probe_host ?? ""}
                  onChange={(ev) => patchExit(i, { probe_host: ev.target.value })}
                />
                <Input
                  className="h-8 w-20 shrink-0"
                  placeholder="Port"
                  value={e.probe_port ?? ""}
                  onChange={(ev) => patchExit(i, { probe_port: Number(ev.target.value) || undefined })}
                />
                <Button
                  size="sm"
                  variant="outline"
                  className="h-8"
                  disabled={checking === e.name}
                  onClick={() => check(e.name)}
                >
                  <ZapIcon className="mr-1 size-3" />
                  {checking === e.name ? "Checking…" : "Self-check"}
                </Button>
                <Button
                  size="sm"
                  variant="ghost"
                  className="h-8 px-2"
                  onClick={() => setCfg((c) => ({ ...c, exits: c.exits.filter((_, j) => j !== i) }))}
                >
                  <Trash2Icon className="size-3.5" />
                </Button>
                {result[e.name] ? <span className="w-full text-muted-foreground text-xs">{result[e.name]}</span> : null}
              </div>
            ))}
            <Button
              size="sm"
              variant="outline"
              onClick={() =>
                setCfg((c) => ({ ...c, exits: [...c.exits, { name: "", type: "direct", addr: "", note: "" }] }))
              }
            >
              <PlusIcon className="mr-1 size-3.5" />
              Add exit
            </Button>
          </div>
        </div>

        <div>
          <Label className="mb-1 block text-sm">
            Subnet routes (matched in order; a miss falls to the default exit)
          </Label>
          <div className="space-y-2">
            {cfg.routes.map((r, i) => (
              <div key={`${r.cidr}-${r.exit_name}`} className="flex flex-wrap items-center gap-2">
                <Input
                  className="h-8 w-48"
                  placeholder="192.168.0.0/16"
                  value={r.cidr}
                  onChange={(ev) => patchRoute(i, { cidr: ev.target.value })}
                />
                <span className="text-muted-foreground text-xs">→</span>
                <select
                  className="h-8 w-40 rounded-md border bg-transparent px-2 text-sm"
                  value={r.exit_name}
                  onChange={(ev) => patchRoute(i, { exit_name: ev.target.value })}
                >
                  {cfg.exits.map((e) => (
                    <option key={e.name} value={e.name}>
                      {e.name || "(unnamed)"}
                    </option>
                  ))}
                </select>
                <Button
                  size="sm"
                  variant="ghost"
                  className="h-8 px-2"
                  onClick={() => setCfg((c) => ({ ...c, routes: c.routes.filter((_, j) => j !== i) }))}
                >
                  <Trash2Icon className="size-3.5" />
                </Button>
              </div>
            ))}
            <Button
              size="sm"
              variant="outline"
              onClick={() =>
                setCfg((c) => ({ ...c, routes: [...c.routes, { cidr: "", exit_name: c.default_exit ?? "" }] }))
              }
            >
              <PlusIcon className="mr-1 size-3.5" />
              Add subnet
            </Button>
          </div>
        </div>

        <div className="flex flex-wrap items-end gap-2">
          <p className="text-muted-foreground text-xs">
            Each exit's self-check IP/port is saved with the config: leave it blank on an internet exit to probe public
            DNS; on an intranet exit put the gateway address (e.g. 192.168.1.1:80) to verify the intranet line.
          </p>
          <Button onClick={save}>Save exit config</Button>
        </div>
      </CardContent>
    </Card>
  );
}
