"use client";

// P2 settings cards (sentinel port wrap-up): stealth entry / command doctrines / task containerisation / plugin centre.
import * as React from "react";

import { BoxIcon, EyeOffIcon, PuzzleIcon, ScrollTextIcon, UploadIcon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { Textarea } from "@/components/ui/textarea";
import { api, http } from "@/lib/api";

function GateCard() {
  const [cfg, setCfg] = React.useState<{ enabled: boolean; token: string }>({ enabled: false, token: "" });
  const load = React.useCallback(() => {
    http<typeof cfg>("/gate")
      .then(setCfg)
      .catch(() => undefined);
  }, []);
  React.useEffect(() => {
    load();
  }, [load]);
  const set = (body: object) =>
    http<typeof cfg>("/gate", { method: "PUT", body: JSON.stringify(body) })
      .then((d) => {
        setCfg(d);
        toast.success("Saved");
      })
      .catch((error) => toast.error(error.message));
  const origin = typeof window !== "undefined" ? window.location.origin : "";
  return (
    <Card className="mb-4 break-inside-avoid md:mb-6">
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-base">
          <EyeOffIcon className="size-4" />
          Stealth entry
        </CardTitle>
        <CardDescription>
          When enabled, every request from a client that never visited the entry URL — including the login page — gets a
          bare 404, except /api/health. Survey engines find no fingerprint to grab. The entry URL is generated on
          enable, and rotating it invalidates every existing entry. Intranet deployments can leave this off.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-2">
        <div className="flex items-center gap-2">
          <Switch checked={cfg.enabled} onCheckedChange={(v) => set({ enabled: v })} />
          <span className="text-sm">{cfg.enabled ? "Enabled" : "Disabled"}</span>
          <Button
            size="sm"
            variant="outline"
            className="ml-auto"
            onClick={() => {
              if (window.confirm("Rotating the token invalidates every browser that already entered. Continue?"))
                void set({ rotate: true });
            }}
          >
            Rotate token
          </Button>
        </div>
        {cfg.token ? (
          <div className="rounded-md border p-2 text-xs">
            <div className="mb-1 text-muted-foreground">Entry URL (bookmark / distribute):</div>
            <code className="break-all font-mono">
              {origin}/{cfg.token}
            </code>
          </div>
        ) : null}
      </CardContent>
    </Card>
  );
}

interface Doctrine {
  id: string;
  name: string;
  text: string;
  builtin: boolean;
}

function DoctrinesCard() {
  const [items, setItems] = React.useState<Doctrine[]>([]);
  const [editing, setEditing] = React.useState<string | null>(null);
  const [draft, setDraft] = React.useState({ name: "", text: "" });
  const load = React.useCallback(() => {
    http<{ items?: Doctrine[] }>("/doctrines")
      .then((d) => setItems(d.items ?? []))
      .catch(() => undefined);
  }, []);
  React.useEffect(() => {
    load();
  }, [load]);
  const save = () => {
    if (!draft.name.trim() || !draft.text.trim()) {
      toast.warning("Name and body are both required");
      return;
    }
    const url = editing ? `/doctrines/${editing}` : "/doctrines";
    http<Doctrine>(url, { method: editing ? "PUT" : "POST", body: JSON.stringify(draft) })
      .then(() => {
        toast.success(
          editing
            ? "Doctrine updated (applies to runs started from now on)"
            : "Doctrine created; selectable from the chat page mode picker",
        );
        setEditing(null);
        setDraft({ name: "", text: "" });
        load();
      })
      .catch((e) => toast.error(e.message));
  };
  return (
    <Card className="mb-4 break-inside-avoid md:mb-6">
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-base">
          <ScrollTextIcon className="size-4" />
          Command doctrines
        </CardTitle>
        <CardDescription>
          Editable operating-policy templates: they appear in the chat page mode picker as "⚡name" and are injected
          through the same pipeline as presets, layering policy without replacing identity. The built-in "Offensive web
          pentest entry" comes from the full-chain sentinel.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-2">
        {items.map((d) => (
          <div key={d.id} className="rounded-md border p-2 text-sm">
            <div className="flex items-center gap-2">
              <span className="font-medium">⚡{d.name}</span>
              {d.builtin ? <Badge variant="outline">Built-in</Badge> : null}
              <div className="ml-auto flex gap-1">
                <Button
                  size="sm"
                  variant="ghost"
                  onClick={() => {
                    setEditing(d.id);
                    setDraft({ name: d.name, text: d.text });
                  }}
                >
                  Edit
                </Button>
                {!d.builtin ? (
                  <Button
                    size="sm"
                    variant="ghost"
                    className="text-destructive"
                    onClick={() => {
                      if (window.confirm(`Delete doctrine "${d.name}"?`))
                        http(`/doctrines/${encodeURIComponent(d.id)}`, { method: "DELETE" })
                          .then(load)
                          .catch((error) => toast.error(error.message));
                    }}
                  >
                    Delete
                  </Button>
                ) : null}
              </div>
            </div>
            {editing !== d.id ? (
              <pre className="mt-1 max-h-24 overflow-y-auto whitespace-pre-wrap text-muted-foreground text-xs">
                {d.text}
              </pre>
            ) : null}
          </div>
        ))}
        <div className="space-y-2 rounded-md border border-dashed p-2">
          <div className="text-muted-foreground text-xs">{editing ? "Edit doctrine" : "New doctrine"}</div>
          <Input
            placeholder="Doctrine name (e.g. Red team: RCE first)"
            value={draft.name}
            onChange={(e) => setDraft({ ...draft, name: e.target.value })}
          />
          <Textarea
            rows={4}
            placeholder="Doctrine body (policy, priorities, red lines…)"
            value={draft.text}
            onChange={(e) => setDraft({ ...draft, text: e.target.value })}
          />
          <div className="flex gap-2">
            <Button size="sm" onClick={save}>
              {editing ? "Save changes" : "Create"}
            </Button>
            {editing ? (
              <Button
                size="sm"
                variant="ghost"
                onClick={() => {
                  setEditing(null);
                  setDraft({ name: "", text: "" });
                }}
              >
                Cancel
              </Button>
            ) : null}
          </div>
        </div>
      </CardContent>
    </Card>
  );
}

function ContainerCard() {
  const [cfg, setCfg] = React.useState<{ enabled: boolean; image: string; network: string }>({
    enabled: false,
    image: "kalilinux/kali-rolling:latest",
    network: "host",
  });
  const [sandboxBackend, setSandboxBackend] = React.useState<string | null>(null);
  React.useEffect(() => {
    http<typeof cfg>("/task-container")
      .then(setCfg)
      .catch(() => undefined);
    api
      .health()
      .then((h) => {
        if (h.isolation?.mode === "sandboxed") {
          setSandboxBackend(h.isolation.backend || "sandbox");
        }
      })
      .catch(() => undefined);
  }, []);
  const save = (patch: object) =>
    http<typeof cfg>("/task-container", { method: "PUT", body: JSON.stringify(patch) })
      .then((d) => {
        setCfg(d);
        toast.success("Saved");
      })
      .catch((error) => toast.error(error.message));
  const managedByRunner = sandboxBackend !== null;
  return (
    <Card className="mb-4 break-inside-avoid md:mb-6">
      <CardHeader>
        <div className="flex items-center justify-between gap-2">
          <CardTitle className="flex items-center gap-2 text-base">
            <BoxIcon className="size-4" />
            Task containerisation
          </CardTitle>
          {managedByRunner && (
            <Badge variant="secondary" className="capitalize">
              Managed by {sandboxBackend}
            </Badge>
          )}
        </div>
        <CardDescription>
          When on, a task's Bash runs inside a per-task Kali container (docker exec, created lazily, platform data
          mounted at the same paths), so scanning, brute-forcing and tool installs no longer pollute the host VM. Chats
          are not containerised (they need host tools such as adb). Install extra tools inside the container with apt.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-2">
        {managedByRunner && (
          <p className="rounded-md border bg-muted/50 px-3 py-2 text-muted-foreground text-xs">
            Superseded by <code className="font-mono">ARTEX_SANDBOX=required</code> ({sandboxBackend} runner). Legacy
            per-task Docker containerisation is disabled.
          </p>
        )}
        <div className="flex items-center gap-2">
          <Switch checked={cfg.enabled} disabled={managedByRunner} onCheckedChange={(v) => save({ enabled: v })} />
          <span className="text-sm">{cfg.enabled ? "Enabled" : "Disabled"}</span>
        </div>
        <div className="grid gap-2 sm:grid-cols-2">
          <div>
            <Label className="text-xs">Image (may carry a registry prefix)</Label>
            <Input
              value={cfg.image}
              disabled={managedByRunner}
              onChange={(e) => setCfg({ ...cfg, image: e.target.value })}
              onBlur={() => save({ image: cfg.image })}
            />
          </div>
          <div>
            <Label className="text-xs">Network</Label>
            <div className="flex gap-2">
              {["host", "bridge"].map((n) => (
                <Button
                  key={n}
                  size="sm"
                  disabled={managedByRunner}
                  variant={cfg.network === n ? "default" : "outline"}
                  onClick={() => save({ network: n })}
                >
                  {n}
                </Button>
              ))}
            </div>
          </div>
        </div>
      </CardContent>
    </Card>
  );
}

interface PluginEntry {
  id: string;
  name: string;
  description: string;
  capabilities: string[];
  enabled: boolean;
}

function PluginsCard() {
  const [items, setItems] = React.useState<PluginEntry[]>([]);
  const [busy, setBusy] = React.useState(false);
  const load = React.useCallback(() => {
    http<{ items?: PluginEntry[] }>("/plugins")
      .then((d) => setItems(d.items ?? []))
      .catch(() => undefined);
  }, []);
  React.useEffect(() => {
    load();
  }, [load]);
  const upload = (file: File) => {
    setBusy(true);
    const fd = new FormData();
    fd.append("package", file);
    http<PluginEntry>("/plugins", { method: "POST", body: fd })
      .then((d) => {
        toast.success(`Plugin ${d.name} installed (disabled)`);
        load();
      })
      .catch((e) => toast.error(e.message))
      .finally(() => setBusy(false));
  };
  const toggle = (id: string, enabled: boolean) =>
    http(`/plugins/${encodeURIComponent(id)}`, { method: "PUT", body: JSON.stringify({ enabled }) })
      .then(() => {
        toast.success(enabled ? "Enabled (MCP registered; applies to new sessions)" : "Disabled");
        load();
      })
      .catch((e) => toast.error(e.message));
  return (
    <Card className="mb-4 break-inside-avoid md:mb-6">
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-base">
          <PuzzleIcon className="size-4" />
          Plugin centre
        </CardTitle>
        <CardDescription>
          A plugin is a zip (plugin.json at the root or one level down: name/description/capabilities/mcp, plus bundled
          files). On enable, the declared MCP servers register as plugin-&lt;id&gt;-&lt;name&gt; and their tools reach
          the agent through the existing MCP path; relative stdio commands resolve against the plugin directory.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-2">
        {items.map((p) => (
          <div key={p.id} className="flex flex-wrap items-center gap-2 rounded-md border p-2 text-sm">
            <span className="font-medium">{p.name}</span>
            <span className="max-w-64 truncate text-muted-foreground text-xs">{p.description}</span>
            {p.capabilities && p.capabilities.length > 0 ? (
              <Badge variant="outline">{p.capabilities.join("/")}</Badge>
            ) : null}
            <div className="ml-auto flex items-center gap-2">
              <Switch checked={p.enabled} onCheckedChange={(v) => toggle(p.id, v)} />
              <Button
                size="sm"
                variant="ghost"
                className="text-destructive"
                onClick={() => {
                  if (window.confirm(`Delete plugin "${p.name}" and its MCP registration?`))
                    http(`/plugins/${encodeURIComponent(p.id)}`, { method: "DELETE" })
                      .then(load)
                      .catch((error) => toast.error(error.message));
                }}
              >
                Delete
              </Button>
            </div>
          </div>
        ))}
        <label className="flex cursor-pointer items-center justify-center gap-2 rounded-md border border-dashed p-3 text-muted-foreground text-sm hover:bg-muted/50">
          <UploadIcon className="size-4" />
          {busy ? "Uploading and parsing…" : "Upload plugin zip"}
          <input
            type="file"
            accept=".zip"
            className="hidden"
            disabled={busy}
            onChange={(e) => {
              const f = e.target.files?.[0];
              if (f) upload(f);
              e.target.value = "";
            }}
          />
        </label>
      </CardContent>
    </Card>
  );
}

export function P2IntegrationCards() {
  return (
    <>
      <GateCard />
      <DoctrinesCard />
      <ContainerCard />
      <PluginsCard />
    </>
  );
}
