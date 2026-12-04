"use client";

import { useCallback, useEffect, useMemo, useState } from "react";

import { FileTextIcon, PackageIcon, RefreshCw, ScrollTextIcon, SettingsIcon, TerminalIcon } from "lucide-react";

import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Dialog, DialogContent, DialogHeader, DialogTitle, DialogTrigger } from "@/components/ui/dialog";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { api } from "@/lib/api";

import C2Console from "../toolbox/_components/c2-console";
import { C2AgentBuilder } from "../toolbox/_components/c2-shell-panel";
import { ClassicLibrary, ClassicReport, ClassicSettings } from "./_components/classic-panels";

type Tool = "console" | "library" | "report" | "settings";

interface Beacon {
  id: string;
  hostname?: string;
  username?: string;
  osType?: string;
}

const TABS = [
  { key: "console", label: "Console", icon: TerminalIcon },
  { key: "library", label: "Library", icon: FileTextIcon },
  { key: "report", label: "Report", icon: ScrollTextIcon },
  { key: "settings", label: "Settings", icon: SettingsIcon },
] as const;

export default function C2Page() {
  const [tool, setTool] = useState<Tool>("console");
  const [genOpen, setGenOpen] = useState(false);
  const [beacons, setBeacons] = useState<Beacon[]>([]);
  const [agent, setAgent] = useState("");

  const loadBeacons = useCallback(async () => {
    try {
      const r = await api.c2Clients();
      const list = ((r.data || []) as unknown as Beacon[]).filter((b) => b?.id);
      setBeacons(list);
      setAgent((cur) => (list.some((b) => b.id === cur) ? cur : (list[0]?.id ?? "")));
    } catch {
      /* the console surfaces the connection problem itself */
    }
  }, []);

  useEffect(() => {
    if (tool === "console" || tool === "settings") return;
    void loadBeacons();
  }, [tool, loadBeacons]);

  const selBeacon = useMemo(() => beacons.find((b) => b.id === agent), [beacons, agent]);
  const needsSession = tool === "library" || tool === "report";

  return (
    <div className="space-y-4 p-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h1 className="flex items-center gap-2 font-semibold text-xl tracking-tight">
          <TerminalIcon className="size-5" /> C2 Command
        </h1>
        <Dialog open={genOpen} onOpenChange={setGenOpen}>
          <DialogTrigger asChild>
            <Button>
              <PackageIcon className="size-4" /> Payload Generator
            </Button>
          </DialogTrigger>
          <DialogContent className="sm:max-w-3xl">
            <DialogHeader>
              <DialogTitle>Payload Generator</DialogTitle>
            </DialogHeader>
            <C2AgentBuilder />
          </DialogContent>
        </Dialog>
      </div>

      <Tabs value={tool} onValueChange={(value) => setTool(value as Tool)} className="gap-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <TabsList>
            {TABS.map(({ key, label, icon: Icon }) => (
              <TabsTrigger key={key} value={key}>
                <Icon className="size-4" />
                {label}
              </TabsTrigger>
            ))}
          </TabsList>
          {needsSession && (
            <div className="flex min-w-0 items-center gap-2">
              <Select value={agent} onValueChange={setAgent} disabled={beacons.length === 0}>
                <SelectTrigger className="w-56" aria-label="Session">
                  <SelectValue placeholder="No sessions" />
                </SelectTrigger>
                <SelectContent>
                  {beacons.map((b) => (
                    <SelectItem key={b.id} value={b.id}>
                      {b.hostname || b.id.slice(0, 12)} {b.username ? `· ${b.username}` : ""}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
              <Button variant="outline" size="icon" aria-label="Reload sessions" onClick={() => void loadBeacons()}>
                <RefreshCw className="size-4" />
              </Button>
            </div>
          )}
        </div>
        <TabsContent value="console">
          <C2Console />
        </TabsContent>
        <TabsContent value="library">
          <Card className="min-h-96 overflow-hidden py-0">
            {agent ? <ClassicLibrary key={agent} agentId={agent} /> : <Empty />}
          </Card>
        </TabsContent>
        <TabsContent value="report">
          <Card className="min-h-96 overflow-hidden py-0">
            {agent ? <ClassicReport key={agent} agentId={agent} /> : <Empty />}
          </Card>
        </TabsContent>
        <TabsContent value="settings">
          <Card className="py-0">
            <ClassicSettings onSaved={() => void loadBeacons()} />
          </Card>
        </TabsContent>
        {needsSession && selBeacon && (
          <p className="text-muted-foreground text-xs">
            Session {selBeacon.id.slice(0, 16)}… · {selBeacon.osType || "unknown OS"}
          </p>
        )}
      </Tabs>
    </div>
  );
}

function Empty() {
  return <div className="py-16 text-center text-muted-foreground text-sm">No sessions — deploy a beacon first</div>;
}
