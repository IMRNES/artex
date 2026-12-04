"use client";

// c2-graph-panel.tsx — C2 attack graph (FORANG exploration-graph-style SVG visualization) + AI commander:
//   Left: SVG tree (circular nodes / edges / color categories / zoom / drag / click for details)
//   Right: AI commander (natural language → AI planning → execution → automatic node creation)
import React from "react";

import { BotIcon, NetworkIcon, PlayIcon, RefreshCw, TrashIcon, ZapIcon } from "lucide-react";

import { Dialog, DialogContent, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { apiFetch } from "@/lib/api-fetch";

interface GNode {
  id: number;
  session_id: string;
  parent_id: number | null;
  node_type: string;
  label: string;
  detail: string;
  status: string;
  created_at: string;
  children?: GNode[];
}

interface ExecResult {
  node_id: number;
  cmd: string;
  label: string;
  output: string;
  reason: string;
  ok: boolean;
}

const typeColor: Record<string, string> = {
  beacon: "#ef4444",
  cmd: "#3b82f6",
  asset: "#22c55e",
  cred: "#eab308",
  lateral: "#a855f7",
  ai_insight: "#06b6d4",
};
const typeLabel: Record<string, string> = {
  beacon: "Beacon",
  cmd: "Command",
  asset: "Asset",
  cred: "Credential",
  lateral: "Lateral",
  ai_insight: "AI",
};
const NODE_W = 160;
const NODE_H = 36;
const GAP_X = 200;
const GAP_Y = 56;

// Layout: recursively calculate each node’s x/y coordinates
interface LayoutNode {
  node: GNode;
  x: number;
  y: number;
  children: LayoutNode[];
}

function layout(nodes: GNode[], depth = 0, xOffset = { v: 0 }): LayoutNode[] {
  return nodes.map((n) => {
    const ln: LayoutNode = { node: n, x: 0, y: depth * GAP_Y, children: [] };
    if (n.children && n.children.length > 0) {
      ln.children = layout(n.children, depth + 1, xOffset);
      // x = average of child nodes
      ln.x = (ln.children[0].x + ln.children[ln.children.length - 1].x) / 2;
    } else {
      ln.x = xOffset.v * GAP_X;
      xOffset.v += 1;
    }
    return ln;
  });
}

function countLeaves(nodes: GNode[]): number {
  let c = 0;
  const walk = (ns: GNode[]) => {
    for (const n of ns) {
      if (!n.children || n.children.length === 0) c++;
      else walk(n.children);
    }
  };
  walk(nodes);
  return Math.max(c, 1);
}

export default function C2GraphPanel({ beaconId }: { beaconId: string }) {
  const [nodes, setNodes] = React.useState<GNode[]>([]);
  const [selNode, setSelNode] = React.useState<GNode | null>(null);
  const [instruction, setInstruction] = React.useState("");
  const [aiReply, setAiReply] = React.useState("");
  const [aiResults, setAiResults] = React.useState<ExecResult[]>([]);
  const [busy, setBusy] = React.useState(false);
  const [showAI, setShowAI] = React.useState(true);
  const [zoom, setZoom] = React.useState(1);
  const [pan, setPan] = React.useState({ x: 0, y: 0 });
  const dragRef = React.useRef<{ x: number; y: number } | null>(null);
  const svgRef = React.useRef<SVGSVGElement>(null);

  const load = React.useCallback(async () => {
    try {
      const r = await apiFetch(`/tools/c2/graph?session_id=${beaconId}`, {});
      const j = (await r.json()) as { data?: GNode[] };
      setNodes(j.data || []);
    } catch {
      /* ignore */
    }
  }, [beaconId]);
  React.useEffect(() => {
    void load();
  }, [load]);

  const aiDrive = async () => {
    if (!instruction.trim()) return;
    setBusy(true);
    setAiReply("");
    setAiResults([]);
    try {
      const r = await apiFetch("/tools/c2/ai", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ session_id: beaconId, instruction }),
      });
      const j = (await r.json()) as { data?: { ai_reply?: string; results?: ExecResult[] } };
      if (j.data?.ai_reply) setAiReply(j.data.ai_reply);
      if (j.data?.results) setAiResults(j.data.results);
      await load();
    } catch (e) {
      setAiReply(`Error: ${e instanceof Error ? e.message : String(e)}`);
    } finally {
      setBusy(false);
    }
  };

  const suggest = async () => {
    setBusy(true);
    try {
      const r = await apiFetch(`/tools/c2/ai/suggestions?session_id=${beaconId}`, {});
      const j = (await r.json()) as { data?: { suggestions?: string } };
      if (j.data?.suggestions) setAiReply(j.data.suggestions);
    } finally {
      setBusy(false);
    }
  };

  const clearGraph = async () => {
    if (!window.confirm("Clear the attack graph for this session?")) return;
    await apiFetch(`/tools/c2/graph/${beaconId}`, {
      method: "DELETE",
    });
    await load();
  };

  // SVG mouse drag
  const onMouseDown = (e: React.MouseEvent) => {
    dragRef.current = { x: e.clientX - pan.x, y: e.clientY - pan.y };
  };
  const onMouseMove = (e: React.MouseEvent) => {
    if (dragRef.current) {
      setPan({ x: e.clientX - dragRef.current.x, y: e.clientY - dragRef.current.y });
    }
  };
  const onMouseUp = () => {
    dragRef.current = null;
  };

  // Layout
  const laidOut = React.useMemo(() => {
    const offset = { v: 0 };
    return layout(nodes, 0, offset);
  }, [nodes]);
  const leaves = countLeaves(nodes);
  const svgW = Math.max(leaves * GAP_X + 100, 600);
  const svgH = Math.max(nodes.length > 0 ? getMaxDepth(nodes) * GAP_Y + 100 : 300, 300);

  // Render edges + nodes
  const renderEdges = (lns: LayoutNode[]): React.ReactNode[] => {
    const edges: React.ReactNode[] = [];
    const walk = (items: LayoutNode[]) => {
      for (const ln of items) {
        for (const c of ln.children) {
          edges.push(
            <path
              key={`e-${ln.node.id}-${c.node.id}`}
              d={`M ${ln.x + NODE_W / 2} ${ln.y + NODE_H / 2} C ${ln.x + NODE_W / 2} ${ln.y + GAP_Y / 2}, ${c.x + NODE_W / 2} ${c.y - GAP_Y / 2}, ${c.x + NODE_W / 2} ${c.y}`}
              stroke={typeColor[c.node.node_type] || "#3f3f46"}
              strokeWidth={1.5}
              fill="none"
              opacity={0.6}
            />,
          );
          walk([c]);
        }
      }
    };
    walk(lns);
    return edges;
  };

  const renderNodes = (lns: LayoutNode[]): React.ReactNode[] => {
    const result: React.ReactNode[] = [];
    const walk = (items: LayoutNode[]) => {
      for (const ln of items) {
        const n = ln.node;
        const color = typeColor[n.node_type] || "#71717a";
        result.push(
          <g
            key={n.id}
            role="treeitem"
            tabIndex={0}
            transform={`translate(${ln.x}, ${ln.y})`}
            className="cursor-pointer"
            onClick={() => setSelNode(n)}
            onKeyDown={(e) => {
              if (e.key === "Enter" || e.key === " ") setSelNode(n);
            }}
          >
            {/* Node background */}
            <rect
              width={NODE_W}
              height={NODE_H}
              rx={6}
              ry={6}
              fill={n.status === "failed" ? "var(--destructive)" : "var(--card)"}
              stroke={color}
              strokeWidth={n.status === "running" ? 2 : 1.5}
              strokeDasharray={n.status === "running" ? "4,2" : undefined}
            />
            {/* Status indicator */}
            <circle
              cx={10}
              cy={NODE_H / 2}
              r={4}
              fill={color}
              className={n.status === "running" ? "animate-pulse" : ""}
            />
            {/* Type label */}
            <text x={22} y={14} fontSize={8} fill={color} fontWeight="bold">
              {typeLabel[n.node_type] || n.node_type}
            </text>
            {/* Node name */}
            <text x={22} y={27} fontSize={10} fill="var(--card-foreground)" fontWeight="500">
              {n.label.length > 14 ? `${n.label.slice(0, 13)}…` : n.label}
            </text>
          </g>,
        );
        walk(ln.children);
      }
    };
    walk(lns);
    return result;
  };

  return (
    <div className="flex h-full text-[11px]">
      {/* Left: attack graph SVG */}
      <div className={`flex min-w-0 flex-1 flex-col ${showAI ? "" : "w-full"}`}>
        <div className="flex items-center gap-1 border-border border-b px-2 py-1">
          <NetworkIcon className="size-3.5 text-destructive" />
          <span className="font-semibold text-foreground">Attack Graph</span>
          <span className="text-muted-foreground">{countAll(nodes)} nodes</span>
          {/* Legend */}
          <div className="ml-2 flex gap-1.5">
            {Object.entries(typeColor).map(([t, c]) => (
              <span key={t} className="flex items-center gap-0.5 text-[9px] text-muted-foreground">
                <span className="size-1.5 rounded-full" style={{ background: c }} />
                {typeLabel[t]}
              </span>
            ))}
          </div>
          <div className="ml-auto flex items-center gap-1">
            <button
              type="button"
              className="rounded border border-border bg-muted px-1.5 py-0.5 hover:bg-muted"
              onClick={() => setZoom((z) => Math.max(0.5, z - 0.15))}
            >
              −
            </button>
            <span className="w-8 text-center text-muted-foreground">{Math.round(zoom * 100)}%</span>
            <button
              type="button"
              className="rounded border border-border bg-muted px-1.5 py-0.5 hover:bg-muted"
              onClick={() => setZoom((z) => Math.min(2, z + 0.15))}
            >
              +
            </button>
            <button
              type="button"
              className="rounded border border-border bg-muted px-1.5 py-0.5 hover:bg-muted"
              onClick={() => {
                setZoom(1);
                setPan({ x: 0, y: 0 });
              }}
            >
              Reset
            </button>
            <button
              type="button"
              className="rounded border border-border bg-muted px-1.5 py-0.5 hover:bg-muted"
              onClick={load}
            >
              <RefreshCw className="size-3" />
            </button>
            <button
              type="button"
              className="rounded border border-destructive/30 bg-destructive/10 px-1.5 py-0.5 text-destructive hover:bg-destructive/20"
              onClick={clearGraph}
            >
              <TrashIcon className="size-3" />
            </button>
            <button
              type="button"
              className={`rounded border px-1.5 py-0.5 ${showAI ? "border-primary bg-primary/10" : "border-border"}`}
              onClick={() => setShowAI(!showAI)}
            >
              <BotIcon className="size-3" />
            </button>
          </div>
        </div>
        <div
          role="application"
          aria-label="Attack graph canvas"
          className="relative min-h-0 flex-1 overflow-hidden bg-background/50"
          onMouseDown={onMouseDown}
          onMouseMove={onMouseMove}
          onMouseUp={onMouseUp}
          onMouseLeave={onMouseUp}
        >
          {nodes.length === 0 ? (
            <div className="flex h-full items-center justify-center text-muted-foreground">
              <div className="text-center">
                <NetworkIcon className="mx-auto mb-2 size-10 opacity-20" />
                <div className="text-sm">No attack graph data yet</div>
                <div className="mt-1 text-[10px] opacity-50">
                  Give an instruction to the AI commander on the right, or add nodes manually
                </div>
              </div>
            </div>
          ) : (
            <svg
              ref={svgRef}
              aria-label="Attack Graph"
              width="100%"
              height="100%"
              viewBox={`0 0 ${svgW} ${svgH}`}
              style={{
                transform: `translate(${pan.x}px, ${pan.y}px) scale(${zoom})`,
                transformOrigin: "0 0",
                cursor: dragRef.current ? "grabbing" : "grab",
              }}
            >
              {renderEdges(laidOut)}
              {renderNodes(laidOut)}
            </svg>
          )}
        </div>
      </div>

      {/* Right: AI commander */}
      {showAI && (
        <div className="flex w-72 shrink-0 flex-col border-border border-l">
          <div className="flex items-center gap-1 border-border border-b bg-muted/50 px-2 py-1">
            <BotIcon className="size-3.5 text-primary" />
            <span className="font-semibold text-primary">AI Commander</span>
            <button
              type="button"
              className="ml-auto rounded border border-border bg-muted px-1 py-0.5 text-[10px] hover:bg-muted"
              onClick={suggest}
              disabled={busy}
            >
              <ZapIcon className="mr-0.5 inline size-2.5" /> Suggest Next Step
            </button>
          </div>
          <div className="border-border border-b p-2">
            <textarea
              className="h-16 w-full rounded border border-border bg-muted p-1.5 text-foreground placeholder:text-muted-foreground"
              placeholder="Natural-language instruction, e.g., collect all credentials / probe for privilege escalation / scan the internal network"
              value={instruction}
              onChange={(e) => setInstruction(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter" && !e.shiftKey) {
                  e.preventDefault();
                  void aiDrive();
                }
              }}
              disabled={busy}
            />
            <button
              type="button"
              className="mt-1 flex w-full items-center justify-center gap-1 rounded bg-primary py-1 text-primary-foreground hover:bg-primary/80 disabled:opacity-40"
              onClick={aiDrive}
              disabled={busy || !instruction.trim()}
            >
              <PlayIcon className="size-3" /> {busy ? "Executing…" : "AI Plan & Execute"}
            </button>
          </div>
          <div className="min-h-0 flex-1 overflow-auto p-2">
            {aiResults.map((r) => (
              <div
                key={r.node_id}
                className={`mb-1.5 rounded border p-1.5 ${r.ok ? "border-border" : "border-destructive/30"}`}
              >
                <div className="flex items-center justify-between">
                  <span className="font-semibold text-primary">{r.label}</span>
                  <span className={`text-[10px] ${r.ok ? "text-green-700 dark:text-green-400" : "text-destructive"}`}>
                    {r.ok ? "✓" : "✗"}
                  </span>
                </div>
                <div className="text-[10px] text-muted-foreground">$ {r.cmd.slice(0, 50)}</div>
                <div className="mt-0.5 font-mono text-[10px] text-muted-foreground">{r.output.slice(0, 120)}</div>
                {r.reason && <div className="mt-0.5 text-[9px] text-muted-foreground italic">{r.reason}</div>}
              </div>
            ))}
            {aiReply && <pre className="whitespace-pre-wrap text-[10px] text-muted-foreground">{aiReply}</pre>}
            {!aiResults.length && !aiReply && (
              <div className="pt-4 text-center text-[10px] text-muted-foreground">
                AI plans and executes commands using the attack-graph context; results are added to the graph
                automatically.
              </div>
            )}
          </div>
        </div>
      )}

      {/* Node details dialog */}
      <Dialog
        open={!!selNode}
        onOpenChange={(open) => {
          if (!open) setSelNode(null);
        }}
      >
        <DialogContent className="sm:max-w-lg">
          <DialogHeader>
            <DialogTitle>{selNode && `${typeLabel[selNode.node_type]} — ${selNode.label}`}</DialogTitle>
          </DialogHeader>
          <pre className="whitespace-pre-wrap rounded bg-muted p-3 font-mono text-xs">
            {selNode?.detail || "(No details)"}
          </pre>
          <div className="text-muted-foreground text-xs">
            Status: {selNode?.status} · Time: {selNode?.created_at}
          </div>
        </DialogContent>
      </Dialog>
    </div>
  );
}

function getMaxDepth(nodes: GNode[], depth = 1): number {
  let max = depth;
  for (const n of nodes) {
    if (n.children) {
      max = Math.max(max, getMaxDepth(n.children, depth + 1));
    }
  }
  return max;
}

function countAll(nodes: GNode[]): number {
  let c = 0;
  const walk = (ns: GNode[]) => {
    for (const n of ns) {
      c++;
      if (n.children) walk(n.children);
    }
  };
  walk(nodes);
  return c;
}
