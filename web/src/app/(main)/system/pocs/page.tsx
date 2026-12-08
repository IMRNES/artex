"use client";

// // POC lifecycle management: list, create, edit, delete, and verify against a single target.
// The agent-side match_poc / run_poc_verify / save_poc tools use the same table.
import * as React from "react";

import { FlaskConicalIcon, PlayIcon, PlusIcon, RefreshCwIcon, SearchIcon, Trash2Icon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Textarea } from "@/components/ui/textarea";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import type { PocSummary } from "@/lib/types";

import { PocSourcesCard } from "./_components/poc-sources-card";

const SEVERITIES = ["info", "low", "medium", "high", "critical"];
const PAGE_SIZE = 50;

// The row the editor works on. The list endpoint omits the template body, so the
// editor loads one row through /pocs/{id} before it can show the YAML.
type PocRow = PocSummary;

export default function PocsPage() {
  const [pocs, setPocs] = React.useState<PocRow[]>([]);
  const [total, setTotal] = React.useState(0);
  const [offset, setOffset] = React.useState(0);
  const [query, setQuery] = React.useState("");
  const [search, setSearch] = React.useState("");
  const [loading, setLoading] = React.useState(false);
  const [editing, setEditing] = React.useState<number | null>(null);
  const [creating, setCreating] = React.useState(false);
  const [verifyTarget, setVerifyTarget] = React.useState<Record<number, string>>({});
  const [verifying, setVerifying] = React.useState<number | null>(null);

  const load = React.useCallback(
    (nextOffset = offset, nextSearch = search) => {
      setLoading(true);
      api
        .pocList({ q: nextSearch, limit: PAGE_SIZE, offset: nextOffset })
        .then((r) => {
          setPocs(r.pocs ?? []);
          setTotal(r.total ?? 0);
          setOffset(r.offset ?? nextOffset);
        })
        .catch((e) => toast.error(`Failed to load POCs: ${e.message}`))
        .finally(() => setLoading(false));
    },
    [offset, search],
  );

  React.useEffect(() => {
    load();
  }, [load]);

  const verify = React.useCallback(
    (id: number) => {
      const target = (verifyTarget[id] || "").trim();
      if (!target) {
        toast.warning("Enter a target URL first");
        return;
      }
      setVerifying(id);
      api
        .pocVerify(id, target)
        .then((r) => {
          if (r.matched) toast.success(`Match found! ${(r.result || "").slice(0, 120)}`);
          else toast.info(`No match: ${(r.result || "").slice(0, 120)}`);
          load();
        })
        .catch((e) => toast.error(`Verification failed: ${e.message}`))
        .finally(() => setVerifying(null));
    },
    [verifyTarget, load],
  );

  const pageStart = total === 0 ? 0 : offset + 1;
  const pageEnd = Math.min(offset + PAGE_SIZE, total);
  const canPrev = offset > 0;
  const canNext = offset + PAGE_SIZE < total;

  return (
    <div className="flex min-w-0 flex-1 flex-col p-4 sm:p-6">
      <div className="mb-4 flex items-center justify-between">
        <div>
          <h1 className="font-semibold text-xl">POC Lifecycle</h1>
          <p className="text-muted-foreground text-sm">
            POC library (nuclei templates + fingerprint keywords) → batch matching → precise verification → save only
            after successful verification. The agent-side match_poc / run_poc_verify / save_poc tools reuse the same
            data.
          </p>
        </div>
        <div className="flex gap-2">
          <Button variant="outline" size="sm" disabled={loading} onClick={() => load()}>
            <RefreshCwIcon className="size-4" /> Refresh
          </Button>
          <Button size="sm" onClick={() => setCreating((v) => !v)}>
            <PlusIcon className="size-4" /> New POC
          </Button>
        </div>
      </div>
      <PocSourcesCard onChanged={() => load()} />

      {(creating || editing !== null) && (
        <PocEditor
          pocId={editing}
          onDone={() => {
            setCreating(false);
            setEditing(null);
            load();
          }}
          onCancel={() => {
            setCreating(false);
            setEditing(null);
          }}
        />
      )}

      <Card>
        <CardHeader>
          <CardTitle className="text-base">
            <FlaskConicalIcon className="mr-1 inline size-4" /> POC Library ({total})
          </CardTitle>
        </CardHeader>
        <CardContent>
          <form
            className="mb-3 flex gap-2"
            onSubmit={(e) => {
              e.preventDefault();
              setSearch(query.trim());
              setOffset(0);
              load(0, query.trim());
            }}
          >
            <Input
              className="h-8 max-w-sm"
              placeholder={t("Search title, fingerprint, CVE or template id")}
              value={query}
              onChange={(e) => setQuery(e.target.value)}
            />
            <Button size="sm" variant="outline" type="submit" disabled={loading}>
              <SearchIcon className="size-4" /> {t("Search")}
            </Button>
            {search && (
              <Button
                size="sm"
                variant="ghost"
                type="button"
                onClick={() => {
                  setQuery("");
                  setSearch("");
                  setOffset(0);
                  load(0, "");
                }}
              >
                {t("Clear")}
              </Button>
            )}
          </form>
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Title</TableHead>
                <TableHead>Fingerprint keywords</TableHead>
                <TableHead>CVE</TableHead>
                <TableHead>Severity</TableHead>
                <TableHead>Source</TableHead>
                <TableHead>Last verified</TableHead>
                <TableHead className="w-[280px]">Verify</TableHead>
                <TableHead />
              </TableRow>
            </TableHeader>
            <TableBody>
              {pocs.length === 0 ? (
                <TableRow>
                  <TableCell colSpan={8} className="text-center text-muted-foreground">
                    {total === 0 && !search
                      ? "The POC library is empty. Create a POC manually, or have the agent verify one successfully during a penetration test to add it automatically (save_poc)."
                      : "No POC matches this search."}
                  </TableCell>
                </TableRow>
              ) : (
                pocs.map((p) => (
                  <TableRow key={p.id}>
                    <TableCell className="max-w-[220px] truncate font-medium">
                      {p.title}
                      {p.verified ? (
                        <Badge className="ml-1" variant="default">
                          Verified
                        </Badge>
                      ) : null}
                    </TableCell>
                    <TableCell className="max-w-[260px] truncate font-mono text-xs">{p.component}</TableCell>
                    <TableCell className="font-mono text-xs">{p.cve || "-"}</TableCell>
                    <TableCell>
                      <Badge variant="outline">{p.severity || "info"}</Badge>
                    </TableCell>
                    <TableCell>
                      <Badge variant={p.source === "ai" ? "secondary" : "outline"}>{p.source}</Badge>
                    </TableCell>
                    <TableCell className="max-w-[180px] truncate text-xs">
                      {p.last_result ? `${p.last_target}: ${p.last_result}` : "—"}
                    </TableCell>
                    <TableCell>
                      <div className="flex items-center gap-1">
                        <Input
                          className="h-7 w-40 text-xs"
                          placeholder="https://target"
                          value={verifyTarget[p.id] || ""}
                          onChange={(e) => setVerifyTarget((m) => ({ ...m, [p.id]: e.target.value }))}
                        />
                        <Button size="sm" variant="outline" disabled={verifying === p.id} onClick={() => verify(p.id)}>
                          <PlayIcon className="size-3.5" />
                          {verifying === p.id ? "Verifying…" : "Verify"}
                        </Button>
                      </div>
                    </TableCell>
                    <TableCell className="text-right">
                      <div className="flex justify-end gap-1">
                        <Button size="sm" variant="ghost" onClick={() => setEditing(p.id)}>
                          Edit
                        </Button>
                        <Button
                          size="sm"
                          variant="ghost"
                          onClick={() => {
                            if (!confirm(`Delete POC "${p.title}"?`)) return;
                            api
                              .pocDelete(p.id)
                              .then(() => load())
                              .catch((e) => toast.error(`Failed to delete: ${e.message}`));
                          }}
                        >
                          <Trash2Icon className="size-4" />
                        </Button>
                      </div>
                    </TableCell>
                  </TableRow>
                ))
              )}
            </TableBody>
          </Table>
          <div className="mt-3 flex items-center justify-between text-muted-foreground text-xs">
            <span>{t("Showing {from}–{to} of {total}", { from: pageStart, to: pageEnd, total })}</span>
            <div className="flex gap-1">
              <Button
                size="sm"
                variant="outline"
                disabled={!canPrev || loading}
                onClick={() => load(Math.max(0, offset - PAGE_SIZE))}
              >
                {t("Previous")}
              </Button>
              <Button
                size="sm"
                variant="outline"
                disabled={!canNext || loading}
                onClick={() => load(offset + PAGE_SIZE)}
              >
                {t("Next")}
              </Button>
            </div>
          </div>
        </CardContent>
      </Card>
    </div>
  );
}

function PocEditor({
  pocId,
  onDone,
  onCancel: _onCancel,
}: {
  pocId: number | null;
  onDone: () => void;
  onCancel: () => void;
}) {
  const [title, setTitle] = React.useState("");
  const [component, setComponent] = React.useState("");
  const [cve, setCve] = React.useState("");
  const [severity, setSeverity] = React.useState("info");
  const [template, setTemplate] = React.useState("");
  const [busy, setBusy] = React.useState(false);
  const [loadingBody, setLoadingBody] = React.useState(pocId !== null);
  const [loadError, setLoadError] = React.useState("");

  // The list row has no template body, so an edit fetches the single row. A
  // failure here is surfaced instead of leaving an empty editor that would save
  // an empty template over the stored one.
  React.useEffect(() => {
    if (pocId === null) return;
    setLoadingBody(true);
    api
      .pocGet(pocId)
      .then((r) => {
        setTitle(r.poc.title);
        setComponent(r.poc.component);
        setCve(r.poc.cve);
        setSeverity(r.poc.severity || "info");
        setTemplate(r.poc.template);
      })
      .catch((e) => setLoadError(`Failed to load POC #${pocId}: ${e.message}`))
      .finally(() => setLoadingBody(false));
  }, [pocId]);

  if (loadError) {
    return (
      <Card className="mb-4">
        <CardHeader>
          <CardTitle className="text-base">{t("Edit POC")}</CardTitle>
        </CardHeader>
        <CardContent>
          <p className="text-destructive text-sm">{loadError}</p>
        </CardContent>
      </Card>
    );
  }

  return (
    <Card className="mb-4">
      <CardHeader>
        <CardTitle className="text-base">{pocId !== null ? `Edit POC #${pocId}` : "New POC"}</CardTitle>
      </CardHeader>
      <CardContent>
        <div className="grid gap-3 md:grid-cols-4">
          <div className="space-y-1">
            <Label>Title</Label>
            <Input
              value={title}
              onChange={(e) => setTitle(e.target.value)}
              placeholder="RuoYi default credential check"
            />
          </div>
          <div className="space-y-1">
            <Label>Fingerprint keywords (comma-separated)</Label>
            <Input value={component} onChange={(e) => setComponent(e.target.value)} placeholder="ruoyi" />
          </div>
          <div className="space-y-1">
            <Label>CVE (optional)</Label>
            <Input value={cve} onChange={(e) => setCve(e.target.value)} placeholder="CVE-2023-27025" />
          </div>
          <div className="space-y-1">
            <Label>Severity</Label>
            <div className="flex gap-1">
              {SEVERITIES.map((s) => (
                <Button
                  key={s}
                  size="sm"
                  variant={severity === s ? "default" : "outline"}
                  onClick={() => setSeverity(s)}
                >
                  {s}
                </Button>
              ))}
            </div>
          </div>
        </div>
        <div className="mt-3 space-y-1">
          <Label>nuclei template YAML</Label>
          <Textarea
            rows={10}
            className="font-mono text-xs"
            value={template}
            disabled={loadingBody}
            placeholder={loadingBody ? t("Loading template…") : undefined}
            onChange={(e) => setTemplate(e.target.value)}
          />
        </div>
        <div className="mt-3">
          <Button
            size="sm"
            disabled={busy || loadingBody}
            onClick={() => {
              setBusy(true);
              const payload = { title, component, cve, severity, template };
              const call = pocId !== null ? api.pocUpdate(pocId, payload) : api.pocCreate(payload);
              call
                .then(() => {
                  toast.success(pocId !== null ? "Updated" : "Created");
                  onDone();
                })
                .catch((e) => toast.error(`Failed to save: ${e.message}`))
                .finally(() => setBusy(false));
            }}
          >
            Save
          </Button>
        </div>
      </CardContent>
    </Card>
  );
}
