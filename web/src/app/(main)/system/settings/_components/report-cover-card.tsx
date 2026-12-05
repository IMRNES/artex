"use client";

// report-cover-card.tsx — report cover metadata (organisation line / classification / document-number prefix),
// stored in settings (report.cover_org / report.cover_classification / report.cover_prefix).
import * as React from "react";

import { FileTextIcon } from "lucide-react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { api } from "@/lib/api";

export function ReportCoverCard() {
  const [values, setValues] = React.useState<Record<string, string>>({
    org: "",
    classification: "Internal",
    prefix: "FORANG",
  });
  const [saving, setSaving] = React.useState(false);

  React.useEffect(() => {
    api
      .settings()
      .then((s) => {
        setValues({
          org: s.report_cover_org ?? "",
          classification: s.report_cover_classification || "Internal",
          prefix: s.report_cover_prefix || "FORANG",
        });
      })
      .catch(() => undefined);
  }, []);

  const save = () => {
    setSaving(true);
    api
      .setSettings({
        report_cover_org: values.org,
        report_cover_classification: values.classification,
        report_cover_prefix: values.prefix,
      })
      .then(() => toast.success("Report cover saved (applies to the next generated report)"))
      .catch((e) => toast.error(e.message))
      .finally(() => setSaving(false));
  };

  return (
    <Card className="mb-4 break-inside-avoid md:mb-6">
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          <FileTextIcon className="size-4" /> Report cover
        </CardTitle>
        <CardDescription>
          Organisation line, classification and document-number prefix for Word / Markdown report covers. Adjust before
          client delivery; the default is FORANG internal.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-3">
        <div className="grid gap-3 sm:grid-cols-3">
          <div>
            <Label className="text-xs">Organisation line (© row)</Label>
            <Input
              className="mt-1"
              value={values.org}
              onChange={(e) => setValues((v) => ({ ...v, org: e.target.value }))}
              placeholder="FORANG autonomous pentest platform"
            />
          </div>
          <div>
            <Label className="text-xs">Classification</Label>
            <Input
              className="mt-1"
              value={values.classification}
              onChange={(e) => setValues((v) => ({ ...v, classification: e.target.value }))}
              placeholder="Internal"
            />
          </div>
          <div>
            <Label className="text-xs">Document number prefix</Label>
            <Input
              className="mt-1"
              value={values.prefix}
              onChange={(e) => setValues((v) => ({ ...v, prefix: e.target.value }))}
              placeholder="FORANG"
            />
          </div>
        </div>
        <Button size="sm" onClick={save} disabled={saving}>
          {saving ? "Saving…" : "Save cover settings"}
        </Button>
      </CardContent>
    </Card>
  );
}
