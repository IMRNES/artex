// Unapproved task scope rows: the worker's egress stays closed until an operator
// promotes each one through POST /api/tasks/{id}/scope.
import type { TaskScopeRow } from "@/lib/types";

export type ScopeApproval = {
  key: string;
  kind: TaskScopeRow["kind"];
  value: string;
  label: string;
  inherited: boolean;
};

// Only kinds the worker's egress allowlist reads (company, domain, ip/cidr) return a
// target; approving an icp or keyword row would hide the banner without opening egress.
export function scopeApprovalTarget(row: TaskScopeRow): { kind: TaskScopeRow["kind"]; value: string } | null {
  switch (row.kind) {
    case "company":
      return (row.company_id ?? 0) > 0 ? { kind: row.kind, value: String(row.company_id) } : null;
    case "root_domain":
    case "subdomain":
      return row.domain ? { kind: row.kind, value: row.domain } : null;
    case "ip":
    case "cidr":
      if (!row.net) return null;
      // An 'ip' row stores a host prefix ('203.0.113.7/32'); the approval must name the
      // bare address. AddOperatorScope (db/task_scope.go) sets kind='cidr' for any value
      // that carries a prefix, and uq_task_scope_v2 keys on kind — so sending the /32 back
      // writes a second row beside the one being approved, the original stays unapproved,
      // and the banner never clears. A bare address makes AddOperatorScope write kind='ip'
      // with the same net, which promotes the existing row.
      return { kind: row.kind, value: row.kind === "ip" ? stripHostPrefix(row.net) : row.net };
    default:
      // icp and keyword rows never open egress, so approving them would only hide the banner.
      return null;
  }
}

// stripHostPrefix removes a single-address prefix ('/32', '/128') from an address, so
// the value names the address the way an operator would type it. Any other prefix is a
// real range and is returned unchanged.
export function stripHostPrefix(net: string): string {
  const m = /^(.*)\/(32|128)$/.exec(net.trim());
  return m ? m[1] : net;
}

// egressKey is the identity of one egress grant. An address has two stored kinds:
// insert_assets auto-scope writes kind='ip' with net 'a.b.c.d/32' (db/task_scope.go
// AddAutoScope), and an operator approval of that same address writes kind='cidr'
// with the same net (AddOperatorScope sets kind='cidr' whenever the value carries
// a prefix). Both feed the proxy's CIDR list — server/sandbox.go folds
// "cidr","ip","ip_range" into addCIDR — so they are one grant and must dedupe
// against each other; keyed by kind they never do, and an already-approved
// address keeps asking for approval forever.
export function egressKey(target: { kind: TaskScopeRow["kind"]; value: string }): string {
  switch (target.kind) {
    case "ip":
    case "cidr":
      // The host prefix is not part of an address's identity: a bare address and its
      // /32 (or /128) are the same grant, and AddOperatorScope stores the bare form as
      // kind='ip' with the prefix restored.
      return `cidr:${stripHostPrefix(target.value)}`;
    default:
      return `${target.kind}:${target.value}`;
  }
}

// Egress is granted only by an approved, unexpanded row of THIS task (db/task_scope_egress.go);
// an approved row inherited from a source task grants nothing, so it must not mask a pending
// own row. A key approved here still clears identical inherited rows from the list.
export function pendingScopeApprovals(rows: TaskScopeRow[], taskId: string): ScopeApproval[] {
  const ownTaskID = Number(taskId);
  const approved = new Set<string>();
  for (const row of rows) {
    if (row.task_id !== ownTaskID || row.approved_by_operator !== true || row.expanded === true) continue;
    const target = scopeApprovalTarget(row);
    if (target) approved.add(egressKey(target));
  }
  const seen = new Set<string>();
  const pending: ScopeApproval[] = [];
  for (const row of rows) {
    if (row.approved_by_operator === true) continue;
    const target = scopeApprovalTarget(row);
    if (!target) continue;
    const key = egressKey(target);
    if (approved.has(key) || seen.has(key)) continue;
    seen.add(key);
    pending.push({
      key,
      kind: target.kind,
      value: target.value,
      label: [row.domain, row.net, row.value, row.company_name].find(Boolean) ?? target.value,
      inherited: row.task_id !== ownTaskID,
    });
  }
  return pending;
}
