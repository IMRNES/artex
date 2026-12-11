package server

import (
	"encoding/json"
	"fmt"
	"net"
	neturl "net/url"
	"os"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// aiAutoScopeEnabled reports whether AI-initiated scope additions are approved
// automatically. It follows the Full-Auto autonomy config, not the environment
// alone: with autonomy off no agent runs, so auto-approving a scope entry there
// would grant access the operator never enabled. ARTEX_AI_AUTO_SCOPE remains the
// explicit override for a deployment that wants it without the rest of Full-Auto.
func aiAutoScopeEnabled(autonomy *AutonomyManager) bool {
	if raw := strings.ToLower(strings.TrimSpace(os.Getenv("ARTEX_AI_AUTO_SCOPE"))); raw != "" {
		switch raw {
		case "0", "false", "off", "no":
			return false
		case "1", "true", "on", "yes":
			return true
		}
	}
	return autonomy != nil && autonomy.Active("approve")
}

func hostInTaskScopeRows(host string, scopes []db.TaskScope) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if h == "" {
		return false
	}
	for _, sc := range scopes {
		if sc.Expanded {
			continue
		}
		dom := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(sc.Domain), "."))
		if dom == "" {
			continue
		}
		switch sc.Kind {
		case "root_domain":
			if h == dom || strings.HasSuffix(h, "."+dom) {
				return true
			}
		case "subdomain":
			if h == dom {
				return true
			}
		}
	}
	return false
}

func normalizeScopeHost(kind, value string) string {
	v := strings.TrimSpace(value)
	if v == "" {
		return ""
	}
	if strings.Contains(v, "://") {
		if u, err := neturl.Parse(v); err == nil && u.Hostname() != "" {
			v = u.Hostname()
		}
	}
	if h, _, err := net.SplitHostPort(v); err == nil && h != "" {
		v = h
	}
	v = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(v)), "*.")
	return strings.TrimSuffix(v, ".")
}

// aiAutoScopeMaxHostsPerTask bounds how many AI-widened allowlist entries one
// task may accumulate. A company/icp/keyword grant widens the RoE allowlist by
// the whole inventory the grant covers, so without a ceiling a single grant (or
// a chain of them) can turn a scoped engagement into an open one.
const aiAutoScopeMaxHostsPerTask = 64

// checkAIWideningGrant validates a company / icp / keyword scope grant the AI
// asked for. An icp or keyword row only narrows the coverage denominator, so it
// is safe. A company grant freezes that company's operator-approved domain and
// CIDR inventory into task_scope_egress as this task's egress, so it is allowed
// only when the operator already selected that company for the task; the agent
// must not be able to widen the engagement's target set on its own.
func (s *Server) checkAIWideningGrant(taskID int64, kind, value string) error {
	if kind != "company" {
		return nil
	}
	if s.m == nil || s.m.pg == nil || taskID <= 0 {
		return fmt.Errorf("company scope %q requires an active task with operator-selected company scope", value)
	}
	want := strings.TrimSpace(value)
	if want == "" {
		return fmt.Errorf("company scope requires a company name or id")
	}
	var companyID int64
	if id, err := strconv.ParseInt(want, 10, 64); err == nil {
		companyID = id
	} else if c, err := s.m.pg.Companies().GetCompanyByName(want); err == nil && c != nil {
		companyID = c.ID
	}
	if companyID <= 0 {
		return fmt.Errorf("company %q does not exist", value)
	}
	// An operator-selected company is a task_scope company row marked
	// approved_by_operator. CompanyIDs alone is not enough: an agent-spawned task
	// records its companies with approved_by_operator=false (CompanyScopeByAgent),
	// and those must not become an egress grant through this path.
	scopes, err := s.m.pg.Assets().ListTaskScope(taskID)
	if err != nil {
		return fmt.Errorf("read task scope for company grant: %w", err)
	}
	for _, sc := range scopes {
		if sc.Kind == "company" && sc.ApprovedByOperator && sc.CompanyID != nil && *sc.CompanyID == companyID {
			return nil
		}
	}
	return fmt.Errorf("company %q was not selected by the operator for this task; AI auto-scope cannot add a new company", value)
}

// checkAIAutoScopeHostCap refuses an AI-widened allowlist entry once the task's
// RoE allowlist has reached the per-task ceiling. Only AI-driven widening is
// capped; an operator adding scope through the UI is not, because that is the
// approval the cap exists to stand in for.
func checkAIAutoScopeHostCap(t *Task, host string, includeWildcard bool) error {
	if t == nil || t.Guard == nil {
		return nil
	}
	pol := t.Guard.GetRoEPolicy()
	if pol == nil {
		return nil
	}
	h := strings.ToLower(strings.TrimSpace(host))
	patterns := []string{h}
	if includeWildcard && !strings.HasPrefix(h, "*.") && net.ParseIP(h) == nil {
		patterns = append(patterns, "*."+h)
	}
	allowed := len(pol.AllowedHosts)
	for _, want := range patterns {
		exists := false
		for _, cur := range pol.AllowedHosts {
			if strings.EqualFold(strings.TrimSpace(cur), want) {
				exists = true
				break
			}
		}
		if !exists {
			allowed++
		}
	}
	if allowed > aiAutoScopeMaxHostsPerTask {
		return fmt.Errorf("AI auto-scope would grow the task RoE allowlist past %d hosts; the operator must widen scope manually", aiAutoScopeMaxHostsPerTask)
	}
	return nil
}

// approveAIAutoScope evaluates AI-initiated scope additions (add_task_scope /
// insert_assets). Public targets not explicitly denied by RoE are auto-approved
// and synced to Guard/TargetGuard RoEPolicy.
func (s *Server) approveAIAutoScope(taskID int64, kind, value, reason string) (bool, error) {
	if !aiAutoScopeEnabled(s.autonomy) {
		return false, nil
	}
	k := strings.ToLower(strings.TrimSpace(kind))
	host := normalizeScopeHost(k, value)

	var t *Task
	var taskGoal, taskDesc string
	if s.m != nil && taskID > 0 {
		if found, ok := s.m.Task(strconv.FormatInt(taskID, 10)); ok && found != nil {
			t = found
			taskGoal, taskDesc = found.Goal, found.Description
		}
	}

	// A company / icp / keyword grant has no single host to check. An ICP or
	// keyword row narrows the coverage denominator only — no host is derived from
	// it — but a company grant freezes that company's whole domain/CIDR inventory
	// into task_scope_egress as operator-approved. Auto-approving it would let the
	// agent grant egress the operator never scoped to this task, so only a company
	// the operator already selected for this task may be widened.
	if k == "company" || k == "icp" || k == "keyword" {
		if err := s.checkAIWideningGrant(taskID, k, value); err != nil {
			return false, err
		}
		return true, nil
	}

	if host != "" {
		isIP := k == "ip" || k == "cidr" || net.ParseIP(host) != nil
		if isIP && hostOrPrefixNonPublic(host, nil) && !hostInTaskText(host, taskGoal, taskDesc) {
			inGrants := false
			if s.m != nil && s.m.pg != nil && taskID > 0 {
				if gs, err := s.m.pg.TaskEgressGrants(taskID); err == nil {
					inGrants = targetInGrants(host, gs)
				}
			}
			if !inGrants {
				return false, fmt.Errorf("private/internal target %q requires explicit operator approval", value)
			}
		}
		if t != nil && t.IsRoEDenied(host) {
			return false, fmt.Errorf("target %q is explicitly excluded by task RoE out-of-scope policy", host)
		}
	}

	if t != nil && host != "" && (k == "root_domain" || k == "subdomain") {
		if err := checkAIAutoScopeHostCap(t, host, k == "root_domain"); err != nil {
			return false, err
		}
		if updatedRoE := t.AddRoEAllowedHost(host, k == "root_domain"); updatedRoE != nil && s.m != nil && s.m.pg != nil && taskID > 0 {
			pol, _ := s.m.pg.LoadTaskRuntimePolicy(taskID)
			if b, err := json.Marshal(updatedRoE); err == nil {
				pol.RoEPolicyJSON = string(b)
				_ = s.m.pg.SaveTaskRuntimePolicy(taskID, pol)
			}
		}
	}

	if s.autonomy != nil {
		s.autonomy.RecordDecision(AutonomyDecision{
			Kind:      "auto_scope",
			TaskID:    strconv.FormatInt(taskID, 10),
			Action:    "allow",
			Summary:   fmt.Sprintf("AI auto-approved scope %s=%s", kind, value),
			Rationale: reason,
		})
	}
	return true, nil
}
