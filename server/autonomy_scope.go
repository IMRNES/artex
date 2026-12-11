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

// approveAIAutoScope evaluates AI-initiated scope additions (add_task_scope /
// insert_assets). Public targets not explicitly denied by RoE are auto-approved
// and synced to Guard/TargetGuard RoEPolicy.
func (s *Server) approveAIAutoScope(taskID int64, kind, value, reason string) (bool, error) {
	if !aiAutoScopeEnabled(s.autonomy) {
		return false, nil
	}
	k := strings.ToLower(strings.TrimSpace(kind))
	host := normalizeScopeHost(k, value)
	if k == "company" || k == "icp" || k == "keyword" {
		return true, nil
	}

	var t *Task
	var taskGoal, taskDesc string
	if s.m != nil && taskID > 0 {
		if found, ok := s.m.Task(strconv.FormatInt(taskID, 10)); ok && found != nil {
			t = found
			taskGoal, taskDesc = found.Goal, found.Description
		}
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
