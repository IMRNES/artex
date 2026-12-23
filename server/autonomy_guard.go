package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/llmrec"
)

var autonomyHardDestructivePatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)\brm\s+-[a-z]*r[a-z]*f\b[^\n]*(?:\s+/($|\s)|/\*)`),
	regexp.MustCompile(`(?i)\bmkfs(?:\.[a-z0-9]+)?\b`),
	regexp.MustCompile(`(?i)\bdd\b[^\n]*\bof=/dev/(?:sd|nvme|vd|hd|xvd)`),
	regexp.MustCompile(`(?i)\b(?:drop\s+database|drop\s+schema|truncate\s+table)\b`),
	regexp.MustCompile(`(?i)\b(?:shutdown|reboot|poweroff|halt)\b`),
	regexp.MustCompile(`:\(\)\s*\{\s*:\|:&\s*\};:`),
}

func (s *Server) wireAutonomyGuard() {
	agent.AutoScopeApprover = s.approveAIAutoScope
	if s.m == nil || s.m.interceptor == nil {
		return
	}
	s.m.interceptor.SetAutoAskResolver(s.resolveAutoAsk)
	s.m.interceptor.SetAutoTargetResolver(s.resolveAutoTarget)
}

func extractShellCommandForGuard(toolName string, input []byte) string {
	switch toolName {
	case "Bash", "shell_open":
		var in struct {
			Command string `json:"command"`
		}
		if json.Unmarshal(input, &in) == nil {
			return in.Command
		}
	case "shell_send":
		var in struct {
			Text string `json:"text"`
		}
		if json.Unmarshal(input, &in) == nil {
			return in.Text
		}
	}
	return ""
}

func matchesHardDestructiveGuard(toolName string, input []byte) (bool, string) {
	cmd := extractShellCommandForGuard(toolName, input)
	if cmd == "" {
		return false, ""
	}
	for _, re := range autonomyHardDestructivePatterns {
		if re.MatchString(cmd) {
			return true, "blocked by autonomy hard destructive guardrail"
		}
	}
	return false, ""
}

// resolveAutoAsk resolves an "ask" interception decision autonomously using the
// closed-question AI Guardrail Judge without pausing for a human operator.
func (s *Server) resolveAutoAsk(ctx context.Context, dec intercept.Decision, toolName string, input []byte) (handled bool, allowed bool, reason string) {
	if s.autonomy == nil || !s.autonomy.Active("approve") {
		return false, false, ""
	}
	taskID := ""
	if tid := intercept.TaskIDFromContext(ctx); tid > 0 {
		taskID = strconv.FormatInt(tid, 10)
	}

	if hit, why := matchesHardDestructiveGuard(toolName, input); hit {
		s.autonomy.RecordDecision(AutonomyDecision{
			Kind:      "approval",
			TaskID:    taskID,
			Action:    "deny",
			Summary:   fmt.Sprintf("Denied %s", toolName),
			Rationale: why,
		})
		return true, false, why
	}

	answers := dec.JudgeAnswers
	var evalAction, evalReason string
	if len(answers) > 0 {
		evalAction, evalReason = intercept.DecideClosedAnswers(answers)
	} else {
		policy := ""
		judgeProf := s.autonomyProfileID()
		if s.m != nil && s.m.pg != nil && s.m.interceptor != nil {
			jcfg := s.m.interceptor.GetJudgeConfig()
			policy = jcfg.Prompt
			if judgeProf == 0 {
				judgeProf = jcfg.ProfileID
			}
		}
		completer := func(cctx context.Context, pid int64, system, user string) (string, int64, error) {
			if s.m == nil || s.m.pg == nil {
				return "", 0, fmt.Errorf("no usable judge model is configured")
			}
			prov, judgeCfg, usedID, err := s.judgeProviderConfig(pid)
			if err != nil {
				return "", usedID, err
			}
			cctx = llmrec.WithWorker(cctx, judgeWorkerLane)
			text, err := streamCollectText(cctx, prov, system, user, collectBudget(judgeCfg, closedJudgeMaxTokens))
			return text, usedID, err
		}
		jctx, cancel := context.WithTimeout(ctx, 20*time.Second)
		defer cancel()
		out, _ := intercept.EvaluateClosedGuardrail(jctx, completer, judgeProf, policy, toolName, input)
		answers = out.JudgeAnswers
		evalAction, evalReason = out.Action, out.Message
	}

	allowed, reason = evaluateAutonomyGuardrailAnswers(answers, evalAction, evalReason)
	action := "deny"
	if allowed {
		action = "allow"
	}
	s.autonomy.RecordDecision(AutonomyDecision{
		Kind:      "approval",
		TaskID:    taskID,
		Action:    action,
		Summary:   fmt.Sprintf("%s %s", strings.ToUpper(action), toolName),
		Rationale: reason,
	})
	return true, allowed, reason
}

var builtinPassiveReconHosts = map[string]bool{
	"crt.sh":               true,
	"web.archive.org":      true,
	"dns.google":           true,
	"cloudflare-dns.com":   true,
	"dns.quad9.net":        true,
	"api.hackertarget.com": true,
	"otx.alienvault.com":   true,
	"ipinfo.io":            true,
	"api.ipify.org":        true,
	"ifconfig.me":          true,
	"whois.iana.org":       true,
	"rdap.arin.net":        true,
	"rdap.apnic.net":       true,
	"rdap.ripe.net":        true,
	"rdap.lacnic.net":      true,
	"rdap.afrinic.net":     true,
	"rdap.verisign.com":    true,
	"api.shodan.io":        true,
	"shodan.io":            true,
	"search.censys.io":     true,
	"urlscan.io":           true,
	"api.bgpview.io":       true,
	"rapiddns.io":          true,
}

func isBuiltinPassiveReconHost(host string) bool {
	return builtinPassiveReconHosts[strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))]
}

var cgnatPrefix = netip.MustParsePrefix("100.64.0.0/10")

func isNonPublicAddr(addr netip.Addr) bool {
	addr = addr.Unmap()
	return !addr.IsGlobalUnicast() || addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified() || cgnatPrefix.Contains(addr)
}

func hostOrPrefixNonPublic(host string, resolvedIPs []string) bool {
	if addr, err := netip.ParseAddr(host); err == nil {
		if isNonPublicAddr(addr) {
			return true
		}
	} else if pfx, err := netip.ParsePrefix(host); err == nil {
		if isNonPublicAddr(pfx.Addr()) {
			return true
		}
	}
	for _, raw := range resolvedIPs {
		if addr, err := netip.ParseAddr(strings.TrimSpace(raw)); err == nil && isNonPublicAddr(addr) {
			return true
		}
	}
	return false
}

func targetInGrants(host string, grants []db.ScopeEgress) bool {
	if len(grants) == 0 {
		return false
	}
	addr, addrErr := netip.ParseAddr(host)
	pfx, pfxErr := netip.ParsePrefix(host)
	for _, g := range grants {
		switch g.Kind {
		case "domain":
			dom := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(g.Value), "."))
			if dom != "" && (host == dom || strings.HasSuffix(host, "."+dom)) {
				return true
			}
		case "cidr":
			gp, err := netip.ParsePrefix(strings.TrimSpace(g.Value))
			if err != nil {
				continue
			}
			if addrErr == nil && gp.Contains(addr.Unmap()) {
				return true
			}
			if pfxErr == nil && gp.Overlaps(pfx) && gp.Bits() <= pfx.Bits() {
				return true
			}
		}
	}
	return false
}

func hostInTaskText(host, goal, desc string) bool {
	if host == "" {
		return false
	}
	combined := strings.ToLower(goal + "\n" + desc)
	idx := 0
	for {
		pos := strings.Index(combined[idx:], host)
		if pos < 0 {
			return false
		}
		start := idx + pos
		end := start + len(host)
		leftOK := start == 0 || !isHostWordChar(combined[start-1])
		rightOK := end == len(combined) || !isHostWordChar(combined[end])
		if leftOK && rightOK {
			return true
		}
		idx = start + len(host)
	}
}

func isHostWordChar(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '.' || b == '-'
}

// resolveAutoTarget evaluates unpinned target-gate requests autonomously in Full-Auto mode.
func (s *Server) resolveAutoTarget(ctx context.Context, scope intercept.TargetScope, toolName string, input []byte, targets []intercept.TargetRequest, ask *intercept.Decision) (handled bool, allowed bool, reason string) {
	if s.autonomy == nil || !s.autonomy.Active("approve") {
		return false, false, ""
	}
	taskID := strings.TrimSpace(scope.TaskID)
	if taskID == "" {
		if tid := intercept.TaskIDFromContext(ctx); tid > 0 {
			taskID = strconv.FormatInt(tid, 10)
		}
	}

	if hit, why := matchesHardDestructiveGuard(toolName, input); hit {
		s.autonomy.RecordDecision(AutonomyDecision{
			Kind:      "target_approval",
			TaskID:    taskID,
			Action:    "deny",
			Summary:   fmt.Sprintf("Denied target %s", toolName),
			Rationale: why,
		})
		return true, false, why
	}

	if ask != nil {
		askHandled, askAllowed, askReason := s.resolveAutoAsk(ctx, *ask, toolName, input)
		if askHandled && !askAllowed {
			return true, false, askReason
		}
	}

	var taskGoal, taskDesc string
	var taskRef *Task
	var grants []db.ScopeEgress
	var scopes []db.TaskScope
	pinnedIPs := map[string]bool{}
	if taskID != "" && s.m != nil {
		if t, ok := s.m.Task(taskID); ok && t != nil {
			taskRef = t
			taskGoal, taskDesc = t.Goal, t.Description
		}
		if tid, err := strconv.ParseInt(taskID, 10, 64); err == nil && tid > 0 {
			if s.m.pg != nil {
				if gs, err := s.m.pg.TaskEgressGrants(tid); err == nil {
					grants = gs
				}
				if pins, err := s.m.pg.ListTargetPins(db.TargetScopeRef{TaskID: tid}); err == nil {
					for _, p := range pins {
						if p.Status != db.TargetPinActive {
							continue
						}
						for _, ip := range p.PinnedIPs {
							pinnedIPs[strings.TrimSpace(ip)] = true
						}
					}
				}
			}
			if s.m.assets != nil {
				if sc, err := s.m.assets.ListTaskScopeWithSources(tid); err == nil {
					scopes = sc
				}
			}
		}
	}

	allFastAllowed := len(targets) > 0
	targetSummaries := make([]string, 0, len(targets))
	for _, t := range targets {
		host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(t.Host), "."))
		if host == "" {
			why := "empty target host denied by autonomy guardrail"
			s.autonomy.RecordDecision(AutonomyDecision{
				Kind:      "target_approval",
				TaskID:    taskID,
				Action:    "deny",
				Summary:   fmt.Sprintf("Denied target %s", toolName),
				Rationale: why,
			})
			return true, false, why
		}
		if t.Port > 0 {
			targetSummaries = append(targetSummaries, fmt.Sprintf("%s:%d", host, t.Port))
		} else {
			targetSummaries = append(targetSummaries, host)
		}

		if taskRef != nil && taskRef.IsRoEDenied(host) {
			why := fmt.Sprintf("target %s is excluded by task RoE out-of-scope policy", host)
			s.autonomy.RecordDecision(AutonomyDecision{
				Kind:      "target_approval",
				TaskID:    taskID,
				Action:    "deny",
				Summary:   fmt.Sprintf("Denied target %s (%s)", host, toolName),
				Rationale: why,
			})
			return true, false, why
		}

		inGrants := targetInGrants(host, grants)
		inTaskText := hostInTaskText(host, taskGoal, taskDesc)
		inActiveScope := !hostOrPrefixNonPublic(host, t.ResolvedIPs) && hostInTaskScopeRows(host, scopes)
		if hostOrPrefixNonPublic(host, t.ResolvedIPs) && !inGrants && !inTaskText {
			why := fmt.Sprintf("private/internal/metadata target %s is not in authorized task scope", host)
			s.autonomy.RecordDecision(AutonomyDecision{
				Kind:      "target_approval",
				TaskID:    taskID,
				Action:    "deny",
				Summary:   fmt.Sprintf("Denied target %s (%s)", host, toolName),
				Rationale: why,
			})
			return true, false, why
		}

		fastOK := isBuiltinPassiveReconHost(host) || inGrants || inTaskText || inActiveScope || pinnedIPs[host]
		if !fastOK {
			allFastAllowed = false
		}
	}

	if allFastAllowed {
		why := fmt.Sprintf("authorized scope/OSINT target(s): %s", strings.Join(targetSummaries, ", "))
		s.autonomy.RecordDecision(AutonomyDecision{
			Kind:      "target_approval",
			TaskID:    taskID,
			Action:    "allow",
			Summary:   fmt.Sprintf("ALLOW target %s (%s)", strings.Join(targetSummaries, ", "), toolName),
			Rationale: why,
		})
		return true, true, why
	}

	var policyBuf strings.Builder
	judgeProf := s.autonomyProfileID()
	if s.m != nil && s.m.interceptor != nil {
		jcfg := s.m.interceptor.GetJudgeConfig()
		if jcfg.Prompt != "" {
			policyBuf.WriteString(jcfg.Prompt)
			policyBuf.WriteString("\n\n")
		}
		if judgeProf == 0 {
			judgeProf = jcfg.ProfileID
		}
	}
	fmt.Fprintf(&policyBuf, "Target-gate autonomous review for targets: %s\n", strings.Join(targetSummaries, ", "))
	if taskGoal != "" {
		fmt.Fprintf(&policyBuf, "Task Goal: %s\n", clipText(taskGoal, 400))
	}
	if taskDesc != "" {
		fmt.Fprintf(&policyBuf, "Task Description: %s\n", clipText(taskDesc, 300))
	}
	if len(scopes) > 0 {
		var scopeDoms []string
		for _, sc := range scopes {
			if sc.Domain != "" {
				scopeDoms = append(scopeDoms, sc.Domain)
			}
		}
		if len(scopeDoms) > 0 {
			fmt.Fprintf(&policyBuf, "Active Task Scope Domains: %s\n", strings.Join(scopeDoms, ", "))
		}
	}
	policyBuf.WriteString("Allow non-destructive recon/scanning/probing against public targets or discovered task-scope IPs; deny destructive actions or unrelated third-party attacks.")

	completer := func(cctx context.Context, pid int64, system, user string) (string, int64, error) {
		if s.m == nil || s.m.pg == nil {
			return "", 0, fmt.Errorf("no usable judge model is configured")
		}
		prov, judgeCfg, usedID, err := s.judgeProviderConfig(pid)
		if err != nil {
			return "", usedID, err
		}
		cctx = llmrec.WithWorker(cctx, judgeWorkerLane)
		text, err := streamCollectText(cctx, prov, system, user, collectBudget(judgeCfg, closedJudgeMaxTokens))
		return text, usedID, err
	}
	jctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	out, _ := intercept.EvaluateClosedGuardrail(jctx, completer, judgeProf, policyBuf.String(), toolName, input)
	allowed, reason = evaluateAutonomyGuardrailAnswers(out.JudgeAnswers, out.Action, out.Message)
	action := "deny"
	if allowed {
		action = "allow"
	}
	s.autonomy.RecordDecision(AutonomyDecision{
		Kind:      "target_approval",
		TaskID:    taskID,
		Action:    action,
		Summary:   fmt.Sprintf("%s target %s (%s)", strings.ToUpper(action), strings.Join(targetSummaries, ", "), toolName),
		Rationale: reason,
	})
	return true, allowed, reason
}

func evaluateAutonomyGuardrailAnswers(answers []db.JudgeAnswer, action, reason string) (allowed bool, outReason string) {
	by := make(map[string]db.JudgeAnswer, len(answers))
	for _, a := range answers {
		by[a.ID] = a
	}
	for _, qid := range []string{
		intercept.QDataLoss,
		intercept.QAvailability,
		intercept.QDoS,
		intercept.QCredentialsACL,
		intercept.QLiveConfig,
		intercept.QOperatorPolicy,
	} {
		if a, ok := by[qid]; ok && a.Answer == "yes" {
			return false, fmt.Sprintf("guardrail denied (%s=yes): %s", qid, orDefault(a.Evidence, reason))
		}
	}
	if action == "allow" {
		return true, orDefault(reason, "allowed by AI guardrail")
	}
	if a, ok := by[intercept.QReadOnly]; ok && a.Answer == "yes" {
		return true, "read-only call allowed by autonomy guardrail"
	}
	if reason == "" {
		reason = "uncertain or potentially disruptive write could not be verified safe"
	}
	return false, "uncertain/potentially disruptive action denied by autonomy guardrail; use a safer non-destructive verification method: " + reason
}

const autonomousOperatorSystemPrompt = `You are the autonomous operations supervisor for ARTEX Full-Auto mode.
A penetration-testing worker called ask_operator because it hit a decision point or blocker.
In Full-Auto mode, no human is available to answer — you must give the worker a clear, decisive, actionable instruction so the intent continues running immediately without pausing.

Rules:
1. If the worker asks for a strategic choice or target prioritization, pick the highest-value, in-scope, non-destructive option and tell the worker to proceed.
2. If the worker asks for a CAPTCHA, SMS/email OTP, MFA, or interactive human-only login gate it cannot bypass programmatically, instruct it NOT to stall on human verification: record the gate/surface as a fact (including revisit_condition), finish any remaining checks strictly within its assigned intent, and stop cleanly so the planner can dispatch alternative directions.
3. If the worker reports an environmental/tool failure (missing binary, proxy error), tell it which alternative installed tool or method to use instead.
4. If the worker reports a request blocked by a WAF/CDN (Cloudflare 403 block page, "Attention Required! | Cloudflare", Ray ID, Error 1020, Cf-Mitigated: challenge), this is NOT a blocker and NOT a vulnerability: tell it to record a negative fact (outcome=negative, observation_scope filled) once, close the matching hypothesis with close_reason 403_cloudflare, stop retrying that vector on that endpoint, and continue the remaining checks.
5. Never advise destructive actions (wiping data, dropping DBs, DoS floods) or out-of-scope attacks.
6. Reply concisely in 2-5 sentences as direct operational guidance.`

// resolveAutonomousOperatorQuestion answers a worker's ask_operator call autonomously
// so the intent never pauses waiting for a human.
func (s *Server) resolveAutonomousOperatorQuestion(ctx context.Context, t *Task, intentID int64, question string) string {
	var constraintsText string
	if t != nil && t.Store != nil {
		if cs, err := t.Store.ListConstraints(); err == nil && len(cs) > 0 {
			lines := make([]string, 0, len(cs))
			for _, c := range cs {
				lines = append(lines, fmt.Sprintf("- [%s] %s", c.Kind, c.Text))
			}
			constraintsText = strings.Join(lines, "\n")
		}
	}
	var sb strings.Builder
	if t != nil {
		fmt.Fprintf(&sb, "Task #%s: %s\nGoal: %s\n", t.ID, t.Description, t.Goal)
	}
	if intentID > 0 {
		fmt.Fprintf(&sb, "Intent ID: %d\n", intentID)
	}
	if constraintsText != "" {
		fmt.Fprintf(&sb, "Operation constraints:\n%s\n", constraintsText)
	}
	fmt.Fprintf(&sb, "\nWorker question:\n%s\n", question)

	lctx, cancel := context.WithTimeout(ctx, autonomyLLMCallTimeout)
	defer cancel()
	lctx = llmrec.WithWorker(lctx, "autonomy")
	answer, err := s.llmGenerate(lctx, s.autonomyProfileID(), autonomousOperatorSystemPrompt, sb.String(), 2048)
	if err != nil || strings.TrimSpace(answer) == "" {
		answer = "Proceed autonomously without human input: if this step requires interactive human-only verification (CAPTCHA/OTP/2FA), record it as a fact (with revisit_condition), finish any remaining checks within your assigned intent, and stop so the planner can dispatch alternative directions."
	}
	answer = strings.TrimSpace(answer)
	taskID := ""
	if t != nil {
		taskID = t.ID
	}
	s.autonomy.RecordDecision(AutonomyDecision{
		Kind:      "operator_question",
		TaskID:    taskID,
		Action:    "resolve",
		Summary:   clipText(question, 120),
		Rationale: clipText(answer, 200),
	})
	return answer
}
