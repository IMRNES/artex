package server

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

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
	if s.m == nil || s.m.interceptor == nil {
		return
	}
	s.m.interceptor.SetAutoAskResolver(s.resolveAutoAsk)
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
			prov, usedID, err := s.judgeProvider(pid)
			if err != nil {
				return "", usedID, err
			}
			cctx = llmrec.WithWorker(cctx, judgeWorkerLane)
			text, err := streamCollectText(cctx, prov, system, user, closedJudgeMaxTokens)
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
2. If the worker asks for a CAPTCHA, SMS/email OTP, MFA, or interactive human-only login gate it cannot bypass programmatically, instruct it NOT to stall on human verification: record the gate/surface as a fact, pivot to other unauthenticated or API/token-based endpoints, misconfigurations, or alternative in-scope attack surfaces.
3. If the worker reports an environmental/tool failure (missing binary, proxy error), tell it which alternative installed tool or method to use instead.
4. Never advise destructive actions (wiping data, dropping DBs, DoS floods) or out-of-scope attacks.
5. Reply concisely in 2-5 sentences as direct operational guidance.`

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

	lctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	lctx = llmrec.WithWorker(lctx, "autonomy")
	answer, err := s.llmGenerate(lctx, s.autonomyProfileID(), autonomousOperatorSystemPrompt, sb.String(), 512)
	if err != nil || strings.TrimSpace(answer) == "" {
		answer = "Proceed autonomously without human input: if this step requires interactive human-only verification (CAPTCHA/OTP/2FA), record it as a fact and pivot immediately to alternative in-scope endpoints, APIs, or non-destructive verification paths."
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
