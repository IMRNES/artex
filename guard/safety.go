package guard

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// SafetyPolicy enforces EngagementSafety flags (dos_protection, exfiltration_guard,
// exploitation_allowed) at the Guard PreToolUse boundary.
//
// Two fields are carried for the operator's record rather than for Check:
// scope_strictness takes effect at intake, where a "strict" profile derives the
// RoE allowed-host list, and stealth is pacing rather than a per-command
// allow/deny decision — it selects the task's egress noise profile.
type SafetyPolicy struct {
	ScopeStrictness     string `json:"scope_strictness,omitempty"` // strict|moderate|none
	DoSProtection       bool   `json:"dos_protection,omitempty"`
	ExfiltrationGuard   bool   `json:"exfiltration_guard,omitempty"`
	ExploitationAllowed bool   `json:"exploitation_allowed"`
}

var (
	reExploitTool   = regexp.MustCompile(`(?i)(^|[;&|\s/])(sqlmap|msfconsole|msfvenom|hydra|medusa|ncrack|john|hashcat|commix|xsstrike|dalfox)\b`)
	reReverseShell  = regexp.MustCompile(`(?i)(/dev/tcp/|/dev/udp/|\bnc\s+.*-e\b|\bbash\s+-i\b|\bsh\s+-i\b|\bmkfifo\b)`)
	reMutatingHTTP  = regexp.MustCompile(`(?i)\b(curl|wget|http)\b.*(\s-X\s*(POST|PUT|DELETE|PATCH)\b|\s--request[=\s]*(POST|PUT|DELETE|PATCH)\b|\s(-d|--data|--data-raw|--data-binary|--data-urlencode|--post-data)\b)`)
	reDoSFlood      = regexp.MustCompile(`(?i)(\bhping3\b.*--flood|\bslowloris\b|\bsiege\b|:\(\)\s*\{\s*:\|:&\s*\};:)`)
	reHighThreadOpt = regexp.MustCompile(`(?i)(?:\s|^)(?:-t|--threads|-c|--concurrency)\s*[=]?\s*(\d+)`)
	reHighCountOpt  = regexp.MustCompile(`(?i)(?:\s|^)(?:-n|--requests)\s*[=]?\s*(\d+)`)
	reHighRateOpt   = regexp.MustCompile(`(?i)(?:\s|^)(?:-rl|--rate-limit|--rate)\s*[=]?\s*(\d+)`)
	reExfilTool     = regexp.MustCompile(`(?i)(^|[;&|\s/])(scp|rsync|rclone)\b`)
	reExfilPipe     = regexp.MustCompile(`(?i)\b(tar|zip|gzip|base64|xxd)\b.*\|\s*(curl|wget|nc|ncat|socat)\b`)
	reExfilUpload   = regexp.MustCompile(`(?i)\bcurl\b.*(\s(-F|--form|-T|--upload-file)\b|\s--data-binary\s+@)`)
	reSensitiveFile = regexp.MustCompile(`(?i)(/etc/shadow|/etc/passwd|\.ssh/id_|\baws_secret_access_key\b)`)
)

// exploitationTools is the set of agent tools that perform active exploitation or
// an attack-chain action (payload deployment, webshell operation, PoC execution,
// raw mutating HTTP, C2 dispatch, scanning, on-device shell/frida runs). They are
// blocked by SafetyPolicy when exploitation_allowed=false and hidden from workers
// whose task engagement profile disables exploitation (agent.FilterExploitationTools).
var exploitationTools = map[string]bool{
	"webshell_gen":      true,
	"webshell_exec":     true,
	"webshell_privesc":  true,
	"webshell_plugin":   true,
	"auto_escalate":     true,
	"run_poc_verify":    true,
	"save_poc":          true,
	"repeater_send":     true,
	"repeater_capture":  true,
	"c2_exec":           true,
	"port_scan":         true,
	"dir_scan":          true,
	"fingerprint":       true,
	"droid_connect":     true,
	"droid_shell":       true,
	"droid_file_push":   true,
	"droid_install":     true,
	"droid_proxy":       true,
	"droid_frida_setup": true,
	"droid_frida":       true,
	"droid_unpack":      true,
}

// IsExploitationTool reports whether name is an active exploitation/attack-chain
// tool (see exploitationTools).
func IsExploitationTool(name string) bool {
	return exploitationTools[strings.ToLower(strings.TrimSpace(name))]
}

// Check evaluates whether toolName/cmd violates the SafetyPolicy.
func (p SafetyPolicy) Check(toolName, cmd string, _ []byte) (bool, string) {
	if !p.ExploitationAllowed && IsExploitationTool(toolName) {
		return false, fmt.Sprintf("safety: exploitation_allowed=false blocks exploitation tool %s", toolName)
	}
	if toolName != "Bash" && toolName != "shell_open" && toolName != "shell_send" {
		return true, ""
	}
	c := strings.TrimSpace(cmd)
	if c == "" {
		return true, ""
	}

	if !p.ExploitationAllowed {
		if reExploitTool.MatchString(c) {
			return false, "safety: exploitation_allowed=false blocks exploitation tools"
		}
		if reReverseShell.MatchString(c) {
			return false, "safety: exploitation_allowed=false blocks reverse-shell/interactive payload"
		}
		if reMutatingHTTP.MatchString(c) {
			return false, "safety: exploitation_allowed=false blocks mutating HTTP requests"
		}
	}

	if p.DoSProtection {
		if reDoSFlood.MatchString(c) {
			return false, "safety: dos_protection blocks flood/stress commands"
		}
		lower := strings.ToLower(c)
		if m := reHighThreadOpt.FindStringSubmatch(c); len(m) == 2 {
			if n, err := strconv.Atoi(m[1]); err == nil && n >= 50 && (strings.Contains(lower, "ffuf") || strings.Contains(lower, "gobuster") || strings.Contains(lower, "ab ") || strings.Contains(lower, "wrk") || strings.Contains(lower, "hey")) {
				return false, fmt.Sprintf("safety: dos_protection blocks high concurrency (%d >= 50)", n)
			}
		}
		if m := reHighCountOpt.FindStringSubmatch(c); len(m) == 2 {
			if n, err := strconv.Atoi(m[1]); err == nil && n >= 1000 && (strings.Contains(lower, "ab ") || strings.Contains(lower, "hey ")) {
				return false, fmt.Sprintf("safety: dos_protection blocks high request count (%d >= 1000)", n)
			}
		}
		if m := reHighRateOpt.FindStringSubmatch(c); len(m) == 2 {
			if n, err := strconv.Atoi(m[1]); err == nil && n >= 500 && (strings.Contains(lower, "nuclei") || strings.Contains(lower, "masscan")) {
				return false, fmt.Sprintf("safety: dos_protection blocks high scan rate (%d >= 500)", n)
			}
		}
	}

	if p.ExfiltrationGuard {
		if reExfilTool.MatchString(c) || reExfilPipe.MatchString(c) || reExfilUpload.MatchString(c) {
			return false, "safety: exfiltration_guard blocks bulk outbound transfer/upload"
		}
		if reSensitiveFile.MatchString(c) && (strings.Contains(strings.ToLower(c), "curl") || strings.Contains(strings.ToLower(c), "wget") || strings.Contains(strings.ToLower(c), "nc ")) {
			return false, "safety: exfiltration_guard blocks sending sensitive local files"
		}
	}

	return true, ""
}
