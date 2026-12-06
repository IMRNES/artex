package server

import (
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
)

// ParsedRoE holds structured scope rules, RoE policy, and operational constraints
// extracted deterministically from free-form Scope / Rules of Engagement text.
type ParsedRoE struct {
	InScope        []string                    `json:"in_scope"`
	OutOfScope     []string                    `json:"out_of_scope"`
	AllowedPorts   []int                       `json:"allowed_ports,omitempty"`
	Prohibitions   []string                    `json:"prohibitions,omitempty"`
	InterceptRules []db.TaskInterceptRuleInput `json:"intercept_rules,omitempty"`
	RoEPolicy      guard.RoEPolicy             `json:"-"`
	Constraints    []string                    `json:"constraints,omitempty"`
	PreferStealth  bool                        `json:"prefer_stealth"`
	ReadOnly       bool                        `json:"read_only"`
}

var (
	roePortRe = regexp.MustCompile(`\bports?\s*[:=]?\s*([0-9,\s]+)\b`)
	roeTokRe  = regexp.MustCompile(`[\s,;]+`)
)

// ParseRoE extracts in-scope (allow), out-of-scope (block), port limits, and
// operational prohibitions from combined operator input and RoE text.
func ParseRoE(input, roeText string) *ParsedRoE {
	combined := strings.TrimSpace(roeText)
	if combined == "" {
		combined = strings.TrimSpace(input)
	} else if strings.TrimSpace(input) != "" {
		combined = input + "\n" + combined
	}
	out := &ParsedRoE{}
	if combined == "" {
		return out
	}

	seenAllow := map[string]bool{}
	seenBlock := map[string]bool{}
	seenConstraint := map[string]bool{}
	addConstraint := func(c string) {
		c = strings.TrimSpace(c)
		if c != "" && !seenConstraint[c] {
			seenConstraint[c] = true
			out.Constraints = append(out.Constraints, c)
		}
	}

	for _, rawLine := range strings.Split(combined, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		lower := strings.ToLower(line)
		switch {
		case strings.HasPrefix(lower, "out of scope:") || strings.HasPrefix(lower, "out-of-scope:") || strings.HasPrefix(lower, "exclude:") || strings.HasPrefix(lower, "forbidden:"):
			body := line[strings.Index(line, ":")+1:]
			for _, tok := range splitRoETokens(body) {
				if kind, pat, ok := classifyScopeToken(tok); ok && !seenBlock[kind+":"+pat] {
					seenBlock[kind+":"+pat] = true
					out.OutOfScope = append(out.OutOfScope, tok)
					out.InterceptRules = append(out.InterceptRules, db.TaskInterceptRuleInput{
						Enabled: true, Action: "block", Kind: kind, Pattern: pat, Note: "Auto-parsed out-of-scope",
					})
					if kind == "exact_domain" || kind == "domain_suffix" || kind == "exact_ip" {
						hp := pat
						if kind == "domain_suffix" {
							hp = "*." + strings.TrimPrefix(pat, ".")
						}
						out.RoEPolicy.DeniedHosts = append(out.RoEPolicy.DeniedHosts, hp)
					}
				}
			}
		case strings.HasPrefix(lower, "scope:") || strings.HasPrefix(lower, "in-scope:") || strings.HasPrefix(lower, "in scope:") || strings.HasPrefix(lower, "allowed:"):
			body := line[strings.Index(line, ":")+1:]
			for _, tok := range splitRoETokens(body) {
				if kind, pat, ok := classifyScopeToken(tok); ok && !seenAllow[kind+":"+pat] {
					seenAllow[kind+":"+pat] = true
					out.InScope = append(out.InScope, tok)
					out.InterceptRules = append(out.InterceptRules, db.TaskInterceptRuleInput{
						Enabled: true, Action: "allow", Kind: kind, Pattern: pat, Note: "Auto-parsed in-scope",
					})
					if kind == "exact_domain" || kind == "domain_suffix" || kind == "exact_ip" {
						hp := pat
						if kind == "domain_suffix" {
							hp = "*." + strings.TrimPrefix(pat, ".")
						}
						out.RoEPolicy.AllowedHosts = append(out.RoEPolicy.AllowedHosts, hp)
					}
				}
			}
		case strings.HasPrefix(lower, "rules:") || strings.HasPrefix(lower, "restrictions:") || strings.HasPrefix(lower, "constraints:") || strings.HasPrefix(lower, "roe:"):
			body := strings.TrimSpace(line[strings.Index(line, ":")+1:])
			if body != "" {
				addConstraint(body)
			}
		}
	}

	lowerAll := strings.ToLower(combined)
	if m := roePortRe.FindStringSubmatch(lowerAll); len(m) == 2 {
		for _, pStr := range strings.Split(m[1], ",") {
			if p, err := strconv.Atoi(strings.TrimSpace(pStr)); err == nil && p > 0 && p <= 65535 {
				out.AllowedPorts = append(out.AllowedPorts, p)
			}
		}
		out.RoEPolicy.AllowedPorts = append([]int(nil), out.AllowedPorts...)
	}

	prohibitionChecks := []struct {
		needles []string
		tag     string
		text    string
		stealth bool
		ro      bool
	}{
		{[]string{"no dos", "no denial of service", "no stress test", "no load test"}, "no_dos", "No DoS, stress testing, or high-volume traffic", false, false},
		{[]string{"no brute", "no bruteforce", "no password spray"}, "no_bruteforce", "No brute-force or credential spraying", false, false},
		{[]string{"no social", "no phishing"}, "no_social_engineering", "No social engineering or phishing", false, false},
		{[]string{"no exfil", "no data exfiltration"}, "no_exfiltration", "No bulk or real-user data exfiltration", false, false},
		{[]string{"read-only", "read only", "passive only", "no exploit"}, "read_only", "Read-only / non-destructive assessment only; do not exploit or modify state", false, true},
		{[]string{"stealth", "low noise", "rate limit", "rate-limit", "quiet"}, "stealth", "Use low-noise, rate-limited probing", true, false},
	}
	for _, pc := range prohibitionChecks {
		for _, n := range pc.needles {
			if strings.Contains(lowerAll, n) {
				out.Prohibitions = append(out.Prohibitions, pc.tag)
				addConstraint(pc.text)
				if pc.stealth {
					out.PreferStealth = true
				}
				if pc.ro {
					out.ReadOnly = true
				}
				break
			}
		}
	}
	return out
}

func splitRoETokens(s string) []string {
	parts := roeTokRe.Split(strings.TrimSpace(s), -1)
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.Trim(strings.TrimSpace(p), `"'()[]`)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func classifyScopeToken(tok string) (kind, pattern string, ok bool) {
	t := strings.TrimSpace(tok)
	if t == "" {
		return "", "", false
	}
	if strings.HasPrefix(t, "http://") || strings.HasPrefix(t, "https://") {
		if u, err := url.Parse(t); err == nil && u.Host != "" {
			return "exact_url", t, true
		}
		return "", "", false
	}
	if _, err := netip.ParsePrefix(t); err == nil {
		return "cidr", t, true
	}
	if _, err := netip.ParseAddr(t); err == nil {
		return "exact_ip", t, true
	}
	if strings.HasPrefix(t, "*.") && len(t) > 2 {
		dom := strings.ToLower(strings.TrimPrefix(t, "*."))
		if strings.Contains(dom, ".") && !strings.ContainsAny(dom, " /*?") {
			return "domain_suffix", dom, true
		}
		return "", "", false
	}
	lt := strings.ToLower(t)
	if strings.Contains(lt, ".") && !strings.ContainsAny(lt, " /*?") {
		return "exact_domain", lt, true
	}
	return "", "", false
}
