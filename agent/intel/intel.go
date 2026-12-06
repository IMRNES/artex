package intel

import (
	"embed"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
)

//go:embed data/*.json
var dataFS embed.FS

// TechCorrelation describes known vulnerabilities, paths, tools, and skills for a stack.
type TechCorrelation struct {
	Name     string   `json:"name"`
	Category string   `json:"category"`
	Vulns    []string `json:"vulns"`
	Paths    []string `json:"paths"`
	Tools    []string `json:"tools"`
	Skills   []string `json:"skills"`
}

// PortCorrelation describes assessment checks, tools, and skills for a TCP/UDP port.
type PortCorrelation struct {
	Port    int      `json:"port"`
	Service string   `json:"service"`
	Checks  []string `json:"checks"`
	Tools   []string `json:"tools"`
	Skills  []string `json:"skills"`
}

// ChainStep is one ordered verification step in an AttackChain.
type ChainStep struct {
	Order           int    `json:"order"`
	Description     string `json:"description"`
	ToolHint        string `json:"tool_hint"`
	SuccessCriteria string `json:"success_criteria"`
}

// AttackChain describes a multi-stage authorized verification pathway.
type AttackChain struct {
	ID            string      `json:"id"`
	Name          string      `json:"name"`
	Description   string      `json:"description"`
	Triggers      []string    `json:"triggers"`
	Severity      string      `json:"severity"`
	Prerequisites []string    `json:"prerequisites"`
	Steps         []ChainStep `json:"steps"`
}

// WAFSignature describes HTTP header, cookie, and body markers for a WAF.
type WAFSignature struct {
	Name        string   `json:"name"`
	Headers     []string `json:"headers"`
	Cookies     []string `json:"cookies"`
	BodyMarkers []string `json:"body_markers"`
	Guidance    string   `json:"guidance"`
}

// WAFMatch records a matched WAF signature and its evidence.
type WAFMatch struct {
	Name     string   `json:"name"`
	Matched  []string `json:"matched"`
	Guidance string   `json:"guidance"`
}

// VerificationPatterns holds regexes for deterministic false-positive/WAF/honeypot checks.
type VerificationPatterns struct {
	FalsePositiveIndicators []string `json:"false_positive_indicators"`
	WAFBlockIndicators      []string `json:"waf_block_indicators"`
	HoneypotIndicators      []string `json:"honeypot_indicators"`
	AuthFailurePatterns     []string `json:"auth_failure_patterns"`
	CleanResponsePatterns   []string `json:"clean_response_patterns"`
}

// VerificationReport summarizes deterministic pre-verification signals on finding evidence.
type VerificationReport struct {
	PotentialFalsePositive bool     `json:"potential_false_positive"`
	WAFBlockDetected       bool     `json:"waf_block_detected"`
	HoneypotSuspected      bool     `json:"honeypot_suspected"`
	AuthFailureDetected    bool     `json:"auth_failure_detected"`
	Warnings               []string `json:"warnings"`
}

type compiledVerification struct {
	fp       []*regexp.Regexp
	waf      []*regexp.Regexp
	honeypot []*regexp.Regexp
	authFail []*regexp.Regexp
}

var (
	loadOnce sync.Once
	techMap  map[string]TechCorrelation
	portMap  map[int]PortCorrelation
	chains   []AttackChain
	wafSigs  []WAFSignature
	verPat   VerificationPatterns
	verComp  compiledVerification
)

func ensureLoaded() {
	loadOnce.Do(func() {
		techMap = map[string]TechCorrelation{}
		if raw, err := dataFS.ReadFile("data/tech_correlations.json"); err == nil {
			var m map[string]TechCorrelation
			if json.Unmarshal(raw, &m) == nil {
				for k, v := range m {
					v.Name = k
					techMap[strings.ToLower(k)] = v
				}
			}
		}

		portMap = map[int]PortCorrelation{}
		if raw, err := dataFS.ReadFile("data/port_correlations.json"); err == nil {
			var m map[string]PortCorrelation
			if json.Unmarshal(raw, &m) == nil {
				for k, v := range m {
					if p, err := strconv.Atoi(k); err == nil {
						v.Port = p
						portMap[p] = v
					}
				}
			}
		}

		if raw, err := dataFS.ReadFile("data/attack_chains.json"); err == nil {
			var wrap struct {
				Chains []AttackChain `json:"chains"`
			}
			if json.Unmarshal(raw, &wrap) == nil {
				chains = wrap.Chains
			}
		}

		if raw, err := dataFS.ReadFile("data/waf_signatures.json"); err == nil {
			_ = json.Unmarshal(raw, &wafSigs)
		}

		if raw, err := dataFS.ReadFile("data/verification_patterns.json"); err == nil {
			if json.Unmarshal(raw, &verPat) == nil {
				verComp.fp = compileRegexes(verPat.FalsePositiveIndicators)
				verComp.waf = compileRegexes(verPat.WAFBlockIndicators)
				verComp.honeypot = compileRegexes(verPat.HoneypotIndicators)
				verComp.authFail = compileRegexes(verPat.AuthFailurePatterns)
			}
		}
	})
}

func compileRegexes(patterns []string) []*regexp.Regexp {
	out := make([]*regexp.Regexp, 0, len(patterns))
	for _, p := range patterns {
		if re, err := regexp.Compile("(?i)" + p); err == nil {
			out = append(out, re)
		}
	}
	return out
}

// LookupTech returns technology correlations matching q (substring or exact).
func LookupTech(q string) []TechCorrelation {
	ensureLoaded()
	needle := strings.ToLower(strings.TrimSpace(q))
	var out []TechCorrelation
	for k, v := range techMap {
		if needle == "" || strings.Contains(k, needle) || strings.Contains(strings.ToLower(v.Category), needle) {
			out = append(out, v)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// LookupPort returns the correlation entry for a port number, if known.
func LookupPort(port int) (PortCorrelation, bool) {
	ensureLoaded()
	v, ok := portMap[port]
	return v, ok
}

// MatchAttackChains returns attack chains whose triggers match text, ordered by trigger hit count.
func MatchAttackChains(text string) []AttackChain {
	ensureLoaded()
	lower := strings.ToLower(strings.TrimSpace(text))
	if lower == "" {
		return nil
	}
	type scored struct {
		chain AttackChain
		hits  int
	}
	var matches []scored
	for _, c := range chains {
		hits := 0
		for _, trig := range c.Triggers {
			if strings.Contains(lower, strings.ToLower(trig)) {
				hits++
			}
		}
		if hits > 0 {
			matches = append(matches, scored{chain: c, hits: hits})
		}
	}
	sort.Slice(matches, func(i, j int) bool {
		if matches[i].hits != matches[j].hits {
			return matches[i].hits > matches[j].hits
		}
		return matches[i].chain.ID < matches[j].chain.ID
	})
	out := make([]AttackChain, len(matches))
	for i, m := range matches {
		out[i] = m.chain
	}
	return out
}

// AllAttackChains returns all embedded attack chains.
func AllAttackChains() []AttackChain {
	ensureLoaded()
	out := make([]AttackChain, len(chains))
	copy(out, chains)
	return out
}

// DetectWAF matches HTTP headers, Set-Cookie values, and response body against WAF signatures.
func DetectWAF(headers map[string]string, body string) []WAFMatch {
	ensureLoaded()
	lowerHeaders := map[string]string{}
	var cookieBlob strings.Builder
	for k, v := range headers {
		lk := strings.ToLower(k)
		lv := strings.ToLower(v)
		lowerHeaders[lk] = lv
		if lk == "set-cookie" || lk == "cookie" {
			cookieBlob.WriteString(lv)
			cookieBlob.WriteByte(' ')
		}
	}
	lowerBody := strings.ToLower(body)
	cookies := cookieBlob.String()

	var out []WAFMatch
	for _, sig := range wafSigs {
		var matched []string
		for _, h := range sig.Headers {
			lh := strings.ToLower(h)
			if _, ok := lowerHeaders[lh]; ok {
				matched = append(matched, "header:"+h)
			} else if strings.Contains(lowerHeaders["server"], lh) || strings.Contains(lowerHeaders["x-powered-by"], lh) {
				matched = append(matched, "server:"+h)
			}
		}
		for _, c := range sig.Cookies {
			if strings.Contains(cookies, strings.ToLower(c)) {
				matched = append(matched, "cookie:"+c)
			}
		}
		for _, m := range sig.BodyMarkers {
			if strings.Contains(lowerBody, strings.ToLower(m)) {
				matched = append(matched, "body:"+m)
			}
		}
		if len(matched) > 0 {
			out = append(out, WAFMatch{
				Name:     sig.Name,
				Matched:  matched,
				Guidance: sig.Guidance,
			})
		}
	}
	return out
}

// CheckFindingEvidence runs deterministic false-positive, WAF-block, honeypot, and auth-failure checks.
func CheckFindingEvidence(title, summary, evidence string) VerificationReport {
	ensureLoaded()
	blob := title + "\n" + summary + "\n" + evidence
	var rep VerificationReport

	for _, re := range verComp.fp {
		if re.MatchString(blob) {
			rep.PotentialFalsePositive = true
			rep.Warnings = append(rep.Warnings, "Possible redirect-only or unexecuted reflection false positive ("+re.String()+")")
			break
		}
	}
	for _, re := range verComp.waf {
		if re.MatchString(blob) {
			rep.WAFBlockDetected = true
			rep.Warnings = append(rep.Warnings, "Evidence contains WAF block page markers — verify target actually processed payload")
			break
		}
	}
	for _, re := range verComp.honeypot {
		if re.MatchString(blob) {
			rep.HoneypotSuspected = true
			rep.Warnings = append(rep.Warnings, "Evidence contains honeypot/canary indicators — verify target authenticity")
			break
		}
	}
	lowerBlob := strings.ToLower(blob)
	hasSuccessMarker := strings.Contains(lowerBlob, "http/1.1 200") ||
		strings.Contains(lowerBlob, "http/2 200") ||
		strings.Contains(lowerBlob, "200 ok") ||
		strings.Contains(lowerBlob, `"status":200`) ||
		strings.Contains(lowerBlob, "status: 200")
	if !hasSuccessMarker {
		for _, re := range verComp.authFail {
			if re.MatchString(blob) {
				rep.AuthFailureDetected = true
				rep.Warnings = append(rep.Warnings, "Evidence contains authentication-failure/session-expired text — verify PoC actually bypassed auth")
				break
			}
		}
	}
	return rep
}

// Query dispatches a structured lookup across embedded intelligence datasets.
func Query(kind, q string) map[string]any {
	ensureLoaded()
	res := map[string]any{"kind": kind, "query": q}
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case "tech":
		res["tech"] = LookupTech(q)
	case "port":
		if p, err := strconv.Atoi(strings.TrimSpace(q)); err == nil {
			if pc, ok := LookupPort(p); ok {
				res["port"] = pc
			}
		}
	case "chain":
		if strings.TrimSpace(q) == "" {
			res["chains"] = AllAttackChains()
		} else {
			res["chains"] = MatchAttackChains(q)
		}
	case "waf":
		res["waf_signatures"] = wafSigs
	case "verify":
		res["verification"] = CheckFindingEvidence("", "", q)
	default:
		res["tech"] = LookupTech(q)
		if p, err := strconv.Atoi(strings.TrimSpace(q)); err == nil {
			if pc, ok := LookupPort(p); ok {
				res["port"] = pc
			}
		}
		if strings.TrimSpace(q) != "" {
			res["chains"] = MatchAttackChains(q)
		}
		if len(res["tech"].([]TechCorrelation)) == 0 {
			res["note"] = fmt.Sprintf("No exact tech match for %q; try kind=chain, kind=port, or kind=waf", q)
		}
	}
	return res
}
