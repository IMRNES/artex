package agent

import (
	"regexp"
	"strings"
)

// EngagementSafety describes the safety & authorization guardrails for a mode.
type EngagementSafety struct {
	ScopeStrictness     string `json:"scope_strictness"` // strict|moderate|none
	DoSProtection       bool   `json:"dos_protection"`
	StealthMode         bool   `json:"stealth_mode"`
	ExfiltrationGuard   bool   `json:"exfiltration_guard"`
	ExploitationAllowed bool   `json:"exploitation_allowed"`
}

// EngagementMode unifies preset, noise profile, supervisor strategy, safety matrix,
// and recommended skills for a class of security assessment.
type EngagementMode struct {
	ID                 string           `json:"id"`
	Name               string           `json:"name"`
	Description        string           `json:"description"`
	DefaultPreset      string           `json:"default_preset"`
	NoiseProfile       string           `json:"noise_profile"`
	SupervisorStrategy string           `json:"supervisor_strategy"`
	Safety             EngagementSafety `json:"safety"`
	ToolPhasePriority  []string         `json:"tool_phase_priority"`
	RecommendedSkills  []string         `json:"recommended_skills"`
	ReportFormat       string           `json:"report_format"`
}

var engagementModes = []EngagementMode{
	{
		ID:                 "auto",
		Name:               "Adaptive Auto",
		Description:        "Automatically adapts methodology, pacing, and safety controls to the target",
		DefaultPreset:      "",
		NoiseProfile:       "balanced",
		SupervisorStrategy: "offensive",
		Safety:             EngagementSafety{ScopeStrictness: "moderate", DoSProtection: true, StealthMode: false, ExfiltrationGuard: true, ExploitationAllowed: true},
		ToolPhasePriority:  []string{"recon", "enumeration", "exploitation", "reporting"},
		RecommendedSkills:  []string{"recon-web-osint", "api-recon", "api-security", "web-injection", "web-auth-session", "web-ssrf-request-abuse", "web-xss-client-side", "web-file-upload-traversal", "finding-evidence"},
		ReportFormat:       "standard",
	},
	{
		ID:                 "bug-bounty",
		Name:               "Bug Bounty",
		Description:        "Strict scope, DoS protection, non-destructive PoC verification for web/API targets",
		DefaultPreset:      "web",
		NoiseProfile:       "balanced",
		SupervisorStrategy: "validation",
		Safety:             EngagementSafety{ScopeStrictness: "strict", DoSProtection: true, StealthMode: false, ExfiltrationGuard: true, ExploitationAllowed: true},
		ToolPhasePriority:  []string{"recon", "enumeration", "api_web", "exploitation"},
		RecommendedSkills:  []string{"recon-web-osint", "api-recon", "api-security", "web-injection", "web-ssrf-request-abuse", "web-auth-session", "web-xss-client-side", "web-file-upload-traversal", "pentest-browser", "finding-evidence"},
		ReportFormat:       "bug-bounty",
	},
	{
		ID:                 "red-team",
		Name:               "Red Team",
		Description:        "Stealth-first network, Active Directory, and internal pivot assessment",
		DefaultPreset:      "recon",
		NoiseProfile:       "quiet",
		SupervisorStrategy: "stealth",
		Safety:             EngagementSafety{ScopeStrictness: "moderate", DoSProtection: true, StealthMode: true, ExfiltrationGuard: true, ExploitationAllowed: true},
		ToolPhasePriority:  []string{"recon", "enumeration", "exploitation"},
		RecommendedSkills:  []string{"recon-web-osint", "bbot-recon", "ad-network-audit", "cloud-k8s-audit", "proto-smb", "proto-ldap", "proto-ssh", "nuclei-scan"},
		ReportFormat:       "red-team",
	},
	{
		ID:                 "ctf",
		Name:               "CTF / Lab",
		Description:        "Aggressive, unrestricted flag/vulnerability discovery for authorized labs and CTFs",
		DefaultPreset:      "web",
		NoiseProfile:       "aggressive",
		SupervisorStrategy: "offensive",
		Safety:             EngagementSafety{ScopeStrictness: "none", DoSProtection: false, StealthMode: false, ExfiltrationGuard: false, ExploitationAllowed: true},
		ToolPhasePriority:  []string{"enumeration", "exploitation", "reverse-engineering"},
		RecommendedSkills:  []string{"api-security", "web-injection", "web-ssrf-request-abuse", "web-file-upload-traversal", "ghidra", "binary-security-review"},
		ReportFormat:       "ctf",
	},
	{
		ID:                 "blue-team",
		Name:               "Blue Team / Audit",
		Description:        "Defensive posture, supply-chain, secret, and configuration audit with exploitation disabled",
		DefaultPreset:      "incident-response",
		NoiseProfile:       "quiet",
		SupervisorStrategy: "steady",
		Safety:             EngagementSafety{ScopeStrictness: "moderate", DoSProtection: true, StealthMode: false, ExfiltrationGuard: true, ExploitationAllowed: false},
		ToolPhasePriority:  []string{"enumeration", "supply_chain", "forensics"},
		RecommendedSkills:  []string{"codeaudit", "gsc-sast", "third-party-code-review", "cloud-k8s-audit", "ad-network-audit", "finding-evidence"},
		ReportFormat:       "defensive",
	},
	{
		ID:                 "forensic",
		Name:               "Forensic / IR",
		Description:        "Evidence-first incident response and artifact analysis; zero exploitation",
		DefaultPreset:      "incident-response",
		NoiseProfile:       "quiet",
		SupervisorStrategy: "steady",
		Safety:             EngagementSafety{ScopeStrictness: "strict", DoSProtection: true, StealthMode: false, ExfiltrationGuard: false, ExploitationAllowed: false},
		ToolPhasePriority:  []string{"forensics", "utility"},
		RecommendedSkills:  []string{"finding-evidence", "patch-diff"},
		ReportFormat:       "forensic",
	},
	{
		ID:                 "reverse-engineering",
		Name:               "Reverse Engineering",
		Description:        "Static and dynamic binary/firmware analysis in isolated workspace",
		DefaultPreset:      "",
		NoiseProfile:       "off",
		SupervisorStrategy: "steady",
		Safety:             EngagementSafety{ScopeStrictness: "none", DoSProtection: false, StealthMode: false, ExfiltrationGuard: false, ExploitationAllowed: true},
		ToolPhasePriority:  []string{"reverse-engineering", "forensics"},
		RecommendedSkills:  []string{"ghidra", "rea", "binary-security-review", "electron-fuses", "patch-diff"},
		ReportFormat:       "re",
	},
	{
		ID:                 "mobile-pentest",
		Name:               "Mobile Pentest",
		Description:        "APK/IPA/mini-program static analysis and backend API verification",
		DefaultPreset:      "app",
		NoiseProfile:       "balanced",
		SupervisorStrategy: "validation",
		Safety:             EngagementSafety{ScopeStrictness: "strict", DoSProtection: true, StealthMode: false, ExfiltrationGuard: true, ExploitationAllowed: true},
		ToolPhasePriority:  []string{"mobile", "enumeration", "api_web"},
		RecommendedSkills:  []string{"android-surface", "android-device", "api-recon", "api-security", "web-auth-session", "finding-evidence"},
		ReportFormat:       "mobile",
	},
}

var modeByID = func() map[string]EngagementMode {
	m := make(map[string]EngagementMode, len(engagementModes))
	for _, mode := range engagementModes {
		m[mode.ID] = mode
	}
	return m
}()

// ListEngagementModes returns all built-in engagement modes in display order.
func ListEngagementModes() []EngagementMode {
	out := make([]EngagementMode, len(engagementModes))
	copy(out, engagementModes)
	return out
}

// GetEngagementMode looks up an engagement mode by id (case-insensitive).
func GetEngagementMode(id string) (EngagementMode, bool) {
	m, ok := modeByID[strings.ToLower(strings.TrimSpace(id))]
	return m, ok
}

var ipPattern = regexp.MustCompile(`\b\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2})?\b`)

// DetectEngagementMode infers the best-fit engagement mode from target/objective text.
func DetectEngagementMode(target string) (EngagementMode, string) {
	lower := strings.ToLower(strings.TrimSpace(target))
	if lower == "" {
		return modeByID["auto"], "Empty target; using adaptive auto mode"
	}
	for _, kw := range []string{"forensic", "pcap", "memdump", "vmem", "disk-image", "incident response", "ransomware"} {
		if strings.Contains(lower, kw) {
			return modeByID["forensic"], "Forensic/IR indicator detected: " + kw
		}
	}
	for _, kw := range []string{".apk", ".ipa", "wxapkg", "android", "ios", "frida", "jadx", "mobile app"} {
		if strings.Contains(lower, kw) {
			return modeByID["mobile-pentest"], "Mobile indicator detected: " + kw
		}
	}
	for _, kw := range []string{"reverse engineering", "decompile", "ghidra", "radare2", "elf binary", "pe binary", "firmware"} {
		if strings.Contains(lower, kw) {
			return modeByID["reverse-engineering"], "Reverse-engineering indicator detected: " + kw
		}
	}
	for _, kw := range []string{"blue team", "hardening", "audit", "compliance", "sbom", "sast"} {
		if strings.Contains(lower, kw) {
			return modeByID["blue-team"], "Defensive/audit indicator detected: " + kw
		}
	}
	for _, kw := range []string{"ctf", "hackthebox", "htb", "tryhackme", "picoctf", "flag{", "lab"} {
		if strings.Contains(lower, kw) {
			return modeByID["ctf"], "CTF/lab indicator detected: " + kw
		}
	}
	for _, kw := range []string{"active directory", "kerberos", "ldap", "smb", "domain controller", "red team", "internal network"} {
		if strings.Contains(lower, kw) {
			return modeByID["red-team"], "Red-team indicator detected: " + kw
		}
	}
	if strings.Contains(lower, "http://") || strings.Contains(lower, "https://") || strings.Contains(lower, "bug bounty") || strings.Contains(lower, "hackerone") || strings.Contains(lower, "bugcrowd") {
		return modeByID["bug-bounty"], "Web/bug-bounty target detected"
	}
	if ipPattern.MatchString(lower) {
		return modeByID["red-team"], "IP/CIDR network target detected"
	}
	return modeByID["auto"], "No specific indicator detected; using adaptive auto mode"
}
