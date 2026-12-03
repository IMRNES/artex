package server

// report_nsformat.go — FORANG penetration test report (following the industry delivery
// template: cover table + TOC field + header classification + footer page numbers +
// brand-colored headings + severity-colored risk sections + risk summary table +
// attack action trail).
// The structure mirrors a real delivery report: target information -> test content (five
// methodology categories) -> vulnerability information (summary + per item) -> attack
// action trail -> recommendations summary. No third-party branding.

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

var sevLabelCN = map[string]string{"critical": "critical", "high": "high", "medium": "medium", "low": "low", "info": "info"}

// buildNSReport assembles a Word report in the industry template format.
func (s *Server) buildNSReport(t *Task, fs []*db.DBFinding) *Docx {
	doc := NewDocx()

	target := t.Description
	// Cover elements are configurable (the "Report Cover" card on the settings page):
	// org = organization signature, classification, document-number prefix.
	org := "FORANG Autonomous Penetration Testing Platform"
	classification := "Internal Use Only"
	prefix := "FORANG"
	if v, ok, _ := s.m.pg.GetSetting("report.cover_org"); ok && strings.TrimSpace(v) != "" {
		org = strings.TrimSpace(v)
	}
	if v, ok, _ := s.m.pg.GetSetting("report.cover_classification"); ok && strings.TrimSpace(v) != "" {
		classification = strings.TrimSpace(v)
	}
	if v, ok, _ := s.m.pg.GetSetting("report.cover_prefix"); ok && strings.TrimSpace(v) != "" {
		prefix = strings.TrimSpace(v)
	}
	sysName := cleanCoverName(target)
	if sysName == "" {
		sysName = "Target System"
	}
	doc.SetHeader("Classification: " + classification)
	doc.CoverPage(sysName, "Penetration Test Report", [][2]string{
		{"Document No.", prefix + "-" + t.ID + "-" + time.Now().Format("20060102")},
		{"Classification", classification},
		{"Version", "V1.0"},
		{"Date", time.Now().Format("2006-01-02")},
	}, "© "+time.Now().Format("2006")+" "+org)

	// ===== Table of contents =====
	doc.TOCPage()

	// ===== 1. Target information =====
	doc.Heading(1, "1. Target Information")
	doc.Heading(2, "1.1 Asset List")
	doc.Table([]string{"No.", "Asset"}, [][]string{{"1", target}})
	if t.Goal != "" {
		doc.Heading(2, "1.2 Scope and Objectives")
		goalLines(doc, t.Goal)
	}

	// ===== 2. Test content =====
	doc.Heading(1, "2. Test Content")
	doc.Paragraph("This test follows the OWASP Testing Guide methodology and covers the following five categories of test items:")
	contents := [][2]string{
		{"2.1 Configuration Management Testing", "Basic configuration management testing, application management interface testing, HTTP method testing, SSL/TLS testing, application configuration management testing, stale/backup page testing"},
		{"2.2 Authentication Testing", "Authentication scheme bypass testing, user enumeration testing, brute-force testing, race condition testing, CAPTCHA testing, password change testing, password reset testing, user registration testing, logout testing"},
		{"2.3 Session Management Testing", "Cookie testing, session fixation testing, session variable leakage testing, CSRF testing"},
		{"2.4 Authorization Testing", "Authorization scheme bypass testing, privilege escalation testing, path traversal testing, business logic testing"},
		{"2.5 Data Validation Testing", "SQL injection testing, XSS testing, command execution testing, file upload/download testing, information disclosure testing"},
	}
	for _, c := range contents {
		doc.Heading(2, c[0])
		doc.Paragraph(c[1])
	}

	// ===== 3. Vulnerability information (summary + per item) =====
	sorted := append([]*db.DBFinding(nil), fs...)
	sort.Slice(sorted, func(i, j int) bool {
		return sevOrder[sorted[i].Severity] < sevOrder[sorted[j].Severity]
	})
	doc.Heading(1, "3. Vulnerability Information")

	// 3.1 Risk overview: severity distribution table
	doc.Heading(2, "3.1 Risk Overview")
	dist := map[string]int{}
	for _, f := range sorted {
		sev := sevLabelCN[f.Severity]
		if sev == "" {
			sev = f.Severity
		}
		dist[sev]++
	}
	order := []string{"critical", "high", "medium", "low", "info"}
	var distRows [][]CellSpec
	total := 0
	for _, sev := range order {
		if dist[sev] > 0 {
			distRows = append(distRows, []CellSpec{
				{Text: sev, Color: sevColorOf(sev), Bold: true},
				{Text: fmt.Sprintf("%d", dist[sev])},
			})
			total += dist[sev]
		}
	}
	doc.TableRich([]string{"Severity", "Count"}, distRows)
	doc.Paragraph(fmt.Sprintf("A total of **%d** security issues were found, summarized above by severity; per-item details follow below.", total))

	// 3.2 Vulnerability summary table
	doc.Heading(2, "3.2 Vulnerability Summary")
	var sumRows [][]CellSpec
	for i, f := range sorted {
		sev := sevLabelCN[f.Severity]
		if sev == "" {
			sev = f.Severity
		}
		title := f.Name
		if title == "" {
			title = f.VulnClass
		}
		url := firstURL(f)
		if len(url) > 60 {
			url = url[:60] + "…"
		}
		sumRows = append(sumRows, []CellSpec{
			{Text: fmt.Sprintf("3.%d", i+3)}, // the summary table is 3.2; per-item sections start at 3.3
			{Text: title},
			{Text: sev, Color: sevColorOf(sev), Bold: true},
			{Text: url},
		})
	}
	doc.TableRich([]string{"No.", "Vulnerability Name", "Severity", "Related URL"}, sumRows)

	// Per-item vulnerability sections (from 3.3 on, each starting a new page)
	for i, f := range sorted {
		doc.PageBreak()
		s.buildNSVulnSection(doc, i+3, f)
	}

	// ===== 4. Attack action trail =====
	doc.PageBreak()
	doc.Heading(1, "4. Attack Action Trail")
	actions := s.taskActionRows(t)
	if len(actions) == 0 {
		doc.Paragraph("No attack actions were recorded for this task (reconnaissance-only or manual verification task).")
	} else {
		doc.Paragraph(fmt.Sprintf("Below are the key attack actions along this task's execution chain (recorded automatically from the exploration graph, including webshell deployment, command execution, C2 control and scanning/reconnaissance), %d in total, in chronological order:", len(actions)))
		rows := make([][]string, 0, len(actions))
		for _, a := range actions {
			rows = append(rows, []string{a.TS, a.Type, a.Summary, a.Detail, a.Result})
		}
		doc.Table([]string{"Time", "Action Type", "Action", "Target", "Result"}, rows)
	}

	// ===== 5. Recommendations summary =====
	doc.PageBreak()
	doc.Heading(1, "5. Recommendations")
	doc.Paragraph("For the security issues found in this test, we recommend strengthening system security in the following areas:")
	doc.Paragraph("1. Fix each vulnerability listed in this report promptly, prioritizing high and critical severity issues; for services involving default credentials or unauthorized access, tighten access control immediately and rotate the related credentials.")
	doc.Paragraph("2. Deploy protective devices such as WAF/IDS and isolate access to administrative backends and operations interfaces (e.g. diagnostic endpoints such as Actuator, Druid and Derby), allowing access only from trusted network segments.")
	doc.Paragraph("3. Establish a configuration baseline: disable unused diagnostic endpoints, remove or rotate default credentials (such as framework default identity headers like serverIdentity), and eliminate hard-coded passwords in the frontend.")
	doc.Paragraph("4. Improve log auditing and backup strategy, ship critical logs to a dedicated log server, and prevent single-point destruction.")
	doc.Paragraph("Note: web vulnerabilities change over time; for the sake of assessment rigor, this report is valid for two months only.")

	// ===== Appendix: technical verification details (the body carries conclusions only; full commands and output live here) =====
	doc.PageBreak()
	doc.Heading(1, "Appendix. Technical Verification Details")
	doc.Paragraph("Below are the complete verification commands and raw output for each risk item, for technical colleagues to reproduce and re-check; management can focus on the conclusions and recommendations for each risk item in the body.")
	for i, f := range sorted {
		_, evClean, _ := finalizeFindingForReport(f.Packet, f.Evidence)
		if strings.TrimSpace(evClean) == "" {
			continue
		}
		title := f.Name
		if title == "" {
			title = f.VulnClass
		}
		doc.Heading(2, fmt.Sprintf("Appendix %d. %s", i+1, title))
		doc.CodeBlock(evClean)
	}

	return doc
}

// goalLines renders the task goal text line by line as separate paragraphs: a newline is
// not preserved inside a single <w:p> in Word (the old version crammed the whole block in,
// merging steps 1)~6) into one paragraph and stretching character spacing through
// justification). Numbered lines (1) 2)... / 1. 2. ... / - / bullet) get a left indent so
// they read as separate items.
func goalLines(doc *Docx, goal string) {
	for _, ln := range strings.Split(goal, "\n") {
		ln = strings.TrimSpace(ln)
		if ln == "" {
			continue
		}
		doc.GoalLine(ln)
	}
}

// findingShotCount counts the screenshot evidence that can be embedded (the file must exist).
func (s *Server) findingShotCount(f *db.DBFinding) int {
	n := 0
	if evs, err := s.ListFindingEvidence(f.ID); err == nil {
		for _, e := range evs {
			if e.Kind == "screenshot" && e.Path != "" {
				if _, serr := os.Stat(e.Path); serr == nil {
					n++
				}
			}
		}
	}
	return n
}

// firstURL returns the first traffic-bound URL of a finding (for the summary table).
func firstURL(f *db.DBFinding) string {
	for _, b := range f.TrafficBindings {
		if b.Snapshot.URL != "" {
			return b.Snapshot.URL
		}
	}
	return "-"
}

// actionRow is one attack action row in the report.
type actionRow struct {
	TS      string
	Type    string
	Summary string
	Detail  string
	Result  string
}

// actionLabelCN maps action type -> display label (kept in sync with the frontend ACTION_LABELS).
var actionLabelCN = map[string]string{
	"webshell_gen":     "WebShell Generation",
	"webshell_exec":    "WebShell Execution",
	"webshell_privesc": "Privilege Escalation Surface Analysis",
	"webshell_plugin":  "WebShell Plugin",
	"auto_escalate":    "Auto Escalation",
	"c2_exec":          "C2 Control",
	"c2_beacon":        "C2 Beacon",
	"fingerprint":      "Fingerprinting",
	"port_scan":        "Port Scan",
	"dir_scan":         "Directory Scan",
}

// taskActionRows reads the attack action nodes (kind=action) of this task's exploration
// graph, in ascending time order. Capped at 80 rows — webshell_exec-heavy tasks would
// otherwise blow up the table; anything beyond the cap is truncated.
func (s *Server) taskActionRows(t *Task) []actionRow {
	rows, err := s.m.PG().Query(
		`SELECT payload, created_at FROM exploration_nodes
		 WHERE exploration_id=$1 AND kind='action' ORDER BY id ASC LIMIT 80`, t.ExpID)
	if err != nil {
		return nil
	}
	defer rows.Close()
	out := []actionRow{}
	for rows.Next() {
		var payload []byte
		var ts time.Time
		if err := rows.Scan(&payload, &ts); err != nil {
			continue
		}
		var p struct {
			Action  string `json:"action"`
			Summary string `json:"summary"`
			Target  string `json:"target"`
			Result  string `json:"result"`
		}
		_ = json.Unmarshal(payload, &p)
		label := actionLabelCN[p.Action]
		if label == "" {
			label = p.Action
		}
		res := p.Result
		switch res {
		case "ok", "":
			res = "Success"
		case "fail":
			res = "Failed"
		case "pending":
			res = "In Progress"
		}
		out = append(out, actionRow{
			TS: ts.Format("01-02 15:04:05"), Type: label,
			Summary: p.Summary, Detail: truncateStr(p.Target, 60), Result: res,
		})
	}
	return out
}

// buildNSVulnSection renders one vulnerability section: severity-colored heading + field lines + POC code block + screenshots + recommendations.
func (s *Server) buildNSVulnSection(doc *Docx, idx int, f *db.DBFinding) {
	title := f.Name
	if title == "" {
		title = f.VulnClass
	}
	sev := sevLabelCN[f.Severity]
	if sev == "" {
		sev = f.Severity
	}
	doc.VulnHeading(idx, sev, title)

	// Review information (CVSS)
	cvssLine := ""
	if upg, err := s.GetFindingUpgrade(f.ID); err == nil && upg != nil {
		if upg.Cvss > 0 {
			cvssLine = fmt.Sprintf("CVSS %.1f (%s)", upg.Cvss, upg.CvssVector)
		}
		if upg.Review != nil && upg.Review.Reason != "" {
			if cvssLine != "" {
				cvssLine += ". "
			}
			cvssLine += "Review verdict: " + upg.Review.Reason
		}
	}

	// Report-time evidence shaping (evidence JSON unwrapping / packet splitting and cleanup / synthesis when missing)
	pktClean, evClean, pktSynth := finalizeFindingForReport(f.Packet, f.Evidence)

	// Vulnerability description (restructured 2026-11-23: core conclusion + key points +
	// attack chain + remediation advice, with audit details in small print — long
	// machine-audit bodies are no longer dumped in as a single block)
	desc := strings.TrimSpace(f.Summary)
	if desc == "" {
		desc = evClean
	}
	writeSummaryDocx(doc, parseSummary(desc))
	if cvssLine != "" {
		doc.FieldLine("Severity rationale: ", cvssLine)
	}

	// Related URLs (deduplicated from traffic binding snapshots)
	urls := map[string]bool{}
	var urlList []string
	for _, b := range f.TrafficBindings {
		u := b.Snapshot.URL
		if u != "" && !urls[u] {
			urls[u] = true
			urlList = append(urlList, u)
		}
	}
	if len(urlList) > 0 { // source-audit findings without traffic bindings emit no empty field line
		doc.FieldLine("Related URL: ", "")
		for _, u := range urlList {
			doc.Paragraph(u)
		}
	}

	// POC request packet: the complete raw HTTP request, ready to paste into Repeater/Burp/
	// Yakit for replay. The packet column is preferred (shaped: multiple requests split out,
	// comment lines dropped); when empty, the packet synthesized from the curl commands in
	// evidence is used (measured 2026-11-20: about half of all findings have evidence but no packet).
	if pkt := strings.TrimSpace(pktClean); pkt != "" {
		doc.FieldLine("POC Request Packet: ", "The raw HTTP requests below can be replayed directly (copy the whole block into Yakit/Burp Repeater to reproduce; when there are multiple requests, send them in the numbered order)")
		doc.CodeBlock(pkt)
	} else if pkt := strings.TrimSpace(pktSynth); pkt != "" {
		doc.FieldLine("POC Request Packet: ", "The request packet below was converted automatically from the verification command (it can be replayed directly; when there are multiple requests, send them in the numbered order)")
		doc.CodeBlock(pkt)
	}

	// Evidence is presented in two tiers (2026-11-20 user feedback: with no screenshots the
	// full evidence text was crammed in, and executives found the long curl output hard going):
	// 1) real screenshots present -> embed the images as-is;
	// 2) no screenshots -> write a single plain-language conclusion plus a pointer to the
	//    "technical verification appendix" at the end, moving the full curl/response detail
	//    into the appendix so no large technical blocks appear in the body.
	if shotCount := s.findingShotCount(f); shotCount > 0 {
		doc.FieldLine("Screenshots: ", "")
	} else if strings.TrimSpace(f.Evidence) != "" {
		doc.FieldLine("Verification Verdict: ", plainVerdict(f))
		doc.FieldLine("Technical Verification Appendix: ", "see the appendix at the end of the report (contains the complete verification commands and raw output for technical colleagues to reproduce)")
	}
	shotCount := 0
	if evs, err := s.ListFindingEvidence(f.ID); err == nil {
		for _, e := range evs {
			if e.Kind == "screenshot" && e.Path != "" {
				if _, serr := os.Stat(e.Path); serr != nil {
					continue
				}
				caption := firstNonEmpty(e.Note, "Screenshot")
				doc.Image(e.Path, caption)
				shotCount++
			}
		}
	}

	// Hardening recommendations
	doc.FieldLine("Hardening Recommendations: ", remediationFor(f))
}

// remediationFor gives hardening advice by vulnerability class (generic advice for the class + concrete cues).
func remediationFor(f *db.DBFinding) string {
	cls := f.VulnClass + " " + f.Name
	switch {
	case strings.Contains(cls, "未授权") || strings.Contains(cls, "认证绕过") || strings.Contains(cls, "serverIdentity"):
		return "Enable strong authentication and access control on the affected interfaces; remove or rotate framework default credentials (such as the serverIdentity default identity header); expose management endpoints only to trusted network segments; rotate any credentials that have been exposed immediately."
	case strings.Contains(cls, "Actuator") || strings.Contains(cls, "heapdump") || strings.Contains(cls, "env"):
		return "Disable or put authentication in front of diagnostic endpoints such as Actuator (expose only health, and only internally); never expose heapdump/env endpoints externally; rotate every credential that may have leaked in a heapdump, including database passwords, cloud access keys and JWT secrets."
	case strings.Contains(cls, "弱口令") || strings.Contains(cls, "默认口令") || strings.Contains(cls, "默认密码"):
		return "Change the passwords of the affected accounts immediately; enforce a password complexity policy and login lockout on repeated failure; delete or disable default accounts."
	case strings.Contains(cls, "泄露") || strings.Contains(cls, "密钥") || strings.Contains(cls, "AccessKey"):
		return "Rotate the leaked keys and credentials; remove hard-coded credentials from code and configuration in favor of a secrets management service; audit access made with the leaked credentials to confirm whether they were abused."
	case strings.Contains(cls, "Derby") || strings.Contains(cls, "SQL"):
		return "Require authentication and IP allowlisting on operations query interfaces; forbid arbitrary SQL execution; run the database and service processes with least privilege."
	case strings.Contains(cls, "Druid"):
		return "Set a strong password on the Druid console or disable its external exposure entirely; restrict access to the internal network."
	default:
		return "Restrict access to the affected interfaces; validate input and output strictly; re-test after remediation to confirm the fix."
	}
}

// cleanCoverName cleans up the system name for the cover: users often phrase task
// descriptions conversationally (e.g. "test this site xxx"), while the cover needs the
// system name rather than that sentence. Strategy: extract the host name from the first
// URL; with no URL, strip filler words such as "test" / "this site"; if that leaves an
// empty string, fall back to the original text (and the caller handles an empty result).
func cleanCoverName(desc string) string {
	desc = strings.TrimSpace(desc)
	if desc == "" {
		return ""
	}
	// 1) URL: extract the host name (strip the scheme first, then cut at path/fragment/whitespace)
	if i := strings.Index(desc, "http"); i >= 0 {
		rest := desc[i:]
		rest = strings.TrimPrefix(strings.TrimPrefix(rest, "https://"), "http://")
		if j := strings.IndexAny(rest, "/#? \t"); j > 0 {
			rest = rest[:j]
		}
		rest = strings.TrimRight(rest, "/#?.")
		if rest != "" && strings.Contains(rest, ".") {
			return rest
		}
	}
	// 2) Strip conversational filler words
	for _, shell := range []string{"这个站点", "这个网站", "这个系统", "这个站", "站点", "网站",
		"测试一下", "帮我测试", "测一下", "测试", "扫一下", "扫扫"} {
		desc = strings.ReplaceAll(desc, shell, "")
	}
	desc = strings.TrimSpace(desc)
	return desc
}
