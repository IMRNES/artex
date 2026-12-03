package server

// report_findings.go — findings-hub report: generates the penetration test
// report from the findings table (not the legacy exploration-graph path). The
// Word version embeds screenshots from finding_evidence (repeater_capture /
// web_screenshot / droid screenshots) plus the reviewed CVSS and conclusion.

import (
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

var sevOrder = map[string]int{"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

// GET /api/tasks/{id}/report/markdown — findings-hub appendix Markdown (findings
// table entries).
func (s *Server) taskReportMarkdown(w http.ResponseWriter, r *http.Request) {
	md := s.findingsAppendixMarkdown(r.PathValue("id"))
	w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
	_, _ = w.Write([]byte(md))
}

func sortFindingsBySeverity(fs []*db.DBFinding) {
	sort.Slice(fs, func(i, j int) bool {
		return sevOrder[fs[i].Severity] < sevOrder[fs[j].Severity]
	})
}

func (s *Server) buildFindingsDocx(t *Task, fs []*db.DBFinding) (doc *Docx) {
	doc = NewDocx()
	doc.Heading(1, "Penetration Test Report")
	doc.Paragraph("Target system: " + firstNonEmpty(cleanCoverName(t.Description), "Target system"))
	doc.Paragraph("Generated at: " + time.Now().Format("2006-01-02 15:04:05"))
	doc.Paragraph(fmt.Sprintf("Total findings: %d", len(fs)))

	// Summary table
	counts := map[string]int{}
	for _, f := range fs {
		counts[f.Severity]++
	}
	rows := make([][]string, 0, 5)
	for _, sev := range []string{"critical", "high", "medium", "low", "info"} {
		label := map[string]string{"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low", "info": "Info"}[sev]
		rows = append(rows, []string{label, strconv.Itoa(counts[sev])})
	}
	doc.Heading(2, "Risk Summary (by reviewed severity)")
	doc.Table([]string{"Severity", "Count"}, rows)

	for i, f := range fs {
		doc.PageBreak()
		title := f.Name
		if title == "" {
			title = f.VulnClass
		}
		doc.Heading(2, fmt.Sprintf("%d. %s", i+1, title))

		// Review/CVSS info
		upg, uerr := s.GetFindingUpgrade(f.ID)
		rev := ""
		cvssTxt := "Not reviewed"
		if uerr == nil && upg != nil {
			if upg.Cvss > 0 {
				cvssTxt = fmt.Sprintf("CVSS %.1f (%s)", upg.Cvss, upg.CvssVector)
			}
			if upg.Review != nil && upg.Review.State == "done" {
				tag := "Review passed"
				if upg.Review.Dubious {
					tag = "Review doubtful (evidence gap, severity capped at medium)"
				}
				rev = fmt.Sprintf("%s: %s", tag, upg.Review.Reason)
			}
		}
		statusLabel := map[string]string{"pending": "Pending", "in_progress": "In progress", "confirmed": "Confirmed",
			"resolved": "Resolved", "fixed": "Fixed", "false_positive": "False positive", "ignored": "Ignored",
			"duplicate": "Duplicate", "risk_accepted": "Risk accepted"}[f.Status]
		doc.Paragraph(fmt.Sprintf("Severity: %s | %s | Status: %s | Discovered by: %s | Time: %s",
			strings.ToUpper(f.Severity), cvssTxt, statusLabel, f.Worker, f.CreatedAt.Format("2006-01-02 15:04")))
		if rev != "" {
			doc.Paragraph("Review conclusion: " + rev)
		}
		if f.Summary != "" {
			doc.Heading(3, "Description")
			writeSummaryDocx(doc, parseSummary(f.Summary))
		}
		if _, ec, _ := finalizeFindingForReport(f.Packet, f.Evidence); ec != "" {
			doc.Heading(3, "Verification conclusion")
			doc.Paragraph(plainVerdict(f))
			doc.Heading(3, "Verification process")
			doc.CodeBlock(ec)
		}
		// Structured evidence (embedded screenshots / command output)
		if evs, err := s.ListFindingEvidence(f.ID); err == nil {
			var shots []db.FindingEvidence
			for _, e := range evs {
				if e.Kind == "screenshot" {
					shots = append(shots, e)
					continue
				}
				var blk strings.Builder
				if e.Command != "" {
					blk.WriteString("Command: " + e.Command + "\n")
				}
				if e.Output != "" {
					blk.WriteString("Output:\n" + e.Output)
				}
				if blk.Len() > 0 {
					doc.Heading(3, "Evidence: "+firstNonEmpty(e.Note, e.Kind))
					doc.CodeBlock(blk.String())
				}
			}
			for _, e := range shots {
				if _, err := os.Stat(e.Path); err != nil {
					continue
				}
				caption := firstNonEmpty(e.Note, "Evidence screenshot")
				doc.Heading(3, "Evidence screenshot: "+caption)
				doc.Image(e.Path, caption)
			}
		}
		// Traffic samples (bound HTTP evidence)
		if len(f.TrafficBindings) > 0 {
			doc.Heading(3, "Traffic evidence")
			for _, b := range f.TrafficBindings {
				doc.Paragraph(fmt.Sprintf("[%s] %s %s", b.Role, b.Snapshot.Method, b.Snapshot.URL))
				if b.Snapshot.ReqHead != "" {
					doc.CodeBlock("> " + b.Snapshot.ReqHead)
				}
			}
		}
	}
	return doc
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

// findingsAppendixMarkdown findings-hub appendix: this task's findings table
// entries.
// Relaid out 2026-11-23 (user feedback: "the exported md is not very pretty"):
//   - Report header: title + task metadata + risk summary table + contents
//     (HTML anchors, renderer-agnostic)
//   - Severity uses emoji badges (🔴 Critical…), statuses are localized
//   - CVSS and the review conclusion are split: the grading line keeps only the
//     score, the conclusion becomes its own quote block
//   - A/B comparison matrices in the verification process (lines starting with
//     |) are lifted out of the code block and rendered as real tables
//   - Screenshot links are prefixed with public_base_url (viewable off-platform
//     after export)
func (s *Server) findingsAppendixMarkdown(tID string) string {
	pid, err := strconv.ParseInt(tID, 10, 64)
	if err != nil || pid <= 0 {
		return ""
	}
	fs, err := s.m.pg.ListFindingsForExport(db.FindingFilter{}, nil)
	if err != nil {
		return ""
	}
	var own []*db.DBFinding
	for _, f := range fs {
		if f.TaskID != nil && *f.TaskID == pid {
			own = append(own, f)
		}
	}
	// Tasks with 0 findings but with attack actions (pure scanning) also get the
	// action-trail appendix.
	actionMD := s.taskActionRowsMarkdown(pid)
	if len(own) == 0 {
		return actionMD
	}
	sortFindingsBySeverity(own)

	sevLabel := map[string]string{
		"critical": "🔴 Critical", "high": "🟠 High", "medium": "🟡 Medium",
		"low": "🔵 Low", "info": "⚪ Info",
	}
	statusLabel := map[string]string{"pending": "Pending", "in_progress": "In progress", "confirmed": "Confirmed",
		"resolved": "Resolved", "fixed": "Fixed", "false_positive": "False positive", "ignored": "Ignored",
		"duplicate": "Duplicate", "risk_accepted": "Risk accepted"}
	baseURL := s.notifyPublicBaseURL()

	var sb strings.Builder
	sb.WriteString("# Findings Hub · Penetration Test Report\n\n")
	if t := s.taskMetaLine(pid); t != "" {
		sb.WriteString(t + "\n\n")
	}

	// Risk summary
	counts := map[string]int{}
	for _, f := range own {
		counts[f.Severity]++
	}
	sb.WriteString("## Risk Summary\n\n")
	sb.WriteString("| Severity | Count |\n|---|---|\n")
	for _, sev := range []string{"critical", "high", "medium", "low", "info"} {
		fmt.Fprintf(&sb, "| %s | %d |\n", sevLabel[sev], counts[sev])
	}
	fmt.Fprintf(&sb, "| **Total** | **%d** |\n\n", len(own))

	// Contents (anchors use <a id>, independent of the renderer's CJK anchor rules)
	sb.WriteString("## Contents\n\n")
	for i, f := range own {
		title := f.Name
		if title == "" {
			title = f.VulnClass
		}
		fmt.Fprintf(&sb, "%d. [%s](#f%d) `%s`\n", i+1, clipRunes(title, 60), i+1, sevLabel[strings.ToLower(f.Severity)])
	}
	sb.WriteString("\n---\n\n")

	for i, f := range own {
		title := f.Name
		if title == "" {
			title = f.VulnClass
		}
		sev := strings.ToLower(f.Severity)
		fmt.Fprintf(&sb, "<a id=\"f%d\"></a>\n\n### %d. %s %s\n\n", i+1, i+1, sevLabel[sev], title)

		// Metadata table
		cvssTxt := "Not reviewed"
		review := ""
		if upg, uerr := s.GetFindingUpgrade(f.ID); uerr == nil && upg != nil {
			if upg.Cvss > 0 {
				cvssTxt = fmt.Sprintf("CVSS %.1f (%s)", upg.Cvss, upg.CvssVector)
			}
			if upg.Review != nil && upg.Review.Reason != "" {
				tag := "Review conclusion"
				if upg.Review.Dubious {
					tag = "Review doubtful (severity capped at medium)"
				}
				review = fmt.Sprintf("**%s**: %s", tag, upg.Review.Reason)
			}
		}
		worker := f.Worker
		if worker == "" {
			worker = "-"
		}
		sb.WriteString("| Severity | CVSS | Status | Discovered by | Time |\n|---|---|---|---|---|\n")
		fmt.Fprintf(&sb, "| %s | %s | %s | %s | %s |\n\n",
			sevLabel[sev], cvssTxt, statusLabel[f.Status], worker, f.CreatedAt.Format("01-02 15:04"))
		if review != "" {
			fmt.Fprintf(&sb, "> %s\n\n", review)
		}
		if f.Summary != "" {
			sb.WriteString("**Description**\n\n")
			fmt.Fprintf(&sb, "%s\n\n", reformatSummary(f.Summary))
		}
		pktClean, evClean, pktSynth := finalizeFindingForReport(f.Packet, f.Evidence)
		if pkt := strings.TrimSpace(pktClean); pkt != "" {
			fmt.Fprintf(&sb, "**POC request** (copy into Yakit/Burp Repeater to reproduce):\n\n```http\n%s\n```\n\n", pkt)
		} else if pkt := strings.TrimSpace(pktSynth); pkt != "" {
			fmt.Fprintf(&sb, "**POC request** (converted from the verification command, replayable as-is):\n\n```http\n%s\n```\n\n", pkt)
		}
		if evClean != "" {
			sb.WriteString("**Verification process and output**\n\n")
			writeEvSegments(&sb, evClean)
		}
		if evs, eerr := s.ListFindingEvidence(f.ID); eerr == nil {
			for _, e := range evs {
				if e.Kind == "screenshot" && e.Path != "" {
					u := "/api/evidence/file?path=" + url.QueryEscape(e.Path)
					if baseURL != "" {
						u = baseURL + u
					}
					fmt.Fprintf(&sb, "![Evidence screenshot](%s)\n\n*Evidence screenshot: %s*\n\n", u, firstNonEmpty(e.Note, "repeater capture"))
				}
			}
		}
		if i < len(own)-1 {
			sb.WriteString("---\n\n")
		}
	}
	sb.WriteString("\n")
	if rows := s.taskActionRowsMarkdown(pid); rows != "" {
		sb.WriteString(rows)
	}
	return sb.String()
}

// writeEvSegments renders the verification text in segments: consecutive lines
// starting with | are A/B comparison matrices, lifted out of the code block and
// rendered as markdown tables (previously the whole block sat inside ``` and
// tables showed as plain text).
func writeEvSegments(sb *strings.Builder, ev string) {
	lines := strings.Split(ev, "\n")
	var codeBuf, tableBuf []string
	flushCode := func() {
		if len(codeBuf) > 0 {
			fmt.Fprintf(sb, "```\n%s\n```\n\n", strings.Join(codeBuf, "\n"))
			codeBuf = nil
		}
	}
	flushTable := func() {
		if len(tableBuf) > 0 {
			// If the second body line is not a |---| separator, synthesize one from
			// the first row's column count (otherwise no table renders)
			if len(tableBuf) > 1 && !strings.HasPrefix(strings.TrimSpace(tableBuf[1]), "|---") {
				cols := strings.Count(tableBuf[0], "|") - 1
				if cols < 1 {
					cols = 1
				}
				sep := "|"
				for k := 0; k < cols; k++ {
					sep += "---|"
				}
				tableBuf = append(tableBuf[:1], append([]string{sep}, tableBuf[1:]...)...)
			}
			sb.WriteString(strings.Join(tableBuf, "\n") + "\n\n")
			tableBuf = nil
		}
	}
	for _, l := range lines {
		if strings.HasPrefix(strings.TrimSpace(l), "|") {
			flushCode()
			tableBuf = append(tableBuf, l)
		} else {
			flushTable()
			codeBuf = append(codeBuf, l)
		}
	}
	flushCode()
	flushTable()
}

// clipRunes truncates by rune count (CJK-safe).
func clipRunes(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}

// summaryParts is the structured breakdown of a finding description (shared by
// md/word).
type summaryParts struct {
	Core   string   // core conclusion (one sentence)
	Body   []string // main points
	Chain  []string // attack chain steps
	Advice []string // remediation advice
	Audit  []string // audit details (collapsed in md / small grey text in word)
}

// parseSummary splits the agent's long machine-audit description into
// summaryParts. The agent writes in fixed patterns (attack-chain marker,
// remediation marker with circled numerals, audit boilerplate) and we extract by
// marker words; long body sentences are split on the full-width semicolon; the
// most conclusive sentence (containing proof/classification verbs) becomes the
// core; short descriptions under 200 runes are left alone with Core as-is.
//
// NOTE: the CJK literals in this function (and in isAuditLine / splitCircled /
// splitSentences / sentenceFrom) are markers for parsing the agent's Chinese
// output. They are deliberately NOT translated.
func parseSummary(s string) summaryParts {
	var p summaryParts
	if len([]rune(s)) < 200 {
		p.Core = s
		return p
	}
	if i := strings.Index(s, "升级链"); i >= 0 {
		seg := sentenceFrom(s[i:])
		if c := strings.TrimPrefix(strings.TrimPrefix(seg, "升级链"), "："); c != seg {
			p.Chain = splitChain(c)
			s = strings.Replace(s, seg, "", 1)
		}
	}
	if i := strings.Index(s, "修复建议"); i >= 0 {
		seg := sentenceFrom(s[i:])
		if c := strings.TrimPrefix(strings.TrimPrefix(seg, "修复建议"), "："); c != seg {
			p.Advice = splitCircled(c)
			s = strings.Replace(s, seg, "", 1)
		}
	}
	// Body: split on periods first, then split over-long sentences on the
	// full-width semicolon
	var sents []string
	for _, sent := range splitSentences(s) {
		if len([]rune(sent)) > 120 && strings.Contains(sent, "；") {
			sents = append(sents, strings.Split(sent, "；")...)
		} else {
			sents = append(sents, sent)
		}
	}
	coreScore := func(t string) int {
		score := 0
		for _, kw := range []string{"证明", "等价于", "定性", "构成", "返回业务", "形成对照", "success:true"} {
			if strings.Contains(t, kw) {
				score++
			}
		}
		return score
	}
	best, bestScore := -1, -1
	for idx, t := range sents {
		if isAuditLine(strings.TrimSpace(t)) {
			continue
		}
		if sc := coreScore(t); sc > bestScore {
			best, bestScore = idx, sc
		}
	}
	for idx, t := range sents {
		t = strings.TrimRight(strings.TrimSpace(t), "；;")
		if t == "" {
			continue
		}
		if isAuditLine(t) {
			p.Audit = append(p.Audit, t)
		} else if idx == best {
			p.Core = t
		} else {
			p.Body = append(p.Body, t)
		}
	}
	if p.Core == "" && len(p.Body) > 0 {
		p.Core = p.Body[0]
		p.Body = p.Body[1:]
	}
	return p
}

// sentenceFrom returns the fragment from the start of s through the first
// period (inclusive); the whole string if there is none.
func sentenceFrom(s string) string {
	if i := strings.Index(s, "。"); i >= 0 {
		return s[:i+1]
	}
	return s
}

// splitChain splits "A → B → C" into step slices.
func splitChain(s string) []string {
	s = strings.TrimRight(strings.TrimSpace(s), "。")
	parts := strings.Split(s, "→")
	var out []string
	for _, p := range parts {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	return out
}

// splitCircled splits items on circled numerals (①②③…).
func splitCircled(s string) []string {
	markers := []string{"①", "②", "③", "④", "⑤", "⑥", "⑦", "⑧"}
	start := -1
	for _, m := range markers {
		if i := strings.Index(s, m); i >= 0 && (start < 0 || i < start) {
			start = i
		}
	}
	if start < 0 {
		return []string{strings.TrimSpace(s)}
	}
	rest := s[start:]
	var out []string
	for _, m := range markers {
		i := strings.Index(rest, m)
		if i < 0 {
			continue
		}
		end := len(rest)
		for _, m2 := range markers {
			if j := strings.Index(rest[i+len(m):], m2); j >= 0 {
				if k := i + len(m) + j; k < end {
					end = k
				}
			}
		}
		out = append(out, strings.TrimSpace(rest[i+len(m):end]))
	}
	return out
}

// splitSentences splits on the period (keeping it).
func splitSentences(s string) []string {
	var out []string
	for _, part := range strings.Split(s, "。") {
		if strings.TrimSpace(part) == "" {
			continue
		}
		out = append(out, part+"。")
	}
	return out
}

// isAuditLine detects audit/red-line/handoff sentences (collapsible or
// de-emphasized for human readers).
func isAuditLine(t string) bool {
	for _, kw := range []string{"全程仅判别", "红线遵守", "红线", "占位", "留点交", "已向 running", "交接",
		"预算耗尽", "未触碰", "未提交任何", "探测共", "零写入", "无 traffic ID", "流量库无记录", "流量证据说明", "旁证"} {
		if strings.Contains(t, kw) {
			return true
		}
	}
	return false
}

// reformatSummary renders the md version (structured breakdown → markdown).
func reformatSummary(s string) string {
	p := parseSummary(s)
	var sb strings.Builder
	if p.Core != "" {
		fmt.Fprintf(&sb, "**Core**: %s\n\n", p.Core)
	}
	for _, b := range p.Body {
		fmt.Fprintf(&sb, "- %s\n", b)
	}
	if len(p.Body) > 0 {
		sb.WriteString("\n")
	}
	if len(p.Chain) > 0 {
		sb.WriteString("**Attack chain**\n\n")
		for i, step := range p.Chain {
			if i < len(p.Chain)-1 {
				fmt.Fprintf(&sb, "%s **→**\n", step)
			} else {
				fmt.Fprintf(&sb, "**%s**\n", step)
			}
		}
		sb.WriteString("\n")
	}
	if len(p.Advice) > 0 {
		sb.WriteString("**Remediation**\n\n")
		for _, a := range p.Advice {
			fmt.Fprintf(&sb, "- %s\n", a)
		}
		sb.WriteString("\n")
	}
	if len(p.Audit) > 0 {
		sb.WriteString("<details>\n<summary>Technical determination details (for audit)</summary>\n\n")
		for _, a := range p.Audit {
			fmt.Fprintf(&sb, "- %s\n", a)
		}
		sb.WriteString("\n</details>\n\n")
	}
	return sb.String()
}

// writeSummaryDocx renders the structured description into Word: core
// conclusion + key points + attack chain + remediation advice; audit details
// appear as a small code block (de-emphasized but still auditable).
func writeSummaryDocx(doc *Docx, p summaryParts) {
	if p.Core != "" {
		doc.FieldLine("Core conclusion", p.Core)
	}
	for _, b := range p.Body {
		doc.Paragraph("· " + b)
	}
	if len(p.Chain) > 0 {
		doc.Heading(4, "Attack chain")
		for i, step := range p.Chain {
			if i < len(p.Chain)-1 {
				doc.Paragraph(step + " →")
			} else {
				doc.Paragraph(step)
			}
		}
	}
	if len(p.Advice) > 0 {
		doc.Heading(4, "Remediation")
		for _, a := range p.Advice {
			doc.Paragraph("· " + a)
		}
	}
	if len(p.Audit) > 0 {
		doc.Heading(4, "Technical determination details (for audit)")
		var b strings.Builder
		for _, a := range p.Audit {
			b.WriteString(a + "\n")
		}
		doc.CodeBlock(b.String())
	}
}

// taskMetaLine report header metadata (task name/target/time).
func (s *Server) taskMetaLine(pid int64) string {
	var name, goal string
	if err := s.m.PG().QueryRow(`SELECT name, COALESCE(goal,'') FROM tasks WHERE id=$1`, pid).Scan(&name, &goal); err != nil {
		return ""
	}
	if name == "" {
		name = "Unnamed task"
	}
	out := fmt.Sprintf("**Task**: %s (#%d) · **Generated at**: %s", name, pid, time.Now().Format("2006-01-02 15:04"))
	if goal != "" {
		out += fmt.Sprintf(" · **Target**: %s", clipRunes(goal, 80))
	}
	return out
}

// taskActionRowsMarkdown attack action trail (markdown version): looks up
// exploration-graph kind=action nodes by task id and emits the same timeline
// table as the Word report.
func (s *Server) taskActionRowsMarkdown(pid int64) string {
	var expID int64
	if err := s.m.PG().QueryRow(`SELECT exploration_id FROM tasks WHERE id=$1`, pid).Scan(&expID); err != nil {
		return ""
	}
	t := &Task{ExpID: expID}
	rows := s.taskActionRows(t)
	if len(rows) == 0 {
		return ""
	}
	var sb strings.Builder
	sb.WriteString("## Attack Action Trail\n\n")
	fmt.Fprintf(&sb, "Key attack actions on this task's execution path (auto-recorded), %d total:\n\n", len(rows))
	sb.WriteString("| Time | Action type | Action detail | Target | Result |\n|---|---|---|---|---|\n")
	for _, r := range rows {
		summary := strings.ReplaceAll(r.Summary, "|", "\\|")
		detail := strings.ReplaceAll(r.Detail, "|", "\\|")
		fmt.Fprintf(&sb, "| %s | %s | %s | %s | %s |\n", r.TS, r.Type, summary, detail, r.Result)
	}
	sb.WriteString("\n")
	return sb.String()
}

// evidenceFile serves evidence files: GET /api/evidence/file?path=...
// Confined to the data directory + an extension allowlist (image/text kinds) to
// rule out path traversal.
func (s *Server) evidenceFile(w http.ResponseWriter, r *http.Request) {
	p := r.URL.Query().Get("path")
	if p == "" {
		writeErr(w, 400, "path is required")
		return
	}
	abs, err := filepath.Abs(filepath.Clean(p))
	if err != nil {
		writeErr(w, 400, "invalid path")
		return
	}
	root, rerr := filepath.Abs(s.m.dir)
	if rerr != nil || !strings.HasPrefix(abs, root+string(os.PathSeparator)) {
		writeErr(w, 400, "path escapes the data directory")
		return
	}
	ext := strings.ToLower(filepath.Ext(abs))
	allowed := map[string]string{
		".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg",
		".html": "text/html; charset=utf-8", ".txt": "text/plain; charset=utf-8",
		".log": "text/plain; charset=utf-8",
	}
	ct, ok := allowed[ext]
	if !ok {
		writeErr(w, 400, "unsupported evidence type")
		return
	}
	data, err := os.ReadFile(abs)
	if err != nil {
		writeErr(w, 404, "evidence file not found")
		return
	}
	w.Header().Set("Content-Type", ct)
	w.Header().Set("Cache-Control", "private, max-age=86400")
	_, _ = w.Write(data)
}
