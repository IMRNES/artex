package server

import (
	"fmt"
	"strings"
)

// FindingEvidenceState describes the evidence freshness of one finding.
type FindingEvidenceState struct {
	FindingID     int64
	Title         string
	IsHTTP        bool
	HasBinding    bool
	ReportStale   bool
	MissingReason string
}

// ReportFreshnessSummary summarizes pre-export evidence completeness.
type ReportFreshnessSummary struct {
	TotalFindings    int
	StaleCount       int
	MissingHTTPCount int
	NonHTTPCount     int
	Warnings         []string
}

// EvaluateReportFreshness inspects findings for stale evidence or missing
// HTTP captures without invalidating legitimate non-HTTP findings.
func EvaluateReportFreshness(items []FindingEvidenceState) ReportFreshnessSummary {
	s := ReportFreshnessSummary{TotalFindings: len(items)}
	for _, it := range items {
		if !it.IsHTTP {
			s.NonHTTPCount++
			continue
		}
		if it.ReportStale {
			s.StaleCount++
			s.Warnings = append(s.Warnings, fmt.Sprintf("finding #%d (%s): report evidence is stale", it.FindingID, it.Title))
		}
		if !it.HasBinding {
			s.MissingHTTPCount++
			reason := strings.TrimSpace(it.MissingReason)
			if reason == "" {
				reason = "no capture bound"
			}
			s.Warnings = append(s.Warnings, fmt.Sprintf("finding #%d (%s): missing HTTP evidence (%s)", it.FindingID, it.Title, reason))
		}
	}
	return s
}

// RenderMarkdownChecklist formats the freshness summary as a Markdown section.
func (s ReportFreshnessSummary) RenderMarkdownChecklist() string {
	var b strings.Builder
	b.WriteString("## Evidence Freshness Checklist\n")
	fmt.Fprintf(&b, "- Total findings: %d\n", s.TotalFindings)
	fmt.Fprintf(&b, "- Stale evidence: %d\n", s.StaleCount)
	fmt.Fprintf(&b, "- HTTP findings missing capture: %d\n", s.MissingHTTPCount)
	fmt.Fprintf(&b, "- Non-HTTP findings (exempt): %d\n", s.NonHTTPCount)
	for _, w := range s.Warnings {
		fmt.Fprintf(&b, "- [ ] %s\n", w)
	}
	return b.String()
}
