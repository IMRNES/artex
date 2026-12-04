package server

import (
	"strings"
	"testing"
)

func TestEvaluateReportFreshness(t *testing.T) {
	items := []FindingEvidenceState{
		{FindingID: 1, Title: "SQLi", IsHTTP: true, HasBinding: true, ReportStale: false},
		{FindingID: 2, Title: "XSS", IsHTTP: true, HasBinding: false, ReportStale: true, MissingReason: "proxy rotated"},
		{FindingID: 3, Title: "Weak SSH", IsHTTP: false, HasBinding: false},
	}

	s := EvaluateReportFreshness(items)
	if s.TotalFindings != 3 || s.StaleCount != 1 || s.MissingHTTPCount != 1 || s.NonHTTPCount != 1 {
		t.Fatalf("unexpected summary: %+v", s)
	}
	md := s.RenderMarkdownChecklist()
	if !strings.Contains(md, "proxy rotated") || !strings.Contains(md, "Non-HTTP findings (exempt): 1") {
		t.Fatalf("unexpected markdown:\n%s", md)
	}
}
