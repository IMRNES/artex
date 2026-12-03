package server

// report_visual_test.go — report-structure smoke test: generates a sample docx for manual or
// rendered acceptance. go test ./server/ -run TestReportVisualSample with REPORT_OUT=xxx.docx
// writes it to the given path.
import (
	"os"
	"testing"
)

func TestReportVisualSample(t *testing.T) {
	out := os.Getenv("REPORT_OUT")
	if out == "" {
		t.Skip("REPORT_OUT is not set; skipping sample generation")
	}
	d := NewDocx()
	d.SetHeader("Classification: Commercial in confidence")
	d.CoverPage("Video Business Intelligence Analysis System", "Penetration Test Report", [][2]string{
		{"Document No.", "FORANG-313-20261104"},
		{"Classification", "Commercial in confidence"},
		{"Version", "V1.0"},
		{"Date", "2026-11-04"},
	}, "© 2026 FORANG Autonomous Penetration Testing Platform")
	d.TOCPage()
	d.Heading(1, "1. Target information")
	d.Heading(2, "1.1 Asset list")
	d.Table([]string{"No.", "Asset"}, [][]string{{"1", "http://target.example.com"}})
	d.Heading(1, "3. Vulnerability information")
	d.Heading(2, "3.1 Risk overview")
	d.TableRich([]string{"Severity", "Count"}, [][]CellSpec{
		{{Text: "high", Color: sevColorOf("high"), Bold: true}, {Text: "1"}},
		{{Text: "medium", Color: sevColorOf("medium"), Bold: true}, {Text: "1"}},
	})
	d.Heading(2, "3.2 Vulnerability summary")
	d.TableRich([]string{"ID", "Name", "Severity", "Affected URL"}, [][]CellSpec{
		strRow{"3.3", "Unauthenticated access", "high", "http://t.example.com/api/admin"}.rowSpec(),
	})
	d.PageBreak()
	d.VulnHeading(3, "high", "Unauthenticated access")
	d.FieldLine("Description: ", "The admin endpoint can be called without authentication, exposing sensitive data.")
	d.FieldLine("Affected URL: ", "")
	d.Paragraph("http://t.example.com/api/admin/users")
	d.FieldLine("POC request: ", "The raw HTTP request below can be replayed as-is")
	d.CodeBlock("GET /api/admin/users HTTP/1.1\nHost: t.example.com\nUser-Agent: Mozilla/5.0\n\n")
	d.FieldLine("Remediation: ", "Enable strong authentication and access control on the affected endpoints.")
	d.PageBreak()
	d.Heading(1, "5. Summary of recommendations")
	d.Paragraph("For the security issues found in this engagement, strengthen the system's defences in the following areas.")

	b, err := d.Build()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(out, b, 0o644); err != nil {
		t.Fatal(err)
	}
	t.Log("written:", out, len(b), "bytes")
}

// rowSpec turns a [4]string literal into a CellSpec row (a test convenience).
type strRow [4]string

func (r strRow) rowSpec() []CellSpec {
	return []CellSpec{{Text: r[0]}, {Text: r[1]}, {Text: r[2], Color: sevColorOf(r[2]), Bold: true}, {Text: r[3]}}
}
