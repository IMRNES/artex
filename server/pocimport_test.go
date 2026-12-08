package server

import (
	"archive/zip"
	"bytes"
	"strings"
	"testing"
)

// TestParsePocTemplateReadsIndexedFields pins the fields the library page and the
// matcher depend on. The importer used to derive them with regexes over the raw
// text: `component` came from the first `- item` list entry anywhere in the file,
// which is the `reference:` list in most templates, and cve was never read at
// all. Both made the library useless — the page showed URLs and `method:` in the
// fingerprint column, and every row's CVE was empty.
func TestParsePocTemplateReadsIndexedFields(t *testing.T) {
	const body = `id: CVE-2020-8615

info:
  name: Wordpress Plugin Tutor LMS 1.5.3 - Cross-Site Request Forgery
  author: r3Y3r53
  severity: medium
  reference:
    - https://nvd.nist.gov/vuln/detail/CVE-2020-8615
    - https://wpscan.com/vulnerability/10058
  classification:
    cve-id: CVE-2020-8615
  metadata:
    vendor: themeum
    product: tutor_lms
  tags: cve,cve2020,wpscan,packetstorm,csrf,wp-plugin,wp,tutor,wordpress,themeum,vuln

http:
  - method: GET
    path:
      - "{{BaseURL}}/wp-content/plugins/tutor/"
`
	tpl, err := parsePocTemplate(body)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if tpl.ID != "CVE-2020-8615" {
		t.Errorf("id = %q, want CVE-2020-8615", tpl.ID)
	}
	if got := strings.TrimSpace(tpl.Info.Name); got != "Wordpress Plugin Tutor LMS 1.5.3 - Cross-Site Request Forgery" {
		t.Errorf("name = %q", got)
	}
	if tpl.Info.Severity != "medium" {
		t.Errorf("severity = %q, want medium", tpl.Info.Severity)
	}
	if got := pocCVE(tpl); got != "CVE-2020-8615" {
		t.Errorf("cve = %q, want CVE-2020-8615", got)
	}
	// The fingerprint must be the product tags, never a URL or a YAML key from a
	// list elsewhere in the file.
	component := pocComponent(tpl)
	for _, want := range []string{"wordpress", "tutor", "wp-plugin"} {
		if !strings.Contains(component, want) {
			t.Errorf("component %q does not contain %q", component, want)
		}
	}
	for _, unwanted := range []string{"http", "nvd.nist.gov", "method", "cve", "vuln", "cve2020"} {
		if strings.Contains(component, unwanted) {
			t.Errorf("component %q contains %q, which is not a fingerprint", component, unwanted)
		}
	}
}

// TestPocComponentFallsBackToMetadata covers the templates whose tags are all
// generic. An empty component can never match, so the row would be dead weight.
func TestPocComponentFallsBackToMetadata(t *testing.T) {
	const body = `id: example-check

info:
  name: Example
  severity: info
  metadata:
    vendor: acme
    product: widget
  tags: vuln,cve,discovery
`
	tpl, err := parsePocTemplate(body)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if got := pocComponent(tpl); got != "acme,widget" {
		t.Errorf("component = %q, want acme,widget", got)
	}
}

// TestPocComponentNeverUsesTheRawTagList pins the shape that made matching
// useless for a template with no product identity: when every tag is generic the
// raw list is a string like "misconfig,http,cookie,generic,vuln", which matches
// every HTTP host. The id is the only honest name for such a template.
func TestPocComponentNeverUsesTheRawTagList(t *testing.T) {
	const body = `id: cookies-without-secure

info:
  name: Cookies without Secure attribute - Detect
  author: vthiery
  severity: info
  tags: misconfig,http,cookie,generic,vuln
`
	tpl, err := parsePocTemplate(body)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if got := pocComponent(tpl); got != "cookies-without-secure" {
		t.Errorf("component = %q, want the template id", got)
	}
}

// TestParsePocTemplateRejectsDuplicateAuthor pins the bug that made every stored
// template unusable: the importer injected `author: artex` under `info:` without
// checking whether the template already had one, so nuclei refused the file with
// `mapping key "author" already defined` and no POC could ever verify.
func TestParsePocTemplateRejectsDuplicateAuthor(t *testing.T) {
	const corrupted = `id: CVE-2020-8615

info:
  author: artex
  name: Tutor LMS
  author: r3Y3r53
  severity: medium
`
	if _, err := parsePocTemplate(corrupted); err == nil {
		t.Fatal("a template with two author keys parsed successfully; nuclei rejects it")
	}
}

// TestEnsureNucleiAuthorKeepsExistingAuthor is the other half: a template that
// already has an author must come back byte-identical, and one without must gain
// exactly one.
func TestEnsureNucleiAuthorKeepsExistingAuthor(t *testing.T) {
	const withAuthor = `id: x

info:
  name: X
  author: someone
  severity: low
`
	if got := ensureNucleiAuthor(withAuthor); got != withAuthor {
		t.Errorf("ensureNucleiAuthor rewrote a template that already has an author:\n%s", got)
	}
	const withoutAuthor = `id: x

info:
  name: X
  severity: low
`
	got := ensureNucleiAuthor(withoutAuthor)
	if strings.Count(got, "author:") != 1 {
		t.Errorf("want exactly one author, got:\n%s", got)
	}
	if _, err := parsePocTemplate(got); err != nil {
		t.Errorf("injected template does not parse: %v\n%s", err, got)
	}
}

// TestPocImportZipIndexesFromYAML runs the real importer over a zip built in the
// test and checks what lands in the row it would upsert.
func TestPocImportZipIndexesFromYAML(t *testing.T) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	files := map[string]string{
		"templates/CVE-2020-8615.yaml": `id: CVE-2020-8615

info:
  name: Tutor LMS CSRF
  author: r3Y3r53
  severity: medium
  reference:
    - https://nvd.nist.gov/vuln/detail/CVE-2020-8615
  classification:
    cve-id: CVE-2020-8615
  tags: cve,cve2020,wordpress,wp-plugin,vuln

http:
  - method: GET
    path:
      - "{{BaseURL}}/x"
`,
		"workflows/some-workflow.yaml": `id: some-workflow

info:
  name: Some Workflow
  author: someone
  severity: info

workflows:
  - template: http/technologies/tech-detect.yaml
`,
	}
	for name, body := range files {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}

	rows, skipped, err := parsePocZip(buf.Bytes())
	if err != nil {
		t.Fatalf("parse zip: %v", err)
	}
	if skipped != 1 {
		t.Errorf("skipped = %d, want 1 (the workflow file)", skipped)
	}
	if len(rows) != 1 {
		t.Fatalf("rows = %d, want 1", len(rows))
	}
	got := rows[0]
	if got.TemplateID != "CVE-2020-8615" {
		t.Errorf("template_id = %q", got.TemplateID)
	}
	if got.Title != "Tutor LMS CSRF" {
		t.Errorf("title = %q", got.Title)
	}
	if got.CVE != "CVE-2020-8615" {
		t.Errorf("cve = %q", got.CVE)
	}
	if got.Severity != "medium" {
		t.Errorf("severity = %q", got.Severity)
	}
	if got.Component != "wordpress,wp-plugin" {
		t.Errorf("component = %q, want wordpress,wp-plugin", got.Component)
	}
	if got.Source != "subscription" {
		t.Errorf("source = %q", got.Source)
	}
}
