package server

import (
	"context"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// The reindex pass has to drop the stored workflow files, not re-index them.
//
// A `workflows:` document orchestrates other templates; nuclei refuses to run it
// as one, so such a row can never verify. The importer skips them now, but the
// rows an older importer wrote are still in the table: v1 of this pass parsed
// their body, found no `http:`/`network:` block, and still rewrote their
// component from the `workflows:` list, leaving 207 rows whose fingerprint was
// "template:", "tags:" or a gitbook URL. They must be deleted.

func TestReindexDropsWorkflowRows(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pg.Close() })

	const wfID = "artex-test-workflow-row"
	const tplID = "artex-test-runnable-row"
	wfBody := `id: artex-test-workflow-row

info:
  name: Artex Test Workflow
  author: artex
  severity: info

workflows:
  - template: http/technologies/tech-detect.yaml
`
	tplBody := `id: artex-test-runnable-row

info:
  name: Artex Test Runnable
  author: artex
  severity: medium
  tags: wordpress,wp-plugin,cve,cve2020,vuln
  classification:
    cve-id: CVE-2020-8615

http:
  - method: GET
    path:
      - "{{BaseURL}}/x"
`
	// Seed through the importer's own upsert so both rows carry a template_id, the
	// way the 14708 production rows do; CreatePoc leaves it empty and the pass
	// would then insert a second row instead of repairing this one. The component
	// is wrong on purpose: that is what an older importer left behind.
	if _, _, err := pg.Pocs().BulkUpsertTx([]db.PocUpsertRow{
		{TemplateID: wfID, Title: "Artex Test Workflow", Component: "template:",
			Severity: "info", Template: wfBody, Source: "subscription"},
		{TemplateID: tplID, Title: "Artex Test Runnable", Component: "method:",
			Template: tplBody, Source: "subscription"},
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = pg.Exec(`DELETE FROM pocs WHERE template_id = ANY($1)`, []string{wfID, tplID})
	})

	s := &Server{ctx: context.Background(), m: &Manager{pg: pg, tasks: map[string]*Task{}}}
	if _, err := s.ReindexPocTemplates(); err != nil {
		t.Fatalf("reindex: %v", err)
	}

	var n int
	if err := pg.QueryRow(`SELECT count(*) FROM pocs WHERE template_id=$1`, wfID).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Errorf("%d workflow rows survived; a workflow is not a runnable POC", n)
	}

	var component, cve, severity string
	if err := pg.QueryRow(
		`SELECT component, cve, severity FROM pocs WHERE template_id=$1`, tplID,
	).Scan(&component, &cve, &severity); err != nil {
		t.Fatalf("the runnable row was removed: %v", err)
	}
	if component != "wordpress,wp-plugin" {
		t.Errorf("component = %q, want wordpress,wp-plugin", component)
	}
	if cve != "CVE-2020-8615" {
		t.Errorf("cve = %q, want CVE-2020-8615", cve)
	}
	if severity != "medium" {
		t.Errorf("severity = %q, want medium", severity)
	}
}
