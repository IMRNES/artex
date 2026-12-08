package db

import (
	"database/sql"
	"strconv"
	"strings"
	"time"
)

// PocStore persists the POC library (nuclei templates + fingerprint keywords + validation verdicts).
type PocStore struct{ db *DB }

// Pocs returns the POC store.
func (d *DB) Pocs() *PocStore { return &PocStore{db: d} }

// Pocs returns the POC store bound to this asset store's DB.
func (s *AssetStore) Pocs() *PocStore { return &PocStore{db: s.db} }

// Poc is one stored nuclei template with match metadata.
type Poc struct {
	ID         int64     `json:"id"`
	Title      string    `json:"title"`
	Component  string    `json:"component"`
	CVE        string    `json:"cve"`
	Severity   string    `json:"severity"`
	Template   string    `json:"template"`
	Source     string    `json:"source"`
	Verified   bool      `json:"verified"`
	LastTarget string    `json:"last_target"`
	LastResult string    `json:"last_result"`
	CreatedAt  time.Time `json:"created_at"`
	UpdatedAt  time.Time `json:"updated_at"`
}

// PocSummary is one library row WITHOUT the template body. The list endpoint
// serves the whole library, and the template column is what made that response
// megabytes: 14708 rows of nuclei YAML is 27 MB. Only the editor and the
// verifier need the body, and both fetch a single row through GetPoc.
type PocSummary struct {
	ID         int64     `json:"id"`
	Title      string    `json:"title"`
	Component  string    `json:"component"`
	CVE        string    `json:"cve"`
	Severity   string    `json:"severity"`
	Source     string    `json:"source"`
	Verified   bool      `json:"verified"`
	LastTarget string    `json:"last_target"`
	LastResult string    `json:"last_result"`
	CreatedAt  time.Time `json:"created_at"`
	UpdatedAt  time.Time `json:"updated_at"`
}

// PocTargetMatchInput is one asset for batch matching.
type PocTargetMatchInput struct {
	Target    string `json:"target"`
	Component string `json:"component"`
}

// PocMatch is one (target, poc) candidate pair.
type PocMatch struct {
	Target string     `json:"target"`
	Poc    PocSummary `json:"poc"`
	Reason string     `json:"reason"`
}

// PocTemplateRow is one stored template body, used to re-parse rows written by
// an older importer.
type PocTemplateRow struct {
	ID       int64
	Template string
}

const pocCols = `id, title, component, cve, severity, template, source, verified, last_target, last_result, created_at, updated_at`
const pocSummaryCols = `id, title, component, cve, severity, source, verified, last_target, last_result, created_at, updated_at`

func scanPoc(row interface{ Scan(...any) error }) (*Poc, error) {
	var p Poc
	if err := row.Scan(&p.ID, &p.Title, &p.Component, &p.CVE, &p.Severity, &p.Template,
		&p.Source, &p.Verified, &p.LastTarget, &p.LastResult, &p.CreatedAt, &p.UpdatedAt); err != nil {
		return nil, err
	}
	return &p, nil
}

func scanPocSummary(row interface{ Scan(...any) error }) (*PocSummary, error) {
	var p PocSummary
	if err := row.Scan(&p.ID, &p.Title, &p.Component, &p.CVE, &p.Severity,
		&p.Source, &p.Verified, &p.LastTarget, &p.LastResult, &p.CreatedAt, &p.UpdatedAt); err != nil {
		return nil, err
	}
	return &p, nil
}

// CreatePoc inserts a POC.
func (s *PocStore) CreatePoc(title, component, cve, severity, template, source string) (*Poc, error) {
	row := s.db.QueryRow(`
		INSERT INTO pocs (title, component, cve, severity, template, source)
		VALUES ($1,$2,$3,$4,$5,$6)
		RETURNING `+pocCols,
		title, component, cve, severity, template, source)
	return scanPoc(row)
}

// UpdatePoc modifies an existing POC.
func (s *PocStore) UpdatePoc(id int64, title, component, cve, severity, template string) (*Poc, error) {
	row := s.db.QueryRow(`
		UPDATE pocs SET title=$2, component=$3, cve=$4, severity=$5, template=$6
		WHERE id=$1 RETURNING `+pocCols,
		id, title, component, cve, severity, template)
	p, err := scanPoc(row)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return p, err
}

// DeletePoc removes one POC.
func (s *PocStore) DeletePoc(id int64) error {
	_, err := s.db.Exec(`DELETE FROM pocs WHERE id=$1`, id)
	return err
}

// DeletePocs removes many rows in one statement, for the one-time repair that
// drops the stored workflow files: they are not runnable templates.
func (s *PocStore) DeletePocs(ids []int64) error {
	if len(ids) == 0 {
		return nil
	}
	placeholders := make([]string, len(ids))
	args := make([]any, len(ids))
	for i, id := range ids {
		placeholders[i] = "$" + strconv.Itoa(i+1)
		args[i] = id
	}
	_, err := s.db.Exec(`DELETE FROM pocs WHERE id IN (`+strings.Join(placeholders, ",")+`)`, args...)
	return err
}

// GetPoc fetches one POC, template body included.
func (s *PocStore) GetPoc(id int64) (*Poc, error) {
	row := s.db.QueryRow(`SELECT `+pocCols+` FROM pocs WHERE id=$1`, id)
	p, err := scanPoc(row)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return p, err
}

// pocListWhere builds the search predicate shared by ListPocs and its count, so
// the two can never disagree about which rows the page covers.
func pocListWhere(q string) (string, []any) {
	q = strings.TrimSpace(q)
	if q == "" {
		return "", nil
	}
	return ` WHERE (title ILIKE $1 OR component ILIKE $1 OR cve ILIKE $1 OR template_id ILIKE $1)`,
		[]any{"%" + q + "%"}
}

// ListPocs returns one page of the library, verified first, and the total number
// of rows the same search matches. The old version hard-coded LIMIT 2000 with no
// offset and no count, so a 14708-row library silently showed its first 2000 rows
// and reported that as the whole library.
func (s *PocStore) ListPocs(q string, limit, offset int) ([]PocSummary, int, error) {
	if limit <= 0 {
		limit = 50
	}
	if offset < 0 {
		offset = 0
	}
	where, args := pocListWhere(q)
	var total int
	if err := s.db.QueryRow(`SELECT count(*) FROM pocs`+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	pageArgs := append(append([]any{}, args...), limit, offset)
	query := `SELECT ` + pocSummaryCols + ` FROM pocs` + where +
		` ORDER BY verified DESC, updated_at DESC, id DESC LIMIT $` + strconv.Itoa(len(args)+1) +
		` OFFSET $` + strconv.Itoa(len(args)+2)
	rows, err := s.db.Query(query, pageArgs...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []PocSummary{}
	for rows.Next() {
		p, err := scanPocSummary(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, *p)
	}
	return out, total, rows.Err()
}

// ListPocTemplates returns every stored template body, for a one-time re-parse
// of rows an older importer filled with the wrong component / CVE.
func (s *PocStore) ListPocTemplates() ([]PocTemplateRow, error) {
	rows, err := s.db.Query(`SELECT id, template FROM pocs ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []PocTemplateRow
	for rows.Next() {
		var r PocTemplateRow
		if err := rows.Scan(&r.ID, &r.Template); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// SetPocTemplate rewrites one row's template body, for the one-time repair of
// bodies the old importer corrupted.
func (s *PocStore) SetPocTemplate(id int64, template string) error {
	_, err := s.db.Exec(`UPDATE pocs SET template=$2, updated_at=now() WHERE id=$1`, id, template)
	return err
}

// PocMatchLimit caps how many (target, poc) pairs one match response carries.
// A single broad keyword such as "wordpress" hits thousands of templates for
// every asset, so an uncapped result is millions of rows in one JSON body.
const PocMatchLimit = 5000

// MatchPocs returns candidate POCs whose component keywords hit the asset's
// component string (case-insensitive substring, comma-separated keywords).
//
// It reads every row's keywords, not the first page of the library: matching
// against ListPocs meant the candidate set was "the 2000 most recently updated
// POCs", so a template that existed but ranked below them could never match.
// total is the full number of pairs found before PocMatchLimit truncated out.
func (s *PocStore) MatchPocs(in []PocTargetMatchInput) (out []PocMatch, total int, err error) {
	if len(in) == 0 {
		return []PocMatch{}, 0, nil
	}
	rows, err := s.db.Query(`SELECT ` + pocSummaryCols + ` FROM pocs WHERE component <> ''`)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	var pocs []PocSummary
	for rows.Next() {
		p, err := scanPocSummary(rows)
		if err != nil {
			return nil, 0, err
		}
		pocs = append(pocs, *p)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	if len(pocs) == 0 {
		return []PocMatch{}, 0, nil
	}
	out = []PocMatch{}
	for _, item := range in {
		comp := strings.ToLower(item.Component)
		if comp == "" {
			continue
		}
		for _, p := range pocs {
			for _, kw := range strings.Split(p.Component, ",") {
				kw = strings.ToLower(strings.TrimSpace(kw))
				if kw == "" {
					continue
				}
				if strings.Contains(comp, kw) {
					total++
					if len(out) < PocMatchLimit {
						out = append(out, PocMatch{Target: item.Target, Poc: p, Reason: kw})
					}
					break
				}
			}
		}
	}
	return out, total, nil
}

// RecordPocVerifyResult stores the outcome of one verification run.
func (s *PocStore) RecordVerifyResult(id int64, target, result string, matched bool) error {
	_, err := s.db.Exec(`
		UPDATE pocs SET verified=CASE WHEN $3 THEN TRUE ELSE verified END,
		               last_target=$2, last_result=$4 WHERE id=$1`,
		id, target, matched, result)
	return err
}

// PocUpsertRow is one row imported from a subscription.
type PocUpsertRow struct {
	TemplateID, Title, Component, CVE, Severity, Template, Source string
}

// BulkUpsertTx puts a whole import round in one transaction (previously autocommit per row, the main reason 14k rows took minutes).
// Any failure rolls the whole thing back — the import is an idempotent upsert, so retrying is harmless.
//
// The conflict branch rewrites component, cve and severity as well as the body.
// It used to update only title/severity/template/source and insert cve=” every
// time, so a row imported by an older parser kept its wrong component and an
// empty CVE forever, no matter how often the source was synced.
func (s *PocStore) BulkUpsertTx(rows []PocUpsertRow) (added, updated int, err error) {
	tx, err := s.db.Begin()
	if err != nil {
		return 0, 0, err
	}
	defer tx.Rollback()
	for _, r := range rows {
		ct, err := tx.Exec(`INSERT INTO pocs (title, component, cve, severity, template, source, template_id)
VALUES ($1,$2,$3,$4,$5,$6,$7)
ON CONFLICT (template_id) WHERE template_id <> ''
DO UPDATE SET title=EXCLUDED.title, component=EXCLUDED.component, cve=EXCLUDED.cve,
  severity=EXCLUDED.severity, template=EXCLUDED.template, source=EXCLUDED.source, updated_at=now()
  WHERE pocs.template <> EXCLUDED.template OR pocs.component <> EXCLUDED.component
     OR pocs.cve <> EXCLUDED.cve OR pocs.severity <> EXCLUDED.severity`,
			r.Title, r.Component, r.CVE, r.Severity, r.Template, r.Source, r.TemplateID)
		if err != nil {
			return 0, 0, err
		}
		if n, _ := ct.RowsAffected(); n == 1 {
			added++
		} else {
			updated++
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, 0, err
	}
	return added, updated, nil
}
