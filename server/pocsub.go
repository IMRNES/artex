package server

// pocsub.go — Nuclei POC subscriptions (ported from the sentinel
// poc-subscriptions.ts, MIT):
// A subscription source = one zip URL (default: the official nuclei-templates main
// branch) + an optional auth header; periodic sync (intervalHours, 0 = manual only);
// upsert deduplicated by template id, insert-only, never delete (so a hijacked source
// cannot empty the library); every sync (failures included) leaves one history entry.
// VM access to GitHub may be restricted, so the default URL goes through a mirror
// prefix that can be changed.

import (
	"archive/zip"
	"context"
	"errors"
	"github.com/Autumn-27/artex/db"

	"encoding/json"
	"fmt"
	"github.com/Autumn-27/artex/server/perm"
	"gopkg.in/yaml.v3"
	"io"
	"log"
	"net/http"
	"regexp"
	"runtime/debug"
	"strings"
	"time"
)

const (
	pocOfficialSourceID  = "official"
	pocOfficialSourceURL = "https://github.com/projectdiscovery/nuclei-templates/archive/refs/heads/main.zip"
	pocMaxZipBytes       = 200 << 20
	pocFetchTimeout      = 10 * time.Minute
	pocHistoryLimit      = 5
)

type pocSource struct {
	ID            string    `json:"id"`
	Name          string    `json:"name"`
	URL           string    `json:"url"`
	AuthHeader    string    `json:"auth_header"`    // optional "Header: value"
	IntervalHours int       `json:"interval_hours"` // 0 = manual only; 1-720
	LastSync      time.Time `json:"last_sync"`
}

type pocSyncRecord struct {
	At      time.Time `json:"at"`
	OK      bool      `json:"ok"`
	Message string    `json:"message"`
	Added   int       `json:"added"`
	Updated int       `json:"updated"`
}

func (s *Server) loadPocSources() []pocSource {
	var out []pocSource
	if s.m.pg == nil {
		return out
	}
	if v, ok, _ := s.m.pg.GetSetting("poc_sources"); ok && v != "" {
		_ = json.Unmarshal([]byte(v), &out)
	}
	return out
}

func (s *Server) savePocSources(list []pocSource) error {
	b, _ := json.Marshal(list)
	return s.m.pg.SetSetting("poc_sources", string(b))
}

func (s *Server) loadPocHistory() map[string][]pocSyncRecord {
	out := map[string][]pocSyncRecord{}
	if s.m.pg == nil {
		return out
	}
	if v, ok, _ := s.m.pg.GetSetting("poc_sync_history"); ok && v != "" {
		_ = json.Unmarshal([]byte(v), &out)
	}
	return out
}

func (s *Server) appendPocHistory(id string, rec pocSyncRecord) {
	h := s.loadPocHistory()
	h[id] = append(h[id], rec)
	if len(h[id]) > pocHistoryLimit {
		h[id] = h[id][len(h[id])-pocHistoryLimit:]
	}
	b, _ := json.Marshal(h)
	_ = s.m.pg.SetSetting("poc_sync_history", string(b))
}

// startPocSubLoop checks for due sources every minute (sentinel minute-ticker semantics).
func (s *Server) startPocSubLoop() {
	ctx := s.ctx // captured once; see startKBDistillLoop
	go func() {
		t := time.NewTicker(time.Minute)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				for _, src := range s.loadPocSources() {
					if src.IntervalHours <= 0 {
						continue
					}
					if time.Since(src.LastSync) < time.Duration(src.IntervalHours)*time.Hour {
						continue
					}
					s.syncPocSource(src.ID)
				}
			}
		}
	}()
}

// pocTemplate is the part of a nuclei template this importer indexes. Parsing
// the YAML is what makes the index correct: the regexes this replaced took
// `component` from the first `- item` list entry anywhere in the file, which is
// the `reference:` list or an `http:` block in most templates — 14708 rows had
// components like "https://nvd.nist.gov/vuln/detail/CVE-2020-8615", "method:"
// or ">". They also never read classification.cve-id, so every row had cve=”.
type pocTemplate struct {
	ID   string `yaml:"id"`
	Info struct {
		Name     string `yaml:"name"`
		Severity string `yaml:"severity"`
		Tags     string `yaml:"tags"`
		Class    struct {
			CVEID string `yaml:"cve-id"`
		} `yaml:"classification"`
		Meta struct {
			Vendor    string `yaml:"vendor"`
			Product   string `yaml:"product"`
			Framework string `yaml:"framework"`
			Tags      string `yaml:"tags"`
		} `yaml:"metadata"`
	} `yaml:"info"`
	// Workflows is non-nil for a workflow file: it has no `http:`/`network:`
	// block and nuclei refuses to run it as a template, so it is not indexed.
	Workflows any `yaml:"workflows"`
}

// parsePocTemplate reads one nuclei YAML. A file that does not parse is
// reported, never indexed from a best-effort regex fallback: a row whose
// component is the first list item of a broken file is worse than no row.
func parsePocTemplate(body string) (*pocTemplate, error) {
	var t pocTemplate
	if err := yaml.Unmarshal([]byte(body), &t); err != nil {
		return nil, err
	}
	return &t, nil
}

// pocComponent derives the fingerprint keywords an asset must contain for this
// template to be a candidate.
//
// It is the `tags:` line without the tags that carry no fingerprint (cve,
// vuln, intrusive, the cve2020-style year tags, and the like). Those tags are
// shared by thousands of templates, so keeping them made matching useless:
// every asset matched thousands of POCs. The remaining tags are the component
// names ("wordpress", "wp-plugin", "litellm"), joined with commas — the shape
// MatchPocs already splits on.
//
// When nothing survives the filter, the metadata vendor/product/framework names
// are used, then metadata.tags (a template may carry its tags only there), and
// only then the template id.
//
// The raw tag list is never used as the fingerprint: it is reached only when every
// tag is generic, so it would be a string like "misconfig,http,cookie,generic,vuln"
// that matches every asset and identifies nothing. Such a template has no product
// identity at all — a check that applies to any HTTP host — and its id is the only
// honest name for it. An empty component means the row can never match, which
// would silently drop a real template, so the id is the last resort.
func pocComponent(t *pocTemplate) string {
	if keep := pocFingerprintTags(t.Info.Tags); keep != "" {
		return keep
	}
	var meta []string
	for _, v := range []string{t.Info.Meta.Vendor, t.Info.Meta.Product, t.Info.Meta.Framework} {
		if v = strings.ToLower(strings.TrimSpace(v)); v != "" {
			meta = append(meta, v)
		}
	}
	if len(meta) > 0 {
		return strings.Join(meta, ",")
	}
	if keep := pocFingerprintTags(t.Info.Meta.Tags); keep != "" {
		return keep
	}
	return strings.ToLower(strings.TrimSpace(t.ID))
}

// pocFingerprintTags drops the tags that describe a category or a response
// rather than a product, and joins what is left with commas.
func pocFingerprintTags(tags string) string {
	var keep []string
	for _, raw := range strings.Split(tags, ",") {
		tag := strings.ToLower(strings.TrimSpace(raw))
		if tag == "" || pocGenericTags[tag] {
			continue
		}
		if pocYearTagRe.MatchString(tag) {
			continue
		}
		keep = append(keep, tag)
	}
	return strings.Join(keep, ",")
}

// pocGenericTags are the tags that describe a template's category or the
// response it looks for rather than a product, so they match too broadly to be
// a fingerprint. Each entry here is a tag present on at least 3% of the
// official template set (see the tag census in the import test).
var pocGenericTags = map[string]bool{
	"vuln": true, "cve": true, "discovery": true, "vkev": true, "kev": true,
	"exposure": true, "tech": true, "detect": true, "osint": true,
	"misconfig": true, "intrusive": true, "cloud": true, "network": true,
	"oast": true, "edb": true, "packetstorm": true, "wpscan": true,
	"authenticated": true, "fuzz": true, "fuzzing": true, "brute": true,
	"bruteforce": true, "xss": true, "rce": true, "lfi": true, "sqli": true,
	"ssrf": true, "ssti": true, "xxe": true, "csrf": true, "redirect": true,
	"injection": true, "traversal": true, "unauth": true, "login": true,
	"default-login": true, "auth-bypass": true, "takeover": true, "file": true,
	"upload": true, "read": true, "write": true, "headless": true,
	"php": true, "asp": true, "aspx": true, "jsp": true, "nodejs": true,
	"python": true, "java": true, "generic": true, "hackerone": true,
	"bugbounty": true, "bug-bounty": true, "pentest": true, "phishing": true,
	"devops": true, "panel": true, "logs": true, "config": true, "backup": true,
	"debug": true, "api": true, "graphql": true, "crlf": true, "dos": true,
	"deserialization": true, "race-condition": true, "iot": true, "printer": true,
	"camera": true, "router": true, "firewall": true, "vpn": true, "dns": true,
	"ssl": true, "tls": true, "certificate": true, "proxy": true, "cdn": true,
	"waf": true, "headers": true, "cors": true, "open-redirect": true,
	"information-disclosure": true, "disclosure": true, "sensitive": true,
	// Category tags that survive the list above but still name no product.
	"security": true, "passive": true, "oss": true, "audit": true,
	"code": true, "install": true, "keys": true, "tokens": true, "token": true,
	"token-spray": true, "time-based-sqli": true, "csp-bypass": true,
	"files": true, "js": true, "fpd": true, "local": true, "cms": true,
	"ai": true, "malware": true, "osint-social": true, "top-200": true,
	"top-100": true, "top-50": true, "top-25": true, "top-10": true,
	"gcp-cloud-config": true, "aws-cloud-config": true, "azure-cloud-config": true,
	// Protocol tags: they name the transport a template speaks, not a product.
	// Without them a template whose only tags are `http,cookie` is filed under
	// "http,cookie", which matches every HTTP template.
	"http": true, "https": true, "cookie": true, "cookies": true,
}

var pocYearTagRe = regexp.MustCompile(`^cve\d{4}$`)

// pocCVE is the template's CVE id: classification.cve-id when present, else an
// id that is itself a CVE id, else empty. An empty value is honest — most
// templates in the set have no CVE.
func pocCVE(t *pocTemplate) string {
	if v := strings.TrimSpace(t.Info.Class.CVEID); v != "" {
		return v
	}
	if id := strings.TrimSpace(t.ID); strings.HasPrefix(strings.ToUpper(id), "CVE-") {
		return id
	}
	return ""
}

// SyncPocSource syncs one source: download -> parse yaml -> upsert by template id.
func (s *Server) syncPocSource(id string) (pocSyncRecord, error) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("[pocsub] sync %s panic: %v\n%s", id, r, debug.Stack())
		}
	}()
	// Manual and scheduled syncs can trigger the same source concurrently: skip this
	// round if one is already in flight.
	// Lock/Unlock are adjacent (only map reads and writes in between): a panic inside
	// the locked window carries the mutex to its grave permanently (the combination of
	// a nil map panic + recover once deadlocked the whole sync endpoint), so no
	// panicking call shape is allowed inside the locked window.
	s.pocSyncMu.Lock()
	if s.pocSyncInFlight == nil {
		s.pocSyncInFlight = map[string]bool{}
	}
	inFlight := s.pocSyncInFlight[id]
	if !inFlight {
		s.pocSyncInFlight[id] = true
	}
	s.pocSyncMu.Unlock()
	if inFlight {
		return pocSyncRecord{At: time.Now(), Message: "a sync is already in progress"}, nil
	}
	defer func() { s.pocSyncMu.Lock(); delete(s.pocSyncInFlight, id); s.pocSyncMu.Unlock() }()
	rec := pocSyncRecord{At: time.Now()}
	var target *pocSource
	for i, src := range s.loadPocSources() {
		if src.ID == id {
			target = &s.loadPocSources()[i]
			break
		}
	}
	if target == nil {
		rec.Message = "source does not exist"
		return rec, fmt.Errorf("source does not exist")
	}
	log.Printf("[pocsub] %s: starting download %s", id, target.URL)
	body, err := pocFetch(target)
	if err != nil {
		rec.Message = "download failed: " + err.Error()
		s.appendPocHistory(id, rec)
		return rec, err
	}
	log.Printf("[pocsub] %s: download complete %dKB, starting parse and import", id, len(body)/1024)
	added, updated, cerr := s.pocImportZip(body)
	if cerr != nil {
		rec.Message = "import failed: " + cerr.Error()
		s.appendPocHistory(id, rec)
		return rec, cerr
	}
	rec.OK, rec.Added, rec.Updated = true, added, updated
	rec.Message = fmt.Sprintf("%d added, %d updated", added, updated)
	s.appendPocHistory(id, rec)
	list := s.loadPocSources()
	for i := range list {
		if list[i].ID == id {
			list[i].LastSync = time.Now()
		}
	}
	_ = s.savePocSources(list)
	log.Printf("[pocsub] %s: %s", id, rec.Message)
	return rec, nil
}

func pocFetch(src *pocSource) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), pocFetchTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", src.URL, nil)
	if err != nil {
		return nil, err
	}
	if src.AuthHeader != "" {
		if i := strings.Index(src.AuthHeader, ":"); i > 0 {
			req.Header.Set(strings.TrimSpace(src.AuthHeader[:i]), strings.TrimSpace(src.AuthHeader[i+1:]))
		}
	}
	client := &http.Client{Timeout: 8 * time.Minute} // audit fix: without a timeout a slow stream hangs until the ctx deadline
	var lastErr error
	for attempt := 0; attempt < 2; attempt++ {
		resp, err := client.Do(req)
		if err != nil {
			lastErr = err
			time.Sleep(2 * time.Second)
			continue
		}
		defer resp.Body.Close()
		if resp.StatusCode >= 300 {
			lastErr = fmt.Errorf("HTTP %d", resp.StatusCode)
			continue
		}
		b, err := io.ReadAll(io.LimitReader(resp.Body, pocMaxZipBytes+1))
		if err != nil {
			lastErr = err
			continue
		}
		if len(b) > pocMaxZipBytes {
			return nil, fmt.Errorf("archive exceeds the %d MB limit", pocMaxZipBytes>>20)
		}
		return b, nil
	}
	return nil, lastErr
}

// pocImportZip parses every .yaml/.yml in the zip and upserts into the pocs table by
// template id.
// component and cve come from the parsed YAML (pocComponent / pocCVE); insert-only,
// never delete (sentinel semantics).
// Limits (audit fix for the zip-bomb surface): at most 60000 entries and 1GB of
// cumulative template bytes.
const pocImportMaxEntries = 60000
const pocImportMaxBytes = 1 << 30

func (s *Server) pocImportZip(body []byte) (added, updated int, err error) {
	rows, skipped, err := parsePocZip(body)
	if err != nil {
		return 0, 0, err
	}
	added, updated, err = s.m.pg.Pocs().BulkUpsertTx(rows)
	if err != nil {
		return added, updated, err
	}
	if skipped > 0 {
		log.Printf("[pocsub] import skipped %d file(s) that are not runnable templates (workflow, unparsable, or no id)", skipped)
	}
	return added, updated, nil
}

// parsePocZip turns the archive into upsert rows. It is separate from the
// transaction so the index it derives (component, cve, severity) can be tested
// without a database.
func parsePocZip(body []byte) (rows []db.PocUpsertRow, skipped int, err error) {
	var entries, totalBytes int
	zr, err := zip.NewReader(bytesReaderAt(body), int64(len(body)))
	if err != nil {
		return nil, 0, err
	}
	// Collect first, then land in one BulkUpsertTx transaction: per-row autocommit was the main reason syncs took minutes.
	for _, f := range zr.File {
		if f.FileInfo().IsDir() || (!strings.HasSuffix(f.Name, ".yaml") && !strings.HasSuffix(f.Name, ".yml")) {
			continue
		}
		entries++
		if entries > pocImportMaxEntries {
			return nil, skipped, fmt.Errorf("zip has more than %d entries (possible compression bomb), aborted", pocImportMaxEntries)
		}
		rc, oerr := f.Open()
		if oerr != nil {
			skipped++
			continue
		}
		content, _ := io.ReadAll(io.LimitReader(rc, 1<<20))
		rc.Close()
		totalBytes += len(content)
		if totalBytes > pocImportMaxBytes {
			return nil, skipped, fmt.Errorf("extracted total exceeds the 1GB limit, aborted")
		}
		tpl, perr := parsePocTemplate(string(content))
		if perr != nil {
			// A file nuclei itself would refuse to load is not indexed: a row
			// built from a broken template can never verify.
			skipped++
			continue
		}
		if tpl.Workflows != nil {
			// A workflow orchestrates other templates; it is not runnable as a
			// POC on its own.
			skipped++
			continue
		}
		id := strings.TrimSpace(tpl.ID)
		if id == "" {
			skipped++
			continue
		}
		name := strings.TrimSpace(tpl.Info.Name)
		if name == "" {
			name = id
		}
		rows = append(rows, db.PocUpsertRow{
			TemplateID: id, Title: name,
			Component: pocComponent(tpl), CVE: pocCVE(tpl),
			Severity: strings.ToLower(strings.TrimSpace(tpl.Info.Severity)),
			Template: string(content), Source: "subscription",
		})
	}
	return rows, skipped, nil
}

// ReindexPocTemplates re-derives component / cve / severity for every stored
// row from its own template body, and deletes the rows whose body is not a
// runnable template at all.
//
// Rows written before the importer parsed YAML carry a component taken from an
// arbitrary list item and an empty cve. A sync alone does not repair them: the
// upsert only rewrites a row whose template body changed, and the body of an
// already-imported template does not change. This runs once at startup, gated on
// a settings flag so it is not a full-table pass on every boot.
//
// A workflow row is deleted, not re-indexed: a `workflows:` file orchestrates
// other templates and nuclei refuses to run it as one, so the row could never
// verify. The importer already skips such files; these are the ones an older
// importer stored.
func (s *Server) ReindexPocTemplates() (int, error) {
	if s.m.pg == nil {
		return 0, errors.New("database unavailable")
	}
	rows, err := s.m.pg.Pocs().ListPocTemplates()
	if err != nil {
		return 0, err
	}
	var fixes []db.PocUpsertRow
	var drop []int64
	for _, r := range rows {
		tpl, perr := parsePocTemplate(r.Template)
		if perr != nil {
			continue
		}
		if tpl.Workflows != nil {
			drop = append(drop, r.ID)
			continue
		}
		id := strings.TrimSpace(tpl.ID)
		if id == "" {
			continue
		}
		name := strings.TrimSpace(tpl.Info.Name)
		if name == "" {
			name = id
		}
		fixes = append(fixes, db.PocUpsertRow{
			TemplateID: id, Title: name,
			Component: pocComponent(tpl), CVE: pocCVE(tpl),
			Severity: strings.ToLower(strings.TrimSpace(tpl.Info.Severity)),
			Template: r.Template, Source: "subscription",
		})
	}
	if len(drop) > 0 {
		if err := s.m.pg.Pocs().DeletePocs(drop); err != nil {
			return 0, err
		}
		log.Printf("[pocsub] removed %d workflow rows: a workflow is not a runnable POC", len(drop))
	}
	if len(fixes) == 0 {
		return 0, nil
	}
	if _, _, err := s.m.pg.Pocs().BulkUpsertTx(fixes); err != nil {
		return 0, err
	}
	return len(fixes), nil
}

// pocReindexSetting gates the one-time repair below. A published setting value
// is never rewritten: the pass is skipped once it has run, so a later manual edit
// of a row's component is not undone on the next boot.
//
// v2 added the removal of the workflow rows the first pass left behind: v1
// re-derived their component from a body that is not a runnable template at all,
// so 207 rows kept a fingerprint taken from the `workflows:` list ("template:",
// "tags:", a gitbook URL) and stayed in the library where nothing can run them.
//
// v3 re-derives the component of the rows whose every tag is generic. v2 fell
// back to the raw tag list for those, so 2 rows were filed under "http,cookie"
// and "http,https" — a fingerprint that matches every HTTP host. The component is
// now the template id for such a row, and the protocol tags (http, https, cookie)
// joined the generic set so they cannot reach the fingerprint in the first place.
const pocReindexSetting = "poc_reindex_v3"

// startPocReindexOnce repairs the POC library once after an importer fix.
//
// Two defects left the stored rows unusable, and neither is repaired by a sync:
// the component came from the first YAML list item (so matching never fired), and
// every template got a second `author:` injected into its info block, which
// nuclei rejects outright. A sync only rewrites rows whose template body changed,
// and an already-imported body does not change — so this walks the table once,
// strips the injected duplicate, and re-derives component / cve / severity.
func (s *Server) startPocReindexOnce() {
	if s.m.pg == nil {
		return
	}
	if v, _, _ := s.m.pg.GetSetting(pocReindexSetting); v == "done" {
		return
	}
	ctx := s.ctx
	go func() {
		select {
		case <-ctx.Done():
			return
		default:
		}
		repaired, err := s.repairPocTemplateBodies()
		if err != nil {
			// Leave the setting unset: a failed pass must be retried on the next
			// start, not marked done.
			log.Printf("[pocsub] template body repair failed: %v", err)
			return
		}
		n, err := s.ReindexPocTemplates()
		if err != nil {
			log.Printf("[pocsub] reindex failed: %v", err)
			return
		}
		if err := s.m.pg.SetSetting(pocReindexSetting, "done"); err != nil {
			log.Printf("[pocsub] cannot record reindex completion: %v", err)
			return
		}
		log.Printf("[pocsub] POC library repaired: %d template bodies cleaned, %d rows reindexed", repaired, n)
	}()
}

// injectedAuthorRe matches the `author: artex` line the old importer inserted
// directly under `info:`. It is only removed when the same info block already
// has another author line — that is the duplicate nuclei refuses to parse. A
// template whose only author is the injected one keeps it, because nuclei needs
// some author.
//
// CRLF is matched explicitly: 35 templates in the official set use \r\n, and a
// pattern anchored on a bare \n silently skipped them, leaving them unusable.
// The captured newline is written back so the file keeps its own line endings.
var injectedAuthorRe = regexp.MustCompile(`(?m)^(info:)(\r?\n)[ 	]+author: artex\r?\n`)

// repairPocTemplateBodies removes the duplicate `author` the old importer wrote
// into each template's info block.
func (s *Server) repairPocTemplateBodies() (int, error) {
	rows, err := s.m.pg.Pocs().ListPocTemplates()
	if err != nil {
		return 0, err
	}
	repaired := 0
	for _, r := range rows {
		body := r.Template
		if !injectedAuthorRe.MatchString(body) {
			continue
		}
		// Only a body that already failed to parse is touched: a body that parses
		// fine is left alone, so a hand-written template with a second author in a
		// different block is not edited by a repair pass.
		if _, perr := parsePocTemplate(body); perr == nil {
			continue
		}
		fixed := injectedAuthorRe.ReplaceAllString(body, "${1}${2}")
		if _, perr := parsePocTemplate(fixed); perr != nil {
			// Still broken for another reason; leave it for the next sync.
			continue
		}
		if err := s.m.pg.Pocs().SetPocTemplate(r.ID, fixed); err != nil {
			return repaired, err
		}
		repaired++
	}
	return repaired, nil
}

// ---------- HTTP ----------

func (s *Server) registerPocSubRoutes(mux *apiMux) {
	s.handle(mux, "GET /api/pocs/sources", perm.Authenticated, s.pocSourcesGet)
	s.handle(mux, "PUT /api/pocs/sources", perm.Authenticated, s.pocSourcesSet)
	s.handle(mux, "POST /api/pocs/sources/{id}/sync", perm.Authenticated, s.pocSourcesSync)
}

func (s *Server) pocSourcesGet(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]any{"sources": s.loadPocSources(), "history": s.loadPocHistory()})
}

func (s *Server) pocSourcesSet(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Sources        []pocSource `json:"sources"`
		EnsureOfficial bool        `json:"ensure_official"` // create the official source in one click
	}
	if err := decode(w, r, &body); err != nil {
		writeErr(w, 400, "invalid request body")
		return
	}
	if body.EnsureOfficial {
		found := false
		for _, src := range body.Sources {
			if src.ID == pocOfficialSourceID {
				found = true
			}
		}
		if !found {
			body.Sources = append(body.Sources, pocSource{ID: pocOfficialSourceID, Name: "Official NucleiPOC", URL: pocOfficialSourceURL, IntervalHours: 168})
		}
	}
	if err := s.savePocSources(body.Sources); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"sources": s.loadPocSources()})
}

func (s *Server) pocSourcesSync(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	rec, err := s.syncPocSource(id)
	if err != nil {
		writeJSON(w, 500, map[string]any{"record": rec, "error": err.Error()})
		return
	}
	writeJSON(w, 200, rec)
}

type bytesReader struct{ b []byte }

func (r *bytesReader) ReadAt(p []byte, off int64) (int, error) {
	if off >= int64(len(r.b)) {
		return 0, io.EOF
	}
	n := copy(p, r.b[off:])
	return n, nil
}

var _ = context.Background

func bytesReaderAt(b []byte) *bytesReader { return &bytesReader{b} }
