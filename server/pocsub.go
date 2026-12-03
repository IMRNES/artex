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
	"github.com/Autumn-27/artex/db"

	"encoding/json"
	"fmt"
	"github.com/Autumn-27/artex/server/perm"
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

var pocIDRe = regexp.MustCompile(`(?m)^id:\s*(\S+)`)
var pocSeverityRe = regexp.MustCompile(`(?m)^\s*severity:\s*(\S+)`)
var pocNameRe = regexp.MustCompile(`(?m)^\s*name:\s*["']?(.+?)["']?\s*$`)
var pocTagRe = regexp.MustCompile(`(?m)^\s*-\s*(\S+)`)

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
// component uses the first tag; insert-only, never delete (sentinel semantics).
// Limits (audit fix for the zip-bomb surface): at most 60000 entries and 1GB of
// cumulative template bytes.
const pocImportMaxEntries = 60000
const pocImportMaxBytes = 1 << 30

func (s *Server) pocImportZip(body []byte) (added, updated int, err error) {
	var entries, totalBytes int
	zr, err := zip.NewReader(bytesReaderAt(body), int64(len(body)))
	if err != nil {
		return 0, 0, err
	}
	// Collect first, then land in one BulkUpsertTx transaction: per-row autocommit was the main reason syncs took minutes.
	var rows []db.PocUpsertRow
	for _, f := range zr.File {
		if f.FileInfo().IsDir() || (!strings.HasSuffix(f.Name, ".yaml") && !strings.HasSuffix(f.Name, ".yml")) {
			continue
		}
		entries++
		if entries > pocImportMaxEntries {
			return added, updated, fmt.Errorf("zip has more than %d entries (possible compression bomb), aborted", pocImportMaxEntries)
		}
		rc, oerr := f.Open()
		if oerr != nil {
			continue
		}
		content, _ := io.ReadAll(io.LimitReader(rc, 1<<20))
		rc.Close()
		totalBytes += len(content)
		if totalBytes > pocImportMaxBytes {
			return added, updated, fmt.Errorf("extracted total exceeds the 1GB limit, aborted")
		}
		tpl := ensureNucleiAuthorLocal(string(content))
		id := firstMatch(pocIDRe, tpl)
		if id == "" {
			continue
		}
		name := firstMatch(pocNameRe, tpl)
		if name == "" {
			name = id
		}
		rows = append(rows, db.PocUpsertRow{
			TemplateID: id, Title: name,
			Component: firstMatch(pocTagRe, tpl), Severity: firstMatch(pocSeverityRe, tpl),
			Template: tpl, Source: "subscription",
		})
	}
	return s.m.pg.Pocs().BulkUpsertTx(rows)
}

func firstMatch(re *regexp.Regexp, s string) string {
	if m := re.FindStringSubmatch(s); len(m) > 1 {
		return strings.Trim(m[1], `"'`)
	}
	return ""
}

// ensureNucleiAuthorLocal is equivalent to server.ensureNucleiAuthor (reused locally).
var pocAuthorRe = regexp.MustCompile(`(?m)^author:`)

func ensureNucleiAuthorLocal(tpl string) string {
	if pocAuthorRe.MatchString(tpl) {
		return tpl
	}
	i := strings.Index(tpl, "info:")
	if i < 0 {
		return tpl
	}
	rest := tpl[i+len("info:"):]
	nl := strings.Index(rest, "\n")
	if nl < 0 {
		return tpl + "\n  author: artex\n"
	}
	return tpl[:i+len("info:")+nl+1] + "  author: artex\n" + rest[nl+1:]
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
