package server

// dict.go — dictionary center (knowledge base phase 2; the approach is ported from the AI-PENTEST knowledge base + tool module integration):
// Accumulation and reuse of five dictionary kinds: Web paths (directories and APIs unified as path), usernames, passwords, parameter names, subdomains.
//   Accumulate: (1) built-in seeds (seedDictBuiltins, idempotent) (2) automatic extraction from findings/facts during task distillation
//        (dictExtractTexts) (3) dirscan hit feedback (dirscan.go calls dictRecordHit)
//   Reuse: (1) used by default in dirscan (dictWordlistForScan) (2) the agent dict_query tool
//        (3) UI browse/search/export txt (consumed directly by hydra/dirsearch/Intruder)

import (
	"database/sql"
	"encoding/json"
	"io"
	"net/http"
	"regexp"
	"strings"
)

const dictValueMax = 512

// Built-in username/password/parameter/subdomain seeds (directory seeds reuse dirWordlist from dirscan.go).
var (
	builtinUsers = []string{
		"admin", "administrator", "root", "test", "guest", "demo", "user", "system",
		"oracle", "mysql", "postgres", "sa", "mongo", "redis", "ftp", "svn", "git",
		"tomcat", "apache", "nginx", "manager", "operator", "service", "api", "backup",
		"deploy", "jenkins", "dev", "ops", "sec", "audit", "finance", "hr", "oa",
	}
	builtinPasses = []string{
		"123456", "admin123", "Admin@123", "admin", "password", "P@ssw0rd", "Passw0rd!",
		"root", "111111", "123123", "12345678", "123456789", "admin@2024", "admin@2025",
		"1qaz2wsx", "Aa123456", "admin888", "test123", "qwer1234", "zaq12wsx", "88888888",
		"66666666", "abc123456", "a123456", "123321", "654321", "1234qwer", "!@#$%^&*",
		"qwe123", "1q2w3e4r", "abcd1234", "admin1234", "Admin123", "Admin@1234", "P@ss1234",
	}
	builtinParams = []string{
		"debug", "test", "token", "file", "path", "url", "redirect", "callback", "cmd",
		"exec", "query", "sql", "id", "uid", "role", "isAdmin", "admin", "type", "lang",
		"template", "module", "action", "method", "format", "jsonp", "source", "dest",
		"next", "return", "goto", "continue", "page", "size", "keyword", "keyword2",
		"username", "user", "password", "passwd", "pwd", "openId", "ticket", "code",
		"secret", "key", "access_key", "signature", "sign", "nonce", "timestamp",
	}
	builtinSubdomains = []string{
		"www", "api", "admin", "mail", "vpn", "oa", "sso", "test", "dev", "staging",
		"uat", "prod", "git", "svn", "jenkins", "sonar", "nexus", "harbor", "kibana",
		"grafana", "prometheus", "zabbix", "erp", "crm", "hr", "smtp", "pop", "imap",
		"ftp", "ssh", "mysql", "redis", "mq", "rabbit", "es", "nacos", "eureka",
		"gateway", "portal", "app", "m", "h5", "static", "img", "cdn", "download",
	}
)

// seedDictBuiltins idempotent seeding: only fills in missing (kind,value) rows and leaves accumulated data untouched.
func (s *Server) seedDictBuiltins() {
	// Legacy DB migration: the early table definition's kind CHECK did not include fingerprint, and
	// existing tables do not follow updates to schema.sql (the production constraint was still the old one, so
	// INSERT kind=fingerprint was rejected by CHECK). Rebuild the constraint idempotently to match schema.sql.
	_, _ = s.m.PG().Exec(`ALTER TABLE dict_entries DROP CONSTRAINT IF EXISTS dict_entries_kind_check`)
	_, _ = s.m.PG().Exec(`ALTER TABLE dict_entries ADD CONSTRAINT dict_entries_kind_check
		CHECK (kind IN ('path','user','pass','param','subdomain','fingerprint'))`)
	seeds := map[string][]string{
		"user": builtinUsers, "pass": builtinPasses,
		"param": builtinParams, "subdomain": builtinSubdomains,
	}
	for kind, vals := range seeds {
		for _, v := range vals {
			_, _ = s.m.PG().Exec(`INSERT INTO dict_entries (kind, value, source) VALUES ($1,$2,'builtin')
				ON CONFLICT (kind, value) DO NOTHING`, kind, v)
		}
	}
	// Path seeds: the whole built-in wordlist from dirscan.go goes into the path kind (directories and API paths unified)
	for _, v := range dirWordlist {
		_, _ = s.m.PG().Exec(`INSERT INTO dict_entries (kind, value, source) VALUES ('path',$1,'builtin')
			ON CONFLICT (kind, value) DO NOTHING`, v)
	}
}

// dictAdd adds/updates one dictionary entry (dedup on kind+value; on a hit hit_count+1 and the context is updated).
func (s *Server) dictAdd(kind, value, note, context, source string, taskID int64, lastStatus int) {
	value = strings.TrimSpace(value)
	if value == "" || len(value) > dictValueMax || !validDictKind(kind) {
		return
	}
	value = strings.TrimLeft(value, "/") // Strip the leading slash uniformly (dir/api kinds)
	_, _ = s.m.PG().Exec(`INSERT INTO dict_entries (kind, value, note, context, source, task_id, hit_count, last_status)
		VALUES ($1,$2,$3,$4,$5,$6,1,$7)
		ON CONFLICT (kind, value) DO UPDATE SET hit_count = dict_entries.hit_count + 1,
			context = CASE WHEN $4 <> '' THEN $4 ELSE dict_entries.context END,
			last_status = CASE WHEN $7 > 0 THEN $7 ELSE dict_entries.last_status END,
			task_id = COALESCE(dict_entries.task_id, $6),
			note = CASE WHEN $3 <> '' THEN $3 ELSE dict_entries.note END,
			updated_at = now()`,
		kind, value, truncateStr(note, 300), truncateStr(context, 200), source, nilIfZero(taskID), lastStatus)
}

func nilIfZero(n int64) any {
	if n == 0 {
		return nil
	}
	return n
}

func validDictKind(k string) bool {
	switch k {
	case "path", "user", "pass", "param", "subdomain", "fingerprint":
		return true
	}
	return false
}

// ---- Automatic extraction (mine paths and credentials from findings evidence / facts text during distillation) ----

var (
	// Paths are extracted only from two trustworthy contexts: the path part of a full URL / the path of an HTTP request line.
	// Bare /xxx matching would wrongly pull in Content-Type fragments, base64 strings, numbers and field names.
	reFullURL   = regexp.MustCompile(`(?i)https?://[A-Za-z0-9.\-]+(?::\d+)?(/[A-Za-z0-9_\-./%]{1,120})?`)
	reReqLine   = regexp.MustCompile(`(?im)^(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)[ 	]+(/[A-Za-z0-9_\-./%]{2,120})[ 	]+HTTP`)
	reQueryUser = regexp.MustCompile(`[?&](?:username|user|uname|user_name|login|account|email|phone)=([A-Za-z0-9_.@\-]{2,32})`)
	reQueryPass = regexp.MustCompile(`[?&](?:password|passwd|pwd|pass)=([^&\s"']{4,64})`)
	reJSONUser  = regexp.MustCompile(`"(?:username|userName|user|login|account)"\s*:\s*"([A-Za-z0-9_.@\-]{2,32})"`)
	reJSONPass  = regexp.MustCompile(`"(?:password|passwd|pwd|pass|passWord)"\s*:\s*"([^"]{4,64})"`)
	reParam     = regexp.MustCompile(`[?&]([a-zA-Z_][a-zA-Z0-9_]{1,30})=`)
	staticExtRe = regexp.MustCompile(`(?i)\.(js|css|png|jpe?g|gif|svg|ico|woff2?|ttf|map|mp4|mp3|webp|min\.(js|css))$`)
)

// dictExtractTexts extracts dictionary entries from a batch of texts (findings evidence/bodies + facts) and accumulates them.
// Each kind has a per-task cap to prevent table flooding.
func (s *Server) dictExtractTexts(taskID int64, contextHost string, texts []string) {
	caps := map[string]int{"path": 80, "user": 20, "pass": 20, "param": 30}
	added := map[string]bool{}
	for _, t := range texts {
		if t == "" {
			continue
		}
		// Paths: two contexts, full URL + request line
		paths := map[string]bool{}
		for _, m := range reFullURL.FindAllStringSubmatch(t, -1) {
			if m[1] != "" {
				paths[m[1]] = true
			}
		}
		for _, m := range reReqLine.FindAllStringSubmatch(t, -1) {
			paths[m[1]] = true
		}
		for p := range paths {
			if !dictPathPlausible(p) {
				continue
			}
			key := "path|" + p
			if !added[key] && caps["path"] > 0 {
				added[key] = true
				caps["path"]--
				s.dictAdd("path", p, "", contextHost, "task", taskID, 0)
			}
		}
		// Credentials
		for _, re := range []*regexp.Regexp{reQueryUser, reJSONUser} {
			for _, m := range re.FindAllStringSubmatch(t, -1) {
				key := "user|" + m[1]
				if !added[key] && caps["user"] > 0 {
					added[key] = true
					caps["user"]--
					s.dictAdd("user", m[1], "", contextHost, "task", taskID, 0)
				}
			}
		}
		for _, re := range []*regexp.Regexp{reQueryPass, reJSONPass} {
			for _, m := range re.FindAllStringSubmatch(t, -1) {
				key := "pass|" + m[1]
				if !added[key] && caps["pass"] > 0 {
					added[key] = true
					caps["pass"]--
					s.dictAdd("pass", m[1], "", contextHost, "task", taskID, 0)
				}
			}
		}
		// Parameter names
		for _, m := range reParam.FindAllStringSubmatch(t, -1) {
			key := "param|" + m[1]
			if !added[key] && caps["param"] > 0 {
				added[key] = true
				caps["param"]--
				s.dictAdd("param", m[1], "", contextHost, "task", taskID, 0)
			}
		}
	}
}

// dictRecordHit feeds dirscan hits back (one non-404 result -> +1 hit in the path dictionary).
// Directory and API paths are structurally identical (both probe by joining base_url), so they are accumulated as the single path kind.
func (s *Server) dictRecordHit(path string, status int, contextHost string) {
	s.dictAdd("path", path, "", contextHost, "dirscan", 0, status)
}

// dictWordlistForScan for dirscan: returns built-ins + accumulated entries (hit_count descending, entries with a last_status first).
// limit prevents extreme bloat.
func (s *Server) dictWordlistForScan(limit int) []string {
	rows, err := s.m.PG().Query(`SELECT value FROM dict_entries
		WHERE kind = 'path' ORDER BY hit_count DESC, updated_at DESC LIMIT $1`, limit)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var v string
		if rows.Scan(&v) == nil && strings.TrimSpace(v) != "" {
			out = append(out, v)
		}
	}
	return out
}

// ---- REST ----

// GET /api/kb/dicts?kind=&q=&limit=&source= — Dictionary listing.
func (s *Server) dictList(w http.ResponseWriter, r *http.Request) {
	kind := r.URL.Query().Get("kind")
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	source := r.URL.Query().Get("source")
	limit := parseIntDefault(r.URL.Query().Get("limit"), 200)
	if limit <= 0 || limit > 2000 {
		limit = 200
	}
	where := "1=1"
	args := []any{}
	if kind != "" && validDictKind(kind) {
		args = append(args, kind)
		where += " AND kind = $" + itoa(len(args))
	}
	if source != "" {
		args = append(args, source)
		where += " AND source = $" + itoa(len(args))
	}
	if q != "" {
		args = append(args, "%"+q+"%")
		where += " AND (value ILIKE $" + itoa(len(args)) + " OR note ILIKE $" + itoa(len(args)) + " OR context ILIKE $" + itoa(len(args)) + ")"
	}
	rows, err := s.m.PG().Query(`SELECT id, kind, value, note, context, source, task_id, hit_count, last_status, updated_at
		FROM dict_entries`+" WHERE "+where+" ORDER BY hit_count DESC, updated_at DESC LIMIT "+itoa(limit), args...)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	defer rows.Close()
	type item struct {
		ID         int64  `json:"id"`
		Kind       string `json:"kind"`
		Value      string `json:"value"`
		Note       string `json:"note"`
		Context    string `json:"context"`
		Source     string `json:"source"`
		TaskID     any    `json:"task_id"`
		HitCount   int    `json:"hit_count"`
		LastStatus int    `json:"last_status"`
		UpdatedAt  string `json:"updated_at"`
	}
	out := []item{}
	for rows.Next() {
		var it item
		var ts sql.NullTime
		if err := rows.Scan(&it.ID, &it.Kind, &it.Value, &it.Note, &it.Context, &it.Source,
			&it.TaskID, &it.HitCount, &it.LastStatus, &ts); err != nil {
			continue
		}
		if ts.Valid {
			it.UpdatedAt = ts.Time.Format("2006-01-02 15:04")
		}
		out = append(out, it)
	}
	// Per-kind counts
	counts := map[string]int{}
	crows, err := s.m.PG().Query("SELECT kind, COUNT(*) FROM dict_entries GROUP BY kind")
	if err == nil {
		for crows.Next() {
			var k string
			var n int
			if crows.Scan(&k, &n) == nil {
				counts[k] = n
			}
		}
		crows.Close()
	}
	writeJSON(w, 200, map[string]any{"data": out, "counts": counts})
}

// POST /api/kb/dicts — Manual add.
func (s *Server) dictCreate(w http.ResponseWriter, r *http.Request) {
	var b struct {
		Kind   string `json:"kind"`
		Values string `json:"values"` // supports multi-line batches
		Note   string `json:"note"`
	}
	if err := decodeJSONBody(r, &b); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	if !validDictKind(b.Kind) {
		writeErr(w, 400, "kind must be one of path/user/pass/param/subdomain")
		return
	}
	n := 0
	for _, line := range strings.Split(b.Values, "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			s.dictAdd(b.Kind, line, b.Note, "", "manual", 0, 0)
			n++
		}
	}
	if n == 0 {
		writeErr(w, 400, "values is empty")
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "added": n})
}

// DELETE /api/kb/dicts/{id}.
func (s *Server) dictDelete(w http.ResponseWriter, r *http.Request) {
	id := parseID(r.PathValue("id"))
	if id <= 0 {
		writeErr(w, 400, "bad id")
		return
	}
	if _, err := s.m.PG().Exec("DELETE FROM dict_entries WHERE id=$1 AND source <> 'builtin'", id); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// GET /api/kb/dicts/export?kind= — Export txt (one entry per line, usable directly by hydra/dirsearch/Intruder).
func (s *Server) dictExport(w http.ResponseWriter, r *http.Request) {
	kind := r.URL.Query().Get("kind")
	if !validDictKind(kind) {
		writeErr(w, 400, "invalid kind")
		return
	}
	rows, err := s.m.PG().Query(`SELECT value FROM dict_entries WHERE kind=$1
		ORDER BY hit_count DESC, updated_at DESC LIMIT 50000`, kind)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	defer rows.Close()
	var b strings.Builder
	for rows.Next() {
		var v string
		if rows.Scan(&v) == nil {
			if kind == "dir" || kind == "api" {
				b.WriteString("/" + strings.TrimLeft(v, "/") + "\n")
			} else if kind == "subdomain" {
				b.WriteString(v + ".example.com\n")
			} else {
				b.WriteString(v + "\n")
			}
		}
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition", "attachment; filename=dict-"+kind+".txt")
	_, _ = io.WriteString(w, b.String())
}

func decodeJSONBody(r *http.Request, v any) error {
	return json.NewDecoder(r.Body).Decode(v)
}

// dictPathPlausible path plausibility: filters out static assets, local file paths, dynamic ID segments and random string segments.
func dictPathPlausible(p string) bool {
	if len(p) < 3 || len(p) > 120 {
		return false
	}
	if staticExtRe.MatchString(p) {
		return false
	}
	// Server-local file path patterns (on-disk paths such as evidence screenshots)
	low := strings.ToLower(p)
	if strings.Contains(low, "evidence/") || strings.Contains(low, "desktop/") ||
		strings.HasPrefix(low, "/root/") || strings.HasPrefix(low, "/home/") ||
		strings.HasPrefix(low, "/tmp/") || strings.HasPrefix(low, "/var/") ||
		strings.HasPrefix(low, "/usr/") || strings.HasPrefix(low, "/proc") ||
		strings.HasPrefix(low, "/etc/") || strings.HasPrefix(low, "/data/") {
		return false
	}
	// Known non-path words (historically mis-extracted forms such as Content-Type fragments)
	switch strings.ToLower(p) {
	case "/json", "/xml", "/html", "/text", "/x-www-form-urlencoded",
		"/application", "/multipart", "/octet-stream", "/true", "/false", "/null":
		return false
	}
	for _, seg := range strings.Split(strings.Trim(p, "/"), "/") {
		if seg == "" {
			continue
		}
		// All-digit segment = dynamic ID/status code/port (/api/12345, 500)
		if isAllDigits(seg) {
			return false
		}
		// Overlong segment = base64/random token (a normal path segment never exceeds 24 characters)
		if len(seg) > 24 {
			return false
		}
	}
	return true
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}
