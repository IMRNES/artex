package server

// webshell_targets.go — Webshell target management (modelled on morelian's target list / batch
// liveness check): stores connection config (group/URL/password/encoder/script type/extra headers),
// REST CRUD + concurrent liveness detection. Password/headers live only in the server DB; session
// operations connect on demand through the webshell_exec API.

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/webshell"
)

// GET /api/tools/webshell/targets?q=&group=
func (s *Server) wsTargetsList(w http.ResponseWriter, r *http.Request) {
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	group := strings.TrimSpace(r.URL.Query().Get("group"))
	where := "1=1"
	args := []any{}
	if q != "" {
		args = append(args, "%"+q+"%")
		where += " AND (name ILIKE $1 OR url ILIKE $1 OR note ILIKE $1)"
	}
	if group != "" {
		args = append(args, group)
		where += " AND group_name = $" + itoa(len(args))
	}
	rows, err := s.m.PG().Query(`SELECT id, group_name, COALESCE(name,''), url, password, encoder,
		script_type, COALESCE(note,''), COALESCE(headers,''), COALESCE(carrier,''), COALESCE(disguise,''),
		alive, COALESCE(last_check,''), updated_at
		FROM webshell_targets`+" WHERE "+where+" ORDER BY group_name, id DESC LIMIT 500", args...)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	defer rows.Close()
	type item struct {
		ID          int64  `json:"id"`
		Group       string `json:"group"`
		Name        string `json:"name"`
		URL         string `json:"url"`
		HasPassword bool   `json:"has_password"` // 1949: the list no longer echoes the password in plaintext (the UI displays and executes via target_id)
		Encoder     string `json:"encoder"`
		ScriptType  string `json:"script_type"`
		Note        string `json:"note"`
		Headers     string `json:"headers"`
		Carrier     string `json:"carrier"`
		Disguise    string `json:"disguise"`
		Alive       bool   `json:"alive"`
		LastCheck   string `json:"last_check"`
		UpdatedAt   string `json:"updated_at"`
	}
	out := []item{}
	for rows.Next() {
		var it item
		var pw string
		var ts sql.NullTime
		if err := rows.Scan(&it.ID, &it.Group, &it.Name, &it.URL, &pw, &it.Encoder,
			&it.ScriptType, &it.Note, &it.Headers, &it.Carrier, &it.Disguise,
			&it.Alive, &it.LastCheck, &ts); err != nil {
			continue
		}
		it.HasPassword = strings.TrimSpace(pw) != ""
		if ts.Valid {
			it.UpdatedAt = ts.Time.Format("2006-01-02 15:04")
		}
		out = append(out, it)
	}
	writeJSON(w, 200, map[string]any{"data": out})
}

// POST /api/tools/webshell/targets — create/update (id>0 means update).
func (s *Server) wsTargetsSave(w http.ResponseWriter, r *http.Request) {
	var b struct {
		ID         int64  `json:"id"`
		Group      string `json:"group"`
		Name       string `json:"name"`
		URL        string `json:"url"`
		Password   string `json:"password"`
		Encoder    string `json:"encoder"`
		ScriptType string `json:"script_type"`
		Note       string `json:"note"`
		Headers    string `json:"headers"`
		Carrier    string `json:"carrier"`
		Disguise   string `json:"disguise"`
	}
	if err := json.NewDecoder(r.Body).Decode(&b); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	if strings.TrimSpace(b.URL) == "" {
		writeErr(w, 400, "url is required")
		return
	}
	if b.Group == "" {
		b.Group = "default"
	}
	if b.Encoder == "" {
		b.Encoder = "raw"
	}
	if b.ScriptType == "" {
		b.ScriptType = "php"
	}
	if b.Headers != "" && !json.Valid([]byte(b.Headers)) {
		writeErr(w, 400, "headers must be a JSON object")
		return
	}
	// Validate the payload shape before persisting: storing a value that is absent from the UI
	// dropdown and that the backend cannot execute only surfaces when actually connecting to the
	// shell, which is expensive to diagnose.
	if b.Carrier == "java" {
		if b.ScriptType != "jsp" && b.ScriptType != "jspx" {
			writeErr(w, 400, "the Java carrier only supports jsp/jspx targets")
			return
		}
	} else if b.Carrier != "" && b.Carrier != "script" {
		writeErr(w, 400, "unknown carrier: "+b.Carrier+" (valid: empty/script/java)")
		return
	}
	if d, derr := webshell.GetDisguise(b.Disguise); derr != nil {
		writeErr(w, 400, derr.Error())
		return
	} else if d == nil {
		b.Disguise = "" // none/off/empty all normalize to "no disguise"
	}
	if b.Carrier == "script" {
		b.Carrier = "" // normalize: an empty string is the default script carrier
	}
	if b.ID > 0 {
		// An empty password = keep the existing one (the edit form no longer echoes it; see the redacted list).
		var pwArg any
		if strings.TrimSpace(b.Password) != "" {
			pwArg = s.wsEncryptPassword(b.Password) // nil = SQL NULL = keep the existing value
		}
		_, err := s.m.PG().Exec(`UPDATE webshell_targets SET group_name=$2,name=$3,url=$4,
			password=CASE WHEN $5::text IS NULL THEN password ELSE $5 END,
			encoder=$6,script_type=$7,note=$8,headers=$9,carrier=$10,disguise=$11,updated_at=now() WHERE id=$1`,
			b.ID, b.Group, b.Name, b.URL, pwArg, b.Encoder, b.ScriptType, truncateStr(b.Note, 4000), b.Headers, b.Carrier, b.Disguise)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true, "id": b.ID})
		return
	}
	var id int64
	err := s.m.PG().QueryRow(`INSERT INTO webshell_targets (group_name,name,url,password,encoder,script_type,note,headers,carrier,disguise)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) RETURNING id`,
		b.Group, b.Name, b.URL, s.wsEncryptPassword(b.Password), b.Encoder, b.ScriptType, truncateStr(b.Note, 4000), b.Headers, b.Carrier, b.Disguise).Scan(&id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "id": id})
}

// DELETE /api/tools/webshell/targets/{id}
func (s *Server) wsTargetsDelete(w http.ResponseWriter, r *http.Request) {
	id := parseID(r.PathValue("id"))
	if id <= 0 {
		writeErr(w, 400, "bad id")
		return
	}
	if _, err := s.m.PG().Exec("DELETE FROM webshell_targets WHERE id=$1", id); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// POST /api/tools/webshell/targets/check — batch liveness check (body {ids?:[]}; empty = all).
func (s *Server) wsTargetsCheck(w http.ResponseWriter, r *http.Request) {
	var b struct {
		IDs []int64 `json:"ids"`
	}
	_ = json.NewDecoder(r.Body).Decode(&b)
	rows, err := s.m.PG().Query(`SELECT id, url, password, encoder, script_type, COALESCE(headers,''),
		COALESCE(carrier,''), COALESCE(disguise,'')
		FROM webshell_targets`)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	defer rows.Close()
	type trow struct {
		id, url, pw, enc, st, headers, carrier, disguise string
	}
	var all []trow
	for rows.Next() {
		var t trow
		if rows.Scan(&t.id, &t.url, &t.pw, &t.enc, &t.st, &t.headers, &t.carrier, &t.disguise) == nil {
			t.pw = s.wsDecryptPassword(t.pw)
			all = append(all, t)
		}
	}
	if len(b.IDs) > 0 {
		want := map[int64]bool{}
		for _, id := range b.IDs {
			want[id] = true
		}
		var filtered []trow
		for _, t := range all {
			if want[parseID(t.id)] {
				filtered = append(filtered, t)
			}
		}
		all = filtered
	}
	type result struct {
		ID    int64  `json:"id"`
		Alive bool   `json:"alive"`
		Err   string `json:"error"`
	}
	results := make([]result, len(all))
	sem := make(chan struct{}, 6)
	var wg sync.WaitGroup
	for i, t := range all {
		wg.Add(1)
		go func(i int, t trow) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			cli := &webshell.Client{
				URL: t.url, Password: t.pw, Encoder: t.enc, ScriptType: t.st, Timeout: 12 * time.Second,
				Carrier: t.carrier, Disguise: t.disguise,
			}
			if t.headers != "" {
				var hs map[string]string
				if json.Unmarshal([]byte(t.headers), &hs) == nil && len(hs) > 0 {
					cli.ExtraHeaders = hs
				}
			}
			res, err := cli.Test()
			ok := err == nil && res.OK
			errMsg := ""
			if err != nil {
				errMsg = err.Error()
			} else if !res.OK {
				errMsg = res.Error
			}
			results[i] = result{ID: parseID(t.id), Alive: ok, Err: truncateStr(errMsg, 200)}
			stamp := time.Now().Format("2006-01-02 15:04:05")
			_, _ = s.m.PG().Exec("UPDATE webshell_targets SET alive=$2, last_check=$3, updated_at=now() WHERE id=$1",
				parseID(t.id), ok, stamp)
		}(i, t)
	}
	wg.Wait()
	writeJSON(w, 200, map[string]any{"data": results})
}
