package server

// c2_classic.go — the two server-side surfaces of the old classic console that
// are still in use: the file Library (downloads a beacon sent back, kept per
// session on disk) and the markdown operation Report. The console UI itself is
// React (/function/c2); these handlers back its Library and Report tabs, so the
// routes keep their /classic/ prefix.

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/server/perm"
)

// ───────────────────────── Library (retrieved file management) ─────────────────────────

func c2xLibDir(s *Server, agent string) string {
	return filepath.Join(s.m.dir, "evidence", "c2-lib", agent)
}

// c2xLibSave writes a file to disk once a download task finishes.
func (s *Server) c2xLibSave(agent, name string, data []byte) {
	dir := c2xLibDir(s, agent)
	_ = os.MkdirAll(dir, 0o755)
	name = path.Base(strings.ReplaceAll(name, "\\", "/")) // anti-traversal (Windows backslashes normalised explicitly — ToSlash is a no-op on Linux)
	_ = os.WriteFile(filepath.Join(dir, name), data, 0o600)
}

// c2LibSynced remembers which download tasks already landed in the library, so
// a list request decodes only what is new instead of re-reading every body. The
// set is bounded: past the cap it is dropped and rebuilt on the next listing
// (the write is idempotent, so a repeat decode only costs one pass).
var c2LibSynced = struct {
	mu    sync.Mutex
	tasks map[string]bool
}{tasks: map[string]bool{}}

const c2LibSyncedCap = 50000

// c2xLibSync pulls the session's finished download tasks and stores their
// decoded bodies. It runs on demand (when the Library is opened) rather than
// from a background poller.
func (s *Server) c2xLibSync(r *http.Request, agent string) {
	tasks, err := c2Client().ListTasks(r.Context(), agent, nil)
	if err != nil {
		return
	}
	for _, t := range tasks {
		tm, ok := t.(map[string]any)
		if !ok {
			continue
		}
		tid, _ := tm["id"].(string)
		if tid == "" {
			continue
		}
		c2LibSynced.mu.Lock()
		done := c2LibSynced.tasks[tid]
		c2LibSynced.mu.Unlock()
		if done {
			continue
		}
		typ, _ := tm["type"].(string)
		status, _ := tm["status"].(string)
		if typ != "download" || (status != "done" && status != "failed") {
			continue
		}
		out, _ := tm["output"].(string)
		args, _ := tm["args"].(map[string]any)
		p, _ := args["path"].(string)
		if raw, e := base64.StdEncoding.DecodeString(strings.TrimSpace(out)); e == nil && len(raw) > 0 {
			s.c2xLibSave(agent, path.Base(strings.ReplaceAll(p, "\\", "/")), raw)
		}
		c2LibSynced.mu.Lock()
		c2LibSynced.tasks[tid] = true
		if len(c2LibSynced.tasks) > c2LibSyncedCap {
			c2LibSynced.tasks = map[string]bool{tid: true}
		}
		c2LibSynced.mu.Unlock()
	}
}

// GET /api/tools/c2/classic/library/{id} → {dir, files:[{dir,name,path,size,is_text,is_note}]}
func (s *Server) c2xLibList(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	s.c2xLibSync(r, id)
	dir := c2xLibDir(s, id)
	entries, err := os.ReadDir(dir)
	if err != nil {
		writeJSON(w, 200, map[string]any{"dir": dir, "files": []any{}})
		return
	}
	type libFile struct {
		Dir    string `json:"dir"`
		Name   string `json:"name"`
		Path   string `json:"path"`
		Size   int64  `json:"size"`
		IsText bool   `json:"is_text"`
		IsNote bool   `json:"is_note"`
	}
	files := []libFile{}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		info, _ := e.Info()
		f := libFile{Dir: ".", Name: e.Name(), Path: e.Name(), IsNote: strings.HasSuffix(e.Name(), ".md")}
		if info != nil {
			f.Size = info.Size()
		}
		if f.Size < 2<<20 { // sniff text for files ≤2MB
			if b, err := os.ReadFile(filepath.Join(dir, e.Name())); err == nil {
				f.IsText = isPrintableText(b)
			}
		}
		files = append(files, f)
	}
	writeJSON(w, 200, map[string]any{"dir": dir, "files": files})
}

func isPrintableText(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	n := len(b)
	if n > 4096 {
		n = 4096
	}
	ctrl := 0
	for _, c := range b[:n] {
		if c == 0 {
			return false
		}
		if c < 32 && c != '\n' && c != '\r' && c != '\t' {
			ctrl++
		}
	}
	return ctrl*100/n < 5
}

// GET /api/tools/c2/classic/library/{id}/get/{path}?dl=1 → file contents (inline/download)
func (s *Server) c2xLibGet(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	p := path.Base(strings.ReplaceAll(r.PathValue("path"), "\\", "/")) // anti-traversal: file name only
	full := filepath.Join(c2xLibDir(s, id), p)
	data, err := os.ReadFile(full)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if r.URL.Query().Get("dl") != "" {
		w.Header().Set("Content-Disposition", "attachment; filename=\""+p+"\"")
	}
	w.Write(data)
}

// GET /api/tools/c2/classic/library/{id}/read/{path} → {content}
func (s *Server) c2xLibRead(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	p := path.Base(strings.ReplaceAll(r.PathValue("path"), "\\", "/"))
	data, err := os.ReadFile(filepath.Join(c2xLibDir(s, id), p))
	if err != nil {
		writeErr(w, 404, "file not found")
		return
	}
	writeJSON(w, 200, map[string]any{"content": string(data)})
}

// POST /api/tools/c2/classic/library/{id}/write/{path} {content}
func (s *Server) c2xLibWrite(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	p := path.Base(strings.ReplaceAll(r.PathValue("path"), "\\", "/"))
	var b struct {
		Content string `json:"content"`
	}
	if err := json.NewDecoder(r.Body).Decode(&b); err != nil {
		writeErr(w, 400, "bad json")
		return
	}
	dir := c2xLibDir(s, id)
	_ = os.MkdirAll(dir, 0o755)
	if err := os.WriteFile(filepath.Join(dir, p), []byte(b.Content), 0o600); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// DELETE /api/tools/c2/classic/library/{id}/delete/{path}
func (s *Server) c2xLibDelete(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	p := path.Base(strings.ReplaceAll(r.PathValue("path"), "\\", "/"))
	if err := os.Remove(filepath.Join(c2xLibDir(s, id), p)); err != nil {
		writeJSON(w, 200, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// POST /api/tools/c2/classic/library/{id}/note {content} → save an analysis note
func (s *Server) c2xLibNote(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var b struct {
		Content string `json:"content"`
	}
	if err := json.NewDecoder(r.Body).Decode(&b); err != nil {
		writeErr(w, 400, "bad json")
		return
	}
	name := fmt.Sprintf("notes-%s.md", time.Now().Format("0102-150405"))
	s.c2xLibSave(id, name, []byte(b.Content))
	writeJSON(w, 200, map[string]any{"ok": true, "name": name})
}

// ───────────────────────── Report (markdown) ─────────────────────────

// GET /api/tools/c2/classic/report/{id} → {report(markdown), generated_at}
func (s *Server) c2xReport(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var sb strings.Builder
	sb.WriteString("# C2 Operation Report\n\n")
	// Action name display mapping
	actionName := func(a string) string {
		m := map[string]string{"exec": "Command execution", "plugin_run": "Plugin execution", "sysinfo": "System information collection", "sysinfo_collect": "System information collection", "sensitive_scan": "Sensitive file scan", "portscan": "Port scan", "proc_kill": "Process termination", "pty_attach": "Interactive shell", "schedule_add": "Add scheduled task", "schedule_ls": "List scheduled tasks", "schedule_clear": "Clear scheduled tasks", "file_to_agent": "File delivery", "beacon_online": "Beacon online"}
		if v, ok := m[a]; ok {
			return v
		}
		return a
	}
	// Session information
	clients, _ := c2Client().ListClients(r.Context(), nil)
	for _, c := range clients {
		if m, ok := c.(map[string]any); ok {
			if cid, _ := m["id"].(string); cid == id {
				fmt.Fprintf(&sb, "**Host**: %s (%s/%s)\n\n", m["hostname"], m["osType"], m["arch"])
				fmt.Fprintf(&sb, "**User**: %s  **Internal IP**: %s  **External IP**: %s\n\n", m["username"], m["internalIp"], m["externalIp"])
				break
			}
		}
	}
	pg := s.m.PG()
	if pg == nil {
		writeJSON(w, 200, map[string]any{"report": sb.String(), "generated_at": time.Now().Format("2006-01-02 15:04:05")})
		return
	}
	// Attack chain
	rows, err := pg.Query(`SELECT node_type, label, COALESCE(detail,''), status, created_at
		FROM c2_graph_nodes WHERE session_id=$1 ORDER BY id`, id)
	if err == nil {
		defer rows.Close()
		sb.WriteString("## Attack Chain\n\n| Time | Type | Action | Status |\n|---|---|---|---|\n")
		n := 0
		for rows.Next() {
			var typ, label, detail, status string
			var ts time.Time
			if err := rows.Scan(&typ, &label, &detail, &status, &ts); err != nil {
				continue
			}
			fmt.Fprintf(&sb, "| %s | %s | %s | %s |\n", ts.Format("01-02 15:04"), typ, strings.ReplaceAll(label, "|", "\\|"), status)
			n++
		}
		sb.WriteString("\n")
		if n == 0 {
			sb.WriteString("(no records yet)\n\n")
		}
	}
	// Audit summary
	rows2, err := pg.Query(`SELECT action, COALESCE(detail,''), count(*)
		FROM c2_audit WHERE session_id=$1 GROUP BY action, detail ORDER BY count(*) DESC LIMIT 20`, id)
	if err == nil {
		defer rows2.Close()
		sb.WriteString("## Operation Summary\n\n| Action | Detail | Count |\n|---|---|---|\n")
		for rows2.Next() {
			var action, detail string
			var cnt int
			if err := rows2.Scan(&action, &detail, &cnt); err != nil {
				continue
			}
			fmt.Fprintf(&sb, "| %s | %s | %d |\n", actionName(action), truncateStr(strings.ReplaceAll(detail, "|", "\\|"), 60), cnt)
		}
		sb.WriteString("\n")
	}
	writeJSON(w, 200, map[string]any{"report": sb.String(), "generated_at": time.Now().Format("2006-01-02 15:04:05")})
}

// ───────────────────────── route registration ─────────────────────────

func (s *Server) registerC2ClassicRoutes(mux *apiMux) {
	// Library
	s.handle(mux, "GET /api/tools/c2/classic/library/{id}", perm.Authenticated, s.c2xLibList)
	s.handle(mux, "GET /api/tools/c2/classic/library/{id}/get/{path...}", perm.Authenticated, s.c2xLibGet)
	s.handle(mux, "GET /api/tools/c2/classic/library/{id}/read/{path...}", perm.Authenticated, s.c2xLibRead)
	s.handle(mux, "POST /api/tools/c2/classic/library/{id}/write/{path...}", perm.Authenticated, s.c2xLibWrite)
	s.handle(mux, "DELETE /api/tools/c2/classic/library/{id}/delete/{path...}", perm.Authenticated, s.c2xLibDelete)
	s.handle(mux, "POST /api/tools/c2/classic/library/{id}/note", perm.Authenticated, s.c2xLibNote)
	// Report
	s.handle(mux, "GET /api/tools/c2/classic/report/{id}", perm.Authenticated, s.c2xReport)
}
