package server

// codeaudit.go — source code audit (upload and extraction safety design ported from CodeScan-Artex):
//   POST /api/codeaudit/upload        upload a source zip (streamed to disk + safely extracted into staging)
//   GET  /api/codeaudit/uploads       list of unconsumed uploads (survives a page refresh)
//   DELETE /api/codeaudit/uploads/{id} discard an upload
//   POST /api/codeaudit/task          consume an upload → create an audit task (audit_mode + source dir move)
//
// Large-package considerations: multipart is streamed in (MaxBytesReader caps at 2GiB) and written as it arrives without
// buffering in memory; extraction guards against zip bombs (6GiB total / 300k file caps) + path traversal + skips symlinks
// and device files. An upload lands in data/code_uploads/<id>/{orig.zip,source/} first and is moved wholesale into
// data/tasks/<taskID>/source when the task is created — unconsumed uploads never pollute any task and survive a restart.

import (
	"archive/zip"

	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"github.com/Autumn-27/artex/db"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	caMaxUploadBytes  = 2 << 30 // 2 GiB: upload zip cap (large repository source packages)
	caMaxExtractBytes = 6 << 30 // 6 GiB: cap on the extracted total (zip bomb backstop)
	caMaxExtractFiles = 300000  // cap on the number of extracted files
	caUploadDir       = "code_uploads"
)

// ensureCodeAuditTables idempotently creates the tables (uploads ledger + the tasks audit flag columns).
func (s *Server) ensureCodeAuditTables() {
	_, _ = s.m.PG().Exec(`CREATE TABLE IF NOT EXISTS code_uploads (
		id TEXT PRIMARY KEY,
		filename TEXT NOT NULL,
		zip_path TEXT NOT NULL,
		source_path TEXT NOT NULL,
		file_count BIGINT NOT NULL DEFAULT 0,
		total_bytes BIGINT NOT NULL DEFAULT 0,
		consumed_by BIGINT,
		created_at TIMESTAMPTZ NOT NULL DEFAULT now()
	)`)
	_, _ = s.m.PG().Exec(`ALTER TABLE tasks ADD COLUMN IF NOT EXISTS audit_mode BOOLEAN NOT NULL DEFAULT false`)
	_, _ = s.m.PG().Exec(`ALTER TABLE tasks ADD COLUMN IF NOT EXISTS source_path TEXT NOT NULL DEFAULT ''`)
}

func newUploadID() string {
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	return time.Now().Format("20060102150405") + hex.EncodeToString(b)
}

// caSanitizeName sanitizes the uploaded filename (keeps only safe characters, preventing path injection).
func caSanitizeName(name string) string {
	name = filepath.Base(strings.TrimSpace(name))
	name = strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' ||
			r == '.' || r == '-' || r == '_' || r == '(' || r == ')' {
			return r
		}
		return '_'
	}, name)
	if len(name) > 120 {
		name = name[len(name)-120:]
	}
	return name
}

// caSafeZipPath validates a zip entry name: rejects absolute paths and ../ traversal, returning the cleaned relative path.
func caSafeZipPath(name string) (string, bool) {
	name = strings.ReplaceAll(name, "\\", "/")
	name = strings.TrimPrefix(name, "/")
	if name == "" || strings.Contains(name, "..") {
		return "", false
	}
	cleaned := filepath.ToSlash(filepath.Clean(name))
	if strings.HasPrefix(cleaned, "../") || cleaned == ".." || strings.HasPrefix(cleaned, "/") {
		return "", false
	}
	return cleaned, true
}

// caExtractZip extracts safely: guards against traversal/symlinks/overruns, returning (file count, total bytes, top-level entries).
func caExtractZip(src, dest string) (files, total int64, entries []string, err error) {
	zr, err := zip.OpenReader(src)
	if err != nil {
		return 0, 0, nil, fmt.Errorf("not a valid zip file (%v)", err)
	}
	defer zr.Close()
	if len(zr.File) > caMaxExtractFiles {
		return 0, 0, nil, fmt.Errorf("archive contains more than %d files", caMaxExtractFiles)
	}
	if err := os.MkdirAll(dest, 0o755); err != nil {
		return 0, 0, nil, err
	}
	top := map[string]bool{}
	for _, f := range zr.File {
		rel, ok := caSafeZipPath(f.Name)
		if !ok || rel == "" {
			continue
		}
		if i := strings.IndexByte(rel, '/'); i > 0 {
			top[rel[:i]] = true
		} else {
			top[rel] = true
		}
		if f.FileInfo().IsDir() {
			_ = os.MkdirAll(filepath.Join(dest, filepath.FromSlash(rel)), 0o755)
			continue
		}
		// symlinks/devices/pipes are always skipped: source audit has no use for them and extracting them only adds risk.
		if f.Mode()&os.ModeSymlink != 0 || f.Mode()&os.ModeDevice != 0 || f.Mode()&os.ModeNamedPipe != 0 {
			continue
		}
		if total+int64(f.UncompressedSize64) > caMaxExtractBytes {
			return 0, 0, nil, fmt.Errorf("extracted total size exceeds the cap (%d GiB)", caMaxExtractBytes>>30)
		}
		target := filepath.Join(dest, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return 0, 0, nil, err
		}
		rc, oerr := f.Open()
		if oerr != nil {
			continue
		}
		out, oerr := os.OpenFile(target, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o644)
		if oerr != nil {
			_ = rc.Close()
			continue
		}
		n, cperr := io.Copy(out, io.LimitReader(rc, caMaxExtractBytes))
		_ = rc.Close()
		_ = out.Close()
		if cperr == nil {
			files++
			total += n
		}
	}
	for k := range top {
		if len(entries) < 20 {
			entries = append(entries, k)
		}
	}
	return files, total, entries, nil
}

// caUploadDTO is the upload view (does not leak server-side absolute paths).
type caUploadDTO struct {
	ID         string   `json:"id"`
	Filename   string   `json:"filename"`
	FileCount  int64    `json:"file_count"`
	TotalBytes int64    `json:"total_bytes"`
	Entries    []string `json:"entries,omitempty"`
	CreatedAt  string   `json:"created_at"`
	TaskID     *int64   `json:"task_id,omitempty"`     // points at the audit task once consumed
	TaskStatus string   `json:"task_status,omitempty"` // current status of that task (done/running/…)
}

// POST /api/codeaudit/upload — multipart field file, a .zip source package, streamed in.
func (s *Server) caUpload(w http.ResponseWriter, r *http.Request) {
	s.ensureCodeAuditTables()
	r.Body = http.MaxBytesReader(w, r.Body, caMaxUploadBytes+(1<<20))
	mr, err := r.MultipartReader()
	if err != nil {
		writeErr(w, 400, "request is not a valid file upload")
		return
	}
	id := newUploadID()
	dir := filepath.Join(s.m.dir, caUploadDir, id)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		writeErr(w, 500, "failed to create the upload directory: "+err.Error())
		return
	}
	cleanup := func() { _ = os.RemoveAll(dir) }

	var savedName string
	for {
		part, perr := mr.NextPart()
		if errors.Is(perr, io.EOF) {
			break
		}
		if perr != nil {
			cleanup()
			writeErr(w, 400, "failed to read the upload (file too large or network interrupted): "+perr.Error())
			return
		}
		if part.FormName() != "file" || part.FileName() == "" {
			_ = part.Close()
			continue
		}
		savedName = caSanitizeName(part.FileName())
		if !strings.HasSuffix(strings.ToLower(savedName), ".zip") {
			_ = part.Close()
			cleanup()
			writeErr(w, 400, "only .zip source archives are supported")
			return
		}
		zipPath := filepath.Join(dir, savedName)
		f, ferr := os.Create(zipPath)
		if ferr != nil {
			_ = part.Close()
			cleanup()
			writeErr(w, 500, "failed to save the uploaded file: "+ferr.Error())
			return
		}
		_, cerr := io.Copy(f, part) // streamed to disk so large packages do not use memory
		_ = f.Close()
		_ = part.Close()
		if cerr != nil {
			cleanup()
			writeErr(w, 400, "failed to save the uploaded file (possibly over the size cap): "+cerr.Error())
			return
		}
		break
	}
	if savedName == "" {
		cleanup()
		writeErr(w, 400, "no file received (the form field should be named file)")
		return
	}

	sourceDir := filepath.Join(dir, "source")
	files, total, entries, xerr := caExtractZip(filepath.Join(dir, savedName), sourceDir)
	if xerr != nil {
		cleanup()
		writeErr(w, 400, "extraction failed: "+xerr.Error())
		return
	}
	if files == 0 {
		cleanup()
		writeErr(w, 400, "the archive contains no extractable files")
		return
	}
	_, _ = s.m.PG().Exec(
		`INSERT INTO code_uploads (id, filename, zip_path, source_path, file_count, total_bytes)
		 VALUES ($1,$2,$3,$4,$5,$6)`,
		id, savedName, filepath.Join(dir, savedName), sourceDir, files, total)
	log.Printf("[codeaudit] upload %s ← %s (%d files / %.1f MB)", id, savedName, files, float64(total)/(1<<20))
	writeJSON(w, 201, caUploadDTO{ID: id, Filename: savedName, FileCount: files, TotalBytes: total,
		Entries: entries, CreatedAt: time.Now().Format("01-02 15:04")})
}

// GET /api/codeaudit/uploads — the 50 most recent unconsumed uploads.
func (s *Server) caUploadsList(w http.ResponseWriter, r *http.Request) {
	s.ensureCodeAuditTables()
	rows, err := s.m.PG().Query(
		`SELECT u.id, u.filename, u.file_count, u.total_bytes, to_char(u.created_at,'MM-DD HH24:MI'),
		        u.consumed_by, COALESCE(t.status,'')
		 FROM code_uploads u LEFT JOIN tasks t ON t.id = u.consumed_by
		 ORDER BY u.created_at DESC LIMIT 50`)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	defer rows.Close()
	out := []caUploadDTO{}
	for rows.Next() {
		var d caUploadDTO
		var consumed sql.NullInt64
		var taskStatus string
		if err := rows.Scan(&d.ID, &d.Filename, &d.FileCount, &d.TotalBytes, &d.CreatedAt, &consumed, &taskStatus); err == nil {
			if consumed.Valid {
				d.TaskID = &consumed.Int64
				d.TaskStatus = taskStatus
			}
			out = append(out, d)
		}
	}
	writeJSON(w, 200, map[string]any{"data": out})
}

// DELETE /api/codeaudit/uploads/{id} — discard an unconsumed upload.
func (s *Server) caUploadDelete(w http.ResponseWriter, r *http.Request) {
	s.ensureCodeAuditTables()
	id := strings.TrimSpace(r.PathValue("id"))
	var consumed sql.NullInt64
	err := s.m.PG().QueryRow(`SELECT consumed_by FROM code_uploads WHERE id=$1`, id).Scan(&consumed)
	if err == sql.ErrNoRows {
		writeErr(w, 404, "upload not found")
		return
	}
	if consumed.Valid {
		writeErr(w, 400, "this upload is already used by a task")
		return
	}
	_, _ = s.m.PG().Exec(`DELETE FROM code_uploads WHERE id=$1`, id)
	_ = os.RemoveAll(filepath.Join(s.m.dir, caUploadDir, id))
	writeJSON(w, 200, map[string]any{"deleted": id})
}

// caAuditGoal is the goal template for audit tasks (focus is optional).
const caAuditGoal = `Perform a static code audit of the source already extracted under tasks/%s/source (read-only; no network egress, no execution).
Work through these steps in order:
1) Map the structure: use LS/Glob to see the directories and build files (pom.xml/package.json/requirements.txt/go.mod etc.) and determine the language and framework;
2) Inventory entry points: find every externally reachable entry point (Controller/Router/API) and register them as endpoint assets with insert_assets (url/method/params/permission, where permission is decided by auth annotation > interceptor > route group);
3) Audit high-risk surfaces: look first for SQL injection, command execution, unauthorized access (permission=internal endpoint/public but sensitive), path traversal, SSRF, deserialization, hardcoded credentials;
4) Confirm the data flow: walk three steps for every suspected defect (entry parameter is controllable → the check is genuinely missing → it reaches the sink), give file:line plus the code snippet, and submit with report_finding;
5) Adversarial self-check: re-verify each finding against a second evidence chain before submitting; record doubtful items as a fact instead of reporting a finding;
6) Wrap up: use record_fact to summarize the audit scope and conclusions.%s`

// POST /api/codeaudit/task — {upload_id, focus?} consumes the upload and creates an audit task.
func (s *Server) caCreateTask(w http.ResponseWriter, r *http.Request) {
	s.ensureCodeAuditTables()
	var b struct {
		UploadID string `json:"upload_id"`
		Focus    string `json:"focus"`
	}
	if err := decodeJSONBody(r, &b); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	var filename, sourcePath string
	var consumed sql.NullInt64
	err := s.m.PG().QueryRow(
		`SELECT filename, source_path, consumed_by FROM code_uploads WHERE id=$1`, b.UploadID).
		Scan(&filename, &sourcePath, &consumed)
	if err == sql.ErrNoRows {
		writeErr(w, 404, "upload not found or expired, please upload again")
		return
	}
	if consumed.Valid {
		writeErr(w, 400, fmt.Sprintf("this upload is already used by task #%d", consumed.Int64))
		return
	}
	fi, serr := os.Stat(sourcePath)
	if serr != nil || !fi.IsDir() {
		writeErr(w, 400, "the uploaded source directory is gone, please upload again")
		return
	}

	focus := strings.TrimSpace(b.Focus)
	focusBlock := ""
	if focus != "" {
		focusBlock = "\nSpecial focus: " + focus
	}
	goal := fmt.Sprintf(caAuditGoal, "%s", focusBlock) // placeholder; the task id is filled in after creation
	taskName := "Source audit: " + filename
	if focus != "" {
		taskName += " (" + truncateStr(focus, 20) + ")"
	}

	t, terr := s.m.CreateTaskWithOptions(filename, goal, db.TaskCreateOptions{Name: taskName})
	if terr != nil {
		writeErr(w, 500, "failed to create the task: "+terr.Error())
		return
	}
	// fill in the task id placeholder in goal (the source path depends on the task id).
	goal = fmt.Sprintf(caAuditGoal, t.ID, focusBlock)
	_, _ = s.m.PG().Exec(`UPDATE tasks SET goal=$2 WHERE id=$1`, mustInt64(t.ID), goal)
	// move the source directory: staging → data/tasks/<id>/source.
	dest := filepath.Join(s.m.dir, "tasks", t.ID, "source")
	_ = os.MkdirAll(filepath.Dir(dest), 0o755)
	if rerr := os.Rename(sourcePath, dest); rerr != nil {
		// fall back to copying across filesystems
		if cerr := caCopyDir(sourcePath, dest); cerr != nil {
			writeErr(w, 500, "failed to move the source: "+cerr.Error())
			return
		}
		_ = os.RemoveAll(sourcePath)
	}
	rel := "tasks/" + t.ID + "/source"
	if _, err := s.m.PG().Exec(
		`UPDATE tasks SET audit_mode=true, source_path=$2 WHERE id=$1`, mustInt64(t.ID), rel); err != nil {
		writeErr(w, 500, "failed to mark the audit task: "+err.Error())
		return
	}
	// consumption marker (atomic claim: stops two requests from using the same upload at once).
	res, _ := s.m.PG().Exec(
		`UPDATE code_uploads SET consumed_by=$2 WHERE id=$1 AND consumed_by IS NULL`, b.UploadID, mustInt64(t.ID))
	if n, _ := res.RowsAffected(); n == 0 {
		writeErr(w, 409, "this upload is already used by another task")
		return
	}
	log.Printf("[codeaudit] upload %s → audit task #%s (source %s)", b.UploadID, t.ID, rel)
	s.launchTask(t, goal, false, false)
	writeJSON(w, 201, map[string]any{"task_id": t.ID, "name": taskName, "source": rel})
}

// mustInt64 converts a task id to int64 (always valid on the creation path).
func mustInt64(s string) int64 {
	var n int64
	fmt.Sscan(s, &n)
	return n
}

// caCopyDir copies a directory recursively (fallback for Rename across filesystems).
func caCopyDir(src, dst string) error {
	return filepath.Walk(src, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, rerr := filepath.Rel(src, p)
		if rerr != nil {
			return rerr
		}
		target := filepath.Join(dst, rel)
		if info.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		if !info.Mode().IsRegular() {
			return nil
		}
		in, ierr := os.Open(p)
		if ierr != nil {
			return ierr
		}
		defer in.Close()
		out, oerr := os.OpenFile(target, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o644)
		if oerr != nil {
			return oerr
		}
		defer out.Close()
		_, oerr = io.Copy(out, in)
		return oerr
	})
}
