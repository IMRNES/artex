package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	pgdb "github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
	"github.com/Autumn-27/artex/server/perm"
)

// POC closed-loop API: library CRUD / batch matching / precise nuclei verification.
// Verification shells out to the host's nuclei (a clear error is returned when it is not installed; conclusions are never faked).

// validateVerifyTarget restricts POC verification targets to http(s). nuclei issues requests
// under any scheme — file:// reads host files directly (self-test vulnerability #2, file:///etc/passwd is readable in practice),
// and gopher:// etc. can even reach the network. Internal/localhost targets are legitimate for a pentest platform, so only the scheme is restricted, with no address blacklist.
func validateVerifyTarget(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return "target must be a URL with a host (e.g. http://target:port)"
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "target only supports http/https (file:// and other schemes are rejected)"
	}
	return ""
}

func (s *Server) pocStore() *pgdb.PocStore {
	pg := s.m.PG()
	if pg == nil {
		return nil
	}
	return pg.Pocs()
}

// GET /api/pocs?q=&limit=&offset=
//
// The response carries the page plus the total row count, so the UI can paginate
// instead of silently showing a truncated library. Bodies are not included: see
// PocSummary.
func (s *Server) pocList(w http.ResponseWriter, r *http.Request) {
	ps := s.pocStore()
	if ps == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	q := r.URL.Query().Get("q")
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 || limit > 500 {
		limit = 50
	}
	offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
	if offset < 0 {
		offset = 0
	}
	pocs, total, err := ps.ListPocs(q, limit, offset)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"pocs": pocs, "total": total, "limit": limit, "offset": offset})
}

// GET /api/pocs/{id} — one POC with its template body. The list endpoint omits
// the body (14708 nuclei YAML documents is 27 MB), so the editor and the
// verifier fetch the single row they need.
func (s *Server) pocGet(w http.ResponseWriter, r *http.Request) {
	ps := s.pocStore()
	if ps == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, 400, "invalid id")
		return
	}
	p, err := ps.GetPoc(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if p == nil {
		writeErr(w, 404, "POC not found")
		return
	}
	writeJSON(w, 200, map[string]any{"poc": p})
}

// POST /api/pocs {title,component,cve,severity,template,source}
func (s *Server) pocCreate(w http.ResponseWriter, r *http.Request) {
	ps := s.pocStore()
	if ps == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	var body struct {
		Title     string `json:"title"`
		Component string `json:"component"`
		CVE       string `json:"cve"`
		Severity  string `json:"severity"`
		Template  string `json:"template"`
		Source    string `json:"source"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "invalid request body")
		return
	}
	if strings.TrimSpace(body.Title) == "" || strings.TrimSpace(body.Component) == "" {
		writeErr(w, 422, "title and component are required")
		return
	}
	if body.Source != "ai" {
		body.Source = "manual"
	}
	p, err := ps.CreatePoc(body.Title, body.Component, body.CVE, body.Severity, body.Template, body.Source)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"poc": p})
}

// PUT /api/pocs/{id}
func (s *Server) pocUpdate(w http.ResponseWriter, r *http.Request) {
	ps := s.pocStore()
	if ps == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, 400, "invalid id")
		return
	}
	var body struct {
		Title     string `json:"title"`
		Component string `json:"component"`
		CVE       string `json:"cve"`
		Severity  string `json:"severity"`
		Template  string `json:"template"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "invalid request body")
		return
	}
	p, err := ps.UpdatePoc(id, body.Title, body.Component, body.CVE, body.Severity, body.Template)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if p == nil {
		writeErr(w, 404, "POC not found")
		return
	}
	writeJSON(w, 200, map[string]any{"poc": p})
}

// DELETE /api/pocs/{id}
func (s *Server) pocDelete(w http.ResponseWriter, r *http.Request) {
	ps := s.pocStore()
	if ps == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, 400, "invalid id")
		return
	}
	if err := ps.DeletePoc(id); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// POST /api/pocs/match {assets:[{target,component}]}
func (s *Server) pocMatch(w http.ResponseWriter, r *http.Request) {
	ps := s.pocStore()
	if ps == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	var body struct {
		Assets []pgdb.PocTargetMatchInput `json:"assets"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4<<20)
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || len(body.Assets) == 0 {
		writeErr(w, 400, "assets is required ([{target,component}])")
		return
	}
	if len(body.Assets) > 2000 {
		body.Assets = body.Assets[:2000]
	}
	matches, total, err := ps.MatchPocs(body.Assets)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"matches": matches, "total": total, "returned": len(matches), "limit": pgdb.PocMatchLimit})
}

// POST /api/pocs/{id}/verify {target}
//
// nuclei lives in the task worker image, not on the panel host: ARTEX_SANDBOX=
// required is the default, and the host has no nuclei at all. So the run happens
// in a sandbox. The panel writes the template into a scratch workspace, the
// runner creates a one-shot sandbox for that workspace, runs nuclei inside it
// with the target as its only egress scope, and the sandbox is deleted after.
//
// A host that does have nuclei and no runner (sandbox=off) still runs it
// locally; that path is unchanged.
func (s *Server) pocVerify(w http.ResponseWriter, r *http.Request) {
	ps := s.pocStore()
	if ps == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, 400, "invalid id")
		return
	}
	var body struct {
		Target string `json:"target"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || strings.TrimSpace(body.Target) == "" {
		writeErr(w, 400, "target is required")
		return
	}
	if msg := validateVerifyTarget(body.Target); msg != "" {
		writeErr(w, 400, msg)
		return
	}
	p, err := ps.GetPoc(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if p == nil {
		writeErr(w, 404, "POC not found")
		return
	}
	if strings.TrimSpace(p.Template) == "" {
		writeErr(w, 422, "POC template is empty")
		return
	}
	tpl := ensureNucleiAuthor(p.Template)

	// Sandbox first: in the default deployment it is the only place nuclei exists.
	if s.sandboxMode == sandbox.ModeRequired {
		matched, res, runErr := s.verifyPocInSandbox(r.Context(), tpl, body.Target)
		if runErr != nil {
			writeErr(w, 503, runErr.Error())
			return
		}
		_ = ps.RecordVerifyResult(id, body.Target, res, matched)
		writeJSON(w, 200, map[string]any{"matched": matched, "result": res})
		return
	}

	nuclei, err := exec.LookPath("nuclei")
	if err != nil {
		writeErr(w, 503, "nuclei is not installed on this host and the sandbox is off (ARTEX_SANDBOX=off); enable the sandbox or install nuclei")
		return
	}
	tmp, err := os.CreateTemp("", "artex-poc-*.yaml")
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.WriteString(tpl); err != nil {
		tmp.Close()
		writeErr(w, 500, err.Error())
		return
	}
	tmp.Close()

	runCtx, cancel := context.WithTimeout(r.Context(), 120*time.Second)
	defer cancel()
	cmd := exec.CommandContext(runCtx, nuclei, "-u", body.Target, "-t", tmp.Name(), "-silent", "-duc")
	var out, errBuf bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errBuf
	runErr := cmd.Run()

	output := strings.TrimSpace(out.String())
	if runErr != nil && output == "" {
		msg := fmt.Sprintf("error: nuclei run failed: %v; stderr: %s", runErr, truncateStr(errBuf.String(), 500))
		_ = ps.RecordVerifyResult(id, body.Target, msg, false)
		writeJSON(w, 200, map[string]any{"matched": false, "result": msg})
		return
	}
	if output != "" {
		res := truncateStr("matched: "+output, 4000)
		_ = ps.RecordVerifyResult(id, body.Target, res, true)
		writeJSON(w, 200, map[string]any{"matched": true, "result": res})
		return
	}
	res := "not_matched"
	_ = ps.RecordVerifyResult(id, body.Target, res, false)
	writeJSON(w, 200, map[string]any{"matched": false, "result": res})
}

// verifyPocInSandbox runs one nuclei template against one target inside a
// throwaway sandbox and returns whether it hit.
//
// The sandbox gets its own task identity ("poc-verify-<random>") and workspace so
// it never touches a running task's container or files, and its egress scope is
// the target's host alone — a verify run is not a task, so it has no approved
// scope to inherit.
func (s *Server) verifyPocInSandbox(ctx context.Context, tpl, target string) (matched bool, result string, err error) {
	if s.sandboxClient == nil {
		return false, "", fmt.Errorf("sandbox is required but no runner client is configured (set ARTEX_RUNNER_URL and ARTEX_RUNNER_TOKEN)")
	}
	if err := s.checkSandboxReady(ctx); err != nil {
		return false, "", err
	}
	var nonce [8]byte
	if _, rerr := rand.Read(nonce[:]); rerr != nil {
		return false, "", fmt.Errorf("generate verify id: %w", rerr)
	}
	taskID := "poc-verify-" + hex.EncodeToString(nonce[:])
	taskDir := filepath.Join(s.m.dir, "tasks", taskID)
	if err := os.MkdirAll(taskDir, 0o775); err != nil {
		return false, "", fmt.Errorf("create verify workspace: %w", err)
	}
	defer os.RemoveAll(taskDir)

	tplName := "poc.yaml"
	// 0664, like every other file in a task workspace: the runner runs as its own
	// uid in the panel's group and rewrites the workspace after the command, so a
	// file only the panel can write fails the pull with EACCES. The panel's umask
	// is 002, and 0644 here ignored it and produced exactly that.
	if err := os.WriteFile(filepath.Join(taskDir, tplName), []byte(tpl), 0o664); err != nil {
		return false, "", fmt.Errorf("stage template: %w", err)
	}

	scopeDomain := ""
	if u, perr := url.Parse(target); perr == nil {
		scopeDomain = u.Hostname()
	}
	runCtx, cancel := context.WithTimeout(ctx, 150*time.Second)
	defer cancel()
	resp, execErr := s.sandboxClient.Exec(runCtx, taskID, sandbox.ExecRequest{
		Argv:         []string{"nuclei", "-u", target, "-t", "/workspace/" + tplName, "-silent", "-duc"},
		Workdir:      "/workspace",
		TimeoutMS:    120000,
		ScopeDomains: []string{scopeDomain},
	})
	// The workspace and the sandbox are per-verify scratch space; neither may
	// outlive the request. Delete runs on its own deadline because runCtx may
	// already be cancelled by a timeout.
	stopCtx, stopCancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
	defer stopCancel()
	if _, derr := s.sandboxClient.Delete(stopCtx, taskID); derr != nil && !errors.Is(derr, sandbox.ErrNotFound) {
		log.Printf("[poc] verify sandbox %s cleanup: %v", taskID, derr)
	}
	if execErr != nil {
		return false, "", fmt.Errorf("sandbox exec failed: %w", execErr)
	}
	out := strings.TrimSpace(resp.Stdout)
	if resp.TimedOut {
		return false, "error: nuclei run timed out in the sandbox", nil
	}
	if out != "" {
		return true, truncateStr("matched: "+out, 4000), nil
	}
	if resp.ExitCode != 0 {
		stderr := strings.TrimSpace(resp.Stderr)
		if strings.Contains(stderr, "no templates provided") {
			return false, "error: nuclei rejected the template (it is not a valid runnable template)", nil
		}
		return false, truncateStr(fmt.Sprintf("error: nuclei exited %d: %s", resp.ExitCode, stderr), 2000), nil
	}
	return false, "not_matched", nil
}

// ensureNucleiAuthor injects `author` into the info block when missing —
// nuclei v3 refuses to load templates without it ("no templates provided").
//
// The check is anchored to an indented key inside info: matching a bare
// `^author:` anywhere in the file reported "already present" for the `author:`
// of a top-level block, and — worse — injected a second `author:` into every
// template that already had one, producing YAML nuclei rejects outright with
// `mapping key "author" already defined`. It now looks for the key at the
// indentation a child of info: actually uses.
func ensureNucleiAuthor(tpl string) string {
	if nucleiAuthorRe.MatchString(tpl) {
		return tpl
	}
	idx := strings.Index(tpl, "info:")
	if idx < 0 {
		return tpl
	}
	rest := tpl[idx+len("info:"):]
	nl := strings.Index(rest, "\n")
	if nl < 0 {
		return tpl + "\n  author: artex\n"
	}
	return tpl[:idx+len("info:")+nl+1] + "  author: artex\n" + rest[nl+1:]
}

// nucleiAuthorRe matches an `author:` key indented at least one level, i.e. a
// field of info: rather than a top-level key.
var nucleiAuthorRe = regexp.MustCompile(`(?m)^[ 	]+author:`)

func (s *Server) registerPocRoutes(mux *apiMux) {
	s.handle(mux, "GET /api/pocs", perm.Authenticated, s.pocList)
	s.handle(mux, "GET /api/pocs/{id}", perm.Authenticated, s.pocGet)
	s.handle(mux, "POST /api/pocs", perm.Authenticated, s.pocCreate)
	s.handle(mux, "PUT /api/pocs/{id}", perm.Authenticated, s.pocUpdate)
	s.handle(mux, "DELETE /api/pocs/{id}", perm.Authenticated, s.pocDelete)
	s.handle(mux, "POST /api/pocs/match", perm.Authenticated, s.pocMatch)
	s.handle(mux, "POST /api/pocs/{id}/verify", perm.Authenticated, s.pocVerify)
}
