package server

import (
	"context"
	"fmt"
	"log"
	"net"
	"net/http"
	neturl "net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

const (
	caCloneTimeout = 2 * time.Minute
)

var publicGitHosts = map[string]bool{
	"github.com":    true,
	"gitlab.com":    true,
	"bitbucket.org": true,
	"codeberg.org":  true,
	"gitea.com":     true,
	"git.sr.ht":     true,
}

// isPublicGitHost reports whether host is a known public git forge.
func isPublicGitHost(host string) bool {
	return publicGitHosts[strings.ToLower(strings.TrimSpace(host))]
}

// parsePublicGitRepoURL validates and canonicalizes an HTTPS public git repository URL.
// It rejects non-HTTPS schemes, embedded credentials, option-like strings, loopback/private
// IP literals, and URLs without an owner/repo path.
func parsePublicGitRepoURL(raw string) (canonicalURL, repoSlug string, ok bool) {
	s := strings.TrimSpace(strings.Trim(raw, ".,;:()[]<>\"'"))
	if s == "" || strings.HasPrefix(s, "-") {
		return "", "", false
	}
	u, err := neturl.Parse(s)
	if err != nil || !strings.EqualFold(u.Scheme, "https") {
		return "", "", false
	}
	if u.User != nil {
		return "", "", false
	}
	host := strings.ToLower(u.Hostname())
	if host == "" || host == "localhost" || strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".internal") {
		return "", "", false
	}
	if ip := net.ParseIP(host); ip != nil {
		if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() {
			return "", "", false
		}
	}

	path := strings.Trim(u.Path, "/")
	if path == "" {
		return "", "", false
	}
	parts := strings.Split(path, "/")
	if len(parts) < 2 {
		return "", "", false
	}
	owner, repo := parts[0], parts[1]
	hasGitSuffix := strings.HasSuffix(strings.ToLower(path), ".git")
	if !isPublicGitHost(host) && !hasGitSuffix {
		return "", "", false
	}
	repo = strings.TrimSuffix(repo, ".git")
	if owner == "" || repo == "" || strings.Contains(owner, "..") || strings.Contains(repo, "..") {
		return "", "", false
	}
	// Accept either owner/repo (optionally with trailing .git or /tree/...) for known hosts,
	// or exact multi-segment *.git URLs for other public hosts.
	var canonPath string
	if isPublicGitHost(host) {
		canonPath = "/" + owner + "/" + repo + ".git"
	} else {
		canonPath = "/" + path
		if !strings.HasSuffix(strings.ToLower(canonPath), ".git") {
			canonPath += ".git"
		}
	}
	canonicalURL = "https://" + u.Host + canonPath
	repoSlug = caSanitizeName(owner + "-" + repo)
	return canonicalURL, repoSlug, true
}

// findPublicGitRepoURL extracts the first valid public git repo URL found in free text.
func findPublicGitRepoURL(text string) (canonicalURL, repoSlug string, ok bool) {
	for _, tok := range strings.Fields(text) {
		if c, slug, match := parsePublicGitRepoURL(tok); match {
			return c, slug, true
		}
	}
	return "", "", false
}

// caClonePublicRepo shallow-clones a public HTTPS git repository into dest safely:
// disables terminal prompts, symlinks, and git hooks; removes .git afterwards;
// and enforces the same file-count and total-byte caps as ZIP extraction.
func caClonePublicRepo(ctx context.Context, rawURL, dest string) (files, total int64, entries []string, err error) {
	canonURL, _, ok := parsePublicGitRepoURL(rawURL)
	if !ok {
		return 0, 0, nil, fmt.Errorf("unsupported or unsafe git repository URL (only public https:// repos are allowed)")
	}
	if _, err := exec.LookPath("git"); err != nil {
		return 0, 0, nil, fmt.Errorf("git is not installed on the server")
	}
	if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
		return 0, 0, nil, err
	}
	_ = os.RemoveAll(dest)

	cloneCtx, cancel := context.WithTimeout(ctx, caCloneTimeout)
	defer cancel()

	cmd := exec.CommandContext(cloneCtx, "git",
		"-c", "core.symlinks=false",
		"-c", "core.hooksPath=/dev/null",
		"-c", "protocol.file.allow=never",
		"clone",
		"--depth=1",
		"--single-branch",
		"--no-tags",
		"--",
		canonURL,
		dest,
	)
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0", "LC_ALL=C")
	out, cerr := cmd.CombinedOutput()
	if cerr != nil {
		_ = os.RemoveAll(dest)
		msg := strings.TrimSpace(string(out))
		if len(msg) > 400 {
			msg = msg[:400]
		}
		if msg != "" {
			return 0, 0, nil, fmt.Errorf("git clone failed: %s", msg)
		}
		return 0, 0, nil, fmt.Errorf("git clone failed: %w", cerr)
	}

	// Remove .git metadata: static audit only needs the checked-out source tree.
	_ = os.RemoveAll(filepath.Join(dest, ".git"))

	top := map[string]bool{}
	walkErr := filepath.Walk(dest, func(p string, info os.FileInfo, werr error) error {
		if werr != nil {
			return nil
		}
		if p == dest {
			return nil
		}
		rel, rerr := filepath.Rel(dest, p)
		if rerr != nil {
			return nil
		}
		rel = filepath.ToSlash(rel)
		if i := strings.IndexByte(rel, '/'); i > 0 {
			top[rel[:i]] = true
		} else {
			top[rel] = true
		}
		if info.IsDir() {
			return nil
		}
		if info.Mode()&os.ModeSymlink != 0 || info.Mode()&os.ModeDevice != 0 || info.Mode()&os.ModeNamedPipe != 0 {
			_ = os.Remove(p)
			return nil
		}
		files++
		total += info.Size()
		if files > caMaxExtractFiles {
			return fmt.Errorf("repository exceeds the %d file cap", caMaxExtractFiles)
		}
		if total > caMaxExtractBytes {
			return fmt.Errorf("repository exceeds the %d GiB size cap", caMaxExtractBytes>>30)
		}
		return nil
	})
	if walkErr != nil {
		_ = os.RemoveAll(dest)
		return 0, 0, nil, walkErr
	}
	if files == 0 {
		_ = os.RemoveAll(dest)
		return 0, 0, nil, fmt.Errorf("cloned repository contains no readable files")
	}
	for k := range top {
		if len(entries) < 20 {
			entries = append(entries, k)
		}
	}
	return files, total, entries, nil
}

// POST /api/codeaudit/clone — {url} shallow-clones a public git repo into code_uploads staging.
func (s *Server) caClone(w http.ResponseWriter, r *http.Request) {
	s.ensureCodeAuditTables()
	var b struct {
		URL string `json:"url"`
	}
	if err := decodeJSONBody(r, &b); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	canonURL, slug, ok := parsePublicGitRepoURL(b.URL)
	if !ok {
		writeErr(w, 400, "invalid public git repository URL (use https://github.com/owner/repo or an https://.../*.git URL)")
		return
	}

	id := newUploadID()
	dir := filepath.Join(s.m.dir, caUploadDir, id)
	sourceDir := filepath.Join(dir, "source")
	files, total, entries, err := caClonePublicRepo(r.Context(), canonURL, sourceDir)
	if err != nil {
		_ = os.RemoveAll(dir)
		writeErr(w, 400, err.Error())
		return
	}

	label := slug + ".git"
	_, _ = s.m.PG().Exec(
		`INSERT INTO code_uploads (id, filename, zip_path, source_path, file_count, total_bytes)
		 VALUES ($1,$2,$3,$4,$5,$6)`,
		id, label, canonURL, sourceDir, files, total)
	log.Printf("[codeaudit] clone %s ← %s (%d files / %.1f MB)", id, canonURL, files, float64(total)/(1<<20))
	writeJSON(w, 201, caUploadDTO{
		ID:         id,
		Filename:   label,
		FileCount:  files,
		TotalBytes: total,
		Entries:    entries,
		CreatedAt:  time.Now().Format("01-02 15:04"),
	})
}
