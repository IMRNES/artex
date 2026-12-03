package server

// noa.go — on-disk observation and cleanup for the experimental "noa context
// compaction" feature.
// Archives are kept under <data>/noa/<session>/ (agent/noa.go); previously the
// platform had zero visibility into them: how long it had been running, how many
// sessions had accumulated, how much disk they used and whether they could be cleaned
// up safely all required logging into the machine and poking around the directory.
// status returns the inventory; cleanup wipes it in one go (experimental data —
// deleting it gives up any ability to trace back, so the front end must confirm).

import (
	"github.com/Autumn-27/artex/server/perm"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"time"
)

type noaSessionStat struct {
	SessionID string `json:"session_id"`
	Files     int    `json:"files"`
	Bytes     int64  `json:"bytes"`
	Modified  string `json:"modified,omitempty"` // RFC3339, the session's most recent write
}

func (s *Server) noaArchiveRoot() string { return filepath.Join(s.m.dir, "noa") }

// GET /api/noa/status
func (s *Server) noaStatus(w http.ResponseWriter, r *http.Request) {
	root := s.noaArchiveRoot()
	resp := map[string]any{
		"enabled":     s.m.NoaCompactionEnabled(),
		"archive_dir": root,
		"sessions":    []noaSessionStat{},
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		// A missing directory means it was never enabled — a normal state, not an error.
		writeJSON(w, 200, resp)
		return
	}
	var sessions []noaSessionStat
	var totalFiles int
	var totalBytes int64
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		st := noaSessionStat{SessionID: e.Name()}
		dir := filepath.Join(root, e.Name())
		_ = filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
			if err != nil || info == nil || info.IsDir() {
				return nil //nolint:nilerr // skip individual unreadable files; they do not affect the overall count
			}
			st.Files++
			st.Bytes += info.Size()
			if mt := info.ModTime(); mt.After(mustParseRFC3339(st.Modified)) {
				st.Modified = mt.Format(time.RFC3339)
			}
			return nil
		})
		if st.Files > 0 {
			sessions = append(sessions, st)
			totalFiles += st.Files
			totalBytes += st.Bytes
		}
	}
	sort.Slice(sessions, func(i, j int) bool { return sessions[i].SessionID < sessions[j].SessionID })
	resp["sessions"] = sessions
	resp["total_sessions"] = len(sessions)
	resp["total_files"] = totalFiles
	resp["total_bytes"] = totalBytes
	writeJSON(w, 200, resp)
}

// POST /api/noa/cleanup — wipe the archive root. Only acts when the root exists; returns the number of bytes freed.
func (s *Server) noaCleanup(w http.ResponseWriter, r *http.Request) {
	root := s.noaArchiveRoot()
	var freed int64
	if entries, err := os.ReadDir(root); err == nil {
		for _, e := range entries {
			if !e.IsDir() {
				continue
			}
			_ = filepath.Walk(filepath.Join(root, e.Name()), func(_ string, info os.FileInfo, err error) error {
				if err == nil && info != nil && !info.IsDir() {
					freed += info.Size()
				}
				return nil
			})
		}
	}
	if err := os.RemoveAll(root); err != nil {
		writeErr(w, 500, "cleanup failed: "+err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "freed_bytes": freed})
}

func mustParseRFC3339(v string) time.Time {
	if v == "" {
		return time.Time{}
	}
	t, err := time.Parse(time.RFC3339, v)
	if err != nil {
		return time.Time{}
	}
	return t
}

// noaRoutes is registered in server.go.
func (s *Server) registerNoaRoutes(mux *apiMux) {
	s.handle(mux, "GET /api/noa/status", perm.Authenticated, s.noaStatus)
	s.handle(mux, "POST /api/noa/cleanup", perm.Authenticated, s.noaCleanup)
}
