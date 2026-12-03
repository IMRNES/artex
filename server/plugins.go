package server

// plugins.go — plugin centre (portable subset of the sentinel plugin-center, MIT).
// The full sentinel version includes Docker image delivery + VPS plugin-host + iframe
// front end; this version is trimmed for single-machine internal-network deployment:
// a plugin = a zip (plugin.json manifest + arbitrary files), uploaded and extracted
// to <data>/plugins/<id>/; the manifest declares capabilities and mcp servers; when
// enabled, the mcp servers are written to the mcp_servers table as
// plugin-<id>-<name> (stdio relative commands resolve to absolute paths inside the
// plugin directory) and removed on disable/delete — tools attach to the agent through
// the existing MCP path.
// Not implemented (recorded honestly): VPS remote hosting, Docker image builds,
// plugin-provided iframe UI.

import (
	"archive/zip"
	"encoding/json"
	"fmt"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/server/perm"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
)

type pluginManifest struct {
	Name         string   `json:"name"`
	Description  string   `json:"description"`
	Capabilities []string `json:"capabilities"`
	MCP          []struct {
		Name      string            `json:"name"`
		Transport string            `json:"transport"` // stdio / http / sse
		Command   string            `json:"command"`
		Args      []string          `json:"args"`
		Env       map[string]string `json:"env"`
		URL       string            `json:"url"`
		Insecure  bool              `json:"insecure"`
	} `json:"mcp"`
}

type pluginEntry struct {
	ID           string   `json:"id"`
	Name         string   `json:"name"`
	Description  string   `json:"description"`
	Capabilities []string `json:"capabilities"`
	Enabled      bool     `json:"enabled"`
	Dir          string   `json:"dir"`
}

func (s *Server) pluginsRoot() string { return filepath.Join(s.m.dir, "plugins") }

func (s *Server) loadPlugins() []pluginEntry {
	var out []pluginEntry
	if s.m.pg == nil {
		return out
	}
	if v, ok, _ := s.m.pg.GetSetting("plugins"); ok && v != "" {
		_ = json.Unmarshal([]byte(v), &out)
	}
	return out
}

func (s *Server) savePlugins(list []pluginEntry) error {
	b, _ := json.Marshal(list)
	return s.m.pg.SetSetting("plugins", string(b))
}

func (s *Server) registerPluginRoutes(mux *apiMux) {
	s.handle(mux, "GET /api/plugins", perm.Authenticated, s.pluginsList)
	s.handle(mux, "POST /api/plugins", perm.Authenticated, s.pluginsUpload)
	s.handle(mux, "PUT /api/plugins/{id}", perm.Authenticated, s.pluginsToggle)
	s.handle(mux, "DELETE /api/plugins/{id}", perm.Authenticated, s.pluginsDelete)
}

func (s *Server) pluginsList(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]any{"items": s.loadPlugins(), "root": s.pluginsRoot()})
}

// pluginsUpload accepts a zip: plugin.json sits in the root or in a single-level subdirectory.
func (s *Server) pluginsUpload(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 64<<20)
	if err := r.ParseMultipartForm(32 << 20); err != nil {
		writeErr(w, 400, "failed to parse upload: "+err.Error())
		return
	}
	f, hdr, err := r.FormFile("package")
	if err != nil {
		writeErr(w, 400, "missing package file field")
		return
	}
	defer f.Close()
	zr, err := zip.NewReader(&readerAt{r: f}, hdr.Size)
	if err != nil {
		writeErr(w, 400, "not a valid zip")
		return
	}
	// Find the manifest prefix (root or one level of subdirectory)
	var prefix string
	var manifest *pluginManifest
	for _, zf := range zr.File {
		name := zf.Name
		if base := filepath.Base(name); base == "plugin.json" {
			depth := strings.Count(strings.TrimSuffix(name, "/"), "/")
			if depth <= 1 {
				prefix = strings.TrimSuffix(strings.TrimSuffix(name, "plugin.json"), "/")
				prefix = strings.TrimSuffix(prefix, "/") + "/"
				rc, oerr := zf.Open()
				if oerr != nil {
					continue
				}
				b, _ := io.ReadAll(io.LimitReader(rc, 1<<20))
				rc.Close()
				var m pluginManifest
				if json.Unmarshal(b, &m) == nil {
					manifest = &m
				}
			}
		}
	}
	if manifest == nil || strings.TrimSpace(manifest.Name) == "" {
		writeErr(w, 400, "no plugin.json with a name found in the archive (root directory or one level of subdirectory)")
		return
	}
	id := slugDoctrine(manifest.Name)
	list := s.loadPlugins()
	for _, p := range list {
		if p.ID == id {
			writeErr(w, 409, "a plugin with the same name already exists: "+id)
			return
		}
	}
	dir := filepath.Join(s.pluginsRoot(), id)
	_ = os.RemoveAll(dir)
	if err := extractZip(zr, dir, prefix); err != nil {
		writeErr(w, 500, "extraction failed: "+err.Error())
		return
	}
	entry := pluginEntry{
		ID: id, Name: manifest.Name, Description: manifest.Description,
		Capabilities: manifest.Capabilities, Enabled: false, Dir: dir,
	}
	list = append(list, entry)
	if err := s.savePlugins(list); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, entry)
}

// pluginsToggle enables/disables: enable = sync mcp_servers rows from the manifest; disable = remove the corresponding rows.
func (s *Server) pluginsToggle(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var body struct{ Enabled bool }
	if err := decode(w, r, &body); err != nil {
		writeErr(w, 400, "invalid request body")
		return
	}
	list := s.loadPlugins()
	idx := -1
	for i, p := range list {
		if p.ID == id {
			idx = i
		}
	}
	if idx < 0 {
		writeErr(w, 404, "plugin does not exist")
		return
	}
	if body.Enabled {
		if err := s.syncPluginMCP(list[idx]); err != nil {
			writeErr(w, 500, "failed to register MCP: "+err.Error())
			return
		}
	} else {
		s.removePluginMCP(id)
	}
	list[idx].Enabled = body.Enabled
	_ = s.savePlugins(list)
	writeJSON(w, 200, list[idx])
}

func (s *Server) pluginsDelete(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	list := s.loadPlugins()
	var out []pluginEntry
	for _, p := range list {
		if p.ID == id {
			s.removePluginMCP(id)
			_ = os.RemoveAll(p.Dir)
			continue
		}
		out = append(out, p)
	}
	if len(out) == len(list) {
		writeErr(w, 404, "plugin does not exist")
		return
	}
	_ = s.savePlugins(out)
	writeJSON(w, 200, map[string]any{"ok": true})
}

// syncPluginMCP writes mcp_servers from the manifest (name=plugin-<id>-<srv>, idempotent upsert).
func (s *Server) syncPluginMCP(p pluginEntry) error {
	mf, err := readPluginManifest(p.Dir)
	if err != nil {
		return err
	}
	existing, _ := s.m.pg.ListMCP()
	byName := map[string]int64{}
	for _, m := range existing {
		byName[m.Name] = m.ID
	}
	for _, srv := range mf.MCP {
		if srv.Name == "" {
			continue
		}
		name := fmt.Sprintf("plugin-%s-%s", p.ID, srv.Name)
		cmd := srv.Command
		if srv.Transport == "stdio" && cmd != "" && !filepath.IsAbs(cmd) {
			cmd = filepath.Join(p.Dir, cmd)
		}
		args, _ := json.Marshal(srv.Args)
		env, _ := json.Marshal(srv.Env)
		row := db.MCPServer{
			Name: name, Transport: srv.Transport, Command: cmd,
			Args: args, Env: env, URL: srv.URL, Enabled: true, Insecure: srv.Insecure,
		}
		if id, ok := byName[name]; ok {
			row.ID = id
		}
		if _, err := s.m.pg.SaveMCP(&row); err != nil {
			return err
		}
	}
	return nil
}

func (s *Server) removePluginMCP(id string) {
	existing, _ := s.m.pg.ListMCP()
	prefix := fmt.Sprintf("plugin-%s-", id)
	for _, m := range existing {
		if strings.HasPrefix(m.Name, prefix) {
			_ = s.m.pg.DeleteMCP(m.ID)
		}
	}
}

func readPluginManifest(dir string) (*pluginManifest, error) {
	b, err := os.ReadFile(filepath.Join(dir, "plugin.json"))
	if err != nil {
		return nil, fmt.Errorf("plugin directory is missing plugin.json")
	}
	var m pluginManifest
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, fmt.Errorf("failed to parse plugin.json: %v", err)
	}
	return &m, nil
}

func extractZip(zr *zip.Reader, dest, prefix string) error {
	for _, zf := range zr.File {
		name := strings.TrimPrefix(zf.Name, prefix)
		if name == "" {
			continue
		}
		if strings.Contains(name, "..") {
			continue // prevent path traversal
		}
		target := filepath.Join(dest, filepath.FromSlash(name))
		if zf.FileInfo().IsDir() {
			_ = os.MkdirAll(target, 0o755)
			continue
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return err
		}
		rc, err := zf.Open()
		if err != nil {
			return err
		}
		out, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
		if err != nil {
			rc.Close()
			return err
		}
		_, err = io.Copy(out, io.LimitReader(rc, 100<<20))
		rc.Close()
		out.Close()
		if err != nil {
			return err
		}
	}
	return nil
}

type readerAt struct {
	r    io.Reader
	buf  []byte
	done bool
}

func (ra *readerAt) ReadAt(p []byte, off int64) (int, error) {
	// multipart files do not support random access; read everything into the cache on the first call (zip.NewReader calls ReadAt repeatedly).
	if !ra.done {
		b, err := io.ReadAll(ra.r)
		if err != nil && err != io.EOF {
			return 0, err
		}
		ra.buf, ra.done = b, true
	}
	if off >= int64(len(ra.buf)) {
		return 0, io.EOF
	}
	n := copy(p, ra.buf[off:])
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}
