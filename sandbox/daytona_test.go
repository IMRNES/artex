package sandbox

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeDaytona is a control-plane + toolbox stub.
//
// One server serves both: the control plane answers /sandbox*, and each
// sandbox's toolbox answers /files* and /process*, addressed by the prefix the
// fake puts in toolboxProxyUrl. That mirrors the real layout closely enough to
// exercise URL construction, which is where most of this backend's bugs would
// live.
type fakeDaytona struct {
	t         *testing.T
	key       string
	mu        sync.Mutex
	sandboxes map[string]*fakeSandbox
	created   int
	deleted   []string
	stopped   []string
	// uploads counts /files/upload calls per remote path, so a test can assert
	// a push skipped what the sandbox already holds.
	uploads map[string]int
	// downloads counts /files/download calls per remote path.
	downloads map[string]int
	// emitMeta makes the /files listing carry size + modifiedAt like the real
	// toolbox does, so the pull's unchanged-remote check can be exercised.
	emitMeta bool

	// createState is the state the next created sandbox reports before it
	// flips to started; empty means started immediately.
	createState string
	// listNextCursor is echoed in the next list response, exercising pagination.
	listNextCursor string
	// execFunc answers /process/execute.
	execFunc func(sb *fakeSandbox, body map[string]any) (int, string)
	// failToolbox makes every toolbox call 500.
	failToolbox bool
	// createBody records the last POST /sandbox body, so a test can assert on the
	// exact create request.
	createBody map[string]any
}

type fakeSandbox struct {
	id       string
	state    string
	labels   map[string]string
	allow    string
	domains  string
	blockAll bool
	// noToolboxURL makes the list endpoint report no toolbox URL, the shape of a
	// sandbox that failed before its toolbox came up.
	noToolboxURL bool
	// files is the sandbox filesystem: path -> content.
	files map[string]string
	// modTimes is the remote modifiedAt of a path when emitMeta is on.
	modTimes map[string]string
	// dirs records created directories.
	dirs map[string]bool
}

func newFakeDaytona(t *testing.T) (*fakeDaytona, *httptest.Server) {
	t.Helper()
	f := &fakeDaytona{t: t, key: "test-key", sandboxes: map[string]*fakeSandbox{}, uploads: map[string]int{}, downloads: map[string]int{}}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	return f, srv
}

func (f *fakeDaytona) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if got := r.Header.Get("Authorization"); got != "Bearer "+f.key {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()

	// Toolbox routes are prefixed with the sandbox id.
	if id, rest, ok := cutToolbox(r.URL.Path); ok {
		sb := f.sandboxes[id]
		if sb == nil {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if f.failToolbox {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		f.serveToolbox(w, r, sb, rest)
		return
	}

	switch {
	case r.URL.Path == "/sandbox" && r.Method == http.MethodPost:
		var body map[string]any
		json.NewDecoder(r.Body).Decode(&body)
		f.createBody = body
		f.created++
		id := "sb-" + string(rune('a'+f.created-1))
		state := "started"
		if f.createState != "" {
			state = f.createState
			f.createState = ""
		}
		labels := map[string]string{}
		if l, ok := body["labels"].(map[string]any); ok {
			for k, v := range l {
				labels[k], _ = v.(string)
			}
		}
		sb := &fakeSandbox{
			id:       id,
			state:    state,
			labels:   labels,
			files:    map[string]string{},
			modTimes: map[string]string{},
			dirs:     map[string]bool{},
			allow:    str(body["networkAllowList"]),
			domains:  str(body["domainAllowList"]),
			blockAll: body["networkBlockAll"] == true,
		}
		f.sandboxes[id] = sb
		json.NewEncoder(w).Encode(map[string]any{
			"id":              id,
			"state":           state,
			"toolboxProxyUrl": "http://" + r.Host + "/toolbox",
		})
	case r.URL.Path == "/sandbox" && r.Method == http.MethodGet:
		// The real API takes the label filter as a JSON object and paginates with
		// a cursor. The fake honours both so Recover's parsing is exercised.
		var want map[string]string
		if raw := r.URL.Query().Get("labels"); raw != "" {
			if err := json.Unmarshal([]byte(raw), &want); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
		}
		var items []map[string]any
		for _, sb := range f.sandboxes {
			match := true
			for k, v := range want {
				if sb.labels[k] != v {
					match = false
					break
				}
			}
			if !match {
				continue
			}
			url := "http://" + r.Host + "/toolbox"
			if sb.noToolboxURL {
				url = ""
			}
			items = append(items, map[string]any{
				"id": sb.id, "state": sb.state, "labels": sb.labels,
				"toolboxProxyUrl": url,
			})
		}
		resp := map[string]any{"items": items}
		if f.listNextCursor != "" {
			resp["nextCursor"] = f.listNextCursor
		}
		json.NewEncoder(w).Encode(resp)
	case strings.HasPrefix(r.URL.Path, "/sandbox/"):
		id := strings.TrimPrefix(r.URL.Path, "/sandbox/")
		action := ""
		if i := strings.Index(id, "/"); i >= 0 {
			id, action = id[:i], id[i+1:]
		}
		sb := f.sandboxes[id]
		if sb == nil {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		switch {
		case action == "" && r.Method == http.MethodGet:
			json.NewEncoder(w).Encode(map[string]any{
				"id": sb.id, "state": sb.state,
				"toolboxProxyUrl": "http://" + r.Host + "/toolbox",
			})
		case action == "" && r.Method == http.MethodDelete:
			delete(f.sandboxes, id)
			f.deleted = append(f.deleted, id)
			w.WriteHeader(http.StatusNoContent)
		case action == "stop":
			sb.state = "stopped"
			f.stopped = append(f.stopped, id)
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

// cutToolbox splits /toolbox/<id>/<rest> into id and rest.
func cutToolbox(p string) (id, rest string, ok bool) {
	trimmed, found := strings.CutPrefix(p, "/toolbox/")
	if !found {
		return "", "", false
	}
	id, rest, _ = strings.Cut(trimmed, "/")
	return id, "/" + rest, true
}

func (f *fakeDaytona) serveToolbox(w http.ResponseWriter, r *http.Request, sb *fakeSandbox, p string) {
	switch {
	case p == "/process/execute" && r.Method == http.MethodPost:
		var body map[string]any
		json.NewDecoder(r.Body).Decode(&body)
		code, out := 0, ""
		if f.execFunc != nil {
			code, out = f.execFunc(sb, body)
		}
		json.NewEncoder(w).Encode(map[string]any{"exitCode": code, "result": out})
	case p == "/files/folder" && r.Method == http.MethodPost:
		dir := r.URL.Query().Get("path")
		if r.URL.Query().Get("mode") == "" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if sb.dirs[dir] {
			w.WriteHeader(http.StatusConflict)
			return
		}
		sb.dirs[dir] = true
		w.WriteHeader(http.StatusCreated)
	case p == "/files" && r.Method == http.MethodGet:
		dir := r.URL.Query().Get("path")
		if dir != "/workspace" && !sb.dirs[dir] && !f.hasFilesUnder(sb, dir) {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		var entries []map[string]any
		seen := map[string]bool{}
		prefix := strings.TrimSuffix(dir, "/") + "/"
		for path := range sb.files {
			if !strings.HasPrefix(path, prefix) {
				continue
			}
			rel := strings.TrimPrefix(path, prefix)
			name := strings.SplitN(rel, "/", 2)[0]
			if seen[name] {
				continue
			}
			seen[name] = true
			entry := map[string]any{
				"name":  name,
				"isDir": strings.Contains(rel, "/"),
			}
			if f.emitMeta && !strings.Contains(rel, "/") {
				entry["size"] = len(sb.files[path])
				if mt, ok := sb.modTimes[path]; ok {
					entry["modifiedAt"] = mt
				}
			}
			entries = append(entries, entry)
		}
		for d := range sb.dirs {
			if !strings.HasPrefix(d, prefix) {
				continue
			}
			rel := strings.TrimPrefix(d, prefix)
			if strings.Contains(rel, "/") || seen[rel] {
				continue
			}
			seen[rel] = true
			entries = append(entries, map[string]any{"name": rel, "isDir": true})
		}
		json.NewEncoder(w).Encode(entries)
	case p == "/files/download" && r.Method == http.MethodGet:
		dlPath := r.URL.Query().Get("path")
		f.downloads[dlPath]++
		if _, isDir := sb.dirs[dlPath]; isDir {
			// The real toolbox refuses to download a directory; a client that
			// mis-read isDir hits exactly this 400.
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		data, ok := sb.files[dlPath]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		io.WriteString(w, data)
	case p == "/files/upload" && r.Method == http.MethodPost:
		path := r.URL.Query().Get("path")
		f.uploads[path]++
		if err := r.ParseMultipartForm(1 << 20); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		fh, _, err := r.FormFile("file")
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		defer fh.Close()
		data, _ := io.ReadAll(fh)
		sb.files[path] = string(data)
		if f.emitMeta {
			sb.modTimes[path] = time.Now().UTC().Format(time.RFC3339Nano)
		}
		json.NewEncoder(w).Encode(map[string]any{"ok": true})
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func (f *fakeDaytona) hasFilesUnder(sb *fakeSandbox, dir string) bool {
	prefix := strings.TrimSuffix(dir, "/") + "/"
	for p := range sb.files {
		if strings.HasPrefix(p, prefix) {
			return true
		}
	}
	return false
}

func str(v any) string {
	s, _ := v.(string)
	return s
}

func newTestDaytona(t *testing.T, f *fakeDaytona, srv *httptest.Server) *DaytonaBackend {
	t.Helper()
	b, err := NewDaytonaBackend(DaytonaConfig{
		APIURL:        srv.URL,
		APIKey:        f.key,
		Snapshot:      "artex-worker",
		WorkspaceRoot: t.TempDir(),
	})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestDaytonaRequiresKeyAndSnapshot(t *testing.T) {
	if _, err := NewDaytonaBackend(DaytonaConfig{Snapshot: "s"}); err == nil {
		t.Fatal("missing API key accepted")
	}
	if _, err := NewDaytonaBackend(DaytonaConfig{APIKey: "k"}); err == nil {
		t.Fatal("missing snapshot accepted")
	}
	if _, err := NewDaytonaBackend(DaytonaConfig{APIKey: "k", Snapshot: "s", AutoDeleteMinutes: 5}); err == nil {
		t.Fatal("non-zero auto-delete accepted; stopped sandboxes would leak")
	}
	// Daytona answers "Cannot specify Sandbox resources when using a snapshot"
	// with HTTP 400, so sizing configured here fails every exec and reads to the
	// agent as a broken backend. Refuse it at startup instead.
	for _, cfg := range []DaytonaConfig{
		{APIKey: "k", Snapshot: "s", CPU: 2},
		{APIKey: "k", Snapshot: "s", MemoryGiB: 4},
		{APIKey: "k", Snapshot: "s", DiskGiB: 10},
	} {
		if _, err := NewDaytonaBackend(cfg); err == nil {
			t.Fatalf("resource sizing accepted alongside a snapshot: %+v", cfg)
		}
	}
}

// A create request must carry no cpu/memory/disk fields: the snapshot owns the
// sizing, and Daytona rejects a request that names both.
func TestDaytonaCreateOmitsResourceSizing(t *testing.T) {
	f, srv := newFakeDaytona(t)
	b := newTestDaytona(t, f, srv)
	if _, err := b.Exec(context.Background(), "1", ExecRequest{Argv: []string{"true"}, TimeoutMS: 5000}); err != nil {
		t.Fatalf("exec: %v", err)
	}
	if f.createBody == nil {
		t.Fatal("no create request recorded")
	}
	for _, k := range []string{"cpu", "memory", "disk"} {
		if _, ok := f.createBody[k]; ok {
			t.Fatalf("create body carried %q alongside the snapshot: %v", k, f.createBody)
		}
	}
}

func TestDaytonaPingRefusesBadKey(t *testing.T) {
	f, srv := newFakeDaytona(t)
	b := newTestDaytona(t, f, srv)
	b.cfg.APIKey = "wrong"
	if err := b.Ping(context.Background()); err == nil {
		t.Fatal("bad API key accepted")
	}
	if err := newTestDaytona(t, f, srv).Ping(context.Background()); err != nil {
		t.Fatalf("valid key rejected: %v", err)
	}
}

func TestDaytonaExecSplitsStreamsAndCreatesSandboxOnce(t *testing.T) {
	f, srv := newFakeDaytona(t)
	b := newTestDaytona(t, f, srv)

	var nonceSeen string
	f.execFunc = func(sb *fakeSandbox, body map[string]any) (int, string) {
		// Recover the nonce from the emitted script, the way a real shell would.
		script, _ := body["command"].(string)
		i := strings.Index(script, "printf '\\n")
		if i < 0 {
			t.Errorf("script has no stderr separator: %q", script)
			return 1, ""
		}
		rest := script[i+len("printf '\\n"):]
		nonceSeen = strings.SplitN(rest, "STDERR", 2)[0]
		return 0, "hello\n\n" + nonceSeen + "STDERR\nwarning\n"
	}

	ws := filepath.Join(b.cfg.WorkspaceRoot, "task-1")
	if err := os.MkdirAll(ws, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ws, "in.txt"), []byte("payload"), 0o644); err != nil {
		t.Fatal(err)
	}

	resp, err := b.Exec(context.Background(), "task-1", ExecRequest{Argv: []string{"echo", "hi"}, TimeoutMS: 5000})
	if err != nil {
		t.Fatalf("exec: %v", err)
	}
	if resp.Stdout != "hello\n" {
		t.Errorf("stdout = %q, want %q", resp.Stdout, "hello\n")
	}
	if resp.Stderr != "warning\n" {
		t.Errorf("stderr = %q, want %q", resp.Stderr, "warning\n")
	}
	if resp.ExitCode != 0 {
		t.Errorf("exit = %d", resp.ExitCode)
	}
	if f.created != 1 {
		t.Errorf("created %d sandboxes, want 1", f.created)
	}
	// The workspace was pushed before the command ran.
	if got := f.sandboxes["sb-a"].files["/workspace/in.txt"]; got != "payload" {
		t.Errorf("workspace not pushed: %q", got)
	}
	// A second exec reuses the sandbox.
	if _, err := b.Exec(context.Background(), "task-1", ExecRequest{Argv: []string{"true"}, TimeoutMS: 5000}); err != nil {
		t.Fatalf("second exec: %v", err)
	}
	if f.created != 1 {
		t.Errorf("second exec created another sandbox (%d total)", f.created)
	}
}

// The toolbox hands the framed script to the shell on stdin, so a command that
// reads stdin inherits the rest of the script and swallows it. nuclei reads stdin
// as a target list when given no -u/-l, so a verify run consumed the `cat <out>`,
// the stderr separator, the cleanup and the `exit`, then returned empty stdout
// with exit 0 — the scan matched, the exec reported nothing. Pin the redirect.
func TestDaytonaExecScriptFeedsDevNullOnStdin(t *testing.T) {
	f, srv := newFakeDaytona(t)
	b := newTestDaytona(t, f, srv)

	var script string
	f.execFunc = func(_ *fakeSandbox, body map[string]any) (int, string) {
		script, _ = body["command"].(string)
		return 0, ""
	}
	if _, err := b.Exec(context.Background(), "task-stdin", ExecRequest{Argv: []string{"nuclei", "-u", "https://example.com"}, TimeoutMS: 5000}); err != nil {
		t.Fatalf("exec: %v", err)
	}
	first := strings.SplitN(script, "\n", 2)[0]
	if !strings.Contains(first, "<"+os.DevNull) {
		t.Fatalf("the wrapped command does not redirect stdin to %s: %q", os.DevNull, first)
	}
	if strings.Contains(script, "<&0") {
		t.Fatalf("script still passes the shell's stdin: %q", script)
	}
}

func TestDaytonaExecDropsPanelProxyAndCAEnv(t *testing.T) {
	f, srv := newFakeDaytona(t)
	b := newTestDaytona(t, f, srv)

	var envs map[string]any
	f.execFunc = func(_ *fakeSandbox, body map[string]any) (int, string) {
		envs, _ = body["envs"].(map[string]any)
		return 0, "ok\n"
	}
	_, err := b.Exec(context.Background(), "task-4", ExecRequest{
		Argv:      []string{"bash", "-c", "curl -sS https://sandbox-login.example/"},
		TimeoutMS: 5000,
		// Proxy variables are already refused by ValidateExecRequest; the CA
		// variables are the ones that actually leak through FilterPanelEnv.
		Env: map[string]string{
			"NODE_USE_ENV_PROXY": "1",
			"KEEP_ME":            "yes",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if envs == nil {
		t.Fatal("no envs reached the sandbox")
	}
	for _, k := range []string{"NODE_USE_ENV_PROXY", "SSL_CERT_FILE", "CURL_CA_BUNDLE",
		"REQUESTS_CA_BUNDLE", "GIT_SSL_CAINFO", "NODE_EXTRA_CA_CERTS"} {
		if _, ok := envs[k]; ok {
			t.Errorf("panel-local env %q leaked into the Daytona sandbox", k)
		}
	}
	if envs["KEEP_ME"] != "yes" {
		t.Errorf("unrelated env was dropped: %v", envs)
	}
}

func TestDaytonaExecPullsWorkspaceBack(t *testing.T) {
	f, srv := newFakeDaytona(t)
	b := newTestDaytona(t, f, srv)
	f.execFunc = func(sb *fakeSandbox, body map[string]any) (int, string) {
		// The command writes a file inside the sandbox.
		sb.files["/workspace/out/report.txt"] = "found"
		sb.dirs["/workspace/out"] = true
		return 0, ""
	}
	ws := filepath.Join(b.cfg.WorkspaceRoot, "task-1")
	os.MkdirAll(ws, 0o755)

	if _, err := b.Exec(context.Background(), "task-1", ExecRequest{Argv: []string{"true"}, TimeoutMS: 5000}); err != nil {
		t.Fatalf("exec: %v", err)
	}
	data, err := os.ReadFile(filepath.Join(ws, "out", "report.txt"))
	if err != nil {
		t.Fatalf("output not pulled back: %v", err)
	}
	if string(data) != "found" {
		t.Errorf("pulled %q, want %q", data, "found")
	}
}

func TestDaytonaExecPullsEvenWhenCommandFails(t *testing.T) {
	f, srv := newFakeDaytona(t)
	b := newTestDaytona(t, f, srv)
	f.execFunc = func(sb *fakeSandbox, body map[string]any) (int, string) {
		sb.files["/workspace/partial.txt"] = "half"
		return 1, ""
	}
	ws := filepath.Join(b.cfg.WorkspaceRoot, "task-1")
	os.MkdirAll(ws, 0o755)

	resp, err := b.Exec(context.Background(), "task-1", ExecRequest{Argv: []string{"false"}, TimeoutMS: 5000})
	if err != nil {
		t.Fatalf("exec: %v", err)
	}
	if resp.ExitCode != 1 {
		t.Errorf("exit = %d, want 1", resp.ExitCode)
	}
	if _, err := os.Stat(filepath.Join(ws, "partial.txt")); err != nil {
		t.Errorf("failed command's output not pulled: %v", err)
	}
}

func TestDaytonaScopeChangeReplacesSandbox(t *testing.T) {
	f, srv := newFakeDaytona(t)
	b := newTestDaytona(t, f, srv)
	ws := filepath.Join(b.cfg.WorkspaceRoot, "task-1")
	os.MkdirAll(ws, 0o755)

	if _, err := b.Exec(context.Background(), "task-1", ExecRequest{Argv: []string{"true"}, TimeoutMS: 5000}); err != nil {
		t.Fatal(err)
	}
	// Same empty scope reuses it.
	if _, err := b.Exec(context.Background(), "task-1", ExecRequest{Argv: []string{"true"}, TimeoutMS: 5000}); err != nil {
		t.Fatal(err)
	}
	if f.created != 1 {
		t.Fatalf("created %d, want 1", f.created)
	}
	// A scope change must replace the sandbox: the allow-list cannot be updated
	// in place, so reusing it would run the task under the old policy.
	if _, err := b.Exec(context.Background(), "task-1", ExecRequest{
		Argv: []string{"true"}, TimeoutMS: 5000, ScopeDomains: []string{"example.com"},
	}); err != nil {
		t.Fatal(err)
	}
	if f.created != 2 {
		t.Fatalf("created %d after scope change, want 2", f.created)
	}
	if len(f.deleted) != 1 {
		t.Errorf("old sandbox not deleted: %v", f.deleted)
	}
	if got := f.sandboxes["sb-b"].domains; got != "example.com" {
		t.Errorf("allow-list = %q, want example.com", got)
	}
}

func TestDaytonaDeleteRemovesSandboxButKeepsWorkspace(t *testing.T) {
	f, srv := newFakeDaytona(t)
	b := newTestDaytona(t, f, srv)
	ws := filepath.Join(b.cfg.WorkspaceRoot, "task-1")
	os.MkdirAll(ws, 0o755)
	os.WriteFile(filepath.Join(ws, "keep.txt"), []byte("evidence"), 0o644)

	if _, err := b.Exec(context.Background(), "task-1", ExecRequest{Argv: []string{"true"}, TimeoutMS: 5000}); err != nil {
		t.Fatal(err)
	}
	if err := b.Delete(context.Background(), "task-1"); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if len(f.deleted) != 1 {
		t.Errorf("sandbox not deleted: %v", f.deleted)
	}
	if _, err := os.Stat(filepath.Join(ws, "keep.txt")); err != nil {
		t.Errorf("local workspace was destroyed: %v", err)
	}
	if err := b.Delete(context.Background(), "task-1"); !errors.Is(err, ErrNotFound) {
		t.Errorf("second delete = %v, want ErrNotFound", err)
	}
}

func TestDaytonaRecoverAdoptsRunningSandboxes(t *testing.T) {
	f, srv := newFakeDaytona(t)
	b := newTestDaytona(t, f, srv)
	f.sandboxes["sb-x"] = &fakeSandbox{
		id: "sb-x", state: "started",
		labels: map[string]string{LabelManagedBy: ManagedByRunner, LabelTask: "task-9"},
		files:  map[string]string{}, dirs: map[string]bool{},
	}
	f.sandboxes["sb-y"] = &fakeSandbox{
		id: "sb-y", state: "started",
		labels: map[string]string{LabelManagedBy: ManagedByRunner, LabelTask: "../escape"},
		files:  map[string]string{}, dirs: map[string]bool{},
	}
	f.sandboxes["sb-z"] = &fakeSandbox{
		id: "sb-z", state: "started",
		labels: map[string]string{LabelManagedBy: "someone-else", LabelTask: "task-8"},
		files:  map[string]string{}, dirs: map[string]bool{},
	}

	n, err := b.Recover(context.Background())
	if err != nil {
		t.Fatalf("recover: %v", err)
	}
	if n != 1 {
		t.Fatalf("recovered %d, want 1 (only the valid managed sandbox)", n)
	}
	if b.tasks["task-9"] == nil {
		t.Error("valid sandbox not adopted")
	}
	if b.tasks["../escape"] != nil {
		t.Error("sandbox with an invalid task id was adopted")
	}
	if b.tasks["task-8"] != nil {
		t.Error("sandbox owned by another manager was adopted")
	}
}

func TestDaytonaRecoverDeletesSandboxWithoutToolboxURL(t *testing.T) {
	f, srv := newFakeDaytona(t)
	b := newTestDaytona(t, f, srv)
	// A sandbox with no toolbox URL cannot be exec'd into. It is deleted rather
	// than tracked, so it cannot become an orphan.
	f.sandboxes["sb-x"] = &fakeSandbox{
		id: "sb-x", state: "started", noToolboxURL: true,
		labels: map[string]string{LabelManagedBy: ManagedByRunner, LabelTask: "task-9"},
		files:  map[string]string{}, dirs: map[string]bool{},
	}

	n, err := b.Recover(context.Background())
	if err != nil {
		t.Fatalf("recover: %v", err)
	}
	if n != 0 {
		t.Errorf("recovered %d, want 0", n)
	}
	if len(f.deleted) != 1 || f.deleted[0] != "sb-x" {
		t.Errorf("unusable sandbox not deleted: %v", f.deleted)
	}
	if b.tasks["task-9"] != nil {
		t.Error("unusable sandbox was adopted")
	}
}

func TestDaytonaRecoverFollowsCursor(t *testing.T) {
	f, srv := newFakeDaytona(t)
	b := newTestDaytona(t, f, srv)
	f.sandboxes["sb-x"] = &fakeSandbox{
		id: "sb-x", state: "started",
		labels: map[string]string{LabelManagedBy: ManagedByRunner, LabelTask: "task-1"},
		files:  map[string]string{}, dirs: map[string]bool{},
	}
	// The API reports a cursor that never advances. Recover must stop rather
	// than loop forever on a server that keeps returning the same page.
	f.listNextCursor = "same"
	done := make(chan struct{})
	go func() {
		defer close(done)
		if _, err := b.Recover(context.Background()); err != nil {
			t.Errorf("recover: %v", err)
		}
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("Recover looped on a non-advancing cursor")
	}
}

func TestDaytonaKillStopsSandboxWhenWrapperFails(t *testing.T) {
	f, srv := newFakeDaytona(t)
	b := newTestDaytona(t, f, srv)
	ws := filepath.Join(b.cfg.WorkspaceRoot, "task-1")
	os.MkdirAll(ws, 0o755)
	if _, err := b.Exec(context.Background(), "task-1", ExecRequest{Argv: []string{"true"}, TimeoutMS: 5000}); err != nil {
		t.Fatal(err)
	}
	// The wrapper cannot signal anything, so the sandbox must be stopped: only
	// then is no process left running.
	f.failToolbox = true
	if err := b.Kill(context.Background(), "task-1"); err != nil {
		t.Fatalf("kill: %v", err)
	}
	if len(f.stopped) != 1 {
		t.Errorf("sandbox not stopped as fallback: stopped=%v", f.stopped)
	}
	// The stopped sandbox is gone (autoDeleteInterval=0), so the entry must be
	// dropped: the next exec has to create a new one rather than reuse a dead id.
	if b.tasks["task-1"] != nil {
		t.Error("stopped sandbox still tracked")
	}
	f.failToolbox = false
	if _, err := b.Exec(context.Background(), "task-1", ExecRequest{Argv: []string{"true"}, TimeoutMS: 5000}); err != nil {
		t.Fatalf("exec after kill: %v", err)
	}
	if f.created != 2 {
		t.Errorf("created %d sandboxes, want 2 (one before kill, one after)", f.created)
	}
}

func TestDaytonaKillWrapperSuccessDoesNotStopSandbox(t *testing.T) {
	f, srv := newFakeDaytona(t)
	b := newTestDaytona(t, f, srv)
	ws := filepath.Join(b.cfg.WorkspaceRoot, "task-1")
	os.MkdirAll(ws, 0o755)
	if _, err := b.Exec(context.Background(), "task-1", ExecRequest{Argv: []string{"true"}, TimeoutMS: 5000}); err != nil {
		t.Fatal(err)
	}
	f.execFunc = func(sb *fakeSandbox, body map[string]any) (int, string) { return 0, "" }
	if err := b.Kill(context.Background(), "task-1"); err != nil {
		t.Fatalf("kill: %v", err)
	}
	if len(f.stopped) != 0 {
		t.Errorf("sandbox stopped even though the wrapper succeeded: %v", f.stopped)
	}
}

func TestDaytonaExecRejectsInvalidTaskID(t *testing.T) {
	f, srv := newFakeDaytona(t)
	b := newTestDaytona(t, f, srv)
	for _, id := range []string{"", "../etc", "a/b", " "} {
		if _, err := b.Exec(context.Background(), id, ExecRequest{Argv: []string{"true"}, TimeoutMS: 1000}); err == nil {
			t.Errorf("task id %q accepted", id)
		}
	}
}

func TestDaytonaShellJoinQuotesHostileArgv(t *testing.T) {
	cases := map[string]string{
		"plain":      "'plain'",
		"a b":        "'a b'",
		"it's":       `'it'\''s'`,
		"$(reboot)":  "'$(reboot)'",
		"`id`":       "'`id`'",
		"; rm -rf /": "'; rm -rf /'",
		"a\nb":       "'a\nb'",
	}
	for in, want := range cases {
		if got := shellJoin([]string{in}); got != want {
			t.Errorf("shellJoin(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestDaytonaRemoteWorkdirMapsWorkspaceRoot(t *testing.T) {
	cases := map[string]string{
		"/workspace":           "/remote",
		"/workspace/sub":       "/remote/sub",
		"/workspace/sub/deep":  "/remote/sub/deep",
		"/workspace/../escape": "/remote",
		"/etc":                 "/remote",
	}
	for in, want := range cases {
		if got := daytonaRemoteWorkdir("/remote", in); got != want {
			t.Errorf("daytonaRemoteWorkdir(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestDaytonaScopeHashIsOrderIndependent(t *testing.T) {
	a := daytonaScopeHash([]string{"a.com", "b.com"}, []string{"10.0.0.0/8"})
	b := daytonaScopeHash([]string{"b.com", "a.com"}, []string{"10.0.0.0/8"})
	if a != b {
		t.Errorf("scope hash depends on order: %s != %s", a, b)
	}
	if a == daytonaScopeHash([]string{"a.com"}, nil) {
		t.Error("different scopes hash the same")
	}
}

func TestDaytonaWaitStartedTimesOutAndDeletesSandbox(t *testing.T) {
	f, srv := newFakeDaytona(t)
	b := newTestDaytona(t, f, srv)
	f.createState = "starting"
	// Every poll keeps reporting starting; the sandbox must not be left behind.
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	if _, err := b.createSandbox(ctx, "task-1", "hash", nil, nil); err == nil {
		t.Fatal("sandbox that never started was accepted")
	}
	if len(f.deleted) != 1 {
		t.Errorf("half-started sandbox not deleted: %v", f.deleted)
	}
}

func TestDaytonaEmptyScopeSetsNetworkBlockAll(t *testing.T) {
	f, srv := newFakeDaytona(t)
	b := newTestDaytona(t, f, srv)
	if _, err := b.Exec(context.Background(), "task-empty", ExecRequest{Argv: []string{"true"}, TimeoutMS: 5000}); err != nil {
		t.Fatal(err)
	}
	if !f.sandboxes["sb-a"].blockAll {
		t.Fatal("expected networkBlockAll=true when scope is empty")
	}

	b.cfg.AllowOpenEmptyScope = true
	if _, err := b.Exec(context.Background(), "task-open", ExecRequest{Argv: []string{"true"}, TimeoutMS: 5000}); err != nil {
		t.Fatal(err)
	}
	if f.sandboxes["sb-b"].blockAll {
		t.Fatal("expected networkBlockAll=false when AllowOpenEmptyScope=true")
	}
}

func TestDaytonaOutputNonceIsRandomAndUnique(t *testing.T) {
	a := daytonaOutputNonce()
	b := daytonaOutputNonce()
	if len(a) != 32 || len(b) != 32 || a == b {
		t.Fatalf("unexpected nonces: a=%q b=%q", a, b)
	}
}

func TestDaytonaPullRefusesHostSymlink(t *testing.T) {
	f, srv := newFakeDaytona(t)
	b := newTestDaytona(t, f, srv)
	f.execFunc = func(sb *fakeSandbox, body map[string]any) (int, string) {
		sb.files["/workspace/escape.txt"] = "pwn"
		return 0, ""
	}
	ws := filepath.Join(b.cfg.WorkspaceRoot, "task-sym")
	if err := os.MkdirAll(ws, 0o755); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(t.TempDir(), "host-secret.txt")
	if err := os.WriteFile(target, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(ws, "escape.txt")); err != nil {
		t.Skipf("symlink unsupported: %v", err)
	}
	if _, err := b.Exec(context.Background(), "task-sym", ExecRequest{Argv: []string{"true"}, TimeoutMS: 5000}); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("expected symlink refusal, got err=%v", err)
	}
	got, _ := os.ReadFile(target)
	if string(got) != "keep" {
		t.Fatalf("host symlink target overwritten: %q", got)
	}
}

func TestRunnerHealthReportsDaytonaBackend(t *testing.T) {
	f, srv := newFakeDaytona(t)
	b := newTestDaytona(t, f, srv)
	rs, err := NewRunnerServer("tok", "1.0.0", b)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/v1/health", nil)
	req.Header.Set("Authorization", "Bearer tok")
	rec := httptest.NewRecorder()
	rs.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	var h HealthResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &h); err != nil {
		t.Fatal(err)
	}
	if !h.OK || !h.Docker || h.Backend != BackendDaytona {
		t.Fatalf("unexpected health response: %+v", h)
	}
}

func TestDaytonaConfigFromEnvReadsEgressProxy(t *testing.T) {
	t.Setenv("ARTEX_DAYTONA_EGRESS_PROXY", "http://192.168.96.10:8888")
	cfg, err := DaytonaConfigFromEnv()
	if err != nil {
		t.Fatalf("DaytonaConfigFromEnv: %v", err)
	}
	if cfg.EgressProxy != "http://192.168.96.10:8888" {
		t.Fatalf("EgressProxy = %q, want http://192.168.96.10:8888", cfg.EgressProxy)
	}

	if _, err := NewDaytonaBackend(DaytonaConfig{
		APIKey:      "k",
		Snapshot:    "snap",
		EgressProxy: "ftp://bad:21",
	}); err == nil {
		t.Fatal("expected error for unsupported EgressProxy scheme")
	}
}

func TestDaytonaExecEnvWithProxyInjectsProxyAndStripsPanelCA(t *testing.T) {
	env := daytonaExecEnvWithProxy(map[string]string{
		"HTTP_PROXY":    "http://127.0.0.1:8788",
		"SSL_CERT_FILE": "/opt/artex/data/ca.pem",
		"CUSTOM_VAR":    "keep",
	}, "http://192.168.96.10:8888")
	if env["CUSTOM_VAR"] != "keep" {
		t.Fatalf("CUSTOM_VAR = %q, want keep", env["CUSTOM_VAR"])
	}
	if _, ok := env["SSL_CERT_FILE"]; ok {
		t.Fatal("SSL_CERT_FILE should be stripped")
	}
	for _, k := range []string{"HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "ALL_PROXY", "all_proxy"} {
		if env[k] != "http://192.168.96.10:8888" {
			t.Fatalf("%s = %q, want http://192.168.96.10:8888", k, env[k])
		}
	}
	if env["NO_PROXY"] != "localhost,127.0.0.1" {
		t.Fatalf("NO_PROXY = %q, want localhost,127.0.0.1", env["NO_PROXY"])
	}
}

func TestDaytonaCreateSandboxIncludesEgressProxyCIDRInAllowList(t *testing.T) {
	f, srv := newFakeDaytona(t)
	b := newTestDaytona(t, f, srv)
	b.cfg.EgressProxy = "http://192.168.96.10:8888"
	if _, err := b.Exec(context.Background(), "task-proxy", ExecRequest{
		Argv:         []string{"true"},
		TimeoutMS:    5000,
		ScopeDomains: []string{"polaterbang.com"},
	}); err != nil {
		t.Fatalf("Exec: %v", err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.sandboxes) == 0 {
		t.Fatal("no sandbox created")
	}
	var got string
	for _, sb := range f.sandboxes {
		got = sb.allow
		break
	}
	if !strings.Contains(got, "192.168.96.10/32") {
		t.Fatalf("networkAllowList = %q, want 192.168.96.10/32", got)
	}
}

// A cached sandbox that is gone on Daytona's side must be replaced, not
// returned forever. Before this, the first exec that timed out stopped the
// sandbox (autoDelete=0 deletes it), the runner kept the dead entry, and every
// later exec in that task answered 502 "sandbox task not found" — which the
// agent reads as a broken backend and gives up on. Intents 27608..27653 on one
// task were lost that way.
func TestDaytonaExecReplacesStaleSandbox(t *testing.T) {
	f, srv := newFakeDaytona(t)
	b := newTestDaytona(t, f, srv)
	// A non-empty workspace is what makes the push reach the sandbox; an empty
	// tree short-circuits before any toolbox call.
	ws := filepath.Join(b.cfg.WorkspaceRoot, "task-1")
	if err := os.MkdirAll(ws, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ws, "note.txt"), []byte("keep me"), 0o644); err != nil {
		t.Fatal(err)
	}

	if _, err := b.Exec(context.Background(), "task-1", ExecRequest{Argv: []string{"true"}, TimeoutMS: 5000}); err != nil {
		t.Fatalf("first exec: %v", err)
	}
	if f.created != 1 {
		t.Fatalf("sandboxes created = %d, want 1", f.created)
	}

	// Simulate Daytona dropping the sandbox behind the runner's back: the cached
	// entry stays, its toolbox is gone.
	b.mu.Lock()
	for _, dt := range b.tasks {
		delete(f.sandboxes, dt.id)
	}
	b.mu.Unlock()

	if _, err := b.Exec(context.Background(), "task-1", ExecRequest{Argv: []string{"true"}, TimeoutMS: 5000}); err != nil {
		t.Fatalf("exec after the sandbox vanished: %v", err)
	}
	if f.created != 2 {
		t.Fatalf("stale entry was not replaced (created = %d, want 2)", f.created)
	}
}

// The egress proxy is part of readiness. A proxy that is down makes every agent
// command fail while the Daytona API looks healthy, so Ping must report it — that
// is what turns "every intent says the proxy is dead" into one startup warning.
func TestDaytonaPingChecksEgressProxy(t *testing.T) {
	f, srv := newFakeDaytona(t)
	b := newTestDaytona(t, f, srv)
	b.cfg.EgressProxy = "http://127.0.0.1:1" // nothing listens on port 1
	err := b.Ping(context.Background())
	if err == nil {
		t.Fatal("Ping accepted an unreachable egress proxy")
	}
	if !strings.Contains(err.Error(), "egress proxy") {
		t.Fatalf("error does not name the proxy: %v", err)
	}
	if !IsUnavailable(err) {
		t.Fatalf("a dead proxy must read as unavailable, not a task failure: %v", err)
	}
}

// A proxy configured by container name is resolved to an address, because the
// sandbox cannot resolve the name itself (it is not on the proxy's network). The
// name is what survives a restart; the address is what the sandbox gets.
func TestEgressProxyAddrResolvesName(t *testing.T) {
	b := &DaytonaBackend{cfg: DaytonaConfig{EgressProxy: "http://localhost:8888"}}
	got := b.egressProxyAddr(context.Background())
	if !strings.Contains(got, "127.0.0.1") && !strings.Contains(got, "::1") {
		t.Fatalf("localhost was not resolved: %q", got)
	}
	if !strings.HasSuffix(got, ":8888") {
		t.Fatalf("port lost while resolving: %q", got)
	}
	// An IP literal is passed through untouched.
	b.cfg.EgressProxy = "http://10.1.2.3:8888"
	if got := b.egressProxyAddr(context.Background()); got != "http://10.1.2.3:8888" {
		t.Fatalf("IP literal rewritten: %q", got)
	}
	// Unset stays unset.
	b.cfg.EgressProxy = ""
	if got := b.egressProxyAddr(context.Background()); got != "" {
		t.Fatalf("empty proxy became %q", got)
	}
}

// The proxy is resolved per exec, not cached when the sandbox is created: a
// container whose address moves (a compose recreate, a VPN restart, a reboot)
// must be followed on the next command, not pinned for the sandbox's lifetime.
func TestDaytonaExecResolvesProxyPerExec(t *testing.T) {
	f, srv := newFakeDaytona(t)
	b := newTestDaytona(t, f, srv)
	b.cfg.EgressProxy = "http://127.0.0.1:8888"

	var seen []string
	f.execFunc = func(sb *fakeSandbox, body map[string]any) (int, string) {
		if envs, ok := body["envs"].(map[string]any); ok {
			if v, ok := envs["HTTP_PROXY"].(string); ok {
				seen = append(seen, v)
			}
		}
		return 0, ""
	}

	if _, err := b.Exec(context.Background(), "task-1", ExecRequest{Argv: []string{"true"}, TimeoutMS: 5000}); err != nil {
		t.Fatalf("exec: %v", err)
	}
	// The name now resolves somewhere else; the next exec must use the new value.
	b.cfg.EgressProxy = "http://127.0.0.1:9999"
	if _, err := b.Exec(context.Background(), "task-1", ExecRequest{Argv: []string{"true"}, TimeoutMS: 5000}); err != nil {
		t.Fatalf("exec: %v", err)
	}
	if len(seen) < 2 {
		t.Fatalf("no proxy env observed: %v", seen)
	}
	if !strings.HasSuffix(seen[len(seen)-1], ":9999") {
		t.Fatalf("proxy not re-resolved per exec: %v", seen)
	}
}

// The push remembers what the sandbox holds: an unchanged file is not uploaded
// again, a changed one is, and the pull's own writes do not bounce back up on
// the next exec.
func TestDaytonaPushUploadsOnlyChangedFiles(t *testing.T) {
	f, srv := newFakeDaytona(t)
	b := newTestDaytona(t, f, srv)
	ws := filepath.Join(b.cfg.WorkspaceRoot, "task-1")
	if err := os.MkdirAll(filepath.Join(ws, "notes"), 0o755); err != nil {
		t.Fatal(err)
	}
	keep := filepath.Join(ws, "notes", "keep.txt")
	change := filepath.Join(ws, "notes", "change.txt")
	if err := os.WriteFile(keep, []byte("same"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(change, []byte("one"), 0o644); err != nil {
		t.Fatal(err)
	}
	base := time.Now().Add(-time.Minute)
	for _, p := range []string{keep, change} {
		if err := os.Chtimes(p, base, base); err != nil {
			t.Fatal(err)
		}
	}
	exec := func() {
		t.Helper()
		if _, err := b.Exec(context.Background(), "task-1", ExecRequest{Argv: []string{"true"}, TimeoutMS: 5000}); err != nil {
			t.Fatalf("exec: %v", err)
		}
	}
	exec()
	if f.uploads["/workspace/notes/keep.txt"] != 1 || f.uploads["/workspace/notes/change.txt"] != 1 {
		t.Fatalf("first push uploads = %v, want each file once", f.uploads)
	}
	exec()
	if f.uploads["/workspace/notes/keep.txt"] != 1 || f.uploads["/workspace/notes/change.txt"] != 1 {
		t.Fatalf("second push re-uploaded unchanged files: %v", f.uploads)
	}
	if err := os.WriteFile(change, []byte("two!"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(change, base.Add(time.Second), base.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	exec()
	if f.uploads["/workspace/notes/keep.txt"] != 1 {
		t.Errorf("unchanged file uploaded again: %v", f.uploads)
	}
	if f.uploads["/workspace/notes/change.txt"] != 2 {
		t.Errorf("changed file uploads = %d, want 2", f.uploads["/workspace/notes/change.txt"])
	}
}

// One file the runner cannot read (the panel's 0600 spill) must not fail the
// whole push: the rest of the tree still reaches the sandbox.
func TestDaytonaPushSkipsUnreadableFile(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads any file; the unreadable-file case needs a normal user")
	}
	f, srv := newFakeDaytona(t)
	b := newTestDaytona(t, f, srv)
	ws := filepath.Join(b.cfg.WorkspaceRoot, "task-1")
	if err := os.MkdirAll(ws, 0o755); err != nil {
		t.Fatal(err)
	}
	good := filepath.Join(ws, "good.txt")
	secret := filepath.Join(ws, "output-1-1.txt")
	if err := os.WriteFile(good, []byte("ok"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(secret, []byte("spill"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(secret, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(secret, 0o600) })
	if _, err := b.Exec(context.Background(), "task-1", ExecRequest{Argv: []string{"true"}, TimeoutMS: 5000}); err != nil {
		t.Fatalf("exec failed on an unreadable local file: %v", err)
	}
	if f.uploads["/workspace/good.txt"] != 1 {
		t.Errorf("readable file was not uploaded: %v", f.uploads)
	}
	if f.uploads["/workspace/output-1-1.txt"] != 0 {
		t.Errorf("unreadable file was uploaded: %v", f.uploads)
	}
}

// A pulled file is written group-writable for the panel and replaces the
// target by rename, so a pre-existing file with restrictive permissions does
// not make the pull fail.
func TestDaytonaPullWritesGroupWritableFile(t *testing.T) {
	f, srv := newFakeDaytona(t)
	b := newTestDaytona(t, f, srv)
	f.execFunc = func(sb *fakeSandbox, body map[string]any) (int, string) {
		sb.files["/workspace/out.txt"] = "found"
		return 0, ""
	}
	ws := filepath.Join(b.cfg.WorkspaceRoot, "task-1")
	if err := os.MkdirAll(ws, 0o775); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ws, "out.txt"), []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Exec(context.Background(), "task-1", ExecRequest{Argv: []string{"true"}, TimeoutMS: 5000}); err != nil {
		t.Fatalf("exec: %v", err)
	}
	p := filepath.Join(ws, "out.txt")
	data, err := os.ReadFile(p)
	if err != nil || string(data) != "found" {
		t.Fatalf("pulled file = %q (%v), want %q", data, err, "found")
	}
	fi, err := os.Lstat(p)
	if err != nil || fi.Mode().Perm() != 0o664 {
		t.Fatalf("pulled file mode = %v (%v), want 0664", fi.Mode().Perm(), err)
	}
}

// The pull remembers each remote file's listing identity (size + modifiedAt):
// an unchanged remote file is not downloaded again, a changed one is, and a
// freshly pushed file is fetched once to record its identity.
func TestDaytonaPullSkipsUnchangedRemoteFiles(t *testing.T) {
	f, srv := newFakeDaytona(t)
	f.emitMeta = true
	b := newTestDaytona(t, f, srv)
	ws := filepath.Join(b.cfg.WorkspaceRoot, "task-1")
	if err := os.MkdirAll(ws, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ws, "a.txt"), []byte("local"), 0o644); err != nil {
		t.Fatal(err)
	}
	exec := func() {
		t.Helper()
		if _, err := b.Exec(context.Background(), "task-1", ExecRequest{Argv: []string{"true"}, TimeoutMS: 5000}); err != nil {
			t.Fatalf("exec: %v", err)
		}
	}
	exec()
	if f.downloads["/workspace/a.txt"] != 1 {
		t.Fatalf("first pull downloads = %v, want 1", f.downloads)
	}
	exec()
	if f.downloads["/workspace/a.txt"] != 1 {
		t.Fatalf("second pull re-downloaded an unchanged file: %v", f.downloads)
	}
	f.execFunc = func(sb *fakeSandbox, body map[string]any) (int, string) {
		sb.files["/workspace/a.txt"] = "remote-new"
		sb.modTimes["/workspace/a.txt"] = time.Now().Add(time.Minute).UTC().Format(time.RFC3339Nano)
		return 0, ""
	}
	exec()
	if f.downloads["/workspace/a.txt"] != 2 {
		t.Fatalf("changed remote file downloads = %v, want 2", f.downloads)
	}
	got, err := os.ReadFile(filepath.Join(ws, "a.txt"))
	if err != nil || string(got) != "remote-new" {
		t.Fatalf("local file = %q (%v), want remote-new", got, err)
	}
}

func TestDaytonaScopeDomainsWithProxyAddsHTTPSProxyHost(t *testing.T) {
	got := daytonaScopeDomainsWithProxy([]string{"target.example"}, nil, "https://relay.asepharyana.my.id:18443")
	if len(got) != 2 || got[0] != "target.example" || got[1] != "relay.asepharyana.my.id" {
		t.Fatalf("scope domains = %v", got)
	}
	// already present → no duplicate
	got = daytonaScopeDomainsWithProxy([]string{"relay.asepharyana.my.id"}, nil, "https://RELAY.asepharyana.my.id:18443")
	if len(got) != 1 {
		t.Fatalf("duplicate proxy host added: %v", got)
	}
	// http proxy keeps its old CIDR-based behaviour, no domain added
	if got := daytonaScopeDomainsWithProxy([]string{"target.example"}, nil, "http://192.168.96.7:8888"); len(got) != 1 {
		t.Fatalf("http proxy changed domains: %v", got)
	}
	// empty scope stays empty: open-scope tasks keep their allow-list untouched
	if got := daytonaScopeDomainsWithProxy(nil, nil, "https://relay.asepharyana.my.id:18443"); len(got) != 0 {
		t.Fatalf("empty scope got domains: %v", got)
	}
}

func TestDaytonaEgressProxyAddrKeepsHTTPSHostname(t *testing.T) {
	b := &DaytonaBackend{cfg: DaytonaConfig{EgressProxy: "https://relay.asepharyana.my.id:18443"}}
	if got := b.egressProxyAddr(context.Background()); got != "https://relay.asepharyana.my.id:18443" {
		t.Fatalf("https proxy must keep its hostname, got %q", got)
	}
}
