package sandbox

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"mime/multipart"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// DaytonaConfig configures the DaytonaBackend for artex-runner.
//
// Daytona is the third backend beside Docker and Kubernetes: each task gets its
// own Daytona sandbox, so the host needs no container runtime, no Docker socket
// and no root. That is what makes a bare systemd deployment safe instead of
// degraded — the isolation moves off the host entirely.
type DaytonaConfig struct {
	APIURL string // default https://app.daytona.io/api
	APIKey string // required
	Target string // optional region

	// Snapshot is the image a task sandbox is created from. It must contain the
	// worker toolset (see Dockerfile.worker) and /usr/local/bin/artex-exec-wrap:
	// the wrap binary is what enforces timeout_ms and the process-group kill, and
	// a snapshot without it fails every exec. Build it from Dockerfile.worker and
	// register it with `daytona snapshot create`.
	Snapshot string

	// WorkspaceRoot is where the runner mirrors each task's workspace on the local
	// disk, the same directory the panel writes to (/app/data/tasks/<id>). The
	// sandbox is a copy: files are pushed before an exec and pulled after it, so
	// the panel's file tools, uploads and screenshots keep working unchanged.
	WorkspaceRoot string
	// RemoteWorkspace is the directory inside the sandbox that mirrors it.
	RemoteWorkspace string

	// CPU, MemoryGiB and DiskGiB size each task sandbox. They are refused by
	// NewDaytonaBackend because this backend always creates from a snapshot and
	// Daytona rejects resources alongside one; the sizing belongs in the
	// snapshot. Kept so the env vars are parsed and reported, not ignored.
	CPU       int
	MemoryGiB int
	DiskGiB   int

	// AutoStopMinutes, AutoArchiveMinutes and AutoDeleteMinutes bound how long a
	// task sandbox may live. AutoDeleteMinutes must stay 0 so a sandbox is deleted
	// as soon as it stops; a task that outlives its run is an orphan.
	AutoStopMinutes    int
	AutoArchiveMinutes int
	AutoDeleteMinutes  int

	// SyncTimeout bounds one workspace push or pull. The whole workspace is
	// transferred, so this is generous by default.
	SyncTimeout time.Duration

	// AllowOpenEmptyScope opts out of networkBlockAll when a task has no
	// approved scope domains or CIDRs. A full-auto deployment sets it, since
	// otherwise a scopeless task is the one case where egress is blocked.
	AllowOpenEmptyScope bool

	// EgressProxy optionally routes Daytona sandbox outbound HTTP/HTTPS/SOCKS
	// traffic through a reachable proxy (e.g. http://192.168.96.10:8888).
	EgressProxy string
}

// daytonaBackend implements Backend over the Daytona REST API.
//
// It talks HTTP directly rather than through the official SDK: the SDK pulls in
// OpenTelemetry, gRPC and gonum (~40 modules) for instrumentation this runner
// does not use, and the two existing backends are plain HTTP clients for the same
// reason. The endpoints used here are the ones the SDK itself calls.
type DaytonaBackend struct {
	cfg DaytonaConfig
	hc  *http.Client

	mu    sync.Mutex
	tasks map[string]*daytonaTask
	locks map[string]*taskLock
}

// daytonaTask is one task's live sandbox and the identity it was created with.
type daytonaTask struct {
	id string
	// toolbox is the per-sandbox toolbox base URL. Execs and file transfers go
	// there, not to the control-plane API.
	toolbox string
	// scopeHash records the scope the sandbox's network allow-list was built
	// from, so a later exec with a different scope replaces the sandbox instead
	// of silently running under the old one.
	scopeHash string
	cleanupMu sync.Mutex

	// syncMu guards what this sandbox is known to hold (pushed files, created
	// directories) and what the pull last saw remotely (pulled files). Every
	// exec pushes the task tree first and pulls it back afterwards; a task tree
	// grows to tens of thousands of files (every intent and tool spill), so
	// remembering what the sandbox already has — and which remote files the
	// pull already wrote — turns both transfers into the changed files only. A
	// fresh sandbox starts empty and gets (and returns) it all once.
	syncMu sync.Mutex
	pushed map[string]daytonaPushedFile // local absolute path -> uploaded content
	pulled map[string]daytonaRemoteMeta // local absolute path -> remote listing identity
	dirs   map[string]bool              // remote directory paths already created
}

// daytonaPushedFile is the content one local path had when the sandbox last
// received it (pushed or pulled), used to skip unchanged files on the next
// push. Size and mtime are the file's identity for this purpose (as rsync's
// quick check): any rewrite changes at least the mtime.
type daytonaPushedFile struct {
	Size    int64
	ModTime int64
}

// alreadyPushed reports whether the sandbox holds info's content for path.
func (dt *daytonaTask) alreadyPushed(path string, info os.FileInfo) bool {
	if info == nil {
		return false
	}
	dt.syncMu.Lock()
	p, ok := dt.pushed[path]
	dt.syncMu.Unlock()
	return ok && p.Size == info.Size() && p.ModTime == info.ModTime().UnixNano()
}

// markPushed records that the sandbox holds the content of path as it is now.
func (dt *daytonaTask) markPushed(path string, info os.FileInfo) {
	if info == nil {
		return
	}
	dt.syncMu.Lock()
	if dt.pushed == nil {
		dt.pushed = map[string]daytonaPushedFile{}
	}
	dt.pushed[path] = daytonaPushedFile{Size: info.Size(), ModTime: info.ModTime().UnixNano()}
	dt.syncMu.Unlock()
}

// remoteDirKnown reports whether dir was already created on this sandbox.
func (dt *daytonaTask) remoteDirKnown(dir string) bool {
	dt.syncMu.Lock()
	ok := dt.dirs[dir]
	dt.syncMu.Unlock()
	return ok
}

// markRemoteDir records that dir exists on this sandbox.
func (dt *daytonaTask) markRemoteDir(dir string) {
	dt.syncMu.Lock()
	if dt.dirs == nil {
		dt.dirs = map[string]bool{}
	}
	dt.dirs[dir] = true
	dt.syncMu.Unlock()
}

// daytonaRemoteMeta is a file's identity in the toolbox listing: the size and
// modification time the sandbox reports. The pull skips downloading a file
// whose listing entry still matches the one it last wrote locally.
type daytonaRemoteMeta struct {
	Size       int64
	ModifiedAt int64 // UnixNano
}

// remoteUnchanged reports whether the remote file described by e is the copy
// the pull last wrote for path.
func (dt *daytonaTask) remoteUnchanged(path string, e daytonaEntry) bool {
	if !e.HasMeta {
		return false
	}
	dt.syncMu.Lock()
	m, ok := dt.pulled[path]
	dt.syncMu.Unlock()
	return ok && m.Size == e.Size && m.ModifiedAt == e.ModifiedAt.UnixNano()
}

// markPulled records the remote identity of the file the pull just wrote.
func (dt *daytonaTask) markPulled(path string, e daytonaEntry) {
	if !e.HasMeta {
		return
	}
	dt.syncMu.Lock()
	if dt.pulled == nil {
		dt.pulled = map[string]daytonaRemoteMeta{}
	}
	dt.pulled[path] = daytonaRemoteMeta{Size: e.Size, ModifiedAt: e.ModifiedAt.UnixNano()}
	dt.syncMu.Unlock()
}

// taskLock is a per-task mutex with a reference count, so an idle task does not
// keep an entry in the map forever. Same shape as the other two backends.
type taskLock struct {
	mu   sync.Mutex
	refs int
}

// DaytonaConfigFromEnv reads the Daytona backend configuration from the
// environment, the same way KubeConfigFromEnv does.
func DaytonaConfigFromEnv() (DaytonaConfig, error) {
	get := func(k string) string { return strings.TrimSpace(os.Getenv(k)) }
	cfg := DaytonaConfig{
		APIURL:          get("ARTEX_DAYTONA_API_URL"),
		APIKey:          get("ARTEX_DAYTONA_API_KEY"),
		Target:          get("ARTEX_DAYTONA_TARGET"),
		Snapshot:        get("ARTEX_DAYTONA_SNAPSHOT"),
		WorkspaceRoot:   get(EnvWorkspaceRoot),
		RemoteWorkspace: get("ARTEX_DAYTONA_REMOTE_WORKSPACE"),
		SyncTimeout:     parseDaytonaDuration(get("ARTEX_DAYTONA_SYNC_TIMEOUT")),
		EgressProxy:     get("ARTEX_DAYTONA_EGRESS_PROXY"),
	}
	if cfg.WorkspaceRoot == "" {
		cfg.WorkspaceRoot = get(EnvWorkspaceRoot)
	}
	for _, f := range []struct {
		key string
		dst *int
	}{
		{"ARTEX_DAYTONA_CPU", &cfg.CPU},
		{"ARTEX_DAYTONA_MEMORY_GIB", &cfg.MemoryGiB},
		{"ARTEX_DAYTONA_DISK_GIB", &cfg.DiskGiB},
		{"ARTEX_DAYTONA_AUTO_STOP_MINUTES", &cfg.AutoStopMinutes},
		{"ARTEX_DAYTONA_AUTO_ARCHIVE_MINUTES", &cfg.AutoArchiveMinutes},
	} {
		if v := get(f.key); v != "" {
			n, err := strconv.Atoi(v)
			if err != nil || n < 0 {
				return DaytonaConfig{}, fmt.Errorf("%s: %q is not a non-negative integer", f.key, v)
			}
			*f.dst = n
		}
	}
	if v := get("ARTEX_DAYTONA_AUTO_DELETE_MINUTES"); v != "" {
		// Only 0 is accepted: anything else leaves stopped sandboxes behind, and
		// NewDaytonaBackend rejects it. Parsed here so the operator sees which
		// variable was wrong rather than a generic constructor error.
		n, err := strconv.Atoi(v)
		if err != nil || n != 0 {
			return DaytonaConfig{}, fmt.Errorf("ARTEX_DAYTONA_AUTO_DELETE_MINUTES: must be 0, got %q", v)
		}
	}
	if v := get("ARTEX_DAYTONA_ALLOW_OPEN_EMPTY_SCOPE"); v == "1" || strings.EqualFold(v, "true") {
		cfg.AllowOpenEmptyScope = true
	}
	return cfg, nil
}

// parseDaytonaDuration parses a Go duration, returning zero for empty input.
func parseDaytonaDuration(v string) time.Duration {
	if v == "" {
		return 0
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		return 0
	}
	return d
}

// NewDaytonaBackend validates cfg and returns a backend.
func NewDaytonaBackend(cfg DaytonaConfig) (*DaytonaBackend, error) {
	if strings.TrimSpace(cfg.APIKey) == "" {
		return nil, errors.New("daytona backend: API key is required")
	}
	if strings.TrimSpace(cfg.Snapshot) == "" {
		return nil, errors.New("daytona backend: snapshot is required (build it from Dockerfile.worker)")
	}
	if cfg.EgressProxy != "" {
		u, err := url.Parse(cfg.EgressProxy)
		if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https" && u.Scheme != "socks5") {
			return nil, fmt.Errorf("daytona backend: invalid EgressProxy (want http/https/socks5 URL with host)")
		}
	}
	if cfg.APIURL == "" {
		cfg.APIURL = "https://app.daytona.io/api"
	}
	cfg.APIURL = strings.TrimRight(cfg.APIURL, "/")
	if cfg.WorkspaceRoot == "" {
		cfg.WorkspaceRoot = DefaultWorkspaceRoot
	}
	if cfg.RemoteWorkspace == "" {
		cfg.RemoteWorkspace = "/workspace"
	}
	cfg.RemoteWorkspace = "/" + strings.Trim(path.Clean(cfg.RemoteWorkspace), "/")
	if cfg.AutoDeleteMinutes != 0 {
		// A stopped sandbox that lingers is an orphan this runner will never
		// reconcile: Recover only adopts running sandboxes, so nothing would ever
		// delete it. Refuse the configuration instead of leaking them.
		return nil, errors.New("daytona backend: auto_delete_interval must be 0 (delete on stop); a lingering sandbox would be an orphan")
	}
	if cfg.CPU > 0 || cfg.MemoryGiB > 0 || cfg.DiskGiB > 0 {
		// Daytona rejects a create that names both a snapshot and resources
		// ("Cannot specify Sandbox resources when using a snapshot"). The sizing
		// therefore lives in the snapshot and setting it here only produces an
		// HTTP 400 on every exec — which reaches the agent as "the sandbox
		// backend is broken" and burns a whole intent. Say it once, at startup.
		return nil, errors.New("daytona backend: ARTEX_DAYTONA_CPU/MEMORY_GIB/DISK_GIB cannot be set with a snapshot (Daytona refuses resources alongside a snapshot); size the snapshot instead")
	}
	if cfg.SyncTimeout <= 0 {
		cfg.SyncTimeout = 5 * time.Minute
	}
	return &DaytonaBackend{
		cfg: cfg,
		hc: &http.Client{
			Timeout: 0, // per-request deadlines come from the caller's context
			CheckRedirect: func(*http.Request, []*http.Request) error {
				// A redirect would carry the API key to another host.
				return http.ErrUseLastResponse
			},
		},
		tasks: map[string]*daytonaTask{},
		locks: map[string]*taskLock{},
	}, nil
}

// RemoteWorkspace reports the directory inside each sandbox that mirrors the
// task workspace. It is the normalised value, which is what a log line should
// show.
func (b *DaytonaBackend) RemoteWorkspace() string { return b.cfg.RemoteWorkspace }

// BackendName returns the runner backend identifier.
func (*DaytonaBackend) BackendName() string { return BackendDaytona }

// EgressProxyConfigured reports whether ARTEX_DAYTONA_EGRESS_PROXY is set.
func (b *DaytonaBackend) EgressProxyConfigured() bool {
	return b != nil && b.cfg.EgressProxy != ""
}

// egressProxyAddr returns the proxy URL to hand a sandbox, resolving a
// container-name host to the address the sandbox can actually reach.
//
// The configured value is usually a container name (http://artex-vpn-proxy:8888)
// rather than an address, because a container's IP changes whenever the stack is
// recreated — including on every host reboot. That is exactly what broke: the
// .env pinned 192.168.96.4, the reboot moved the proxy to 192.168.96.7, and every
// sandbox inherited a dead HTTP_PROXY while the proxy itself was healthy.
//
// The sandbox cannot resolve the name (it is not on the proxy's network), so the
// name is resolved here and the address is passed instead. Resolution failure is
// not fatal: the name is returned unchanged and the exec's own error names it,
// which is more useful than refusing to run.
//
// An https proxy is the exception: its TLS certificate is issued for the name,
// so the name is kept and allow-listed for the sandbox instead (see
// daytonaScopeDomainsWithProxy) — e.g. the fastvpnrelay relay
// https://relay.asepharyana.my.id:18443.
func (b *DaytonaBackend) egressProxyAddr(ctx context.Context) string {
	raw := b.cfg.EgressProxy
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return raw
	}
	// An https proxy is addressed by name: the TLS certificate is issued for
	// that name, so substituting a resolved address would fail verification.
	// The name is instead allowed through Daytona's domainAllowList (see
	// daytonaScopeDomainsWithProxy), so the sandbox can resolve it itself.
	if strings.EqualFold(u.Scheme, "https") {
		return raw
	}
	if net.ParseIP(u.Hostname()) != nil {
		return raw
	}
	addrs, err := net.DefaultResolver.LookupHost(ctx, u.Hostname())
	if err != nil || len(addrs) == 0 {
		return raw
	}
	host := addrs[0]
	if u.Port() != "" {
		host = net.JoinHostPort(host, u.Port())
	}
	out := *u
	out.Host = host
	return out.String()
}

// Ping proves the API is reachable and the key is accepted.
func (b *DaytonaBackend) Ping(ctx context.Context) error {
	if _, err := b.api(ctx, http.MethodGet, "/sandbox?limit=1", nil); err != nil {
		return fmt.Errorf("%w: %v", ErrDockerUnavailable, err)
	}
	// The egress proxy is part of readiness, not a per-intent detail: every
	// sandbox inherits it as HTTP_PROXY, so a proxy that is unreachable makes
	// every agent command fail while the Daytona API looks perfectly healthy.
	// Probing here reports that once, at startup, instead of as a dead-proxy
	// error inside each intent — the failure that made a reboot look like a
	// broken sandbox.
	if err := b.pingEgressProxy(ctx); err != nil {
		return fmt.Errorf("%w: egress proxy unreachable: %v", ErrDockerUnavailable, err)
	}
	return nil
}

// pingEgressProxy checks the configured egress proxy accepts a TCP connection.
//
// It dials the resolved address, which is also what a sandbox is given, so a
// name that resolves to a stale container fails here rather than in a scan. No
// HTTP request is made: the proxy is shared with the operator's VPN, and a
// CONNECT probe would leak a target name to whatever it forwards to.
func (b *DaytonaBackend) pingEgressProxy(ctx context.Context) error {
	if b.cfg.EgressProxy == "" {
		return nil
	}
	addr := b.egressProxyAddr(ctx)
	u, err := url.Parse(addr)
	if err != nil || u.Host == "" {
		return fmt.Errorf("invalid proxy URL %q", addr)
	}
	host := u.Host
	if u.Port() == "" {
		port := "80"
		if strings.EqualFold(u.Scheme, "https") {
			port = "443"
		}
		host = net.JoinHostPort(u.Hostname(), port)
	}
	pctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var d net.Dialer
	conn, err := d.DialContext(pctx, "tcp", host)
	if err != nil {
		return fmt.Errorf("%s: %w", host, err)
	}
	return conn.Close()
}

// WorkerCount returns the number of tracked tasks.
func (b *DaytonaBackend) WorkerCount() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.tasks)
}

// Recover adopts sandboxes this runner created before a restart.
//
// Adoption is what stops a restart from leaking sandboxes: without it every
// sandbox created by the previous process is unreachable by Delete, and since
// auto-delete is 0 they would run until Daytona's own idle policy reaped them.
// A sandbox is adopted only when its labels name this runner and carry a valid
// task id; a sandbox whose toolbox URL is missing is deleted, because it cannot
// be exec'd into and would otherwise be an orphan.
func (b *DaytonaBackend) Recover(ctx context.Context) (int, error) {
	// The labels filter is a JSON object, not k=v pairs: the API parses it as a
	// map, and a k=v string is rejected.
	filter, err := json.Marshal(map[string]string{LabelManagedBy: ManagedByRunner})
	if err != nil {
		return 0, err
	}
	adopted := 0
	cursor := ""
	for page := 0; page < 100; page++ {
		q := url.Values{}
		q.Set("limit", "100")
		q.Set("labels", string(filter))
		if cursor != "" {
			q.Set("cursor", cursor)
		}
		body, err := b.api(ctx, http.MethodGet, "/sandbox?"+q.Encode(), nil)
		if err != nil {
			return adopted, err
		}
		var list struct {
			Items      []daytonaListedSandbox `json:"items"`
			NextCursor *string                `json:"nextCursor"`
		}
		if err := json.Unmarshal(body, &list); err != nil {
			return adopted, fmt.Errorf("list sandboxes: %w", err)
		}
		adopted += b.adopt(ctx, list.Items)
		if list.NextCursor == nil || *list.NextCursor == "" || *list.NextCursor == cursor {
			break
		}
		cursor = *list.NextCursor
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.tasks), nil
}

// daytonaListedSandbox is one sandbox as the list endpoint reports it.
type daytonaListedSandbox struct {
	ID              string            `json:"id"`
	Name            string            `json:"name"`
	State           string            `json:"state"`
	Labels          map[string]string `json:"labels"`
	ToolboxProxyURL string            `json:"toolboxProxyUrl"`
}

// adopt records the sandboxes from one page, returning how many were taken.
func (b *DaytonaBackend) adopt(ctx context.Context, items []daytonaListedSandbox) int {
	n := 0
	for _, s := range items {
		if s.Labels[LabelManagedBy] != ManagedByRunner {
			continue
		}
		taskID := s.Labels[LabelTask]
		if ValidateTaskID(taskID) != nil {
			continue
		}
		if s.State != "" && s.State != "started" && s.State != "starting" {
			continue
		}
		if s.ToolboxProxyURL == "" {
			// Cannot exec into it; drop it rather than track a dead entry.
			if err := b.deleteSandbox(ctx, s.ID); err != nil {
				continue
			}
			continue
		}
		b.mu.Lock()
		b.tasks[taskID] = &daytonaTask{
			id:        s.ID,
			toolbox:   strings.TrimRight(s.ToolboxProxyURL, "/") + "/" + s.ID,
			scopeHash: s.Labels[AnnotationScope],
		}
		b.mu.Unlock()
		n++
	}
	return n
}

// Exec runs req.Argv in the task's sandbox.
//
// The workspace is mirrored to the sandbox before the command and back after it:
// the panel's file tools read the local tree, and an agent that writes a file in
// the sandbox must still see it from the panel. The pull runs even when the
// command failed, because a failed command can still have written output.
func (b *DaytonaBackend) Exec(ctx context.Context, taskID string, req ExecRequest) (ExecResponse, error) {
	if err := ValidateTaskID(taskID); err != nil {
		return ExecResponse{}, err
	}
	if err := ValidateExecRequest(&req); err != nil {
		return ExecResponse{}, err
	}
	start := time.Now()
	dt, err := b.ensureTask(ctx, taskID, req.ScopeDomains, req.ScopeCIDRs)
	if err != nil {
		return ExecResponse{}, err
	}
	local := filepath.Join(b.cfg.WorkspaceRoot, taskID)
	if err := b.pushWorkspace(ctx, dt, local); err != nil {
		// A sandbox the runner still has cached can be gone on Daytona's side: it
		// was stopped, it expired, or it was deleted after a timeout in an earlier
		// exec. The cached toolbox URL then 404s or 502s for the rest of the
		// task's life, and the agent reads that as "the sandbox backend is
		// broken" — the exact failure that burned intents 27608..27653. Drop the
		// stale entry and create a fresh sandbox once; the workspace is on the
		// panel side, so nothing is lost.
		if !sandboxGone(err) {
			return ExecResponse{}, err
		}
		b.forgetTask(taskID, dt)
		if dt, err = b.ensureTask(ctx, taskID, req.ScopeDomains, req.ScopeCIDRs); err != nil {
			return ExecResponse{}, err
		}
		if err := b.pushWorkspace(ctx, dt, local); err != nil {
			return ExecResponse{}, err
		}
	}

	timeout := time.Duration(req.TimeoutMS) * time.Millisecond
	// Same slack as the other backends: the wrapper needs room to run its own
	// SIGTERM -> SIGKILL grace before the request deadline fires.
	execCtx, cancel := context.WithTimeout(ctx, timeout+12*time.Second)
	defer cancel()
	execStart := time.Now()
	stdout, stderr, truncated, code, execErr := b.execCommand(execCtx, dt, req)

	// Pull regardless: the command may have written files before it timed out or
	// was cancelled. The pull gets its own deadline, detached from execCtx, so a
	// timeout in the command does not throw away its output.
	pullErr := b.pullWorkspace(context.WithoutCancel(ctx), dt, local)
	if execErr != nil {
		return ExecResponse{}, errors.Join(execErr, pullErr, b.killTask(context.WithoutCancel(ctx), taskID))
	}
	// artex-exec-wrap exits 124 when it enforces timeout_ms, but the command can
	// also exit 124 on its own (coreutils `timeout N cmd` does). Only the
	// wrapper's own timeout can take timeout_ms or longer, so a 124 that came
	// back sooner is the command's exit code: leave the sandbox alone.
	timedOut := code == 124 && time.Since(execStart) >= timeout
	if timedOut || ctx.Err() != nil {
		// The wrapper kills its process group, but setsid/double-fork descendants
		// escape that group. Stopping the sandbox is the only thing that ends
		// every process in it, and the workspace survives because pullWorkspace
		// already copied it back.
		if err := b.killTask(context.WithoutCancel(ctx), taskID); err != nil {
			return ExecResponse{}, err
		}
	}
	if pullErr != nil {
		return ExecResponse{}, pullErr
	}
	return ExecResponse{
		ExitCode:   code,
		Stdout:     stdout,
		Stderr:     stderr,
		Truncated:  truncated,
		TimedOut:   timedOut,
		DurationMS: time.Since(start).Milliseconds(),
	}, nil
}

// Kill terminates the task's running command.
//
// Daytona exposes no kill-by-uid, so the wrapper's own kill mode is used: it
// signals every process the worker user owns, which is the same contract the
// Kubernetes backend relies on. When that fails the sandbox is stopped, so no
// process survives; the workspace stays and the next exec starts it again.
func (b *DaytonaBackend) Kill(ctx context.Context, taskID string) error {
	if err := ValidateTaskID(taskID); err != nil {
		return err
	}
	return b.killTask(ctx, taskID)
}

// Delete removes the task's sandbox and the local workspace mirror.
//
// The local tree is kept: it is the panel's data, and a task that is deleted
// while the operator is still reading its output must not lose it. Only the
// sandbox goes.
func (b *DaytonaBackend) Delete(ctx context.Context, taskID string) error {
	if err := ValidateTaskID(taskID); err != nil {
		return err
	}
	unlock, ok := b.lockTask(taskID)
	if !ok {
		return fmt.Errorf("%w: task %s", ErrNotFound, taskID)
	}
	defer unlock()
	b.mu.Lock()
	dt := b.tasks[taskID]
	delete(b.tasks, taskID)
	b.mu.Unlock()
	if dt == nil {
		return fmt.Errorf("%w: task %s", ErrNotFound, taskID)
	}
	return b.deleteSandbox(ctx, dt.id)
}

// ensureTask returns the task's sandbox, creating it when absent or when the
// scope changed. A scope change means the sandbox's network allow-list is stale,
// and Daytona cannot update it in place, so the sandbox is replaced.
func (b *DaytonaBackend) ensureTask(ctx context.Context, taskID string, scopeDomains, scopeCIDRs []string) (*daytonaTask, error) {
	proxyAddr := b.egressProxyAddr(ctx)
	scopeDomains = daytonaScopeDomainsWithProxy(scopeDomains, scopeCIDRs, proxyAddr)
	effectiveCIDRs := daytonaScopeCIDRsWithProxy(scopeDomains, scopeCIDRs, proxyAddr)
	hash := daytonaScopeHash(scopeDomains, effectiveCIDRs)
	unlock, _ := b.lockTask(taskID)
	defer unlock()

	b.mu.Lock()
	dt := b.tasks[taskID]
	b.mu.Unlock()
	if dt != nil {
		if dt.scopeHash == hash {
			return dt, nil
		}
		if err := b.deleteSandbox(ctx, dt.id); err != nil {
			return nil, err
		}
		b.mu.Lock()
		delete(b.tasks, taskID)
		b.mu.Unlock()
	}

	created, err := b.createSandbox(ctx, taskID, hash, scopeDomains, effectiveCIDRs)
	if err != nil {
		return nil, err
	}
	b.mu.Lock()
	b.tasks[taskID] = created
	b.mu.Unlock()
	return created, nil
}

// createSandbox creates and waits for a task sandbox.
func (b *DaytonaBackend) createSandbox(ctx context.Context, taskID, scopeHash string, scopeDomains, scopeCIDRs []string) (*daytonaTask, error) {
	body := map[string]any{
		"name":      daytonaSandboxName(taskID),
		"snapshot":  b.cfg.Snapshot,
		"labels":    map[string]string{LabelManagedBy: ManagedByRunner, LabelTask: taskID, AnnotationScope: scopeHash},
		"public":    false,
		"ephemeral": true,
		// autoDelete 0: delete on stop, so a stopped sandbox never lingers.
		"autoDeleteInterval":  0,
		"autoStopInterval":    b.cfg.AutoStopMinutes,
		"autoArchiveInterval": b.cfg.AutoArchiveMinutes,
	}
	if b.cfg.Target != "" {
		body["target"] = b.cfg.Target
	}
	if allow := daytonaAllowList(scopeDomains, scopeCIDRs); allow != nil {
		if len(allow.domains) > 0 {
			body["domainAllowList"] = strings.Join(allow.domains, ",")
		}
		if len(allow.cidrs) > 0 {
			body["networkAllowList"] = strings.Join(allow.cidrs, ",")
		}
	} else if !b.cfg.AllowOpenEmptyScope {
		body["networkBlockAll"] = true
	}

	raw, err := b.api(ctx, http.MethodPost, "/sandbox", body)
	if err != nil {
		return nil, err
	}
	var created struct {
		ID              string `json:"id"`
		State           string `json:"state"`
		ToolboxProxyURL string `json:"toolboxProxyUrl"`
	}
	if err := json.Unmarshal(raw, &created); err != nil {
		return nil, fmt.Errorf("create sandbox: %w", err)
	}
	if created.ID == "" {
		return nil, errors.New("create sandbox: response carried no id")
	}
	dt := &daytonaTask{id: created.ID, scopeHash: scopeHash}
	if created.ToolboxProxyURL != "" {
		dt.toolbox = strings.TrimRight(created.ToolboxProxyURL, "/") + "/" + created.ID
	}
	// The create call may return before the sandbox is started; poll until it is,
	// because the toolbox is unreachable until then.
	if created.State != "started" || dt.toolbox == "" {
		started, err := b.waitStarted(ctx, created.ID)
		if err != nil {
			// A sandbox that never started must not be left behind.
			return nil, errors.Join(err, b.deleteSandbox(context.WithoutCancel(ctx), created.ID))
		}
		dt.toolbox = started
	}
	return dt, nil
}

// waitStarted polls the sandbox until it reports started and returns its toolbox
// base URL.
func (b *DaytonaBackend) waitStarted(ctx context.Context, id string) (string, error) {
	deadline := time.Now().Add(3 * time.Minute)
	for {
		raw, err := b.api(ctx, http.MethodGet, "/sandbox/"+url.PathEscape(id), nil)
		if err != nil {
			return "", err
		}
		var s struct {
			State           string `json:"state"`
			ErrorReason     string `json:"errorReason"`
			ToolboxProxyURL string `json:"toolboxProxyUrl"`
		}
		if err := json.Unmarshal(raw, &s); err != nil {
			return "", fmt.Errorf("get sandbox: %w", err)
		}
		switch s.State {
		case "started":
			if s.ToolboxProxyURL == "" {
				return "", errors.New("sandbox started without a toolbox proxy URL")
			}
			return strings.TrimRight(s.ToolboxProxyURL, "/") + "/" + id, nil
		case "error", "build_failed":
			return "", fmt.Errorf("sandbox %s failed to start: %s", id, s.ErrorReason)
		}
		if time.Now().After(deadline) {
			return "", fmt.Errorf("sandbox %s did not start within 3m (state %q)", id, s.State)
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(2 * time.Second):
		}
	}
}

// daytonaExecEnv removes panel-local egress settings from the env sent to the
// sandbox. Daytona enforces egress with its own network/domain allow-lists: there
// is no recording MITM and no panel-host CA inside the sandbox, and the panel's
// loopback proxy is not reachable from there. Leaving those variables set makes
// curl fail with exit 77 (unable to read the CA certificate file) before the
// agent can even record the read-only baseline the stateful guard requires.
func daytonaExecEnv(env map[string]string) map[string]string {
	return daytonaExecEnvWithProxy(env, "")
}

func daytonaExecEnvWithProxy(env map[string]string, egressProxy string) map[string]string {
	out := make(map[string]string, len(env)+8)
	for k, v := range env {
		switch strings.ToUpper(k) {
		case "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY",
			"SSL_CERT_FILE", "CURL_CA_BUNDLE", "REQUESTS_CA_BUNDLE",
			"GIT_SSL_CAINFO", "NODE_EXTRA_CA_CERTS", "NODE_USE_ENV_PROXY":
			continue
		}
		out[k] = v
	}
	if egressProxy != "" {
		out["HTTP_PROXY"] = egressProxy
		out["HTTPS_PROXY"] = egressProxy
		out["http_proxy"] = egressProxy
		out["https_proxy"] = egressProxy
		out["ALL_PROXY"] = egressProxy
		out["all_proxy"] = egressProxy
		out["NO_PROXY"] = "localhost,127.0.0.1"
		out["no_proxy"] = "localhost,127.0.0.1"
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// daytonaScopeDomainsWithProxy adds an https proxy's hostname to the task's
// domain allow-list. The sandbox reaches an https proxy by name (its TLS
// certificate is issued for that name), so Daytona must let the sandbox resolve
// and connect to it; networkAllowList CIDRs cannot express a name.
func daytonaScopeDomainsWithProxy(scopeDomains, scopeCIDRs []string, egressProxy string) []string {
	if egressProxy == "" || (len(scopeDomains) == 0 && len(scopeCIDRs) == 0) {
		return scopeDomains
	}
	u, err := url.Parse(egressProxy)
	if err != nil || !strings.EqualFold(u.Scheme, "https") {
		return scopeDomains
	}
	host := strings.ToLower(u.Hostname())
	if host == "" || net.ParseIP(host) != nil {
		return scopeDomains
	}
	for _, existing := range scopeDomains {
		if strings.EqualFold(existing, host) {
			return scopeDomains
		}
	}
	out := make([]string, 0, len(scopeDomains)+1)
	out = append(out, scopeDomains...)
	out = append(out, host)
	return out
}

func daytonaScopeCIDRsWithProxy(scopeDomains, scopeCIDRs []string, egressProxy string) []string {
	if egressProxy == "" || (len(scopeDomains) == 0 && len(scopeCIDRs) == 0) {
		return scopeCIDRs
	}
	u, err := url.Parse(egressProxy)
	if err != nil {
		return scopeCIDRs
	}
	ip := net.ParseIP(u.Hostname())
	if ip == nil || ip.To4() == nil {
		return scopeCIDRs
	}
	cidr := ip.To4().String() + "/32"
	for _, existing := range scopeCIDRs {
		if existing == cidr {
			return scopeCIDRs
		}
	}
	out := make([]string, 0, len(scopeCIDRs)+1)
	out = append(out, scopeCIDRs...)
	out = append(out, cidr)
	return out
}

// execCommand runs the wrapped argv and splits the merged output into stdout and
// stderr.
//
// The toolbox returns one combined result string with an exit code and has no
// separate stderr channel. Rather than change artex-exec-wrap (Docker and
// Kubernetes pass the two streams through the container/pod exec protocol and do
// not need it), the command redirects the two streams to per-exec files inside
// the sandbox and then emits them framed by a random nonce. The nonce makes the
// frame unforgeable: a command that prints the separator cannot collide with the
// one this exec generated, so the split stays exact.
func (b *DaytonaBackend) execCommand(ctx context.Context, dt *daytonaTask, req ExecRequest) (stdout, stderr string, truncated bool, code int, err error) {
	nonce := daytonaOutputNonce()
	argv := make([]string, 0, len(req.Argv)+4)
	argv = append(argv, "/usr/local/bin/artex-exec-wrap", strconv.Itoa(req.TimeoutMS), "--")
	argv = append(argv, req.Argv...)

	out := "/tmp/artex-" + nonce + ".out"
	errFile := "/tmp/artex-" + nonce + ".err"
	// The wrapper's exit status is captured before anything else runs, and the
	// files are removed after they are read. Nothing here interpolates agent
	// input: argv is quoted by shellJoin, and the paths are built from the nonce.
	//
	// stdin is /dev/null, not the script. The toolbox feeds this script to the
	// shell on stdin, so any command that reads stdin inherits the rest of the
	// script and swallows it: nuclei reads stdin as a target list unless it is
	// given -u/-l, so a run consumed "cat <out>", "printf <nonce>STDERR", the
	// cleanup and the exit, and the exec returned empty stdout with exit 0 while
	// the scan itself matched. Docker and Kubernetes attach no stdin to an exec,
	// so this is parity with them, not a new restriction.
	script := strings.Join([]string{
		shellJoin(argv) + " <" + os.DevNull + " >" + out + " 2>" + errFile,
		"__artex_code=$?",
		"cat " + out,
		"printf '\\n" + nonce + "STDERR\\n'",
		"cat " + errFile,
		"rm -f " + out + " " + errFile,
		"exit $__artex_code",
	}, "\n")

	body := map[string]any{"command": script, "timeout": int(req.TimeoutMS/1000) + 12}
	if req.Workdir != "" {
		body["cwd"] = daytonaRemoteWorkdir(b.cfg.RemoteWorkspace, req.Workdir)
	}
	if envs := daytonaExecEnvWithProxy(req.Env, b.egressProxyAddr(ctx)); len(envs) > 0 {
		body["envs"] = envs
	}
	raw, err := b.toolbox(ctx, dt, http.MethodPost, "/process/execute", body)
	if err != nil {
		return "", "", false, 0, err
	}
	var resp struct {
		ExitCode int    `json:"exitCode"`
		Result   string `json:"result"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return "", "", false, 0, fmt.Errorf("execute: %w", err)
	}
	stdout, stderr = splitDaytonaOutput(resp.Result, nonce)
	stdout, stdoutTruncated := truncateOutput(stdout)
	stderr, stderrTruncated := truncateOutput(stderr)
	return stdout, stderr, stdoutTruncated || stderrTruncated, resp.ExitCode, nil
}

// killTask ends every process in the task's sandbox.
//
// The wrapper's kill-uid is tried first: it leaves the sandbox up, so the next
// exec is cheap. When it fails the sandbox is stopped instead — with
// autoDeleteInterval=0 Daytona deletes it on stop, so the entry is dropped and
// the next exec creates a fresh sandbox.
func (b *DaytonaBackend) killTask(ctx context.Context, taskID string) error {
	b.mu.Lock()
	dt := b.tasks[taskID]
	b.mu.Unlock()
	if dt == nil {
		return fmt.Errorf("%w: task %s", ErrNotFound, taskID)
	}
	if err := b.killProcesses(ctx, dt); err != nil {
		// The wrapper could not be reached or failed; stopping the sandbox is the
		// only way to guarantee no process survives.
		if err := b.stopSandbox(ctx, dt.id); err != nil {
			return err
		}
		b.mu.Lock()
		if b.tasks[taskID] == dt {
			delete(b.tasks, taskID)
		}
		b.mu.Unlock()
	}
	return nil
}

// killProcesses asks the wrapper to signal every process the worker user owns.
func (b *DaytonaBackend) killProcesses(ctx context.Context, dt *daytonaTask) error {
	kctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	body := map[string]any{
		"command": shellJoin([]string{"/usr/local/bin/artex-exec-wrap", "--kill-uid", strconv.Itoa(WorkerUID)}),
		"timeout": 10,
	}
	raw, err := b.toolbox(kctx, dt, http.MethodPost, "/process/execute", body)
	if err != nil {
		return err
	}
	var resp struct {
		ExitCode int `json:"exitCode"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return err
	}
	if resp.ExitCode != 0 {
		return fmt.Errorf("kill-uid exited %d", resp.ExitCode)
	}
	return nil
}

// pushWorkspace mirrors the local task directory into the sandbox.
//
// It uploads only what the sandbox does not already hold: a file whose size and
// mtime match what this sandbox last received (pushed, or pulled back from it)
// is skipped, together with directories already created. A fresh sandbox
// starts with an empty memory and receives the whole tree. An empty or missing
// local directory is not an error: the sandbox keeps whatever it already has.
//
// A file the runner user cannot read (the panel writes tool-output spills
// 0600 under its own uid; the runner is a separate user) is skipped with a log
// line instead of failing the exec: one unreadable file used to fail the whole
// push, leaving the task's sandbox unusable for every command.
func (b *DaytonaBackend) pushWorkspace(ctx context.Context, dt *daytonaTask, local string) error {
	entries, err := daytonaLocalTree(local)
	if err != nil {
		return err
	}
	if len(entries) == 0 {
		return nil
	}
	sctx, cancel := context.WithTimeout(ctx, b.cfg.SyncTimeout)
	defer cancel()
	if err := b.ensureRemoteDir(sctx, dt, b.cfg.RemoteWorkspace); err != nil {
		return err
	}
	for _, e := range entries {
		remote := path.Join(b.cfg.RemoteWorkspace, filepath.ToSlash(e.rel))
		if e.dir {
			if dt.remoteDirKnown(remote) {
				continue
			}
			if err := b.ensureRemoteDir(sctx, dt, remote); err != nil {
				return err
			}
			dt.markRemoteDir(remote)
			continue
		}
		info, ierr := os.Lstat(e.abs)
		if ierr != nil {
			continue // vanished between the walk and the upload
		}
		if dt.alreadyPushed(e.abs, info) {
			continue
		}
		if err := b.uploadFile(sctx, dt, e.abs, remote); err != nil {
			if errors.Is(err, fs.ErrPermission) || errors.Is(err, fs.ErrNotExist) {
				log.Printf("[runner] workspace push skipped %s: %v", e.abs, err)
				continue
			}
			return err
		}
		dt.markPushed(e.abs, info)
	}
	return nil
}

// pullWorkspace copies the sandbox workspace back onto the local task directory.
//
// Only regular files and directories are written, and every path is checked to
// stay under local: the sandbox is agent-controlled, so a symlink or a ".."
// component there must not be able to write outside the task's own directory on
// the host.
func (b *DaytonaBackend) pullWorkspace(ctx context.Context, dt *daytonaTask, local string) error {
	sctx, cancel := context.WithTimeout(ctx, b.cfg.SyncTimeout)
	defer cancel()
	return b.pullDir(sctx, dt, b.cfg.RemoteWorkspace, local)
}

// pullDir walks one remote directory and writes it under local.
//
// A directory this creates is shared with the parent's group and group-writable,
// like the workspace root the Docker and Kubernetes backends prepare. The panel
// reads this tree and, for a task archive, renames and deletes it; a directory
// left owned by the runner at 0o755 cannot be removed by the panel, and the
// archive worker then disables itself for the life of the process when its
// staging cleanup fails.
func (b *DaytonaBackend) pullDir(ctx context.Context, dt *daytonaTask, remote, local string) error {
	entries, err := b.listDir(ctx, dt, remote)
	if err != nil {
		// A workspace the sandbox never created is not a failure: nothing ran.
		if errors.Is(err, errDaytonaNotFound) {
			return nil
		}
		return err
	}
	if err := os.MkdirAll(local, 0o775); err != nil {
		return err
	}
	if err := shareDirWithParentGroup(local); err != nil {
		return err
	}
	for _, e := range entries {
		name := path.Base(strings.TrimRight(e.Name, "/"))
		if name == "" || name == "." || name == ".." || strings.ContainsAny(name, `/\`) {
			continue
		}
		remotePath := path.Join(remote, name)
		localPath := filepath.Join(local, name)
		rel, rerr := filepath.Rel(local, localPath)
		if rerr != nil || rel == "." || strings.HasPrefix(rel, "..") || filepath.IsAbs(rel) {
			return fmt.Errorf("daytona pull: path %q escapes %q", localPath, local)
		}
		if lst, lerr := os.Lstat(localPath); lerr == nil && lst.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("daytona pull: refusing to follow or overwrite host symlink %q", localPath)
		}
		if e.IsDirectory {
			if err := b.pullDir(ctx, dt, remotePath, localPath); err != nil {
				return err
			}
			continue
		}
		if dt.remoteUnchanged(localPath, e) {
			if _, lerr := os.Lstat(localPath); lerr == nil {
				continue // remote copy is the one already pulled and the local file is there
			}
		}
		data, err := b.downloadFile(ctx, dt, remotePath)
		if err != nil {
			return err
		}
		if err := writePulledFile(localPath, data); err != nil {
			return err
		}
		dt.markPulled(localPath, e)
		if info, ierr := os.Lstat(localPath); ierr == nil {
			// The sandbox holds exactly this content; the next push must not
			// upload it back just because the pull refreshed the local mtime.
			dt.markPushed(localPath, info)
		}
	}
	return nil
}

// writePulledFile writes one file pulled from the sandbox into the local
// workspace. It writes a temporary file in the same directory and renames it
// over the target: the directory is group-writable, so the replace works even
// when the existing file belongs to the panel under another uid (os.WriteFile
// in place would fail with EACCES), and the file lands group-readable and
// group-writable like the rest of the shared task tree.
func writePulledFile(localPath string, data []byte) error {
	dir := filepath.Dir(localPath)
	tmp, err := os.CreateTemp(dir, ".artex-pull-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	_, werr := tmp.Write(data)
	cerr := tmp.Chmod(0o664)
	xerr := tmp.Close()
	if err := errors.Join(werr, cerr, xerr); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, localPath); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return nil
}

// sandboxGone reports whether err means the cached sandbox no longer exists.
// Daytona answers a dead sandbox with 404, and the toolbox proxy in front of it
// answers 502 — both mean "the entry this runner holds is stale", not "the
// backend is broken".
func sandboxGone(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, errDaytonaNotFound) {
		return true
	}
	msg := err.Error()
	return strings.Contains(msg, "HTTP 502") || strings.Contains(msg, "HTTP 404")
}

// forgetTask drops the cached sandbox for taskID, but only when it is still the
// entry the caller saw fail: a concurrent exec may already have replaced it.
func (b *DaytonaBackend) forgetTask(taskID string, dt *daytonaTask) {
	b.mu.Lock()
	if b.tasks[taskID] == dt {
		delete(b.tasks, taskID)
	}
	b.mu.Unlock()
}

// errDaytonaNotFound marks a 404 from the toolbox or control plane.
var errDaytonaNotFound = errors.New("daytona: not found")

// errDaytonaConflict marks a transient 409 state-transition conflict.
var errDaytonaConflict = errors.New("daytona conflict")

// listDir returns a remote directory listing.
func (b *DaytonaBackend) listDir(ctx context.Context, dt *daytonaTask, dir string) ([]daytonaEntry, error) {
	q := url.Values{}
	q.Set("path", dir)
	raw, err := b.toolbox(ctx, dt, http.MethodGet, "/files?"+q.Encode(), nil)
	if err != nil {
		return nil, err
	}
	var entries []daytonaEntry
	if err := json.Unmarshal(raw, &entries); err != nil {
		return nil, fmt.Errorf("list %s: %w", dir, err)
	}
	return entries, nil
}

// daytonaEntry is one entry of a toolbox directory listing.
//
// The toolbox reports a directory as isDir; older builds used isDirectory. Both
// are accepted, because mis-reading the flag makes a directory look like a file
// and the pull then asks /files/download for a directory, which the toolbox
// rejects with HTTP 400.
//
// size and modifiedAt (falling back to modTime) are carried when the toolbox
// sends them; the pull uses them to skip a file whose remote copy has not
// changed since it was last pulled. HasMeta stays false for a listing without
// them, which keeps the pull downloading every file as before.
type daytonaEntry struct {
	Name        string    `json:"name"`
	IsDirectory bool      `json:"-"`
	Size        int64     `json:"-"`
	ModifiedAt  time.Time `json:"-"`
	HasMeta     bool      `json:"-"`
}

func (e *daytonaEntry) UnmarshalJSON(data []byte) error {
	var raw struct {
		Name        string `json:"name"`
		IsDir       bool   `json:"isDir"`
		IsDirectory bool   `json:"isDirectory"`
		Size        int64  `json:"size"`
		ModifiedAt  string `json:"modifiedAt"`
		ModTime     string `json:"modTime"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	e.Name = raw.Name
	e.IsDirectory = raw.IsDir || raw.IsDirectory
	e.Size = raw.Size
	stamp := raw.ModifiedAt
	if stamp == "" {
		stamp = raw.ModTime
	}
	if stamp != "" {
		if t, err := time.Parse(time.RFC3339Nano, stamp); err == nil {
			e.ModifiedAt = t
			e.HasMeta = true
		} else if t, err := time.Parse("2006-01-02 15:04:05.999999999 -0700 MST", stamp); err == nil {
			// modTime in the toolbox listing is Go's time.String() form.
			e.ModifiedAt = t
			e.HasMeta = true
		}
	}
	return nil
}

// ensureRemoteDir creates a remote directory, tolerating one that exists.
//
// The toolbox takes path and mode as query parameters, not a JSON body, and
// requires both: mode is the permission string the directory is created with.
func (b *DaytonaBackend) ensureRemoteDir(ctx context.Context, dt *daytonaTask, dir string) error {
	q := url.Values{}
	q.Set("path", dir)
	q.Set("mode", "0755")
	_, err := b.toolbox(ctx, dt, http.MethodPost, "/files/folder?"+q.Encode(), nil)
	if err != nil && strings.Contains(err.Error(), "409") {
		return nil // already exists
	}
	return err
}

// uploadFile sends one local file to the sandbox.
func (b *DaytonaBackend) uploadFile(ctx context.Context, dt *daytonaTask, localPath, remotePath string) error {
	f, err := os.Open(localPath)
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	part, err := mw.CreateFormFile("file", filepath.Base(localPath))
	if err != nil {
		return err
	}
	if _, err := io.Copy(part, io.LimitReader(f, info.Size())); err != nil {
		return err
	}
	if err := mw.Close(); err != nil {
		return err
	}
	q := url.Values{}
	q.Set("path", remotePath)
	resp, err := b.toolboxDo(ctx, dt, http.MethodPost, "/files/upload?"+q.Encode(), mw.FormDataContentType(), &buf)
	if err != nil {
		return err
	}
	resp.Body.Close()
	return nil
}

// downloadFile reads one remote file.
func (b *DaytonaBackend) downloadFile(ctx context.Context, dt *daytonaTask, remotePath string) ([]byte, error) {
	q := url.Values{}
	q.Set("path", remotePath)
	resp, err := b.toolboxDo(ctx, dt, http.MethodGet, "/files/download?"+q.Encode(), "", nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	return io.ReadAll(io.LimitReader(resp.Body, MaxOutputBytes*16))
}

var daytonaConflictBackoff = func(attempt int) time.Duration {
	return time.Duration(attempt+1) * time.Second
}

func retryDaytonaConflict(ctx context.Context, fn func() error) error {
	var err error
	for attempt := 0; attempt < 5; attempt++ {
		err = fn()
		if err == nil || !errors.Is(err, errDaytonaConflict) {
			return err
		}
		wait := daytonaConflictBackoff(attempt)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(wait):
		}
	}
	return err
}

// deleteSandbox deletes a sandbox by id, treating an already-gone sandbox as
// success so cleanup is retryable.
func (b *DaytonaBackend) deleteSandbox(ctx context.Context, id string) error {
	dctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 90*time.Second)
	defer cancel()
	err := retryDaytonaConflict(dctx, func() error {
		_, err := b.api(dctx, http.MethodDelete, "/sandbox/"+url.PathEscape(id), nil)
		return err
	})
	if err != nil && errors.Is(err, errDaytonaNotFound) {
		return nil
	}
	return err
}

// stopSandbox stops a sandbox; with autoDeleteInterval=0 Daytona deletes it.
func (b *DaytonaBackend) stopSandbox(ctx context.Context, id string) error {
	sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 90*time.Second)
	defer cancel()
	err := retryDaytonaConflict(sctx, func() error {
		_, err := b.api(sctx, http.MethodPost, "/sandbox/"+url.PathEscape(id)+"/stop", nil)
		return err
	})
	if err != nil && errors.Is(err, errDaytonaNotFound) {
		return nil
	}
	return err
}

// api calls the control plane and returns the body of a 2xx response.
func (b *DaytonaBackend) api(ctx context.Context, method, p string, body any) ([]byte, error) {
	var rdr io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		rdr = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, b.cfg.APIURL+p, rdr)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+b.cfg.APIKey)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := b.hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusNotFound {
		return nil, fmt.Errorf("%w: %s %s", errDaytonaNotFound, method, p)
	}
	if resp.StatusCode == http.StatusConflict {
		return nil, fmt.Errorf("%w: daytona %s %s: HTTP %d: %s", errDaytonaConflict, method, p, resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("daytona %s %s: HTTP %d: %s", method, p, resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	return raw, nil
}

// toolbox calls a sandbox's toolbox and returns the body.
func (b *DaytonaBackend) toolbox(ctx context.Context, dt *daytonaTask, method, p string, body any) ([]byte, error) {
	var rdr io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		rdr = bytes.NewReader(raw)
	}
	ct := ""
	if body != nil {
		ct = "application/json"
	}
	resp, err := b.toolboxDo(ctx, dt, method, p, ct, rdr)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	return io.ReadAll(io.LimitReader(resp.Body, 1<<20))
}

// toolboxDo issues one toolbox request.
func (b *DaytonaBackend) toolboxDo(ctx context.Context, dt *daytonaTask, method, p, contentType string, body io.Reader) (*http.Response, error) {
	if dt.toolbox == "" {
		return nil, errors.New("sandbox has no toolbox URL")
	}
	req, err := http.NewRequestWithContext(ctx, method, dt.toolbox+p, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+b.cfg.APIKey)
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	resp, err := b.hc.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusNotFound {
		resp.Body.Close()
		return nil, fmt.Errorf("%w: %s %s", errDaytonaNotFound, method, p)
	}
	if resp.StatusCode >= 300 {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
		return nil, fmt.Errorf("toolbox %s %s: HTTP %d: %s", method, p, resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	return resp, nil
}

// lockTask takes the per-task lifecycle lock and returns its release.
func (b *DaytonaBackend) lockTask(taskID string) (func(), bool) {
	b.mu.Lock()
	l := b.locks[taskID]
	if l == nil {
		l = &taskLock{}
		b.locks[taskID] = l
	}
	l.refs++
	b.mu.Unlock()
	l.mu.Lock()
	return func() {
		l.mu.Unlock()
		b.mu.Lock()
		l.refs--
		if l.refs == 0 {
			delete(b.locks, taskID)
		}
		b.mu.Unlock()
	}, true
}

// daytonaScopeHash folds the scope into the label value Daytona will hold.
func daytonaScopeHash(domains, cidrs []string) string {
	d := append([]string(nil), domains...)
	c := append([]string(nil), cidrs...)
	sort.Strings(d)
	sort.Strings(c)
	return sha256Hex(strings.Join(d, ",") + "|" + strings.Join(c, ","))[:32]
}

// daytonaAllow is the network policy derived from a task's scope.
type daytonaAllow struct {
	domains []string
	cidrs   []string
}

// daytonaAllowList turns a task scope into Daytona's allow-lists.
//
// A task with no scope at all gets nil; createSandbox then sets networkBlockAll=true
// unless AllowOpenEmptyScope is set. That is stricter than the Docker and
// Kubernetes backends, whose per-task proxy still runs in full-auto mode and
// dials everything: here an empty scope with no opt-out blocks egress outright.
func daytonaAllowList(domains, cidrs []string) *daytonaAllow {
	if len(domains) == 0 && len(cidrs) == 0 {
		return nil
	}
	return &daytonaAllow{domains: domains, cidrs: cidrs}
}

// daytonaSandboxName derives a stable sandbox name from the task id.
func daytonaSandboxName(taskID string) string {
	name := "artex-" + taskID
	if len(name) > 63 {
		name = name[:63]
	}
	return name
}

// daytonaRemoteWorkdir maps a validated /workspace path onto the remote root.
func daytonaRemoteWorkdir(remoteRoot, workdir string) string {
	clean := path.Clean(workdir)
	if clean == "/workspace" {
		return remoteRoot
	}
	if rel, ok := strings.CutPrefix(clean, "/workspace/"); ok {
		return path.Join(remoteRoot, rel)
	}
	return remoteRoot
}

// shellJoin quotes argv for a POSIX shell.
//
// Every element is single-quoted and embedded single quotes are closed, escaped
// and reopened, which is the only form that cannot be broken out of. The argv
// comes from the panel, not from a page, but it is still the value that ends up
// on a shell command line, so it is quoted as if it were hostile.
func shellJoin(argv []string) string {
	parts := make([]string, 0, len(argv))
	for _, a := range argv {
		parts = append(parts, "'"+strings.ReplaceAll(a, "'", `'\''`)+"'")
	}
	return strings.Join(parts, " ")
}

// daytonaOutputNonce returns a cryptographically random per-exec marker nonce.
func daytonaOutputNonce() string {
	var buf [16]byte
	if _, err := rand.Read(buf[:]); err == nil {
		return hex.EncodeToString(buf[:])
	}
	return strconv.FormatInt(time.Now().UnixNano(), 36)
}

// splitDaytonaOutput splits the framed output on this exec's separator.
func splitDaytonaOutput(combined, nonce string) (stdout, stderr string) {
	marker := "\n" + nonce + "STDERR\n"
	if i := strings.Index(combined, marker); i >= 0 {
		return combined[:i], combined[i+len(marker):]
	}
	return combined, ""
}

// truncateOutput caps one stream at MaxOutputBytes and reports whether it did.
func truncateOutput(s string) (string, bool) {
	if len(s) <= MaxOutputBytes {
		return s, false
	}
	// Cut on a rune boundary so the result stays valid UTF-8.
	cut := MaxOutputBytes
	for cut > 0 && !utf8RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "\n[output truncated]\n", true
}

// CancelExec satisfies Backend. Daytona execs run synchronously over the
// toolbox API without a separate cancellation registry, so validation is
// enforced and the request is treated as a best-effort no-op.
func (b *DaytonaBackend) CancelExec(_ context.Context, taskID, execID string) error {
	if err := ValidateTaskID(taskID); err != nil {
		return err
	}
	if err := ValidateExecID(execID); err != nil {
		return err
	}
	return nil
}

// utf8RuneStart reports whether b begins a UTF-8 sequence.
func utf8RuneStart(b byte) bool { return b&0xC0 != 0x80 }

// daytonaTreeEntry is one local file or directory to mirror.
type daytonaTreeEntry struct {
	abs string
	rel string
	dir bool
}

// daytonaLocalTree lists the local task workspace in parents-first order.
func daytonaLocalTree(root string) ([]daytonaTreeEntry, error) {
	var out []daytonaTreeEntry
	err := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			if os.IsNotExist(err) {
				return nil
			}
			return err
		}
		if p == root {
			return nil
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		if d.Type()&os.ModeSymlink != 0 {
			// A symlink in the task tree can point anywhere; the sandbox is not a
			// place to reproduce that. Skip it rather than follow it.
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		out = append(out, daytonaTreeEntry{abs: p, rel: rel, dir: d.IsDir()})
		return nil
	})
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	return out, nil
}
