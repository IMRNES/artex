package sandbox

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// probeDocker is a Docker API stub that answers the container lifecycle a tool
// probe drives: create, start, logs, inspect and remove. It records what the
// probe asked for so a test can assert the request reached the image.
type probeDocker struct {
	mu       sync.Mutex
	image    string
	entry    []string
	cmd      []string
	logs     string
	exitCode int
	started  bool
	removed  bool
}

func (f *probeDocker) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch {
	case r.Method == http.MethodPost && r.URL.Path == "/containers/create":
		var spec struct {
			Image      string
			Entrypoint []string
			Cmd        []string
		}
		body, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(body, &spec)
		f.image, f.entry, f.cmd = spec.Image, spec.Entrypoint, spec.Cmd
		_ = json.NewEncoder(w).Encode(map[string]string{"Id": "probe-1"})
	case r.Method == http.MethodPost && r.URL.Path == "/containers/probe-1/start":
		f.started = true
		w.WriteHeader(http.StatusNoContent)
	case r.Method == http.MethodGet && r.URL.Path == "/containers/probe-1/logs":
		// Docker frames stdout with an 8-byte header: stream 1, 3 zero bytes,
		// then the big-endian length.
		payload := []byte(f.logs)
		hdr := []byte{1, 0, 0, 0, 0, 0, 0, byte(len(payload))}
		_, _ = w.Write(append(hdr, payload...))
	case r.Method == http.MethodGet && r.URL.Path == "/containers/probe-1/json":
		code, running := f.exitCode, false
		_ = json.NewEncoder(w).Encode(map[string]any{"State": map[string]any{"ExitCode": code, "Running": running}})
	case r.Method == http.MethodDelete && r.URL.Path == "/containers/probe-1":
		f.removed = true
		w.WriteHeader(http.StatusNoContent)
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func newProbeBackend(t *testing.T, f *probeDocker) *DockerBackend {
	t.Helper()
	srv := httptest.NewUnstartedServer(f)
	srv.Start()
	t.Cleanup(srv.Close)
	b := NewDockerBackend(DockerConfig{WorkspaceRoot: t.TempDir(), WorkerImage: "artex-worker:test"})
	b.http = srv.Client()
	b.http.Transport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
		req.URL.Scheme, req.URL.Host = "http", strings.TrimPrefix(srv.URL, "http://")
		return http.DefaultTransport.RoundTrip(req)
	})
	return b
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// TestProbeWorkerToolsReadsTheImage proves availability comes from the runner
// image, not the panel host: the probe runs a container from the configured
// image, asks the image itself, and reports what it answered.
func TestProbeWorkerToolsReadsTheImage(t *testing.T) {
	f := &probeDocker{logs: `{"name":"nuclei","path":"/usr/local/bin/nuclei","present":true,"version":"Nuclei Engine Version: v3.11.1"}` + "\n" +
		`{"name":"missing-tool","path":"","present":false}` + "\n"}
	b := newProbeBackend(t, f)

	got, err := b.ProbeWorkerTools(context.Background(), []string{"nuclei", "missing-tool"})
	if err != nil {
		t.Fatalf("ProbeWorkerTools: %v", err)
	}
	if f.image != "artex-worker:test" {
		t.Fatalf("probe ran image %q, want the configured worker image", f.image)
	}
	if len(f.entry) == 0 || !strings.Contains(strings.Join(f.entry, " "), "command -v") {
		t.Fatalf("probe entrypoint does not ask the image what it carries: %q", f.entry)
	}
	if strings.Join(f.cmd, ",") != "missing-tool,nuclei" {
		t.Fatalf("probe asked for %q, want the cleaned, sorted name list", f.cmd)
	}
	if !f.started || !f.removed {
		t.Fatalf("probe container lifecycle incomplete: started=%v removed=%v", f.started, f.removed)
	}
	if len(got) != 1 || got[0].Name != "nuclei" || got[0].Path != "/usr/local/bin/nuclei" {
		t.Fatalf("probe reported %+v, want only the binary the image carries", got)
	}
	if !strings.Contains(got[0].Version, "v3.11.1") {
		t.Fatalf("probe dropped the image's version: %q", got[0].Version)
	}
}

// TestProbeWorkerToolsFailureIsUnknown proves a probe that cannot run is an
// error, not an empty result: an empty list would read as "the image carries
// none of these tools", which is the false-unavailable the audit found.
func TestProbeWorkerToolsFailureIsUnknown(t *testing.T) {
	f := &probeDocker{logs: "", exitCode: 1}
	b := newProbeBackend(t, f)

	if _, err := b.ProbeWorkerTools(context.Background(), []string{"nuclei"}); err == nil {
		t.Fatal("a probe that exited non-zero must return an error, not an empty tool list")
	}

	// No image at all: create answers 404.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()
	b2 := NewDockerBackend(DockerConfig{WorkspaceRoot: t.TempDir()})
	b2.http = srv.Client()
	b2.http.Transport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
		req.URL.Scheme, req.URL.Host = "http", strings.TrimPrefix(srv.URL, "http://")
		return http.DefaultTransport.RoundTrip(req)
	})
	if _, err := b2.ProbeWorkerTools(context.Background(), []string{"nuclei"}); err == nil {
		t.Fatal("a missing image must return an error, not an empty tool list")
	}
}

// TestProbeWorkerToolsEmptyNamesSkipsTheRunner proves an empty request does not
// start a container.
func TestProbeWorkerToolsEmptyNamesSkipsTheRunner(t *testing.T) {
	f := &probeDocker{}
	b := newProbeBackend(t, f)
	got, err := b.ProbeWorkerTools(context.Background(), nil)
	if err != nil || got != nil {
		t.Fatalf("empty request: got %+v err %v, want no work", got, err)
	}
	if f.started {
		t.Fatal("an empty probe request must not start a container")
	}
}
