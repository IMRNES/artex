package sandbox

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
)

// ToolProbe is one binary the runner image claims to carry, with the version the
// image itself reports. It is read from the image, never from the panel host:
// the panel has no nuclei at all, and the isolated worker is where a scanner
// actually runs, so a LookPath on the panel answers the wrong question.
type ToolProbe struct {
	Name    string `json:"name"`
	Path    string `json:"path"`
	Version string `json:"version,omitempty"`
}

// ErrToolProbeUnavailable means the probe could not be answered: the runner is
// unreachable, the image is missing, or the probe exited non-zero. The catalog
// must report that as unknown, never as "unavailable", because a failed probe
// says nothing about the image.
var ErrToolProbeUnavailable = errors.New("tool probe unavailable")

// toolProbeScript is run inside the worker image. It prints one JSON object per
// requested binary. A missing binary is reported as present=false rather than
// omitted, so the answer distinguishes "the image lacks it" from "the probe did
// not run".
const toolProbeScript = `for n in "$@"; do
  p="$(command -v "$n" 2>/dev/null || true)"
  if [ -z "$p" ]; then printf '{"name":"%s","path":"","present":false}\n' "$n"; continue; fi
  v="$("$n" --version 2>/dev/null | head -n 1 || true)"
  printf '{"name":"%s","path":"%s","present":true,"version":"%s"}\n' "$n" "$p" "$v"
done`

// toolProbeResult is the line the script prints, including the present flag the
// exported ToolProbe does not carry (a missing binary is not a ToolProbe).
type toolProbeResult struct {
	Name    string `json:"name"`
	Path    string `json:"path"`
	Present bool   `json:"present"`
	Version string `json:"version"`
}

// ProbeWorkerTools asks the runner image which of names it actually carries and
// what each reports for --version. It returns ErrToolProbeUnavailable when the
// question cannot be answered at all, so the caller can say "unknown" instead of
// claiming the tool is absent.
//
// The probe runs a one-shot container from the same image a task worker runs, so
// the answer is the image's, not the panel's and not the host's. A name the image
// does not carry is simply absent from the result.
func (b *DockerBackend) ProbeWorkerTools(ctx context.Context, names []string) ([]ToolProbe, error) {
	names = cleanProbeNames(names)
	if len(names) == 0 {
		return nil, nil
	}
	body := map[string]any{
		"Image":           b.cfg.WorkerImage,
		"Entrypoint":      []string{"/bin/sh", "-c", toolProbeScript, "artex-tool-probe"},
		"Cmd":             names,
		"User":            fmt.Sprintf("%d:%d", WorkerUID, WorkerGID),
		"NetworkDisabled": true,
		"Labels":          map[string]string{LabelManagedBy: ManagedByRunner, LabelComponent: "tool-probe"},
	}
	resp, err := b.dockerDo(ctx, http.MethodPost, "/containers/create", body)
	if err != nil {
		return nil, fmt.Errorf("%w: create probe container: %v", ErrToolProbeUnavailable, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("%w: create probe container: HTTP %d: %s", ErrToolProbeUnavailable, resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	var created struct {
		ID string `json:"Id"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&created); err != nil || created.ID == "" {
		return nil, fmt.Errorf("%w: decode probe container id: %v", ErrToolProbeUnavailable, err)
	}
	// The probe container is removed whatever happens: a leaked container per
	// catalog read would accumulate for the life of the runner.
	defer func() {
		cctx, cancel := cleanupContext(ctx)
		defer cancel()
		_ = b.removeContainer(cctx, created.ID)
	}()

	startResp, err := b.dockerDo(ctx, http.MethodPost, "/containers/"+url.PathEscape(created.ID)+"/start", nil)
	if err != nil {
		return nil, fmt.Errorf("%w: start probe container: %v", ErrToolProbeUnavailable, err)
	}
	startResp.Body.Close()
	if startResp.StatusCode >= 300 {
		return nil, fmt.Errorf("%w: start probe container: HTTP %d", ErrToolProbeUnavailable, startResp.StatusCode)
	}

	logResp, err := b.dockerDo(ctx, http.MethodGet, "/containers/"+url.PathEscape(created.ID)+"/logs?stdout=1&stderr=0", nil)
	if err != nil {
		return nil, fmt.Errorf("%w: read probe output: %v", ErrToolProbeUnavailable, err)
	}
	defer logResp.Body.Close()
	if logResp.StatusCode >= 300 {
		return nil, fmt.Errorf("%w: read probe output: HTTP %d", ErrToolProbeUnavailable, logResp.StatusCode)
	}
	stdout, _, _, err := demuxDockerStream(logResp.Body, MaxOutputBytes)
	if err != nil {
		return nil, fmt.Errorf("%w: decode probe output: %v", ErrToolProbeUnavailable, err)
	}

	insResp, err := b.dockerDo(ctx, http.MethodGet, "/containers/"+url.PathEscape(created.ID)+"/json", nil)
	if err != nil {
		return nil, fmt.Errorf("%w: inspect probe container: %v", ErrToolProbeUnavailable, err)
	}
	defer insResp.Body.Close()
	var ins struct {
		State struct {
			ExitCode *int `json:"ExitCode"`
			Running  *bool
		} `json:"State"`
	}
	if err := json.NewDecoder(insResp.Body).Decode(&ins); err != nil {
		return nil, fmt.Errorf("%w: decode probe state: %v", ErrToolProbeUnavailable, err)
	}
	if ins.State.ExitCode == nil || ins.State.Running == nil || *ins.State.Running || *ins.State.ExitCode != 0 {
		return nil, fmt.Errorf("%w: probe exited non-zero or did not complete", ErrToolProbeUnavailable)
	}

	var out []ToolProbe
	for _, line := range strings.Split(stdout, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var r toolProbeResult
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			// A line that is not the probe's own JSON means something else wrote
			// to stdout; the answer is not trustworthy.
			return nil, fmt.Errorf("%w: probe line is not JSON: %q", ErrToolProbeUnavailable, line)
		}
		if !r.Present {
			continue
		}
		out = append(out, ToolProbe{Name: r.Name, Path: r.Path, Version: strings.TrimSpace(r.Version)})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// cleanProbeNames trims, lowercases and de-duplicates the requested binaries.
func cleanProbeNames(names []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(names))
	for _, n := range names {
		n = strings.TrimSpace(n)
		if n == "" || seen[n] {
			continue
		}
		seen[n] = true
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}
