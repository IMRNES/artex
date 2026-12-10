package intel

import (
	"encoding/json"
	"errors"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
)

// CatalogTool describes one native ARTEX tool or bundled worker binary.
type CatalogTool struct {
	Name         string   `json:"name"`
	Category     string   `json:"category"`
	Phase        string   `json:"phase"`
	Native       bool     `json:"native"`
	NativeTool   string   `json:"native_tool"`
	Binary       string   `json:"binary"`
	Description  string   `json:"description"`
	CommonFlags  []string `json:"common_flags"`
	OutputFormat []string `json:"output_format"`
	Skill        string   `json:"skill"`
	Alternatives []string `json:"alternatives"`
	Modes        []string `json:"modes"`
}

// Availability is where a catalog entry's availability was decided. The worker
// image is the only place a bundled scanner actually runs, so a native tool is
// "builtin" and everything else is "runner" unless no probe could be taken.
type Availability string

const (
	// AvailableInWorker means the runner image reports the binary.
	AvailableInWorker Availability = "worker"
	// AvailableBuiltin means the tool is implemented in the panel binary.
	AvailableBuiltin Availability = "builtin"
	// Unknown means no probe answered: the runner is down, or this deployment
	// runs without one. It is not the same as absent, and callers must not
	// present it as such.
	Unknown Availability = "unknown"
)

// CatalogToolStatus enriches CatalogTool with where and how its availability was
// decided. Available is true only for a positive answer; UnknownAvailability is
// true when the question could not be answered at all.
type CatalogToolStatus struct {
	CatalogTool
	Available           bool         `json:"available"`
	AvailableFrom       Availability `json:"available_from,omitempty"`
	UnknownAvailability bool         `json:"unknown_availability,omitempty"`
	ResolvedPath        string       `json:"resolved_path,omitempty"`
	Version             string       `json:"version,omitempty"`
}

var (
	catalogOnce sync.Once
	catalogList []CatalogTool
	// activeProbe is the probe the catalog reads. It is installed at startup
	// from the real source (the runner image, or the panel host when sandbox is
	// off). The zero value answers nothing, so an unconfigured process reports
	// unknown availability rather than claiming every binary is absent.
	activeProbe atomic.Pointer[ProbeFunc]
)

// SetToolProbe installs the probe availability is read from. Call it once at
// startup with the runner-image probe; a deployment with no runner installs
// LookPathProbe because the panel host is then where commands run.
func SetToolProbe(p ProbeFunc) {
	if p == nil {
		activeProbe.Store(nil)
		return
	}
	activeProbe.Store(&p)
}

// currentProbe returns the installed probe, or NoProbe when none is installed.
func currentProbe() ProbeFunc {
	if p := activeProbe.Load(); p != nil {
		return *p
	}
	return NoProbe()
}

func ensureCatalogLoaded() {
	catalogOnce.Do(func() {
		if raw, err := dataFS.ReadFile("data/tools_catalog.json"); err == nil {
			_ = json.Unmarshal(raw, &catalogList)
		}
	})
}

// ToolProbeResult is one binary the runner image reports carrying.
type ToolProbeResult struct {
	Name    string
	Path    string
	Version string
}

// ProbeFunc answers which of the requested binaries the runner image carries.
// It returns an error when the question cannot be answered (runner unreachable,
// image missing, probe failed), which is what makes the catalog report Unknown
// instead of claiming the tool is unavailable.
type ProbeFunc func(names []string) ([]ToolProbeResult, error)

// ListToolCatalog returns all catalog entries with availability decided by the
// installed probe. No probe, or a probe error, leaves every bundled binary
// Unknown.
func ListToolCatalog() []CatalogToolStatus {
	ensureCatalogLoaded()
	probe := currentProbe()
	probed := map[string]ToolProbeResult{}
	probeFailed := false
	{
		var names []string
		for _, t := range catalogList {
			if !t.Native && t.Binary != "" {
				names = append(names, t.Binary)
			}
		}
		results, err := probe(names)
		if err != nil {
			probeFailed = true
		} else {
			for _, r := range results {
				probed[r.Name] = r
			}
		}
	}
	out := make([]CatalogToolStatus, 0, len(catalogList))
	for _, t := range catalogList {
		st := CatalogToolStatus{CatalogTool: t}
		switch {
		case t.Native:
			st.Available = true
			st.AvailableFrom = AvailableBuiltin
			st.ResolvedPath = "builtin:" + t.NativeTool
		case t.Binary == "":
			st.UnknownAvailability = true
			st.AvailableFrom = Unknown
		case probeFailed:
			st.UnknownAvailability = true
			st.AvailableFrom = Unknown
		default:
			if r, ok := probed[t.Binary]; ok {
				st.Available = true
				st.AvailableFrom = AvailableInWorker
				st.ResolvedPath = r.Path
				st.Version = r.Version
			}
		}
		out = append(out, st)
	}
	return out
}

// LookPathProbe is the degraded probe for a deployment with no runner: it asks
// the panel host. It is only correct when ARTEX_SANDBOX=off, where the panel is
// where commands run; it never invents an answer for a missing binary.
func LookPathProbe() ProbeFunc {
	return func(names []string) ([]ToolProbeResult, error) {
		out := make([]ToolProbeResult, 0, len(names))
		for _, n := range names {
			if p, err := exec.LookPath(n); err == nil {
				out = append(out, ToolProbeResult{Name: n, Path: p})
			}
		}
		return out, nil
	}
}

// NoProbe reports that availability could not be read at all.
func NoProbe() ProbeFunc {
	return func([]string) ([]ToolProbeResult, error) {
		return nil, errors.New("no tool probe configured: availability is unknown")
	}
}

// SearchToolCatalog filters the catalog by phase, category, mode, and keyword query.
func SearchToolCatalog(phase, category, mode, query string) []CatalogToolStatus {
	all := ListToolCatalog()
	p := strings.ToLower(strings.TrimSpace(phase))
	c := strings.ToLower(strings.TrimSpace(category))
	m := strings.ToLower(strings.TrimSpace(mode))
	q := strings.ToLower(strings.TrimSpace(query))

	var out []CatalogToolStatus
	for _, item := range all {
		if p != "" && strings.ToLower(item.Phase) != p {
			continue
		}
		if c != "" && strings.ToLower(item.Category) != c {
			continue
		}
		if m != "" && len(item.Modes) > 0 {
			matchedMode := false
			for _, mm := range item.Modes {
				if strings.ToLower(mm) == m {
					matchedMode = true
					break
				}
			}
			if !matchedMode {
				continue
			}
		}
		if q != "" {
			blob := strings.ToLower(item.Name + " " + item.Description + " " + item.Category + " " + item.Skill)
			if !strings.Contains(blob, q) {
				continue
			}
		}
		out = append(out, item)
	}
	return out
}
