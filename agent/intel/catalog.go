package intel

import (
	"encoding/json"
	"os/exec"
	"strings"
	"sync"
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

// CatalogToolStatus enriches CatalogTool with live local binary availability.
type CatalogToolStatus struct {
	CatalogTool
	Available    bool   `json:"available"`
	ResolvedPath string `json:"resolved_path,omitempty"`
}

var (
	catalogOnce sync.Once
	catalogList []CatalogTool
)

func ensureCatalogLoaded() {
	catalogOnce.Do(func() {
		if raw, err := dataFS.ReadFile("data/tools_catalog.json"); err == nil {
			_ = json.Unmarshal(raw, &catalogList)
		}
	})
}

// ListToolCatalog returns all catalog entries with live availability.
func ListToolCatalog() []CatalogToolStatus {
	ensureCatalogLoaded()
	out := make([]CatalogToolStatus, 0, len(catalogList))
	for _, t := range catalogList {
		st := CatalogToolStatus{CatalogTool: t}
		if t.Native {
			st.Available = true
			st.ResolvedPath = "builtin:" + t.NativeTool
		} else if t.Binary != "" {
			if p, err := exec.LookPath(t.Binary); err == nil {
				st.Available = true
				st.ResolvedPath = p
			}
		}
		out = append(out, st)
	}
	return out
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
