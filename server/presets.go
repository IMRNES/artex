package server

import (
	"net/http"

	"github.com/Autumn-27/artex/agent"
)

// GET /api/presets — the three-carrier preset agent list (test mode).
// The frontend dialog renders its web / WeChat mini-program / mobile app mode options from it.
func (s *Server) listPresets(w http.ResponseWriter, _ *http.Request) {
	out := make([]agent.Preset, 0, len(agent.Presets))
	for _, p := range agent.Presets {
		out = append(out, p)
	}
	// Stable order: web → miniprogram → app
	order := map[string]int{"web": 0, "miniprogram": 1, "app": 2}
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && order[out[j].ID] < order[out[j-1].ID]; j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	writeJSON(w, 200, map[string]any{"presets": out})
}

// normalizePreset validates a preset id from user input; unknown → "".
func normalizePreset(id string) string {
	if p := agent.GetPreset(id); p != nil {
		return p.ID
	}
	return ""
}
