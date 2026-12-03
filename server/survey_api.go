package server

// survey_api.go — asset reconnaissance config/verify/log HTTP API (config
// gating mirrors sentinel: verify right after saving; agent tool queries are
// only allowed for platforms that are enabled + keyed + verified).

import (
	"net/http"

	"github.com/Autumn-27/artex/server/perm"
	"github.com/Autumn-27/artex/survey"
)

func (s *Server) registerSurveyRoutes(mux *apiMux) {
	s.handle(mux, "GET /api/survey/config", perm.Authenticated, s.surveyGetConfig)
	s.handle(mux, "PUT /api/survey/config", perm.Authenticated, s.surveySetConfig)
	s.handle(mux, "POST /api/survey/test", perm.Authenticated, s.surveyTest)
	s.handle(mux, "GET /api/survey/log", perm.Authenticated, s.surveyLog)
}

func (s *Server) surveyGetConfig(w http.ResponseWriter, r *http.Request) {
	views := map[string]any{}
	for _, p := range survey.Platforms {
		views[string(p)] = s.surveySvc.ConfigView(p)
	}
	writeJSON(w, 200, views)
}

// surveySetConfig verifies automatically after saving (when enabled and keyed);
// the verification result is written back to status.
func (s *Server) surveySetConfig(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Platform string `json:"platform"`
		Enabled  bool   `json:"enabled"`
		Key      string `json:"key"`      // empty = keep unchanged; "clear" = clear
		BaseURL  string `json:"base_url"` // empty = restore the official address
	}
	if err := decode(w, r, &body); err != nil || body.Platform == "" {
		writeErr(w, 400, "platform is required (fofa/quake/hunter)")
		return
	}
	var p survey.Platform
	switch body.Platform {
	case "fofa":
		p = survey.Fofa
	case "quake":
		p = survey.Quake
	case "hunter":
		p = survey.Hunter
	default:
		writeErr(w, 400, "unknown platform")
		return
	}
	if body.Key == "clear" {
		body.Key = "\x00" // semantics: clear (SaveConfig treats "" as keep)
	}
	cfg, err := s.surveySvc.SaveConfig(p, body.Enabled, body.Key, body.BaseURL)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if cfg.Enabled && cfg.Key != "" {
		go func() { _, _, _ = s.surveySvc.Probe(r.Context(), p, "", "") }()
	}
	writeJSON(w, 200, s.surveySvc.ConfigView(p))
}

// surveyTest is an immediate check that is not persisted (key/baseURL may be
// overridden temporarily).
func (s *Server) surveyTest(w http.ResponseWriter, r *http.Request) {
	var body struct{ Platform, Key, BaseURL string }
	if err := decode(w, r, &body); err != nil || body.Platform == "" {
		writeErr(w, 400, "platform is required")
		return
	}
	var p survey.Platform
	switch body.Platform {
	case "fofa":
		p = survey.Fofa
	case "quake":
		p = survey.Quake
	case "hunter":
		p = survey.Hunter
	default:
		writeErr(w, 400, "unknown platform")
		return
	}
	ok, quota, err := s.surveySvc.Probe(r.Context(), p, body.Key, body.BaseURL)
	writeJSON(w, 200, map[string]any{"ok": ok, "quota": quota, "error": errString(err)})
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func (s *Server) surveyLog(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]any{"items": s.surveySvc.ListLog(r.URL.Query().Get("platform"), 100)})
}
