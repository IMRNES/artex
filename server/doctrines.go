package server

// doctrines.go — command doctrine CRUD (ported from Sentinel doctrines.ts, MIT, wording copied).
// Doctrines are stored under the single settings key doctrines (JSON array); the built-in "Offensive Web Pentest Tasking" cannot be deleted.
// The agent side reuses the preset injection pipeline via doc:<id> (see the tail of agent/presets.go).

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/server/perm"
)

type doctrine struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Text    string `json:"text"`
	Builtin bool   `json:"builtin"`
}

// Original text of the Sentinel built-in doctrine (doctrines.ts BUILTIN_DOCTRINES, MIT).
var builtinDoctrine = doctrine{
	ID: "attack-defense-web", Name: "Offensive Web Pentest Tasking", Builtin: true,
	Text: "Perform deep penetration testing against Web targets, aiming at privileges and data, and finally attempt RCE. Do not affect normal business operation. After RCE, only whoami may be executed as a test.\n" +
		"\nTask assignment priority:\nProbe task priority first:\nin-house IIS .NEW systems > in-house other systems > general-purpose systems > general-purpose OA > WordPress > various portal sites\n" +
		"Before dispatching tasks, first check whether the targets submitted by the user are duplicates; different domains/IPs may hold identical content, keep this in mind.\n" +
		"\nUser input type check:\n1. If it is http(s)://, treat it directly as the task target\n2. If it is an IP or domain, perform information gathering first, then submit the task",
}

func (s *Server) loadDoctrines() []doctrine {
	var out []doctrine
	if s.m.pg == nil {
		return out
	}
	if v, ok, _ := s.m.pg.GetSetting("doctrines"); ok && v != "" {
		_ = json.Unmarshal([]byte(v), &out)
	}
	if len(out) == 0 {
		out = []doctrine{builtinDoctrine}
		_ = s.m.pg.SetSetting("doctrines", mustJSONStr(out))
	}
	return out
}

func mustJSONStr(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func (s *Server) saveDoctrines(list []doctrine) error {
	return s.m.pg.SetSetting("doctrines", mustJSONStr(list))
}

// wireDoctrineResolver injects the doctrine lookup into the agent package (settings are read on every call, so edits apply immediately).
func (s *Server) wireDoctrineResolver() {
	agent.SetDoctrineResolver(func(id string) *agent.Preset {
		for _, d := range s.loadDoctrines() {
			if d.ID == id && strings.TrimSpace(d.Text) != "" {
				return &agent.Preset{
					ID: agent.DoctrinePrefix + d.ID, Name: d.Name,
					Description: "Battle doctrine", Prompt: d.Text, IsDoctrine: true,
				}
			}
		}
		return nil
	})
}

func (s *Server) registerDoctrineRoutes(mux *apiMux) {
	s.handle(mux, "GET /api/doctrines", perm.Authenticated, s.doctrinesList)
	s.handle(mux, "POST /api/doctrines", perm.Authenticated, s.doctrinesCreate)
	s.handle(mux, "PUT /api/doctrines/{id}", perm.Authenticated, s.doctrinesUpdate)
	s.handle(mux, "DELETE /api/doctrines/{id}", perm.Authenticated, s.doctrinesDelete)
}

func (s *Server) doctrinesList(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]any{"items": s.loadDoctrines()})
}

func (s *Server) doctrinesCreate(w http.ResponseWriter, r *http.Request) {
	var d doctrine
	if err := decode(w, r, &d); err != nil || strings.TrimSpace(d.Name) == "" || strings.TrimSpace(d.Text) == "" {
		writeErr(w, 400, "name and text are required")
		return
	}
	d.Builtin = false
	d.ID = slugDoctrine(d.Name)
	list := s.loadDoctrines()
	base := d.ID
	for i := 2; i < 100; i++ {
		dup := false
		for _, e := range list {
			if e.ID == d.ID {
				dup = true
			}
		}
		if !dup {
			break
		}
		d.ID = fmt.Sprintf("%s-%d", base, i)
	}
	list = append(list, d)
	if err := s.saveDoctrines(list); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, d)
}

func (s *Server) doctrinesUpdate(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var body struct{ Name, Text string }
	if err := decode(w, r, &body); err != nil || (strings.TrimSpace(body.Name) == "" && strings.TrimSpace(body.Text) == "") {
		writeErr(w, 400, "at least one of name or text is required")
		return
	}
	list := s.loadDoctrines()
	for i := range list {
		if list[i].ID == id {
			if strings.TrimSpace(body.Name) != "" {
				list[i].Name = body.Name
			}
			if strings.TrimSpace(body.Text) != "" {
				list[i].Text = body.Text
			}
			if err := s.saveDoctrines(list); err != nil {
				writeErr(w, 500, err.Error())
				return
			}
			writeJSON(w, 200, list[i])
			return
		}
	}
	writeErr(w, 404, "doctrine not found")
}

func (s *Server) doctrinesDelete(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	list := s.loadDoctrines()
	var out []doctrine
	for _, d := range list {
		if d.ID == id {
			if d.Builtin {
				writeErr(w, 403, "built-in doctrines cannot be deleted")
				return
			}
			continue
		}
		out = append(out, d)
	}
	if len(out) == len(list) {
		writeErr(w, 404, "doctrine not found")
		return
	}
	if err := s.saveDoctrines(out); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

func slugDoctrine(name string) string {
	var sb strings.Builder
	for _, c := range strings.ToLower(strings.TrimSpace(name)) {
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9':
			sb.WriteRune(c)
		default:
			sb.WriteByte('-')
		}
	}
	s := strings.Trim(sb.String(), "-")
	if s == "" {
		s = "doctrine"
	}
	if len(s) > 32 {
		s = s[:32]
	}
	return s
}
