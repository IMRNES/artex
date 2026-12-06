package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

func TestContainerSetReportsDatabaseFailure(t *testing.T) {
	raw, err := sql.Open("pgx", "postgres://127.0.0.1:1/unused?sslmode=disable")
	if err != nil {
		t.Fatal(err)
	}
	// Exercise a real database/sql failure without requiring a running server.
	if err := raw.Close(); err != nil {
		t.Fatal(err)
	}
	s := &Server{m: &Manager{pg: &db.DB{DB: raw}}}
	for _, body := range []string{
		`{"enabled":true}`,
		`{"enabled":false}`,
		`{"image":"synthetic-image:latest"}`,
		`{"network":"bridge"}`,
	} {
		t.Run(body, func(t *testing.T) {
			rec := httptest.NewRecorder()
			s.containerSet(rec, httptest.NewRequest(http.MethodPut, "/api/task-container", strings.NewReader(body)))
			if rec.Code != http.StatusInternalServerError {
				t.Fatalf("status = %d, want 500: %s", rec.Code, rec.Body.String())
			}
			var result map[string]string
			if err := json.Unmarshal(rec.Body.Bytes(), &result); err != nil {
				t.Fatal(err)
			}
			if result["error"] != "failed to save task container configuration" {
				t.Fatalf("unexpected public error: %s", rec.Body.String())
			}
		})
	}
}

func TestContainerGetReportsDatabaseFailure(t *testing.T) {
	raw, err := sql.Open("pgx", "postgres://127.0.0.1:1/unused?sslmode=disable")
	if err != nil {
		t.Fatal(err)
	}
	_ = raw.Close()
	s := &Server{m: &Manager{pg: &db.DB{DB: raw}}}
	rec := httptest.NewRecorder()
	s.containerGet(rec, httptest.NewRequest(http.MethodGet, "/api/task-container", nil))
	if rec.Code != http.StatusServiceUnavailable || strings.Contains(rec.Body.String(), `"enabled"`) {
		t.Fatalf("failed read must not return default configuration: %d %s", rec.Code, rec.Body.String())
	}
}

func TestContainerSetAtomicPatch(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	raw, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = raw.Close() })
	raw.SetMaxOpenConns(1)
	if err := raw.Ping(); err != nil {
		db.SkipPGUnavailable(t, err)
	}
	if _, err := raw.Exec(`CREATE TEMP TABLE settings (key text PRIMARY KEY, value text NOT NULL,
updated_at timestamptz NOT NULL DEFAULT now(),
CHECK (key <> 'task_container.image' OR value <> '__reject__'))`); err != nil {
		t.Fatal(err)
	}
	pg := &db.DB{DB: raw}
	s := &Server{m: &Manager{pg: pg}}
	defaults := httptest.NewRecorder()
	s.containerGet(defaults, httptest.NewRequest(http.MethodGet, "/api/task-container", nil))
	if defaults.Code != http.StatusOK || !strings.Contains(defaults.Body.String(), `"image":"`+defaultContainerImage+`"`) || !strings.Contains(defaults.Body.String(), `"enabled":false`) {
		t.Fatalf("missing settings must retain defaults: %d %s", defaults.Code, defaults.Body.String())
	}
	if err := pg.SetSettings(map[string]string{containerSettingEnabled: "false", containerSettingImage: "previous", containerSettingNetwork: "host"}); err != nil {
		t.Fatal(err)
	}
	put := func(body string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		s.containerSet(rec, httptest.NewRequest(http.MethodPut, "/api/task-container", strings.NewReader(body)))
		return rec
	}
	failed := put(`{"enabled":true,"image":"__reject__","network":"bridge"}`)
	if failed.Code != http.StatusInternalServerError {
		t.Fatalf("failed patch: %d %s", failed.Code, failed.Body.String())
	}
	if enabled, _, err := pg.GetSetting(containerSettingEnabled); err != nil || enabled != "false" {
		t.Fatalf("earlier write survived failed patch: %q, %v", enabled, err)
	}
	saved := put(`{"enabled":true,"image":"  updated  ","network":"bridge"}`)
	if saved.Code != http.StatusOK || !strings.Contains(saved.Body.String(), `"image":"updated"`) || !strings.Contains(saved.Body.String(), `"enabled":true`) {
		t.Fatalf("successful patch: %d %s", saved.Code, saved.Body.String())
	}
	partial := put(`{"enabled":false}`)
	if partial.Code != http.StatusOK || !strings.Contains(partial.Body.String(), `"network":"bridge"`) || !strings.Contains(partial.Body.String(), `"image":"updated"`) {
		t.Fatalf("partial patch lost omitted fields: %d %s", partial.Code, partial.Body.String())
	}
}

func TestContainerSettingsWithoutDatabase(t *testing.T) {
	s := &Server{m: &Manager{}}
	for _, method := range []string{http.MethodGet, http.MethodPut} {
		t.Run(method, func(t *testing.T) {
			rec := httptest.NewRecorder()
			req := httptest.NewRequest(method, "/api/task-container", strings.NewReader(`{"enabled":true}`))
			if method == http.MethodGet {
				s.containerGet(rec, req)
			} else {
				s.containerSet(rec, req)
			}
			if rec.Code != http.StatusServiceUnavailable {
				t.Fatalf("no database: %d %s", rec.Code, rec.Body.String())
			}
		})
	}
}

func TestSwapBashForContainersDisabledInSandboxRequired(t *testing.T) {
	s := &Server{sandboxMode: "required"}
	in := []actool.CoreTool{actool.Build(actool.Spec{Name: "Bash"})}
	ctx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: 42})
	out := s.swapBashForContainers(ctx, in)
	if len(out) != 1 || out[0] != in[0] {
		t.Fatalf("expected swapBashForContainers to leave Bash untouched in sandbox required mode")
	}
}
