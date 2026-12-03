package agent

// tools_apimodel.go — the business-modelling agent tools (ported from the sentinel's
// apimodel-tool.ts, MIT). api_model_submit may be called repeatedly: a large site has many
// endpoints and will not fit in one call, so submit and merge shards by paths/components;
// api_model_done declares completion; api_model_read reads it back (records included). The
// discipline is copied as-is: each tool description opens by saying it is called only when the
// operator asks for business modelling.

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// SetApiModels wires the api-model store (nil = tools unavailable).
func (t *ToolSet) SetApiModels(ms *db.ApiModelStore) { t.apimodels = ms }

func (t *ToolSet) apiModelTools() []actool.CoreTool {
	return []actool.CoreTool{t.apiModelSubmitTool(), t.apiModelDoneTool(), t.apiModelReadTool()}
}

func (t *ToolSet) apiModelSubmitTool() actool.CoreTool {
	return writeTool("api_model_submit",
		"Business-modelling submit (called only when the operator asks for business modelling). Reconstructs the target site as an OpenAPI 3.x document: either the whole document (openapi), or sharded by path (paths, e.g. {\"/api/users\":{\"get\":{...},\"post\":{...}}}, same path replaced wholesale), or sharded by section (components, e.g. {\"schemas\":{\"User\":{...}}}, merged by name within each section); entities supplies business entities and relations (replaced entirely when given). Call it repeatedly to merge incrementally; it returns the merged counts and any warnings.",
		obj(map[string]any{
			"openapi":    map[string]any{"type": "object", "description": `an OpenAPI 3.x document object, e.g. {"openapi":"3.0.3","info":{...},"paths":{...}}`},
			"paths":      map[string]any{"type": "object", "description": `sharded by path: {"/api/users":{"get":{"summary":...,"parameters":...,"responses":{...}}}}`},
			"components": map[string]any{"type": "object", "description": "sharded by section: {\"schemas\":{\"User\":{...}}}"},
			"entities": map[string]any{"type": "array", "description": "business entities and relations (replaced entirely)", "items": obj(map[string]any{
				"name": str("entity name, e.g. user/order"), "description": str("the business meaning"),
				"fields":    map[string]any{"type": "array", "items": obj(map[string]any{"name": str("field name"), "type": str("type, e.g. string/array<Order>"), "description": str("the business meaning")})},
				"relations": map[string]any{"type": "array", "items": obj(map[string]any{"target": str("the related entity name"), "kind": str("relation, e.g. 1:N/belongs-to/contains")})},
			})},
			"target": str("modelling target: the site root address or host"),
			"title":  str("a name for this modelling pass, e.g. \"storefront API\""),
			"note":   str("what this submission adds"),
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if t.apimodels == nil {
				return actool.Errorf("business-modelling storage is unavailable"), nil
			}
			var a struct {
				Openapi, Paths, Components, Entities json.RawMessage
				Target, Title, Note                  string
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("failed to parse arguments: " + err.Error()), nil
			}
			if len(a.Openapi)+len(a.Paths)+len(a.Components)+len(a.Entities) == 0 {
				return actool.Errorf("submit at least one of openapi / paths / components / entities"), nil
			}
			m, err := t.apimodels.EnsureDraft(t.taskID, a.Title, a.Target)
			if err != nil {
				return actool.Errorf("failed to open the modelling record: " + err.Error()), nil
			}
			pc, oc, ec, warns, err := t.apimodels.SubmitMerge(m.ID, a.Openapi, a.Paths, a.Components, a.Entities, a.Title, a.Target)
			if err != nil {
				return actool.Errorf("merge failed: " + err.Error()), nil
			}
			var sb strings.Builder
			fmt.Fprintf(&sb, "✅ Merged into modelling record #%d \"%s\" (draft): %d paths / %d operations / %d entities", m.ID, m.Title, pc, oc, ec)
			if len(warns) > 0 {
				sb.WriteString("\nWarnings:\n- " + strings.Join(warns, "\n- "))
			}
			if a.Note != "" {
				sb.WriteString("\nThis submission: " + a.Note)
			}
			return actool.Text(sb.String()), nil
		})
}

func (t *ToolSet) apiModelDoneTool() actool.CoreTool {
	return writeTool("api_model_done",
		"Business-modelling close-out (called only when the operator asks for business modelling): declares the current modelling document complete and moves the record to done. To add more later, a new api_model_submit opens a fresh draft.",
		obj(map[string]any{"summary": str("completion note: which modules are covered and what is missing")}, "summary"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if t.apimodels == nil {
				return actool.Errorf("business-modelling storage is unavailable"), nil
			}
			var a struct{ Summary string }
			_ = json.Unmarshal(in, &a)
			ms, err := t.apimodels.List(t.taskID)
			if err != nil || len(ms) == 0 {
				return actool.Errorf("there is no modelling record in progress"), nil
			}
			for _, m := range ms {
				if m.Status == "draft" {
					if err := t.apimodels.Finish(m.ID); err == nil {
						return actool.Text(fmt.Sprintf("✅ Modelling record #%d \"%s\" is complete. %s", m.ID, m.Title, a.Summary)), nil
					}
				}
			}
			return actool.Errorf("there is no draft modelling record"), nil
		})
}

func (t *ToolSet) apiModelReadTool() actool.CoreTool {
	return readTool("api_model_read",
		"Read business-modelling records (called when the operator wants exploitation to continue from the modelling data). Without id it lists a summary of every record in this task; with id it returns the full OpenAPI document and entities (long text truncated).",
		obj(map[string]any{"id": intp("optional, the record id; omit to list them")}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if t.apimodels == nil {
				return actool.Errorf("business-modelling storage is unavailable"), nil
			}
			id := droidInt(in, "id", 0)
			if id == 0 {
				ms, err := t.apimodels.List(t.taskID)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				if len(ms) == 0 {
					return actool.Text("(no modelling records yet)"), nil
				}
				var sb strings.Builder
				for _, m := range ms {
					fmt.Fprintf(&sb, "#%d [%s] %s · target %s\n", m.ID, m.Status, m.Title, m.Target)
				}
				return actool.Text(sb.String()), nil
			}
			m, err := t.apimodels.Get(int64(id))
			if err != nil {
				return actool.Errorf("the record does not exist"), nil
			}
			return actool.Text(fmt.Sprintf("#%d [%s] %s · %s\nOpenAPI:\n%s\n\nEntities:\n%s",
				m.ID, m.Status, m.Title, m.Target, vulnPreview(string(m.Doc), 6000), vulnPreview(string(m.Entities), 2000))), nil
		})
}
