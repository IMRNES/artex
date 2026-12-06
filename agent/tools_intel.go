package agent

import (
	"context"
	"encoding/json"
	"strings"

	"github.com/Autumn-27/artex/agent/intel"
	actool "github.com/Autumn-27/norma/tool"
)

func (t *ToolSet) intelLookupTool() actool.CoreTool {
	return readTool("intel_lookup",
		"Query ARTEX's embedded offline security intelligence: technology correlations (vulns/paths/tools), port correlations, multi-stage verification chains, WAF signatures, false-positive verification signals, or recommended skills.",
		obj(map[string]any{
			"kind":  str("Lookup kind: tech | port | chain | waf | verify | skills | all"),
			"query": str("Keyword, technology name (e.g. nextjs, spring), port number (e.g. 445), or finding text"),
			"mode":  str("Optional engagement mode id for skill recommendations (e.g. bug-bounty, red-team)"),
		}, "kind", "query"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Kind  string `json:"kind"`
				Query string `json:"query"`
				Mode  string `json:"mode"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			if strings.EqualFold(strings.TrimSpace(a.Kind), "skills") {
				var techs []string
				if strings.TrimSpace(a.Query) != "" {
					techs = strings.Split(a.Query, ",")
				}
				recs := RecommendSkills(a.Mode, techs, nil, nil, "skills")
				return jsonResult(map[string]any{"kind": "skills", "recommendations": recs})
			}
			return jsonResult(intel.Query(a.Kind, a.Query))
		})
}

func (t *ToolSet) toolCatalogLookupTool() actool.CoreTool {
	return readTool("tool_catalog_lookup",
		"Search ARTEX's native and bundled security tool catalog by phase, category, engagement mode, or keyword, including live binary availability.",
		obj(map[string]any{
			"phase":    str("Optional phase filter: recon | enumeration | exploitation | forensics | reverse-engineering | utility"),
			"category": str("Optional category filter: recon | dns_tls | enumeration | api_web | secrets | supply_chain | forensics | reverse_engineering | mobile | utility"),
			"mode":     str("Optional engagement mode filter (e.g. bug-bounty, red-team, ctf, forensic)"),
			"query":    str("Optional keyword search"),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Phase    string `json:"phase"`
				Category string `json:"category"`
				Mode     string `json:"mode"`
				Query    string `json:"query"`
			}
			if len(in) > 0 {
				_ = json.Unmarshal(in, &a)
			}
			items := intel.SearchToolCatalog(a.Phase, a.Category, a.Mode, a.Query)
			return jsonResult(map[string]any{
				"count": len(items),
				"tools": items,
			})
		})
}
