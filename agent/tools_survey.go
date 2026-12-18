package agent

// tools_survey.go — the asset-survey agent tools (FOFA/Quake/Hunter, ported from the sentinel's
// asset-tool.ts, MIT). Three separate tools rather than one query parameter: the three use
// different syntaxes, and a unified entry point would silently return nothing. The output format is
// copied as-is: a hit-count header line + numbered records (banner truncated to 400) + trailing
// notes (empty-result hint/pagination/quota/evidence path), the whole text truncated at 12000
// characters. A platform that is unconfigured or unverified errors out and points at the settings.

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/Autumn-27/artex/survey"
	actool "github.com/Autumn-27/norma/tool"
)

// SetSurveyService wires the asset-survey service (nil = the tools report "not configured").
func (t *ToolSet) SetSurveyService(svc *survey.Service) { t.surveySvc = svc }

func (t *ToolSet) surveyTool(p survey.Platform) actool.CoreTool {
	return readTool(string(p)+"_search",
		fmt.Sprintf("%s asset survey: query public assets (domain/IP/port/title/service/fingerprint) using %s's own syntax; returns normalised records and writes evidence. Syntax example: %s. Use page to paginate.", survey.Label(p), survey.Label(p), survey.Syntax(p)),
		obj(map[string]any{
			"query": str(fmt.Sprintf("a query in %s syntax, e.g. ip=\"1.1.1.1\" / domain=\"example.com\"", survey.Label(p))),
			"page":  intp("page number, starting at 1, default 1"),
			"size":  intp("results per page, default 20, maximum 100"),
		}, "query"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if SandboxRequired() {
				return actool.Errorf("the asset-survey tools are disabled on the panel in ARTEX_SANDBOX=required mode (Daytona/Docker/Kubernetes); run lookups inside the task sandbox via Bash"), nil
			}
			if t.surveySvc == nil {
				return actool.Errorf("the asset-survey service is unavailable"), nil
			}
			var a struct {
				Query      string
				Page, Size int
			}
			if err := json.Unmarshal(in, &a); err != nil || strings.TrimSpace(a.Query) == "" {
				return actool.Errorf("query is required (empty queries are not supported; see the tool description for the syntax)"), nil
			}
			res, err := t.surveySvc.Search(ctx, p, strings.TrimSpace(a.Query), a.Page, a.Size)
			if err != nil {
				return actool.Errorf("query failed: " + err.Error() + "; if it mentions a token or quota problem, ask the operator to check Settings → Asset survey"), nil
			}
			var sb strings.Builder
			fmt.Fprintf(&sb, "%s query %s, page %d (%d per page): %d hits, %d on this page\n",
				survey.Label(p), res.Query, res.Page, res.Size, res.Total, res.Count)
			for i, r := range res.Records {
				fmt.Fprintf(&sb, "\n%d. %s:%s\n", i+1, r.IP, r.Port)
				if r.Host != "" || r.Domain != "" {
					fmt.Fprintf(&sb, "   host=%s domain=%s\n", r.Host, r.Domain)
				}
				if r.URL != "" {
					fmt.Fprintf(&sb, "   url=%s\n", r.URL)
				}
				if r.Title != "" {
					fmt.Fprintf(&sb, "   title=%s server=%s protocol=%s\n", r.Title, r.Server, r.Protocol)
				}
				loc := strings.TrimSpace(strings.Join(nonEmpty(r.Country, r.Province, r.City), " "))
				if loc != "" || r.Org != "" || r.OS != "" {
					fmt.Fprintf(&sb, "   %s org=%s os=%s updated=%s\n", loc, r.Org, r.OS, r.Updated)
				}
				if r.Banner != "" {
					fmt.Fprintf(&sb, "   banner: %s\n", clipStr(r.Banner, 400))
				}
			}
			sb.WriteString("\n")
			if res.Count == 0 {
				fmt.Fprintf(&sb, "(No results on this page. An empty result does not mean the target is absent; check the syntax: %s; try a broader query or drop a restriction)\n", survey.Syntax(p))
			} else if int64(res.Page*res.Size) < res.Total {
				fmt.Fprintf(&sb, "More results available: fetch the next page with page=%d\n", res.Page+1)
			}
			if res.Quota != "" {
				fmt.Fprintf(&sb, "Quota: %s\n", res.Quota)
			}
			if res.EvidencePath != "" {
				fmt.Fprintf(&sb, "Raw response written to: %s\n", res.EvidencePath)
			}
			return actool.Text(vulnPreview(sb.String(), 12000)), nil
		})
}

func nonEmpty(vs ...string) []string {
	var out []string
	for _, v := range vs {
		if v != "" {
			out = append(out, v)
		}
	}
	return out
}

func clipStr(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}

func (t *ToolSet) surveyTools() []actool.CoreTool {
	if t.surveySvc == nil {
		return nil
	}
	return []actool.CoreTool{t.surveyTool(survey.Fofa), t.surveyTool(survey.Quake), t.surveyTool(survey.Hunter)}
}
