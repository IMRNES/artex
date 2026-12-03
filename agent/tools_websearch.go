package agent

// tools_websearch.go — the web_extract tool (Tavily /extract, ported from the sentinel's
// websearch-tool.ts: fetch the body text of 1-10 URLs, 4000 characters per page, listing failures).
// web_search still comes from the norma SDK; this tool is only added when the tavily backend is
// available.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	actool "github.com/Autumn-27/norma/tool"
)

// NewTavilyExtractTool builds the web_extract tool for one Tavily key.
func NewTavilyExtractTool(key string) actool.CoreTool {
	return readTool("web_extract",
		"Fetch the body text of 1-10 http(s) pages (Tavily extract). Use it to read pages that web_search returned, or the text of public reports/documents, for intelligence gathering.",
		obj(map[string]any{
			"urls": map[string]any{"type": "array", "items": map[string]any{"type": "string"},
				"description": "page URLs to fetch, 1-10", "minItems": 1, "maxItems": 10},
			"extract_depth": str("optional: basic (default) / advanced"),
		}, "urls"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				URLs         []string `json:"urls"`
				ExtractDepth string   `json:"extract_depth"`
			}
			if err := json.Unmarshal(in, &a); err != nil || len(a.URLs) == 0 {
				return actool.Errorf("urls is required (1-10 http(s) addresses)"), nil
			}
			var urls []string
			for _, u := range a.URLs {
				if strings.HasPrefix(u, "http://") || strings.HasPrefix(u, "https://") {
					urls = append(urls, u)
				}
			}
			if len(urls) == 0 {
				return actool.Errorf("no valid http(s) URL"), nil
			}
			if len(urls) > 10 {
				urls = urls[:10]
			}
			depth := a.ExtractDepth
			if depth != "advanced" {
				depth = "basic"
			}
			body, _ := json.Marshal(map[string]any{"urls": urls, "extract_depth": depth})
			c, cancel := context.WithTimeout(ctx, 30*time.Second)
			defer cancel()
			req, _ := http.NewRequestWithContext(c, "POST", "https://api.tavily.com/extract", bytes.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Authorization", "Bearer "+key)
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				return actool.Errorf("fetch failed: " + err.Error()), nil
			}
			defer resp.Body.Close()
			var raw struct {
				Results []struct{ URL, RawContent string } `json:"results"`
				Failed  []struct{ URL, Error string }      `json:"failed_results"`
			}
			if err := json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(&raw); err != nil {
				return actool.Errorf("failed to parse the response (is the key valid?)"), nil
			}
			var sb strings.Builder
			fmt.Fprintf(&sb, "Fetched %d pages: %d succeeded, %d failed\n", len(urls), len(raw.Results), len(raw.Failed))
			for _, r := range raw.Results {
				content := strings.TrimSpace(r.RawContent)
				fmt.Fprintf(&sb, "\n=== %s ===\n%s\n", r.URL, vulnPreview(content, 4000))
			}
			for _, f := range raw.Failed {
				fmt.Fprintf(&sb, "\nFailed: %s — %s\n", f.URL, f.Error)
			}
			return actool.Text(vulnPreview(sb.String(), 12000)), nil
		})
}
