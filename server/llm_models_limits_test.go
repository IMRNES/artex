package server

import "testing"

func TestParseModelListPayloadExtractsLimits(t *testing.T) {
	raw := []byte(`{
		"data": [
			{"id":"claude-sonnet-5-5","context_length":1000000,"max_completion_tokens":64000,"capabilities":{"contextWindow":1000000,"maxOutput":64000}},
			{"id":"claude-haiku-4-5-20251001","context_length":1000000,"max_completion_tokens":64000},
			{"id":"claude-opus-5-5","context_length":1048576,"max_completion_tokens":384000},
			{"id":"ag/gemini-4-hydrogen","capabilities":{"contextWindow":1048576,"maxOutput":65536}}
		]
	}`)
	models, limits, err := parseModelListPayload(raw)
	if err != nil {
		t.Fatalf("parseModelListPayload failed: %v", err)
	}
	if len(models) != 4 {
		t.Fatalf("expected 4 models, got %d", len(models))
	}
	cases := []struct {
		id     string
		ctxLen int
		cwK    int
		maxOut int
	}{
		{"claude-sonnet-5-5", 1000000, 1000, 64000},
		{"claude-haiku-4-5-20251001", 1000000, 1000, 64000},
		{"claude-opus-5-5", 1048576, 1048, 384000},
		{"ag/gemini-4-hydrogen", 1048576, 1048, 65536},
	}
	for _, tc := range cases {
		got, ok := limits[tc.id]
		if !ok {
			t.Fatalf("missing limits for %s", tc.id)
		}
		if got.ContextLength != tc.ctxLen || got.ContextWindowK != tc.cwK || got.MaxTokens != tc.maxOut {
			t.Fatalf("%s: got %+v, want ctx=%d cwK=%d maxOut=%d", tc.id, got, tc.ctxLen, tc.cwK, tc.maxOut)
		}
	}
}
