package agent

import (
	"encoding/json"
	"testing"
)

// TestDecodeMultiToolCalls covers both shapes the model actually sends. The
// string form is not hypothetical: in recorded production traffic, 16 of 27
// multi_tool_call invocations carried "calls" as a JSON-encoded string rather
// than the array the schema declares. Before this coercion existed those calls
// were rejected by schema validation with `calls: expected array` and the work
// was lost.
func TestDecodeMultiToolCalls(t *testing.T) {
	const arr = `[{"tool":"record_fact","input":{"facts":[]}}]`

	cases := []struct {
		name    string
		raw     string
		want    int
		wantErr bool
	}{
		{name: "plain array", raw: arr, want: 1},
		{name: "json-encoded string", raw: string(mustJSONString(t, arr)), want: 1},
		{name: "string with surrounding space", raw: string(mustJSONString(t, "  "+arr+"  ")), want: 1},
		{name: "empty array", raw: `[]`, want: 0},
		{name: "null", raw: `null`, want: 0},
		{name: "absent", raw: ``, want: 0},
		{name: "empty string", raw: `""`, want: 0},
		{name: "string that is not an array", raw: `"not an array"`, wantErr: true},
		{name: "object", raw: `{"tool":"x"}`, wantErr: true},
		{name: "number", raw: `7`, wantErr: true},
		{name: "malformed array", raw: `[{"tool":`, wantErr: true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := decodeMultiToolCalls(json.RawMessage(c.raw))
			if c.wantErr {
				if err == nil {
					t.Fatalf("want error, got %d calls", len(got))
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if len(got) != c.want {
				t.Fatalf("calls = %d, want %d", len(got), c.want)
			}
			if c.want == 1 {
				if got[0].Tool != "record_fact" {
					t.Errorf("tool = %q, want record_fact", got[0].Tool)
				}
				if len(got[0].Input) == 0 {
					t.Error("input was dropped")
				}
			}
		})
	}
}

func mustJSONString(t *testing.T, s string) []byte {
	t.Helper()
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestDecodeMultiToolCalls_RepairsExtraBracesInString(t *testing.T) {
	cases := []struct {
		name    string
		inner   string
		want    int
		wantErr bool
	}{
		{
			name:  "extra_brace_between_items",
			inner: `[{"tool":"a","input":{"x":1}}}, {"tool":"b","input":{"y":2}}]`,
			want:  2,
		},
		{
			name:  "trailing_brace_after_array",
			inner: `[{"tool":"a","input":{"x":1}}]}`,
			want:  1,
		},
		{
			name:  "trailing_fields_after_array",
			inner: `[{"tool":"a","input":{"x":1}}], "priority": 5}}`,
			want:  1,
		},
		{
			name:  "brace_inside_string_value_untouched",
			inner: `[{"tool":"a","input":{"x":"foo}]bar"}}]}`,
			want:  1,
		},
		{
			name:  "missing_brace_before_closing_bracket_prod_955844",
			inner: `[{"tool":"get_worker_output","input":{"intent_id":34837}},{"tool":"add_intent","input":{"intents":[{"summary":"follow up","priority":7}]}]}`,
			want:  2,
		},
		{
			name:  "missing_brace_inside_nested_array",
			inner: `[{"tool":"a","input":{"items":[{"k":"v"]}}]`,
			want:  1,
		},
		{
			name:  "markdown_fenced_json_string",
			inner: "```json\n[{\"tool\":\"a\",\"input\":{\"x\":1}}]\n```",
			want:  1,
		},
		{
			name:    "truncated_array_still_rejected",
			inner:   `[{"tool":"a","input":{"x":1`,
			wantErr: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw := json.RawMessage(mustJSONString(t, tc.inner))
			got, err := decodeMultiToolCalls(raw)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got %d calls", len(got))
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if len(got) != tc.want {
				t.Fatalf("len(calls) = %d, want %d", len(got), tc.want)
			}
		})
	}
}
