package agent

import (
	"encoding/json"
	"testing"
)

func TestFactObservationScope_StatusCodeStringCoercion(t *testing.T) {
	cases := []struct {
		name    string
		raw     string
		want    *int
		wantErr bool
	}{
		{name: "int", raw: `{"status_code":200}`, want: intPtr(200)},
		{name: "string_int", raw: `{"status_code":"403"}`, want: intPtr(403)},
		{name: "string_int_spaced", raw: `{"status_code":" 404 "}`, want: intPtr(404)},
		{name: "empty_string", raw: `{"status_code":""}`, want: nil},
		{name: "null", raw: `{"status_code":null}`, want: nil},
		{name: "non_numeric_string", raw: `{"status_code":"ok"}`, wantErr: true},
		{name: "unknown_field_rejected", raw: `{"status_code":200,"extra":1}`, wantErr: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var s FactObservationScope
			err := json.Unmarshal([]byte(tc.raw), &s)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error for %s, got nil", tc.raw)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error for %s: %v", tc.raw, err)
			}
			if (s.StatusCode == nil) != (tc.want == nil) {
				t.Fatalf("StatusCode = %v, want %v", s.StatusCode, tc.want)
			}
			if s.StatusCode != nil && *s.StatusCode != *tc.want {
				t.Fatalf("StatusCode = %d, want %d", *s.StatusCode, *tc.want)
			}
		})
	}
}

func TestDecodeRecordFactInput_RepairsStringifiedExtraBraces(t *testing.T) {
	inner := `[{"summary":"first"}}, {"summary":"second"}]}]`
	raw, err := json.Marshal(map[string]any{"facts": inner})
	if err != nil {
		t.Fatal(err)
	}
	in, batch, err := decodeRecordFactInput(raw)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !batch || len(in.Facts) != 2 {
		t.Fatalf("batch=%v len=%d, want true, 2", batch, len(in.Facts))
	}
	if in.Facts[0].Summary != "first" || in.Facts[1].Summary != "second" {
		t.Fatalf("unexpected summaries: %+v", in.Facts)
	}
}

func intPtr(n int) *int { return &n }
