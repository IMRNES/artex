package server

import "testing"

// A single-letter key (`s`, `c`, `i`, `a`) appears in ordinary prose, so the
// pattern scan alone can read a sentence as a metric and hand the scorer a
// half-filled vector. Production finding 24 failed with "review metrics contain
// invalid values" for exactly that reason. A value outside the legal token set
// must be ignored, never recorded.

func TestParseReviewVerdictIgnoresProseThatLooksLikeMetrics(t *testing.T) {
	text := "I'll review the evidence. Let me examine what's actually present.\n" +
		"The response body shows s: some reflected markup and c: a cookie value.\n" +
		"Checking whether i: any index is exposed and a: an admin panel exists.\n"

	v, ok := parseReviewVerdict(text)
	if ok {
		t.Fatalf("prose was accepted as a verdict: %+v", v)
	}
	if v.hasMetrics() {
		t.Fatalf("prose produced metrics: %+v", v)
	}
}

// The same guard must not throw away a real answer: a complete line-shape reply
// still parses, because every value there is a legal token.
func TestParseReviewVerdictKeepsLegalLineValues(t *testing.T) {
	text := "av: N\nac: L\npr: N\nui: N\ns: U\nc: L\ni: N\na: N\n" +
		"read: partial\nwrite: false\ndown: false\ncross: false\ndubious: false\n"

	v, ok := parseReviewVerdict(text)
	if !ok {
		t.Fatal("a legal line-shape answer was rejected")
	}
	if v.S != "U" || v.C != "L" || v.I != "N" || v.A != "N" || v.Av != "N" {
		t.Fatalf("verdict = %+v", v)
	}
	if v.Read != "partial" || bool(v.Write) || bool(v.Dubious) {
		t.Fatalf("capabilities = %+v", v)
	}
}

// One stray metric among legal ones is dropped, not fatal: the rest still parse.
func TestParseReviewVerdictDropsOnlyTheIllegalValue(t *testing.T) {
	text := "av: N\nac: L\npr: N\nui: N\ns: the session id looks guessable\nc: L\ni: N\na: N\n"

	v, ok := parseReviewVerdict(text)
	if !ok {
		t.Fatal("legal metrics around an illegal one were rejected")
	}
	if v.S != "" {
		t.Fatalf("illegal s was recorded as %q", v.S)
	}
	if v.C != "L" || v.Av != "N" {
		t.Fatalf("legal metrics were lost: %+v", v)
	}
}

func TestLegalMetricValue(t *testing.T) {
	cases := []struct {
		key, value string
		want       bool
	}{
		{"av", "N", true},
		{"av", "n", true}, // case-insensitive; the setter up-cases
		{"av", "NONE", false},
		{"s", "U", true},
		{"s", "some sentence", false},
		{"c", "L", true},
		{"c", "cookie", false},
		{"read", "partial", true},
		{"read", "PARTIAL", true},
		{"read", "partially", false},
		{"write", "false", true},
		{"write", "no", false},
	}
	for _, tc := range cases {
		if got := legalMetricValue(tc.key, tc.value); got != tc.want {
			t.Errorf("legalMetricValue(%q, %q) = %v, want %v", tc.key, tc.value, got, tc.want)
		}
	}
}
