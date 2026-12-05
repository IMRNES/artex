package server

import "testing"

// The reviewer prompt asks for strict JSON, but production models answer with
// `key: value` lines often enough that 16 of 247 findings were marked failed with
// "review output could not be parsed" and no metric was ever recorded. These
// cases are the raw answers from those findings.

func TestParseReviewVerdictJSON(t *testing.T) {
	v, ok := parseReviewVerdict(`{"av":"N","ac":"L","pr":"N","ui":"N","s":"U","c":"L","i":"N","a":"N","read":"partial","write":false,"down":false,"cross":false,"dubious":false,"reason":"Read-only catalog exposure."}`)
	if !ok {
		t.Fatal("strict JSON answer was rejected")
	}
	if v.Av != "N" || v.Read != "partial" || bool(v.Write) || bool(v.Dubious) {
		t.Fatalf("verdict = %+v", v)
	}
	if v.Reason != "Read-only catalog exposure." {
		t.Fatalf("reason = %q", v.Reason)
	}
}

// Fenced JSON, which the prompt forbids and the model still emits.
func TestParseReviewVerdictFencedJSON(t *testing.T) {
	v, ok := parseReviewVerdict("```json\n{\"av\":\"N\",\"ac\":\"L\",\"pr\":\"N\",\"ui\":\"N\",\"s\":\"U\",\"c\":\"H\",\"i\":\"H\",\"a\":\"N\",\"read\":\"total\",\"write\":\"true\",\"down\":false,\"cross\":false,\"dubious\":false,\"reason\":\"Admin token leaked.\"}\n```")
	if !ok {
		t.Fatal("fenced JSON answer was rejected")
	}
	if v.C != "H" || !bool(v.Write) {
		t.Fatalf("verdict = %+v", v)
	}
}

// finding 337: the line values carry the whole sentence, so the metric is the
// leading token and the boolean is the first true/false word.
func TestParseReviewVerdictLineShapeWithProse(t *testing.T) {
	v, ok := parseReviewVerdict("read: partial. unauthenticated access to catalog data (87 buildings, 50 rooms) only; no secrets keys, no user data, no database dump.\n\nwrite: false. read-only endpoints, no modification capability shown.\ndown: false\ncross: false\nav: N\nac: L\npr: N\nui: N\ns: U\nc: L\ni: N\na: N\ndubious: false\n\nUnauthenticated catalog exposure on the staging host.")
	if !ok {
		t.Fatal("line answer was rejected")
	}
	if v.Read != "partial" || v.Av != "N" || v.Pr != "N" || v.Ui != "N" || v.S != "U" || v.C != "L" || v.I != "N" || v.A != "N" {
		t.Fatalf("metrics = %+v", v)
	}
	if bool(v.Write) || bool(v.Down) || bool(v.Cross) || bool(v.Dubious) {
		t.Fatalf("capabilities = %+v", v)
	}
}

// finding 327: tight "k:v" spacing with no space after the colon.
func TestParseReviewVerdictLineShapeTight(t *testing.T) {
	v, ok := parseReviewVerdict("read:partial   write:false   down:false   cross:false    av:N   ac:L   pr:N   ui:N   s:U   c:L   i:N   a:N   dubious:false    Path traversal collapse bypasses per-building authorization.")
	if !ok {
		t.Fatal("tight line answer was rejected")
	}
	if v.Read != "partial" || v.Av != "N" || v.C != "L" {
		t.Fatalf("metrics = %+v", v)
	}
}

// A bulleted answer, which the model produces when it treats the request as prose.
func TestParseReviewVerdictBulletedLines(t *testing.T) {
	v, ok := parseReviewVerdict("- av: N\n- ac: L\n- pr: N\n- ui: R\n- s: U\n- c: L\n- i: N\n- a: N\n- read: partial\n- write: false\n- down: false\n- cross: false\n- dubious: true\n- reason: The evidence shows reflection but no victim interaction.")
	if !ok {
		t.Fatal("bulleted answer was rejected")
	}
	if v.Ui != "R" || !bool(v.Dubious) {
		t.Fatalf("verdict = %+v", v)
	}
	if v.Reason != "The evidence shows reflection but no victim interaction." {
		t.Fatalf("reason = %q", v.Reason)
	}
}

// An answer with no metric at all stays a failure: the caller records it and does
// not write a severity it cannot justify.
func TestParseReviewVerdictRejectsNonAnswer(t *testing.T) {
	for _, text := range []string{
		"",
		"I cannot review this finding without more evidence.",
		"{\"note\":\"no metrics\"}",
	} {
		if _, ok := parseReviewVerdict(text); ok {
			t.Errorf("parseReviewVerdict(%q) accepted a non-answer", text)
		}
	}
}

// The metric pattern is what turns a prose answer into metrics: it must find a
// token value even when the sentence continues on the same line, and the parser
// must strip the sentence punctuation off it.
func TestParseReviewVerdictMetricPattern(t *testing.T) {
	v, ok := parseReviewVerdict("read: partial. unauthenticated access only. write: false, down: false")
	if !ok {
		t.Fatal("prose answer was rejected")
	}
	if v.Read != "partial" || bool(v.Write) || bool(v.Down) {
		t.Fatalf("verdict = %+v", v)
	}
}
