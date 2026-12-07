package server

import "testing"

func TestParseReviewVerdictEqualsAndDoubtful(t *testing.T) {
	raw := "read=partial   write=false   down=false   cross=false    av=N   ac=L   pr=N   ui=N   s=U   c=L   i=N   a=N   doubtful=false    Evidence shows unauthenticated access to internal datasource URL"
	v, ok := parseReviewVerdict(raw)
	if !ok {
		t.Fatalf("expected parseReviewVerdict to succeed on key=value output")
	}
	if v.Read != "partial" || bool(v.Write) || bool(v.Down) || bool(v.Cross) || bool(v.Dubious) {
		t.Fatalf("unexpected flags: %+v", v)
	}
	if v.Av != "N" || v.Ac != "L" || v.Pr != "N" || v.Ui != "N" || v.S != "U" || v.C != "L" || v.I != "N" || v.A != "N" {
		t.Fatalf("unexpected CVSS metrics: %+v", v)
	}
}
