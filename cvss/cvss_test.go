package cvss

import (
	"math"
	"testing"
)

func TestMetricsValid(t *testing.T) {
	valid := Metrics{Av: "N", Ac: "L", Pr: "N", Ui: "N", S: "U", C: "H", I: "H", A: "H"}
	if !valid.Valid() {
		t.Fatal("expected valid metrics")
	}

	cases := []struct {
		name string
		mod  func(*Metrics)
	}{
		{"bad AV", func(m *Metrics) { m.Av = "X" }},
		{"bad AC", func(m *Metrics) { m.Ac = "M" }},
		{"bad PR", func(m *Metrics) { m.Pr = "X" }},
		{"bad UI", func(m *Metrics) { m.Ui = "X" }},
		{"bad S", func(m *Metrics) { m.S = "X" }},
		{"bad C", func(m *Metrics) { m.C = "X" }},
		{"bad I", func(m *Metrics) { m.I = "X" }},
		{"bad A", func(m *Metrics) { m.A = "X" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := valid
			tc.mod(&m)
			if m.Valid() {
				t.Fatalf("expected invalid metrics for %s", tc.name)
			}
			if got := BaseScore(m); got != 0 {
				t.Fatalf("expected BaseScore 0 for invalid metrics, got %v", got)
			}
		})
	}
}

func TestMetricsVector(t *testing.T) {
	m := Metrics{Av: "N", Ac: "L", Pr: "N", Ui: "N", S: "C", C: "H", I: "H", A: "H"}
	want := "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"
	if got := m.Vector(); got != want {
		t.Fatalf("Vector() = %q, want %q", got, want)
	}
}

func TestBaseScore(t *testing.T) {
	cases := []struct {
		name string
		m    Metrics
		want float64
	}{
		{
			name: "zero impact",
			m:    Metrics{Av: "N", Ac: "L", Pr: "N", Ui: "N", S: "U", C: "N", I: "N", A: "N"},
			want: 0.0,
		},
		{
			name: "critical 9.8",
			m:    Metrics{Av: "N", Ac: "L", Pr: "N", Ui: "N", S: "U", C: "H", I: "H", A: "H"},
			want: 9.8,
		},
		{
			name: "critical scope changed capped 10.0",
			m:    Metrics{Av: "N", Ac: "L", Pr: "N", Ui: "N", S: "C", C: "H", I: "H", A: "H"},
			want: 10.0,
		},
		{
			name: "medium 4.8",
			m:    Metrics{Av: "N", Ac: "H", Pr: "N", Ui: "N", S: "U", C: "L", I: "L", A: "N"},
			want: 4.8,
		},
		{
			name: "scope changed PR:L 8.4",
			m:    Metrics{Av: "L", Ac: "L", Pr: "L", Ui: "N", S: "C", C: "H", I: "H", A: "N"},
			want: 8.4,
		},
		{
			name: "physical low 2.4",
			m:    Metrics{Av: "P", Ac: "L", Pr: "N", Ui: "N", S: "U", C: "L", I: "N", A: "N"},
			want: 2.4,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := BaseScore(tc.m)
			if math.Abs(got-tc.want) > 1e-9 {
				t.Fatalf("BaseScore(%s) = %v, want %v", tc.m.Vector(), got, tc.want)
			}
		})
	}
}
