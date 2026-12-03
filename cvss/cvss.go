// Package cvss — CVSS v3.1 base score computation.
// Ported directly from Full-Chain-Sentinel-System packages/web/src/cvss.ts (MIT): the weight
// tables, Roundup (integer arithmetic so 8.6 does not become 8.5) and PR varying with Scope are
// copied verbatim. The model only judges metrics; the score is always computed here.
package cvss

// Metrics holds the eight CVSS v3.1 base metrics (values are the canonical abbreviations).
type Metrics struct {
	Av, Ac, Pr, Ui, S, C, I, A string
}

var avWeight = map[string]float64{"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
var acWeight = map[string]float64{"L": 0.77, "H": 0.44}
var uiWeight = map[string]float64{"N": 0.85, "R": 0.62}
var impactWeight = map[string]float64{"H": 0.56, "L": 0.22, "N": 0}

func prWeight(pr string, scopeChanged bool) float64 {
	switch pr {
	case "N":
		return 0.85
	case "L":
		if scopeChanged {
			return 0.68
		}
		return 0.62
	default:
		if scopeChanged {
			return 0.5
		}
		return 0.27
	}
}

// Valid checks that all eight metric values are legal.
func (m Metrics) Valid() bool {
	in := func(v string, set ...string) bool {
		for _, s := range set {
			if v == s {
				return true
			}
		}
		return false
	}
	return in(m.Av, "N", "A", "L", "P") && in(m.Ac, "L", "H") && in(m.Pr, "N", "L", "H") &&
		in(m.Ui, "N", "R") && in(m.S, "U", "C") &&
		in(m.C, "H", "L", "N") && in(m.I, "H", "L", "N") && in(m.A, "H", "L", "N")
}

// Vector is the canonical vector string (shared by the UI and exports).
func (m Metrics) Vector() string {
	return "CVSS:3.1/AV:" + m.Av + "/AC:" + m.Ac + "/PR:" + m.Pr + "/UI:" + m.Ui +
		"/S:" + m.S + "/C:" + m.C + "/I:" + m.I + "/A:" + m.A
}

// roundUp is the spec's Roundup: integer arithmetic, rounding one decimal place up.
func roundUp(value float64) float64 {
	scaled := value * 100000
	r := scaled - float64(int64(scaled)/10000*10000) // the remainder
	base := float64(int64(scaled) / 10000)
	if r > 1e-9 {
		return (base + 1) / 10
	}
	return base / 10
}

// BaseScore is the CVSS v3.1 base score, 0.0-10.0 to one decimal place.
func BaseScore(m Metrics) float64 {
	if !m.Valid() {
		return 0
	}
	scopeChanged := m.S == "C"
	iss := 1 - (1-impactWeight[m.C])*(1-impactWeight[m.I])*(1-impactWeight[m.A])
	var impact float64
	if scopeChanged {
		d1 := iss - 0.029
		d2 := iss - 0.02
		pow := 1.0
		for i := 0; i < 15; i++ {
			pow *= d2
		}
		impact = 7.52*d1 - 3.25*pow
	} else {
		impact = 6.42 * iss
	}
	if impact <= 0 {
		return 0
	}
	exploitability := 8.22 * avWeight[m.Av] * acWeight[m.Ac] * prWeight(m.Pr, scopeChanged) * uiWeight[m.Ui]
	var raw float64
	if scopeChanged {
		raw = 1.08 * (impact + exploitability)
	} else {
		raw = impact + exploitability
	}
	score := roundUp(raw)
	if score > 10 {
		return 10
	}
	return score
}

// SeverityForCvss maps a score to the five severity bands (the sentinel's original thresholds).
func SeverityForCvss(cvss float64) string {
	switch {
	case cvss >= 9:
		return "critical"
	case cvss >= 7:
		return "high"
	case cvss >= 4:
		return "medium"
	case cvss > 0:
		return "low"
	default:
		return "info"
	}
}
