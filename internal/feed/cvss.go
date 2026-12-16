package feed

import (
	"math"
	"strings"
)

// cvss3Weights are the metric values of CVSS v3.0 and v3.1 (specification
// section 7.4). Privileges Required depends on Scope and is handled apart.
var cvss3Weights = map[string]map[string]float64{
	"AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
	"AC": {"L": 0.77, "H": 0.44},
	"PR": {"N": 0.85, "L": 0.62, "H": 0.27},
	"UI": {"N": 0.85, "R": 0.62},
	"S":  {"U": 0, "C": 1},
	"C":  {"H": 0.56, "L": 0.22, "N": 0},
	"I":  {"H": 0.56, "L": 0.22, "N": 0},
	"A":  {"H": 0.56, "L": 0.22, "N": 0},
}

// cvss3Base computes the base score of a CVSS v3.0 or v3.1 vector. Temporal
// and environmental metrics are ignored. ok is false when a base metric is
// missing, unknown or given twice.
func cvss3Base(vector string) (score float64, ok bool) {
	if len(vector) > 256 {
		return 0, false
	}
	rest, found := strings.CutPrefix(vector, "CVSS:3.1/")
	if !found {
		if rest, found = strings.CutPrefix(vector, "CVSS:3.0/"); !found {
			return 0, false
		}
	}
	m := map[string]float64{}
	lowered := map[string]float64{"L": 0.68, "H": 0.5} // Privileges Required when Scope changes
	pr := ""
	for _, part := range strings.Split(strings.TrimSuffix(rest, "/"), "/") {
		name, value, found := strings.Cut(part, ":")
		if !found {
			return 0, false
		}
		values, base := cvss3Weights[name]
		if !base {
			continue
		}
		w, known := values[value]
		if _, twice := m[name]; !known || twice {
			return 0, false
		}
		m[name] = w
		if name == "PR" {
			pr = value
		}
	}
	if len(m) != len(cvss3Weights) {
		return 0, false
	}
	changed := m["S"] == 1
	if w, ok := lowered[pr]; ok && changed {
		m["PR"] = w
	}
	iss := 1 - (1-m["C"])*(1-m["I"])*(1-m["A"])
	impact := 6.42 * iss
	if changed {
		impact = 7.52*(iss-0.029) - 3.25*math.Pow(iss-0.02, 15)
	}
	if impact <= 0 {
		return 0, true
	}
	total := impact + 8.22*m["AV"]*m["AC"]*m["PR"]*m["UI"]
	if changed {
		total *= 1.08
	}
	return roundup(math.Min(total, 10)), true
}

// roundup is the specification's rounding to one decimal, up (v3.1 Appendix A).
func roundup(x float64) float64 {
	n := int(math.Round(x * 100000))
	if n%10000 == 0 {
		return float64(n) / 100000
	}
	return float64(n/10000+1) / 10
}
