// internal/cvss/v2/v2.go

// Package v2 computes a CVSS v2.0 base score from a base vector and maps a
// score to its severity, following the base equations of section 3.2.1 of
// FIRST's CVSS v2.0 guide. NVD scored CVEs by v2.0 alone until v3.0 was
// released and still publishes those vectors, as other sources' records carry
// them; this package scores them, which places a vulnerability on the v2.0
// scale when a match finds it.
//
// Only the base metrics are supported. A vector that carries temporal or
// environmental metrics is refused rather than scored as though it did not.
package v2

import (
	"fmt"
	"maps"
	"math"
	"slices"
	"strings"

	"github.com/papa0four/orkowatch/internal/cvss"
	"github.com/papa0four/orkowatch/internal/security/finding"
)

// Version is the version of CVSS the package scores.
const Version = "2.0"

// The constants of the base equation, as the guide defines them.
const (
	impactScale         = 10.41
	exploitabilityScale = 20
	impactShare         = 0.6
	exploitabilityShare = 0.4
	offset              = 1.5
	impactFactor        = 1.176

	// The score at which each severity above Low starts, as NVD ranks v2.0
	// base scores.
	mediumFloor = 4.0
	highFloor   = 7.0
)

type (
	// Vector is a parsed CVSS v2.0 base vector, each metric held as the
	// letter it is written with.
	Vector struct {
		accessVector, complexity, authentication, confidentiality, integrity, availability byte
	}

	// metric is one base metric: its abbreviation, the weight of each value
	// it may take, and where the parsed value is kept.
	metric struct {
		key     string
		weights map[byte]float64
		set     func(v *Vector, value byte)
	}
)

var (
	// Metric weights from the guide, keyed by the metric's letter.
	accessVectorWeight   = map[byte]float64{'L': 0.395, 'A': 0.646, 'N': 1.0}
	complexityWeight     = map[byte]float64{'H': 0.35, 'M': 0.61, 'L': 0.71}
	authenticationWeight = map[byte]float64{'M': 0.45, 'S': 0.56, 'N': 0.704}
	impactWeight         = map[byte]float64{'N': 0, 'P': 0.275, 'C': 0.660}

	// metrics lists the six base metrics in the order the guide writes a
	// base vector. A vector must state each exactly once.
	metrics = []metric{
		{"AV", accessVectorWeight, func(v *Vector, b byte) { v.accessVector = b }},
		{"AC", complexityWeight, func(v *Vector, b byte) { v.complexity = b }},
		{"Au", authenticationWeight, func(v *Vector, b byte) { v.authentication = b }},
		{"C", impactWeight, func(v *Vector, b byte) { v.confidentiality = b }},
		{"I", impactWeight, func(v *Vector, b byte) { v.integrity = b }},
		{"A", impactWeight, func(v *Vector, b byte) { v.availability = b }},
	}
)

// Parse reads a CVSS v2.0 base vector such as "AV:N/AC:L/Au:N/C:P/I:P/A:P".
// It refuses a vector that omits or repeats a metric, one with a value the
// metric does not allow, and one carrying a metric outside the base set.
func Parse(vector string) (Vector, error) {
	var v Vector
	seen := make(map[string]bool, len(metrics))
	for part := range strings.SplitSeq(vector, "/") {
		key, value, ok := strings.Cut(part, ":")
		if !ok || len(value) != 1 {
			return v, fmt.Errorf("%q: %q is not a metric written KEY:V", vector, part)
		}
		m, known := lookup(key)
		switch _, allowed := m.weights[value[0]]; {
		case !known:
			return v, fmt.Errorf("%q: %s is not a base metric", vector, key)
		case seen[key]:
			return v, fmt.Errorf("%q: %s is stated twice", vector, key)
		case !allowed:
			return v, fmt.Errorf("%q: %s:%s is not a value %s allows (%s)", vector, key, value, key, slices.Sorted(maps.Keys(m.weights)))
		}
		seen[key] = true
		m.set(&v, value[0])
	}
	for _, m := range metrics {
		if !seen[m.key] {
			return v, fmt.Errorf("%q does not state %s", vector, m.key)
		}
	}
	return v, nil
}

func lookup(key string) (metric, bool) {
	for _, m := range metrics {
		if m.key == key {
			return m, true
		}
	}
	return metric{}, false
}

// BaseScore returns the base score the vector's metrics give, from 0.0 to
// 10.0 with one decimal.
func (v Vector) BaseScore() float64 {
	impact := impactScale * (1 - (1-impactWeight[v.confidentiality])*(1-impactWeight[v.integrity])*(1-impactWeight[v.availability]))
	if impact == 0 {
		return 0
	}
	exploitability := exploitabilityScale * accessVectorWeight[v.accessVector] * complexityWeight[v.complexity] *
		authenticationWeight[v.authentication]
	score := (impactShare*impact + exploitabilityShare*exploitability - offset) * impactFactor
	return math.Round(score*cvss.Tenths) / cvss.Tenths
}

// Band returns the severity a v2.0 base score falls in: LOW below 4.0,
// MEDIUM below 7.0, and HIGH from 7.0. The scale has no other level.
func Band(score float64) string {
	switch {
	case score < mediumFloor:
		return finding.SeverityLow
	case score < highFloor:
		return finding.SeverityMedium
	default:
		return finding.SeverityHigh
	}
}
