// internal/cvss/v4/vector.go

// Package v4 scores CVSS v4.0 vectors by the algorithm FIRST publishes, as its
// reference calculator implements it (https://github.com/FIRSTdotorg/cvss-v4-calculator,
// Copyright (c) 2023 FIRST.ORG, Inc., Red Hat, and contributors, BSD 2-Clause;
// the license text is in internal/notices/THIRD_PARTY_NOTICES.md). Its consumers
// are the registry's baselines, the environmental score computed for each host,
// and the v4.0 vectors a vulnerability's records carry, which place the
// vulnerability when a match finds it. A v4.0 score is not the value of an
// equation: it is the score of the MacroVector a vector belongs to, in FIRST's
// lookup table, less a distance the vector sits below the highest severity vector
// in that MacroVector. The port keeps the reference's order of operations, so a
// score is the one FIRST's calculator gives. It runs inside owatch: scoring needs
// no network access and sends nothing about a host anywhere.
package v4

import (
	"fmt"
	"maps"
	"slices"
	"strings"
)

// prefix begins every CVSS v4.0 vector string.
const prefix = "CVSS:4.0"

// Where each metric group ends in metrics. The first baseCount are Base metrics,
// which every vector must state; the rest are Threat, Environmental and
// Supplemental metrics, optional and Not Defined (X) when omitted.
const (
	baseCount          = 11
	threatCount        = baseCount + 1
	environmentalCount = threatCount + 14
)

// metricSpec is one metric of the specification: its abbreviation and the values
// it may take, in the order of the specification's Table 23.
type metricSpec struct {
	name   string
	values []string
}

// metrics lists every CVSS v4.0 metric in the order a vector string must state
// them, with the values the specification gives each (FIRST's metrics.js).
var metrics = []metricSpec{
	{"AV", []string{"N", "A", "L", "P"}},
	{"AC", []string{"L", "H"}},
	{"AT", []string{"N", "P"}},
	{"PR", []string{"N", "L", "H"}},
	{"UI", []string{"N", "P", "A"}},
	{"VC", []string{"H", "L", "N"}},
	{"VI", []string{"H", "L", "N"}},
	{"VA", []string{"H", "L", "N"}},
	{"SC", []string{"H", "L", "N"}},
	{"SI", []string{"H", "L", "N"}},
	{"SA", []string{"H", "L", "N"}},
	{"E", []string{"X", "A", "P", "U"}},
	{"CR", []string{"X", "H", "M", "L"}},
	{"IR", []string{"X", "H", "M", "L"}},
	{"AR", []string{"X", "H", "M", "L"}},
	{"MAV", []string{"X", "N", "A", "L", "P"}},
	{"MAC", []string{"X", "L", "H"}},
	{"MAT", []string{"X", "N", "P"}},
	{"MPR", []string{"X", "N", "L", "H"}},
	{"MUI", []string{"X", "N", "P", "A"}},
	{"MVC", []string{"X", "H", "L", "N"}},
	{"MVI", []string{"X", "H", "L", "N"}},
	{"MVA", []string{"X", "H", "L", "N"}},
	{"MSC", []string{"X", "H", "L", "N"}},
	{"MSI", []string{"X", "S", "H", "L", "N"}},
	{"MSA", []string{"X", "S", "H", "L", "N"}},
	{"S", []string{"X", "N", "P"}},
	{"AU", []string{"X", "N", "Y"}},
	{"R", []string{"X", "A", "U", "I"}},
	{"V", []string{"X", "D", "C"}},
	{"RE", []string{"X", "L", "M", "H"}},
	{"U", []string{"X", "Clear", "Green", "Amber", "Red"}},
}

// Vector is a parsed CVSS v4.0 vector. Every metric of the specification has a
// value in it: the one the string gave, or Not Defined for one it omitted.
type Vector struct {
	text   string
	values map[string]string
}

// Parse reads a CVSS v4.0 vector string. It applies the specification's rules for
// one: the label CVSS:4.0, every Base metric, the metrics in the order of its
// Table 23 and no other, no metric twice, and a value from the metric's own set,
// case sensitive. An omitted Threat, Environmental or Supplemental metric is Not
// Defined. A vector that breaks a rule is refused with the metric that breaks it.
func Parse(vector string) (Vector, error) {
	parts := strings.Split(vector, "/")
	if parts[0] != prefix {
		return Vector{}, fmt.Errorf("%q is not a CVSS v4.0 vector: it does not begin with %s", vector, prefix)
	}

	values := make(map[string]string, len(metrics))
	next := 0
	for _, part := range parts[1:] {
		name, value, ok := strings.Cut(part, ":")
		if !ok || strings.Contains(value, ":") {
			return Vector{}, fmt.Errorf("%q has %q where a metric:value pair belongs", vector, part)
		}
		at := slices.IndexFunc(metrics[next:], func(m metricSpec) bool { return m.name == name })
		if at < 0 {
			return Vector{}, fmt.Errorf("%q has metric %q that is unknown, repeated or out of the specified order", vector, name)
		}
		if at > 0 && next < baseCount {
			return Vector{}, fmt.Errorf("%q is missing the Base metric %s before %s", vector, metrics[next].name, name)
		}
		spec := metrics[next+at]
		if !slices.Contains(spec.values, value) {
			return Vector{}, fmt.Errorf("%q gives metric %s the value %q, which is not one of %s", vector, name, value, strings.Join(spec.values, ", "))
		}
		values[name] = value
		next += at + 1
	}

	for _, spec := range metrics[:baseCount] {
		if _, ok := values[spec.name]; !ok {
			return Vector{}, fmt.Errorf("%q is missing the Base metric %s", vector, spec.name)
		}
	}
	for _, spec := range metrics[baseCount:] {
		if _, ok := values[spec.name]; !ok {
			values[spec.name] = "X"
		}
	}
	return Vector{text: vector, values: values}, nil
}

// CalculatorURL is the address that opens FIRST's CVSS v4.0 calculator on a vector:
// the calculator reads the vector from the fragment of the address. It is a link
// for a reader to check a score with, and owatch never requests it.
func CalculatorURL(vector string) string {
	return "https://www.first.org/cvss/calculator/4.0#" + vector
}

// String returns the vector as it was given.
func (v Vector) String() string { return v.text }

// ModifiedBase returns, for a Modified Base metric, the Base metric it replaces
// and the values the specification gives it, Not Defined first. ok is false for
// any other name. The registry checks its environmental rules against this, so
// the specification's values stay declared once, in metrics.
func ModifiedBase(name string) (base string, values []string, ok bool) {
	base, modified := strings.CutPrefix(name, "M")
	if !modified {
		return "", nil, false
	}
	for _, spec := range metrics[threatCount:environmentalCount] {
		if spec.name == name {
			return base, slices.Clone(spec.values), true
		}
	}
	return "", nil, false
}

// Value returns the value v gives a metric, Not Defined for an optional metric
// the vector omitted, and empty for a name the specification does not define.
func (v Vector) Value(name string) string { return v.values[name] }

// With returns v with one metric set to value, its string rebuilt in the order
// the specification requires, so a caller deriving a vector never has to know
// that order. The rebuilt string states every Base metric and each other metric
// that is not Not Defined. A metric or value the specification does not give is
// refused.
func (v Vector) With(name, value string) (Vector, error) {
	at := slices.IndexFunc(metrics, func(m metricSpec) bool { return m.name == name })
	if at < 0 {
		return Vector{}, fmt.Errorf("%q is not a CVSS v4.0 metric", name)
	}
	if !slices.Contains(metrics[at].values, value) {
		return Vector{}, fmt.Errorf("metric %s does not take the value %q, which is not one of %s", name, value, strings.Join(metrics[at].values, ", "))
	}
	values := maps.Clone(v.values)
	values[name] = value

	parts := []string{prefix}
	for i, spec := range metrics {
		if i < baseCount || values[spec.name] != "X" {
			parts = append(parts, spec.name+":"+values[spec.name])
		}
	}
	return Vector{text: strings.Join(parts, "/"), values: values}, nil
}

// BaseOnly reports whether v states the Base metrics and no other. A metric
// stated as Not Defined is stated, though it scores as an omitted one does.
func (v Vector) BaseOnly() bool {
	return strings.Count(v.text, "/") == baseCount
}

// Nomenclature is the label FIRST requires on a displayed score so that it says
// which metrics it was made from: CVSS-B for Base metrics, CVSS-BT with a Threat
// metric, CVSS-BE with an Environmental one and CVSS-BTE with both.
func (v Vector) Nomenclature() string {
	label := "CVSS-B"
	if v.values["E"] != "X" {
		label += "T"
	}
	for _, spec := range metrics[threatCount:environmentalCount] {
		if v.values[spec.name] != "X" {
			return label + "E"
		}
	}
	return label
}
