// internal/vulnmatch/severity.go

package vulnmatch

import (
	"fmt"
	"slices"
	"strings"
	"sync"

	"github.com/papa0four/orkowatch/internal/cvss"
	v2 "github.com/papa0four/orkowatch/internal/cvss/v2"
	v4 "github.com/papa0four/orkowatch/internal/cvss/v4"
	"github.com/papa0four/orkowatch/internal/security/finding"
	"github.com/papa0four/orkowatch/internal/vulnrecord"
)

// The levels a severity is placed at, most severe first, and the place of a
// vulnerability whose records state nothing to place it by.
const (
	LevelCritical   = "critical"
	LevelHigh       = "high"
	LevelMedium     = "medium"
	LevelLow        = "low"
	LevelNegligible = "negligible"
	LevelNone       = "none stated"
)

// ScaleCVSS2 names the scale of CVSS v2.0, whose base scores are low,
// medium, or high and stand for other ranges than the later versions'.
const ScaleCVSS2 = "CVSS 2.0"

// The bases a severity can have.
const (
	basisPriority = "Ubuntu priority"
	basisRating   = "advisory rating"

	// ubuntuScore is the type of the score that carries Ubuntu's priority.
	ubuntuScore = "Ubuntu"
)

// scale is a scale severities are placed on: its name, which the general
// scale has none of, its levels, most severe first, and the severity the
// scores and ratings of a vulnerability's records give on it, at LevelNone
// where they give none. No scale reads what another does.
type scale struct {
	name   string
	levels []string
	of     func(scores []vulnrecord.Score, ratings []string) Severity
}

// scales is every scale, in the order vulnerabilities are placed by them: a
// vulnerability is placed by the first that gives it a severity. The general
// scale takes a distribution's own label and the vectors of CVSS v3 and v4,
// which share their bands.
func scales() []scale {
	return []scale{
		{levels: generalLevels, of: generalOf},
		{name: ScaleCVSS2, levels: []string{LevelHigh, LevelMedium, LevelLow}, of: cvss2Of},
	}
}

// generalLevels is the levels of the general scale, most severe first.
var generalLevels = []string{LevelCritical, LevelHigh, LevelMedium, LevelLow, LevelNegligible}

// ratingLevels places the ratings of an advisory on the general scale: Red
// Hat's Important is the level below Critical, and its Moderate the one
// below that.
var ratingLevels = map[string]string{"Critical": LevelCritical, "Important": LevelHigh, "Moderate": LevelMedium, "Low": LevelLow}

// Severity is how severe a vulnerability is, and on what basis: the label,
// an advisory's rating as its source words it, a distribution's priority
// lower-cased, or the band of a CVSS score, the level that label is
// placed at, the scale that
// level is of, none for the general one, and where it came from, the
// distribution's own priority or its advisory's rating, or the CVSS version
// and score a band was computed from. An advisory's rating is the
// advisory's, so each vulnerability it names carries it.
type Severity struct {
	Label string `json:"label,omitempty" yaml:"label,omitempty"`
	Level string `json:"level" yaml:"level"`
	Scale string `json:"scale,omitempty" yaml:"scale,omitempty"`
	Basis string `json:"basis,omitempty" yaml:"basis,omitempty"`
}

// Places is every place a severity can have, in order: each level of each
// scale, most severe first, and last the place of those with none stated.
// Each is a severity of that scale and level alone.
func Places() []Severity {
	var places []Severity
	for _, sc := range scales() {
		for _, level := range sc.levels {
			places = append(places, Severity{Level: level, Scale: sc.name})
		}
	}
	return append(places, Severity{Level: LevelNone})
}

// Place names where s is placed: its level, led by its scale's name where
// it is not of the general scale.
func (s Severity) Place() string {
	if s.Scale == "" || s.Level == LevelNone {
		return s.Level
	}
	return s.Scale + " " + s.Level
}

// Word is s as a line leads with it: the source's label, led by its scale's
// name where it is not of the general scale, or nothing where none is
// stated.
func (s Severity) Word() string {
	if s.Scale == "" {
		return s.Label
	}
	return s.Scale + " " + s.Label
}

// Worse reports whether s is placed ahead of other.
func (s Severity) Worse(other Severity) bool { return s.rank() < other.rank() }

// placed holds Places from when a place is first asked for. A sort asks at
// each comparison, and Places builds its answer anew.
var placed struct {
	once   sync.Once
	places []Severity
}

// rank is where s is placed among Places.
func (s Severity) rank() int {
	placed.once.Do(func() { placed.places = Places() })
	at := slices.IndexFunc(placed.places, func(p Severity) bool { return p.Place() == s.Place() })
	if at < 0 {
		return len(placed.places)
	}
	return at
}

// severitiesOf is the severities the records of one vulnerability give it,
// one on each scale that gives one: the one it is placed by, of the first
// such scale, and those of the others. Where no scale gives one, none is
// stated.
func severitiesOf(scores []vulnrecord.Score, ratings []string) (placed Severity, others []Severity) {
	placed = Severity{Level: LevelNone}
	for _, sc := range scales() {
		s := sc.of(scores, ratings)
		s.Scale = sc.name
		switch {
		case s.Level == LevelNone:
		case placed.Level == LevelNone:
			placed = s
		default:
			others = append(others, s)
		}
	}
	return placed, others
}

// placedBy is the severity the records of one vulnerability place it by.
func placedBy(scores []vulnrecord.Score, ratings []string) Severity {
	placed, _ := severitiesOf(scores, ratings)
	return placed
}

// generalOf is the severity on the general scale. The distribution's own
// label is used where the records state one, the most severe of them: an
// Ubuntu priority, or the rating of an advisory. Where they state none, it
// is the band of the highest score among the CVSS v3 and v4 vectors they
// give, which the detail shows as computed.
func generalOf(scores []vulnrecord.Score, ratings []string) Severity {
	best := Severity{Level: LevelNone}
	take := func(s Severity) {
		if s.Worse(best) {
			best = s
		}
	}
	for _, s := range scores {
		if level := strings.ToLower(s.Score); s.Type == ubuntuScore && slices.Contains(generalLevels, level) {
			take(Severity{Label: level, Level: level, Basis: basisPriority})
		}
	}
	for _, rating := range ratings {
		if level, ok := ratingLevels[rating]; ok {
			take(Severity{Label: rating, Level: level, Basis: basisRating})
		}
	}
	if best.Level != LevelNone {
		return best
	}

	highest, basis := -1.0, ""
	for _, s := range scores {
		if score, named, ok := scoreOf(s.Score); ok && score > highest {
			highest, basis = score, fmt.Sprintf("%s %.1f", named, score)
		}
	}
	if highest < 0 {
		return best
	}
	// A score of 0.0, which the CVSS scale calls None, is placed at the
	// least level of this one.
	band := cvss.Band(highest)
	label := strings.ToLower(band)
	level := label
	if band == finding.SeverityNone {
		level = LevelNegligible
	}
	return Severity{Label: label, Level: level, Basis: basis}
}

// cvss2Of is the severity on the scale of CVSS v2.0: the band of the highest
// base score among the v2.0 vectors the records give.
func cvss2Of(scores []vulnrecord.Score, _ []string) Severity {
	highest := -1.0
	for _, s := range scores {
		if s.Type != vulnrecord.ScoreCVSS2 {
			continue
		}
		if v, err := v2.Parse(s.Score); err == nil {
			highest = max(highest, v.BaseScore())
		}
	}
	if highest < 0 {
		return Severity{Level: LevelNone}
	}
	band := strings.ToLower(v2.Band(highest))
	return Severity{Label: band, Level: band, Basis: fmt.Sprintf("CVSS v%s base %.1f", v2.Version, highest)}
}

// scoreOf scores a CVSS v3.1, v3.0, or v4.0 vector, and names the score by
// its version and the metrics it was made from. A v3 vector states its Base
// metrics alone, as cvss.Parse requires, and its score is a base score. A
// v4.0 vector is scored with every metric it states, as NVD and FIRST's
// calculator score it, and named by its nomenclature, CVSS-BT where it
// states an Exploit Maturity. A vector of another version, or one that does
// not parse, is not scored.
func scoreOf(vector string) (score float64, named string, ok bool) {
	typed, _ := vulnrecord.CVSS(vector)
	switch typed.Type {
	case vulnrecord.ScoreCVSS3:
		v, err := cvss.Parse(vector)
		if err != nil {
			return 0, "", false
		}
		return v.BaseScore(), "CVSS v" + v.Version() + " base", true
	case vulnrecord.ScoreCVSS4:
		v, err := v4.Parse(vector)
		if err != nil {
			return 0, "", false
		}
		return v.Score(), "CVSS v4.0 " + v.Nomenclature(), true
	}
	return 0, "", false
}
