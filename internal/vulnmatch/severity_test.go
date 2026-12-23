// internal/vulnmatch/severity_test.go

package vulnmatch

import (
	"slices"
	"strings"
	"testing"

	"github.com/papa0four/orkowatch/internal/softwarelist"
	"github.com/papa0four/orkowatch/internal/vulnrecord"
)

// The vectors are ones OSV's records carried on 2026-11-24, with the base
// score Ubuntu's page for the CVE gave: 6.1, 9.0, and 7.1.
const (
	vector61 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"
	vector90 = "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:C/C:H/I:H/A:H"
	vector71 = "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N"
)

// The v2.0 vectors are ones NVD's records carried on 2026-12-11, with the
// base score and severity NVD stated: 7.5 high, 5.0 medium, and 2.1 low.
const (
	vector2High   = "AV:N/AC:L/Au:N/C:P/I:P/A:P"
	vector2Medium = "AV:N/AC:L/Au:N/C:N/I:N/A:P"
	vector2Low    = "AV:L/AC:L/Au:N/C:P/I:N/A:N"
)

// A severity is the distribution's own label where the records state one,
// and the most severe of them: Ubuntu's priority, or an advisory's rating,
// placed on the one scale and kept in the source's word. Where they state
// none it is the band of the highest score among the vectors that can be
// scored, named with its version, the metrics it was made from, and its
// score. Where there is nothing to read it is none stated.
func TestSeverityOf(t *testing.T) {
	for name, tt := range map[string]struct {
		scores  []vulnrecord.Score
		ratings []string
		want    Severity
	}{
		"an Ubuntu priority beside a vector": {[]vulnrecord.Score{{Type: "CVSS_V3", Score: vector90}, {Type: "Ubuntu", Score: "medium"}}, nil,
			Severity{Label: "medium", Level: LevelMedium, Basis: "Ubuntu priority"}},
		"an Ubuntu priority of negligible": {[]vulnrecord.Score{{Type: "Ubuntu", Score: "negligible"}}, nil,
			Severity{Label: "negligible", Level: LevelNegligible, Basis: "Ubuntu priority"}},
		"a rating": {nil, []string{"Important"},
			Severity{Label: "Important", Level: LevelHigh, Basis: "advisory rating"}},
		"a rating beside a vector": {[]vulnrecord.Score{{Type: "CVSS_V3", Score: vector90}}, []string{"Moderate"},
			Severity{Label: "Moderate", Level: LevelMedium, Basis: "advisory rating"}},
		"two advisories' ratings": {nil, []string{"Low", "Critical", "Moderate"},
			Severity{Label: "Critical", Level: LevelCritical, Basis: "advisory rating"}},
		"a v3.1 vector alone": {[]vulnrecord.Score{{Type: "CVSS_V3", Score: vector71}}, nil,
			Severity{Label: "high", Level: LevelHigh, Basis: "CVSS v3.1 base 7.1"}},
		"a v3.0 vector alone": {[]vulnrecord.Score{{Type: "CVSS_V3", Score: "CVSS:3.0/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"}}, nil,
			Severity{Label: "medium", Level: LevelMedium, Basis: "CVSS v3.0 base 6.1"}},
		"two vectors, the higher": {[]vulnrecord.Score{{Type: "CVSS_V3", Score: vector61}, {Type: "CVSS_V3", Score: vector90}}, nil,
			Severity{Label: "critical", Level: LevelCritical, Basis: "CVSS v3.1 base 9.0"}},
		"a base score of zero": {[]vulnrecord.Score{{Type: "CVSS_V3", Score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"}}, nil,
			Severity{Label: "none", Level: LevelNegligible, Basis: "CVSS v3.1 base 0.0"}},
		"a v2.0 vector under another type": {[]vulnrecord.Score{{Type: "CVSS_V3", Score: vector2High}}, nil, Severity{Level: LevelNone}},
		"a damaged vector":                 {[]vulnrecord.Score{{Type: "CVSS_V3", Score: "CVSS:3.1/AV:N"}}, nil, Severity{Level: LevelNone}},
		"a word that is no priority":       {[]vulnrecord.Score{{Type: "Ubuntu", Score: "untriaged"}}, nil, Severity{Level: LevelNone}},
		"a rating that is none":            {nil, []string{"Severe"}, Severity{Level: LevelNone}},
		"nothing":                          {nil, nil, Severity{Level: LevelNone}},
	} {
		if got, others := severitiesOf(tt.scores, tt.ratings); got != tt.want || others != nil || placedBy(tt.scores, tt.ratings) != got {
			t.Errorf("%s: %+v, want %+v", name, got, tt.want)
		}
	}
}

// A v4.0 vector is scored by the v4.0 code with every metric it states and
// named by FIRST's nomenclature. A vector with every impact high, reached
// from the network with nothing required, is critical, whether it omits the
// other metrics or states them Not Defined. CVE-2026-3787's vector, as NVD's
// records carried it on 2026-11-16, states Exploit Maturity Proof-of-Concept,
// and NVD published 6.4, medium, for it; its Base metrics alone score high.
func TestSeverityOfV4(t *testing.T) {
	const critical = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H"
	for vector, want := range map[string]Severity{
		critical:          {Label: "critical", Level: LevelCritical, Basis: "CVSS v4.0 CVSS-B 10.0"},
		critical + "/E:X": {Label: "critical", Level: LevelCritical, Basis: "CVSS v4.0 CVSS-B 10.0"},
		"CVSS:4.0/AV:L/AC:H/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:P/CR:X/IR:X/AR:X/MAV:X/MAC:X/MAT:X/MPR:X/MUI:X/MVC:X/MVI:X/MVA:X/MSC:X/MSI:X/MSA:X/S:X/AU:X/R:X/V:X/RE:X/U:X": {
			Label: "medium", Level: LevelMedium, Basis: "CVSS v4.0 CVSS-BT 6.4"},
	} {
		if got := placedBy([]vulnrecord.Score{{Type: "CVSS_V4", Score: vector}}, nil); got != want {
			t.Errorf("%s gave %+v, want %+v", vector, got, want)
		}
	}
}

// A match carries each vulnerability's severity with the raw scores beside
// it, a package's vulnerabilities ordered by where it is placed after those
// with a fix come first: those of the general scale, then those the v2.0
// scale alone places, then those with none stated. One with a severity on
// both is placed by the general scale's and carries the other. Ratings reach
// the match from the records.
func TestMatchCarriesSeverity(t *testing.T) {
	scored := func(id, cve string, scores ...vulnrecord.Score) vulnrecord.Record {
		r := record(id, []string{cve}, "kernel", events("introduced", "0"))
		r.Scores = scores
		return r
	}
	rated := func(id, cve, rating, vector string) vulnrecord.Record {
		r := record(id, []string{cve}, "kernel", events("introduced", "0"))
		r.Rating, r.Scores = rating, nil
		if vector != "" {
			r.Scores = []vulnrecord.Score{{Type: "CVSS_V3", Score: vector}}
		}
		return r
	}
	v := matched(t, "rpm", []softwarelist.SoftwareEntry{{Name: "kernel", Version: "5.14.0-1.el9", Manager: "rpm"}},
		rated("RLSA-1", "CVE-2026-1", "Moderate", vector90),
		rated("RLSA-2", "CVE-2026-2", "Critical", ""),
		rated("RLSA-3", "CVE-2026-3", "", vector71),
		rated("RLSA-4", "CVE-2026-4", "", ""),
		scored("RLSA-5", "CVE-2026-5", vulnrecord.Score{Type: vulnrecord.ScoreCVSS2, Score: vector2Medium}),
		scored("RLSA-6", "CVE-2026-6", vulnrecord.Score{Type: vulnrecord.ScoreCVSS2, Score: vector2High}),
		scored("RLSA-7", "CVE-2026-7", vulnrecord.Score{Type: vulnrecord.ScoreCVSS2, Score: vector2High}, vulnrecord.Score{Type: "CVSS_V3", Score: vector61}),
	)
	var got []string
	for _, found := range v.Packages[0].Vulnerabilities {
		got = append(got, found.ID+" "+found.Severity.Place()+" "+found.Severity.Basis)
	}
	want := []string{
		"CVE-2026-2 critical advisory rating",
		"CVE-2026-3 high CVSS v3.1 base 7.1",
		"CVE-2026-1 medium advisory rating",
		"CVE-2026-7 medium CVSS v3.1 base 6.1",
		"CVE-2026-6 CVSS 2.0 high CVSS v2.0 base 7.5",
		"CVE-2026-5 CVSS 2.0 medium CVSS v2.0 base 5.0",
		"CVE-2026-4 none stated ",
	}
	if !slices.Equal(got, want) {
		t.Errorf("severities %q, want %q", got, want)
	}
	both := v.Packages[0].Vulnerabilities[3]
	if want := []Severity{{Label: "high", Level: LevelHigh, Scale: ScaleCVSS2, Basis: "CVSS v2.0 base 7.5"}}; !slices.Equal(both.OtherSeverities, want) {
		t.Errorf("the other severities of %s are %+v, want %+v", both.ID, both.OtherSeverities, want)
	}
	if scores := v.Packages[0].Vulnerabilities[2].Scores; len(scores) != 1 || scores[0].Score != vector90 {
		t.Errorf("the raw scores of CVE-2026-1 are %+v", scores)
	}
}

// Each scale gives its own severity and reads nothing of another's: a v2.0
// vector is scored on the v2.0 scale alone, by the highest base score among
// those given, whatever else the records state, and a vulnerability is
// placed by the general scale's severity where it has one.
func TestSeveritiesOf(t *testing.T) {
	v2 := func(vector string) vulnrecord.Score {
		return vulnrecord.Score{Type: vulnrecord.ScoreCVSS2, Score: vector}
	}
	on2 := func(level, basis string) Severity {
		return Severity{Label: level, Level: level, Scale: ScaleCVSS2, Basis: basis}
	}
	for name, tt := range map[string]struct {
		scores  []vulnrecord.Score
		ratings []string
		placed  Severity
		others  []Severity
	}{
		"a v2.0 vector alone": {[]vulnrecord.Score{v2(vector2High)}, nil, on2(LevelHigh, "CVSS v2.0 base 7.5"), nil},
		"two v2.0 vectors, the higher": {[]vulnrecord.Score{v2(vector2Low), v2(vector2Medium)}, nil,
			on2(LevelMedium, "CVSS v2.0 base 5.0"), nil},
		"two v2.0 vectors, the higher first": {[]vulnrecord.Score{v2(vector2High), v2(vector2Low)}, nil,
			on2(LevelHigh, "CVSS v2.0 base 7.5"), nil},
		"a v2.0 vector of 2.1": {[]vulnrecord.Score{v2(vector2Low)}, nil, on2(LevelLow, "CVSS v2.0 base 2.1"), nil},
		"a v2.0 vector with no impact": {[]vulnrecord.Score{v2("AV:N/AC:L/Au:N/C:N/I:N/A:N")}, nil,
			on2(LevelLow, "CVSS v2.0 base 0.0"), nil},
		"a v2.0 vector beside a lower v3.1 one": {[]vulnrecord.Score{v2(vector2High), {Type: "CVSS_V3", Score: vector61}}, nil,
			Severity{Label: "medium", Level: LevelMedium, Basis: "CVSS v3.1 base 6.1"}, []Severity{on2(LevelHigh, "CVSS v2.0 base 7.5")}},
		"a v2.0 vector beside a rating": {[]vulnrecord.Score{v2(vector2Low)}, []string{"Critical"},
			Severity{Label: "Critical", Level: LevelCritical, Basis: "advisory rating"}, []Severity{on2(LevelLow, "CVSS v2.0 base 2.1")}},
		"a damaged v2.0 vector":            {[]vulnrecord.Score{v2("AV:N/AC:L")}, nil, Severity{Level: LevelNone}, nil},
		"a v3.1 vector typed as v2.0":      {[]vulnrecord.Score{v2(vector71)}, nil, Severity{Label: "high", Level: LevelHigh, Basis: "CVSS v3.1 base 7.1"}, nil},
		"a damaged v2.0 beside a good one": {[]vulnrecord.Score{v2("AV:N"), v2(vector2Medium)}, nil, on2(LevelMedium, "CVSS v2.0 base 5.0"), nil},
	} {
		placed, others := severitiesOf(tt.scores, tt.ratings)
		if placed != tt.placed || !slices.Equal(others, tt.others) {
			t.Errorf("%s: placed by %+v with %+v, want %+v with %+v", name, placed, others, tt.placed, tt.others)
		}
	}
}

// A severity's place is found without building the places again, since a
// sort asks at each comparison.
func TestWorseBuildsNoPlaces(t *testing.T) {
	places := Places()
	for _, a := range places {
		for _, b := range places {
			if n := testing.AllocsPerRun(10, func() { _ = a.Worse(b) }); n != 0 {
				t.Fatalf("%s worse than %s allocates %v times", a.Place(), b.Place(), n)
			}
		}
	}
}

// The places run from the general scale's critical through the v2.0 scale's
// low to none stated, each named with its scale where it is not the general
// one, and a severity is worse than one placed after it and no other.
func TestPlaces(t *testing.T) {
	var names []string
	for _, p := range Places() {
		names = append(names, p.Place())
	}
	want := []string{"critical", "high", "medium", "low", "negligible", "CVSS 2.0 high", "CVSS 2.0 medium", "CVSS 2.0 low", "none stated"}
	if !slices.Equal(names, want) {
		t.Fatalf("places %q, want %q", names, want)
	}
	places := Places()
	for i, a := range places {
		for j, b := range places {
			if a.Worse(b) != (i < j) {
				t.Errorf("%s worse than %s: %t", a.Place(), b.Place(), a.Worse(b))
			}
		}
	}
	if (Severity{Level: "unheard of"}).Worse(Severity{Level: LevelNone}) || !(Severity{Level: LevelNone}).Worse(Severity{Level: "unheard of"}) {
		t.Error("a level of no scale is not placed last")
	}
	for want, s := range map[string]Severity{
		"Important":       {Label: "Important", Level: LevelHigh},
		"CVSS 2.0 medium": {Label: "medium", Level: LevelMedium, Scale: ScaleCVSS2},
		"":                {Level: LevelNone},
	} {
		if got := s.Word(); got != want {
			t.Errorf("%+v leads with %q, want %q", s, got, want)
		}
	}
}

// The text report leads a vulnerability with its severity as the scale it is
// of words it, and names each record's own where two records differ, a v2.0
// one as the v2.0 scale's.
func TestWriteTextNamesTheScale(t *testing.T) {
	second := Severity{Label: "high", Level: LevelHigh, Scale: ScaleCVSS2, Basis: "CVSS v2.0 base 7.5"}
	v := View{Order: "dpkg", Packages: []PackageMatches{{Package: "openssl", Installed: "3.0.2-1", Vulnerabilities: []Vulnerability{
		{ID: "CVE-2026-1", Status: StatusFixAvailable, Fixed: "3.0.2-2", Severity: second, Records: []string{"A-1", "B-1"},
			Advisories: []Advisory{{ID: "A-1", Severity: second}, {ID: "B-1", Severity: Severity{Label: "high", Level: LevelHigh}}}},
	}}}, Installed: 1}
	v.count()
	var b strings.Builder
	if err := WriteText(&b, v); err != nil {
		t.Fatal(err)
	}
	if want := "  CVSS 2.0 high   CVE-2026-1           openssl 3.0.2-1, fixed in 3.0.2-2; named by A-1 (CVSS 2.0 high), B-1 (high)\n"; !strings.Contains(b.String(), want) {
		t.Errorf("the text lacks %q:\n%s", want, b.String())
	}
}
