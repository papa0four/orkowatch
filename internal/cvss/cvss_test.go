// internal/cvss/cvss_test.go

package cvss

import (
	"strings"
	"testing"

	"github.com/papa0four/orkowatch/internal/security/finding"
)

// The base score of a vector is the one its publisher states. The first three
// pairs are vectors OSV's records carried on 2026-11-24 with the base score
// Ubuntu's page for the CVE gave: CVE-2026-49264, 6.1; CVE-2026-11386, 9.0;
// and CVE-2026-54369, 7.1. The next six are the vectors NVD's records carried
// on 2026-12-20 with the base score NVD published, which give the weights of
// an adjacent and a physical attack vector, of low and high privileges with
// the scope changed and of high with it unchanged, and of a high complexity:
// CVE-2011-3363, 6.5; CVE-2014-2005, 6.8; CVE-2012-1516, 9.9; CVE-2004-1865,
// 4.8; CVE-2012-0384, 7.2; and CVE-2007-4786, 5.3. A vector with no impact
// scores 0.0, as the specification's equations give. A v3.0 vector has the
// same metrics and is scored by the same equations, and says which version it
// is.
func TestBaseScore(t *testing.T) {
	for vector, want := range map[string]float64{
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N": 6.1,
		"CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:C/C:H/I:H/A:H": 9.0,
		"CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N": 7.1,
		"CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H": 6.5,
		"CVSS:3.1/AV:P/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H": 6.8,
		"CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H": 9.9,
		"CVSS:3.1/AV:N/AC:L/PR:H/UI:R/S:C/C:L/I:L/A:N": 4.8,
		"CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H": 7.2,
		"CVSS:3.1/AV:A/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N": 5.3,
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N": 0.0,
		"CVSS:3.0/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N": 6.1,
	} {
		v, err := Parse(vector)
		if err != nil {
			t.Errorf("%s: %v", vector, err)
			continue
		}
		if got := v.BaseScore(); got != want {
			t.Errorf("%s scores %.1f, want %.1f", vector, got, want)
		}
		if got, want := v.Version(), vector[len("CVSS:"):len("CVSS:3.1")]; got != want {
			t.Errorf("%s: version %q, want %q", vector, got, want)
		}
	}
}

// A vector of another version, one missing or repeating a metric, one with a
// value its metric does not allow, one with a metric outside the base set,
// and one with a part that is no metric are refused, each for its reason.
func TestParseRefuses(t *testing.T) {
	for vector, want := range map[string]string{
		"AV:N/AC:L/Au:N/C:P/I:P/A:P":                                      "does not begin with CVSS:3.1 or CVSS:3.0",
		"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N": "does not begin with CVSS:3.1 or CVSS:3.0",
		"CVSS:2.0/AV:N": "does not begin with CVSS:3.1 or CVSS:3.0",
		"":              "does not begin with CVSS:3.1 or CVSS:3.0",
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H":          "does not state A",
		"CVSS:3.1/AV:N/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H": "AV is stated twice",
		"CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H":      "AV:X is not a value AV allows (NALP)",
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:H":  "E is not a base metric",
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/":     "is not a metric written KEY:V",
		"CVSS:3.1/AV:NN/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H":     "is not a metric written KEY:V",
	} {
		if _, err := Parse(vector); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: error %v, want one holding %q", vector, err, want)
		}
	}
}

// A score falls in the band the specification's qualitative scale gives it.
func TestBand(t *testing.T) {
	for score, want := range map[float64]string{
		0.0: finding.SeverityNone, 0.1: finding.SeverityLow, 3.9: finding.SeverityLow, 4.0: finding.SeverityMedium,
		6.9: finding.SeverityMedium, 7.0: finding.SeverityHigh, 8.9: finding.SeverityHigh, 9.0: finding.SeverityCritical, 10.0: finding.SeverityCritical,
	} {
		if got := Band(score); got != want {
			t.Errorf("%.1f is %s, want %s", score, got, want)
		}
	}
}

// Where a vulnerability is exploited from is read from a vector of any version,
// and from none where it is not stated as one letter.
func TestAttackVector(t *testing.T) {
	for vector, want := range map[string]byte{
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H": 'N', "CVSS:4.0/AV:A/AC:L/AT:N": 'A', "AV:L/AC:L/Au:N/C:P/I:P/A:P": 'L', "medium": 0, "CVSS:3.1/MAV:N": 0, "AV:": 0, "": 0,
	} {
		if got := AttackVector(vector); got != want {
			t.Errorf("%q is exploited from %q, want %q", vector, got, want)
		}
	}
}
