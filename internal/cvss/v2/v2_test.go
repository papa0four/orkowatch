// internal/cvss/v2/v2_test.go

package v2

import (
	"strings"
	"testing"

	"github.com/papa0four/orkowatch/internal/security/finding"
)

// TestBaseScore scores the three vulnerabilities the guide works through in
// its section 3.3, a vector of each weight not among them, and one with no
// impact, which the equation scores as nothing.
func TestBaseScore(t *testing.T) {
	for vector, want := range map[string]float64{
		"AV:N/AC:L/Au:N/C:N/I:N/A:C": 7.8,
		"AV:N/AC:L/Au:N/C:C/I:C/A:C": 10.0,
		"AV:L/AC:H/Au:N/C:C/I:C/A:C": 6.2,
		"AV:A/AC:M/Au:S/C:P/I:P/A:P": 4.9,
		"AV:L/AC:M/Au:M/C:P/I:N/A:N": 1.3,
		"AV:N/AC:M/Au:N/C:N/I:P/A:N": 4.3,
		"AV:L/AC:H/Au:N/C:C/I:C/A:N": 5.6,
		"AV:A/AC:H/Au:N/C:N/I:N/A:P": 1.8,
		"AV:L/AC:L/Au:N/C:C/I:C/A:C": 7.2,
		"AV:N/AC:L/Au:N/C:N/I:N/A:N": 0,
		"A:C/I:C/C:C/Au:N/AC:L/AV:N": 10.0,
	} {
		v, err := Parse(vector)
		if err != nil {
			t.Errorf("%s: %v", vector, err)
			continue
		}
		if got := v.BaseScore(); got != want {
			t.Errorf("%s: scored %.1f, want %.1f", vector, got, want)
		}
	}
}

// TestParseRefuses refuses what is not a base vector whole.
func TestParseRefuses(t *testing.T) {
	for vector, want := range map[string]string{
		"":                               "not a metric written KEY:V",
		"AV:N/AC:L/Au:N/C:P/I:P":         "does not state A",
		"AV:N/AC:L/Au:N/C:P/I:P/A:P/A:P": "A is stated twice",
		"AV:N/AC:L/Au:N/C:P/I:P/A:H":     "A:H is not a value A allows (CNP)",
		"AV:P/AC:L/Au:N/C:P/I:P/A:P":     "AV:P is not a value AV allows (ALN)",
		"AV:N/AC:L/Au:N/C:P/I:P/A:P/E:F": "E is not a base metric",
		"AV:N/AC:L/PR:N/C:P/I:P/A:P":     "PR is not a base metric",
		"AV:N/AC:L/Au:NN/C:P/I:P/A:P":    "not a metric written KEY:V",
		"CVSS:3.1/AV:N/AC:L/Au:N/C:P":    "not a metric written KEY:V",
		"(AV:N/AC:L/Au:N/C:P/I:P/A:P)":   "(AV is not a base metric",
	} {
		if _, err := Parse(vector); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: error %v, want one holding %q", vector, err, want)
		}
	}
}

// TestBand places a score on the three levels of the v2.0 scale, at each
// edge of each.
func TestBand(t *testing.T) {
	for score, want := range map[float64]string{
		0: finding.SeverityLow, 3.9: finding.SeverityLow,
		4.0: finding.SeverityMedium, 6.9: finding.SeverityMedium,
		7.0: finding.SeverityHigh, 10.0: finding.SeverityHigh,
	} {
		if got := Band(score); got != want {
			t.Errorf("%.1f: band %s, want %s", score, got, want)
		}
	}
}
