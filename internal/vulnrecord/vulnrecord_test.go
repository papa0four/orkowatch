// internal/vulnrecord/vulnrecord_test.go

package vulnrecord

import "testing"

// CVSS types a vector by the version it opens as, v3 for 3.1 and 3.0 and v4
// for 4.0, and gives none for one that opens as neither, as a v2.0 vector.
func TestCVSS(t *testing.T) {
	for vector, want := range map[string]string{
		"CVSS:3.1/AV:N": ScoreCVSS3,
		"CVSS:3.0/AV:N": ScoreCVSS3,
		"CVSS:4.0/AV:N": ScoreCVSS4,
		"CVSS:2.0/AV:N": "",
		"CVSS:3":        "",
		"AV:N/AC:L":     "",
		"":              "",
	} {
		got, ok := CVSS(vector)
		if ok != (want != "") || got.Type != want || ok && got.Score != vector {
			t.Errorf("%q: %+v, %t; want the type %q", vector, got, ok, want)
		}
	}
}
