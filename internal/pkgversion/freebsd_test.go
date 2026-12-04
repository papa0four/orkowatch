// internal/pkgversion/freebsd_test.go

package pkgversion

import "testing"

// A release and its patch level, as freebsd-version gave them on FreeBSD 15.1
// and 14.5, are named as pkg's base audit names them; a version naming no
// release and patch level is not.
func TestFreeBSDRelease(t *testing.T) {
	for version, want := range map[string]string{
		"15.1-RELEASE":    "15.1",
		"15.1-RELEASE-p8": "15.1_8",
		"14.5-RELEASE-p5": "14.5_5",
		"15.1-STABLE":     "",
		"16.0-CURRENT":    "",
		"15.1-BETA2":      "",
		"15.1-RC1":        "",
		"15.1-RELEASE-p":  "",
		"15.1-release":    "",
		"":                "",
	} {
		got, ok := FreeBSDRelease(version)
		if got != want || ok != (want != "") {
			t.Errorf("%q gave %q, %v; want %q", version, got, ok, want)
		}
	}
	if c, err := Pkg("15.1", "15.1_1"); err != nil || c >= 0 {
		t.Errorf("15.1 against 15.1_1 compares %d, %v; a release is below its first patch", c, err)
	}
}
