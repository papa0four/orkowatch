// internal/dataset/release_test.go

package dataset

import (
	"slices"
	"strings"
	"testing"
)

// A dotted version is read as its numbers, its major, and its major and
// minor, and one with no minor is refused where a minor is asked.
func TestReleaseNumbers(t *testing.T) {
	for version, want := range map[string][]int{"9": {9}, "9.4": {9, 4}, "3.20.10": {3, 20, 10}, "15.6.0.1": {15, 6, 0, 1}, "08.04": {8, 4}} {
		got, err := ReleaseNumbers("Example Linux", version)
		if err != nil || !slices.Equal(got, want) {
			t.Errorf("%s: read %v, %v, want %v", version, got, err, want)
		}
		if major, err := MajorOf("Example Linux", version); err != nil || major != want[0] {
			t.Errorf("%s: its major is %d, %v, want %d", version, major, err, want[0])
		}
		major, minor, err := MajorMinorOf("Example Linux", version)
		if stated := len(want) > 1; stated && (err != nil || major != want[0] || minor != want[1]) ||
			!stated && (err == nil || !strings.Contains(err.Error(), `the version "9" names no release of Example Linux`)) {
			t.Errorf("%s: its major and minor are %d, %d, %v, of %v", version, major, minor, err, want)
		}
	}
}

// A version that is not numbers parted by dots, or that holds more of
// either than a release does, is refused by name, shown so a terminal does
// not act on it.
func TestReleaseNumbersRefuses(t *testing.T) {
	for _, version := range []string{"", "9.", ".9", "9..4", "nine", "9.4-beta", "-9", "+9", " 9", "9 ", "12345", "9.1234567", "1.2.3.4.5", "9\n", "\u0669"} {
		_, numbers := ReleaseNumbers("Example Linux", version)
		_, major := MajorOf("Example Linux", version)
		_, _, minor := MajorMinorOf("Example Linux", version)
		if numbers == nil || major == nil || minor == nil || !strings.Contains(numbers.Error(), "names no release of Example Linux") {
			t.Errorf("%q gave %v, %v, %v, want each refused", version, numbers, major, minor)
		}
	}
	if err := NotRelease("Example Linux", "9\x1b[2J"); err.Error() != `the version "9?[2J" names no release of Example Linux` {
		t.Errorf("a version that would act on a terminal is refused as %q", err)
	}
}
