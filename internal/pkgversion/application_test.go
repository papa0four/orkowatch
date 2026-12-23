// internal/pkgversion/application_test.go

package pkgversion

import "testing"

// The versions are in the forms applications state and NVD's ranges and the
// statements of CVEs' sources hold. Each pair is ordered both ways.
func TestApplication(t *testing.T) {
	for _, tt := range []struct {
		a, b string
		want int
	}{
		// Numbers, and one left out as zero.
		{"1.2", "1.2", 0},
		{"1.2", "1.2.0", 0},
		{"1.2.0.0", "1.2", 0},
		{"1.2", "1.10", -1},
		{"1.10", "1.9", 1},
		{"2", "10", -1},
		{"1.2.1", "1.2", 1},
		{"1.2.3", "1.3", -1},
		{"2.4.10", "2.41.0", -1},
		{"23.01", "23.1", 0},
		{"158.0.8127.108", "158.0.8127.109", -1},
		{"26.003.22110", "25.001.20531", 1},
		{"4294967296000.1", "4294967296000.2", -1},
		{"2.40.1", "2.43.7", -1},

		// What parts the pieces is not compared.
		{"1 . 2 . 6", "1.2.6", 0},
		{"1..2", "1.2", 0},
		{"1.2.", "1.2", 0},
		{"7.2.5 (51704)", "7.2.5(51704)", 0},
		{"7.2.5 (51704)", "7.2.5 (51800)", -1},
		{"7.2.5 (51704)", "7.2.5", 1},
		{"7.2.5 (51704)", "7.2.6", -1},
		{"1:4.1-1", "1:4.1-7", -1},
		{"2.0.3-150000.3.6.1", "2.0.3-150000.3.7.2", -1},
		{"2.0.3-150000.3.6.1", "2.0.3-150001.0.1", -1},
		{"0.10_027", "0.10", 1},
		{"2.40.1", "2.39.1\\+dfsg", 1},

		// Words order by their letters, whatever their case.
		{"1.2b-02", "1.2b-14", -1},
		{"1.2a", "1.2b", -1},
		{"1.2B", "1.2b", 0},
		{"4.0.5a", "4.0.5c", -1},
		{"2.44.0-rc0", "2.44.0-rc1", -1},
		{"2.44.0-RC1", "2.44.0-rc1", 0},
		{"1.0-alpha2", "1.0-beta1", -1},
		{"1.0-beta1", "1.0-rc1", -1},
		{"6.x-1.0", "6.x-1.1", -1},
		{"r81.20", "r81.54", -1},
		{"r81.20", "R81.20", 0},
		{"2.55.0.windows.3", "2.55.0.windows.4", -1},
		{"preview_release", "preview_release", 0},

		// A word against nothing is after it, unless it names a pre-release,
		// which is before it and before a number there.
		{"4.0.5a", "4.0.5", 1},
		{"1.2.x", "1.2", 1},
		{"2.55.0.windows.3", "2.55.0", 1},
		{"9.00-RU1", "9.00", 1},
		{"0.1.0b4", "0.1.0", -1},
		{"0.1.0b4", "0.1.0.1", -1},
		{"3.13.0a6", "3.13.0b1", -1},
		{"3.13.0B1", "3.13.0rc1", -1},
		{"2.0b9", "2.0b10", -1},
		{"2.0b10", "2.0beta10", 0},
		{"1.2b-02", "1.2", 1},
		{"1.2-b2", "1.2", 1},
		{"b2", "b2.0", 0},
		{"1.0c2", "1.0", 1},
		{"2.44.0-rc0", "2.44.0", -1},
		{"2.44.0-rc0", "2.44.4", -1},
		{"2.40.1", "2.44.0-rc0", -1},
		{"0.11.0-rc1", "0.11.0", -1},
		{"1.2beta", "1.2", -1},
		{"1.2-alpha", "1.2", -1},
		{"1.2-pre", "1.2", -1},
		{"1.2-preview", "1.2", -1},
		{"1.2-dev", "1.2", -1},
		{"1.2-SNAPSHOT", "1.2", -1},
		{"1.2-nightly", "1.2", -1},
		{"1.2-rc1", "1.2.0", -1},
		{"1.2-rc1", "1.2.1", -1},
		{"1.2.rc1", "1.2.0.0", -1},
		{"161.0.1", "0.9_rc", 1},
		{"11.1.0", "0.11.0-rc1", 1},

		// A v before the first number is no part of a version.
		{"V2.0.3", "2.0.3", 0},
		{"v2.0.3", "2.0.4", -1},
		{"2.1", "V2.0.3", 1},
		{"1.0v2", "1.0v3", -1},
		{"1.2-rc.1", "1.2-rc1", 0},
	} {
		for _, way := range []struct {
			a, b string
			want int
		}{{tt.a, tt.b, tt.want}, {tt.b, tt.a, -tt.want}} {
			got, err := Application(way.a, way.b)
			if err != nil || got != way.want {
				t.Errorf("Application(%q, %q) = %d, %v, want %d", way.a, way.b, got, err, way.want)
			}
		}
	}
}

// A word that names no pre-release is refused where the other version has a
// number, in either place, and so is a version with no number, and what is
// no version at all.
func TestApplicationRefuses(t *testing.T) {
	for _, tt := range [][2]string{
		{"6.x", "6.2"},
		{"6.2", "6.x"},
		{"1.2a", "1.2.1"},
		{"r81.20", "81.20"},
		{"x1.0", "1.0"},
		{"vv1", "1"},
		{"1.0v2", "1.0.2"},
		{"v 1", "1"},
		{"1.0", "build 7"},
		{"1.0", "all_versions"},
		{"n/a", "1.0"},
		{"v", "1"},
		{"-", "1.0"},
		{"", "1.0"},
		{"1.0", ""},
		{"1.0\x00", "1.0"},
	} {
		if got, err := Application(tt[0], tt[1]); err == nil {
			t.Errorf("Application(%q, %q) = %d, want an error", tt[0], tt[1], got)
		}
	}
}
