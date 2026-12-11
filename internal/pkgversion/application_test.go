// internal/pkgversion/application_test.go

package pkgversion

import "testing"

// The versions are in the forms applications state and NVD's ranges and the
// statements of CVEs' sources hold.
func TestApplication(t *testing.T) {
	for _, tt := range []struct {
		a, b string
		want int
	}{
		{"1.2", "1.2", 0},
		{"1.2", "1.2.0", 0},
		{"1.2.0.0", "1.2", 0},
		{"1.2", "1.10", -1},
		{"1.10", "1.9", 1},
		{"2", "10", -1},
		{"1.2.1", "1.2", 1},
		{"1.2", "1.2.1", -1},
		{"23.01", "23.1", 0},
		{"158.0.8127.108", "158.0.8127.109", -1},
		{"26.003.22110", "25.001.20531", 1},
		{"4294967296000.1", "4294967296000.2", -1},
		{"161.0.1", "0.9_rc", 1},
		{"0.9_rc", "161.0.1", -1},
		{"11.1.0", "0.11.0-rc1", 1},
		{"2.40.1", "2.39.1\\+dfsg", 1},
		{"4.0.5a", "4.0.5a", 0},
		{"preview_release", "preview_release", 0},
		{"4.0.5a", "4.0.5", 0},
		{"4.0.5", "4.0.5a", 0},
		{"4.0.5a", "4.0.5c", 0},
		{"4.7.3c", "4.7.4", -1},
		{"0.11.0-rc1", "0.11.0", 0},
		{"2.44.0-rc0", "2.44.4", -1},
		{"2.40.1", "2.44.0-rc0", -1},
		{"2.44.4", "2.44.0-rc0", 1},
		{"1.2beta", "1.2", 0},
		{"2.2 rc2", "2.2", 0},
		{"0.10_027", "0.10", 0},
		{"2.55.0.windows.3", "2.55.0", 0},
		{"2.0_.1", "2.0", 0},
		{"52.0.", "52", 0},
		{"1.2-rc1.x", "1.2", 0},
		{"3", "3.", 0},
		{"1.2.x", "1.2", 0},
		{"1..2", "1", 0},
		{"8.1.1.unknown", "8.1.2", -1},
		{"1 . 2 . 6", "1", 0},
		{"7.2.5 (51704", "7.2.5", 0},
		{"7.2.5(51704)", "7.2.5", 0},
		{"7.2.5 (51704)", "7.2.5", 0},
		{"7.2.5 (51704)", "7.2.6", -1},
		{"7.2.5", "7.2.4 (90525)", 1},
		{"V2.0.3", "2.0.3", 0},
		{"v2.0.3", "2.0.4", -1},
		{"2.1", "V2.0.3", 1},
	} {
		got, err := Application(tt.a, tt.b)
		if err != nil || got != tt.want {
			t.Errorf("Application(%q, %q) = %d, %v, want %d", tt.a, tt.b, got, err, tt.want)
		}
	}
}

// A version with no number at its front, or with numbers joined by a dot
// in what follows its numbers, is refused, in either place, and so is what
// is no version at all.
func TestApplicationRefuses(t *testing.T) {
	for _, tt := range [][2]string{
		{"1:4.1-1", "1"},
		{"1", "1:4.1-1"},
		{"16.2.0-14.0.0-r3", "16.2.0"},
		{"0 to 13.4.1", "1"},
		{"1416/1.0.0.2026202302", "1"},
		{"9", "1.2-rc1.1"},
		{"(51704)", "1"},
		{"v", "1"},
		{"vv1", "1"},
		{"x1.0", "1.0"},
		{"1.0", "all_versions"},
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
