// internal/pkgversion/pkgversion_test.go

package pkgversion

import (
	"strings"
	"testing"
)

// schemes are the comparisons with the name each one's recorded pairs are
// kept under. total says whether a scheme's order is total.
var schemes = []struct {
	name    string
	compare Compare
	total   bool
}{
	{"dpkg", Dpkg, true},
	{"rpm", RPM, true},
	{"apk", APK, true},
	{"pacman", Pacman, false},
	{"pkg", Pkg, true},
	{"windows", Windows, true},
	{"linux-kernel", LinuxKernel, true},
}

// Every recorded pair orders as the package manager's own tool ordered it,
// and a pair the tool refused is refused.
func TestAgreesWithThePackageManager(t *testing.T) {
	for _, scheme := range schemes {
		t.Run(scheme.name, func(t *testing.T) {
			agrees(t, scheme.name, scheme.compare)
		})
	}
}

func TestIsAnOrder(t *testing.T) {
	for _, scheme := range schemes {
		t.Run(scheme.name, func(t *testing.T) {
			ordered(t, scheme.name, scheme.compare, scheme.total)
		})
	}
}

func TestRefusesWhatNoSchemeCanOrder(t *testing.T) {
	for _, scheme := range schemes {
		t.Run(scheme.name, func(t *testing.T) {
			refusesUnusable(t, scheme.compare)
		})
	}
}

// Orders each manager's own documentation or source states, and a few that
// follow from the rules it gives: every version is older than the one after
// it.
func TestDocumentedOrders(t *testing.T) {
	tests := []struct {
		name    string
		compare Compare
		rising  []string
	}{
		// deb-version(7): "the following parts are in sorted order: '~~',
		// '~~a', '~', the empty part, 'a'".
		{"dpkg tilde", Dpkg, []string{"1~~", "1~~a", "1~", "1", "1a"}},
		{"dpkg revision", Dpkg, []string{"1.0", "1.0-1", "1.0-1+b1", "1.0-2", "1:0.9"}},

		// rpm-version(7).
		{"rpm tilde", RPM, []string{"1.0", "2.0~beta1", "2.0~rc1", "2.0"}},
		{"rpm caret", RPM, []string{"2.0", "2.0^150825", "2.0.1"}},
		{"rpm segments", RPM, []string{"1", "1.xyz", "1.0"}},
		{"rpm implicit segments", RPM, []string{"1c.f", "1.f"}},
		{"rpm epoch", RPM, []string{"4:6.0-1", "5:3.0-1", "5:3.1-1"}},
		{"rpm release", RPM, []string{"1.0", "1.0-1", "1.0-5", "1.0.1"}},

		// apk-tools' version.c: the suffixes in the order it ranks them,
		// then what its tokens give for a revision, a letter and a number
		// that begins with zeros.
		{"apk suffixes", APK, []string{
			"1.0_alpha", "1.0_beta", "1.0_pre", "1.0_rc", "1.0", "1.0_cvs", "1.0_svn", "1.0_git", "1.0_hg", "1.0_p",
		}},
		{"apk revision", APK, []string{"1.0", "1.0-r0", "1.0-r1", "1.0-r10", "1.0a", "1.1"}},
		{"apk leading zeros", APK, []string{"1.001", "1.01", "1.1"}},

		// vercmp(8): "1.0a < 1.0b < 1.0beta < 1.0p < 1.0pre < 1.0rc < 1.0 <
		// 1.0.a < 1.0.1", "1 < 1.0 < 1.1 < 1.1.1 < 1.2 < 2.0 < 3.0.0", and
		// "2:1.0-1 is always greater than 1:3.6-1".
		{"pacman letters", Pacman, []string{"1.0a", "1.0b", "1.0beta", "1.0p", "1.0pre", "1.0rc", "1.0", "1.0.a", "1.0.1"}},
		{"pacman numbers", Pacman, []string{"1", "1.0", "1.1", "1.1.1", "1.2", "2.0", "3.0.0"}},
		{"pacman epoch", Pacman, []string{"1.5-1", "1.5-2", "1:3.6-1", "2:1.0-1"}},

		// libpkg's pkg_version.c: "10 < 10a < 10b", "pl11 < alpha3 <
		// 0.1beta2 = 0.1.b2 < 0.1", and "2.* < 2pl1 < 2alpha3 < 2.9f7 <
		// 3.*".
		{"pkg letters", Pkg, []string{"10", "10a", "10b"}},
		{"pkg stages", Pkg, []string{"pl11", "alpha3", "0.1beta2", "0.1"}},
		{"pkg wildcard", Pkg, []string{"2.*", "2pl1", "2alpha3", "2.9f7", "3.*"}},
		{"pkg revision and epoch", Pkg, []string{"1.0", "1.0_1", "1.0_2", "1.1", "0.9,1"}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for i := range tt.rising {
				for j := range tt.rising {
					got, err := tt.compare(tt.rising[i], tt.rising[j])
					if err != nil {
						t.Fatalf("%q and %q: %v", tt.rising[i], tt.rising[j], err)
					}
					if want := sign(i - j); sign(got) != want {
						t.Errorf("%q against %q is %d, want %d", tt.rising[i], tt.rising[j], sign(got), want)
					}
				}
			}
		})
	}
}

// Versions the documentation says are one and the same.
func TestDocumentedEqualities(t *testing.T) {
	tests := []struct {
		name    string
		compare Compare
		same    []string
	}{
		// rpm-version(7): "abc123 ... is equal to abc0123, abc.123 and
		// abc.000123", and "1.0 is equal to 1+0 and 1+.+0".
		{"rpm segments", RPM, []string{"abc123", "abc0123", "abc.123", "abc.000123"}},
		{"rpm separators", RPM, []string{"1.0", "1+0", "1+.+0"}},

		// libpkg: "10 = 10.0 = 10.0.0", "10..1 = 10.1", "10a1b2 =
		// 10a1.b2", "1.d2 = 1.dev2 = 1.Development2".
		{"pkg missing components", Pkg, []string{"10", "10.0", "10.0.0"}},
		{"pkg separators", Pkg, []string{"10..1", "10.1"}},
		{"pkg inserted separator", Pkg, []string{"10a1b2", "10a1.b2"}},
		{"pkg first letter", Pkg, []string{"1.d2", "1.dev2", "1.Development2"}},

		// vercmp(8): "comparing 1.5-1 and 1.5 will yield 0".
		{"pacman no release", Pacman, []string{"1.5", "1.5-1"}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for _, a := range tt.same {
				for _, b := range tt.same {
					if got, err := tt.compare(a, b); err != nil || got != 0 {
						t.Errorf("%q against %q is %d, %v; want the same version", a, b, got, err)
					}
				}
			}
		})
	}
}

// Windows refuses what System.Version reads and Windows never writes, and
// reads a DWORD System.Version cannot hold.
func TestWindowsReadsOnlyWhatWindowsWrites(t *testing.T) {
	for _, build := range []string{"10.0.26100", "10.0", " 10.0.26100.9974", "10.0.26100.9974 ", "+10.0.26100.9974", "10.0.26100.4294967296"} {
		if order, err := Windows(build, "10.0.26100.9974"); err == nil {
			t.Errorf("%q was ordered %d", build, order)
		}
	}
	if order, err := Windows("10.0.26100.4294967295", "10.0.26100.2147483647"); err != nil || order <= 0 {
		t.Errorf("the largest DWORD is ordered %d, %v; want above", order, err)
	}
}

// A build's base is the build at update revision zero, and a build moved onto
// a base takes the base's first three numbers and the build's revision. Either
// refuses what Windows does not read as a build.
func TestWindowsBase(t *testing.T) {
	if base, err := WindowsBase("10.0.26100.9974"); err != nil || base != "10.0.26100.0" {
		t.Errorf("the base of 10.0.26100.9974 is %q, %v", base, err)
	}
	if moved, err := WindowsOnBase("10.0.26200.7462", "10.0.26100.0"); err != nil || moved != "10.0.26100.7462" {
		t.Errorf("10.0.26200.7462 on 10.0.26100.0 is %q, %v", moved, err)
	}
	for _, build := range []string{"10.0.26100", "10.0.26100.9974 ", "10.0.26100.4294967296"} {
		if base, err := WindowsBase(build); err == nil {
			t.Errorf("%q has the base %q", build, base)
		}
		if moved, err := WindowsOnBase(build, "10.0.26100.0"); err == nil {
			t.Errorf("%q was moved onto a base as %q", build, moved)
		}
		if moved, err := WindowsOnBase("10.0.26100.9974", build); err == nil {
			t.Errorf("a build was moved onto %q as %q", build, moved)
		}
	}
}

// No pair of strings makes a comparison panic, and whatever two strings a
// comparison orders it orders the other way round when they are swapped.
func FuzzCompare(f *testing.F) {
	for i, scheme := range schemes {
		for _, pair := range corpus(f, scheme.name)[:fuzzSeeds] {
			f.Add(uint8(i), pair.a, pair.b) // #nosec G115 -- seven schemes
		}
	}
	f.Fuzz(func(t *testing.T, which uint8, a, b string) {
		scheme := schemes[int(which)%len(schemes)]
		forward, errForward := scheme.compare(a, b)
		backward, errBackward := scheme.compare(b, a)
		if (errForward == nil) != (errBackward == nil) {
			t.Fatalf("%s: %q and %q are refused one way round and ordered the other", scheme.name, a, b)
		}
		if errForward == nil && sign(forward) != -sign(backward) {
			t.Fatalf("%s: %q against %q is %d and the reverse is %d", scheme.name, a, b, forward, backward)
		}
		if same, err := scheme.compare(a, a); err == nil && same != 0 {
			t.Fatalf("%s: %q is not the same as itself", scheme.name, a)
		}
	})
}

// fuzzSeeds is how many recorded pairs of each scheme seed the fuzzing.
const fuzzSeeds = 40

// A version of the Linux kernel is one to four numbers, a number it leaves
// out being zero, so the first release of a series is the same written with
// two numbers or three; anything else is refused, as a release candidate's
// version, a distribution's own, Microsoft's WSL release, and five numbers.
func TestLinuxKernelReadsOnlyKernelVersions(t *testing.T) {
	for _, same := range [][2]string{{"6.13", "6.13.0"}, {"6.13.0", "6.13.0.0"}, {"6", "6.0.0"}} {
		if order, err := LinuxKernel(same[0], same[1]); err != nil || order != 0 {
			t.Errorf("%q and %q are ordered %d, %v; want the same", same[0], same[1], order, err)
		}
	}
	for _, rising := range [][2]string{{"6.18.9", "6.18.58"}, {"6.18", "6.18.1"}, {"2.6.32.70", "2.6.33"}, {"6.18.58", "7.0"}} {
		if order, err := LinuxKernel(rising[0], rising[1]); err != nil || order >= 0 {
			t.Errorf("%q against %q is ordered %d, %v; want below", rising[0], rising[1], order, err)
		}
	}
	for _, version := range []string{"6.18-rc1", "6.8.0-45-generic", "6.18.58.1-microsoft-standard-WSL2", "6.18.58.1.2", "6..1", "6.18.", " 6.18", "+6.18", "v6.18", "6.18.4294967296"} {
		if order, err := LinuxKernel(version, "6.18.58"); err == nil {
			t.Errorf("%q was ordered %d", version, order)
		}
	}
}

// A version of the Windows Subsystem for Linux is ordered as Microsoft
// numbers its releases, whether the WSL package's, in the three numbers its
// releases state or the four wslinfo prints, or its kernel's, in four; a
// number left out is zero, and anything else is refused, as a pre-release's
// version and a kernel's whole release.
func TestWSLOrdersMicrosoftsReleases(t *testing.T) {
	for _, same := range [][2]string{{"3.0.5", "3.0.5.0"}, {"2.7.10", "2.7.10.0"}, {"6.18.58.1", "6.18.58.1"}} {
		if order, err := WSL(same[0], same[1]); err != nil || order != 0 {
			t.Errorf("%q and %q are ordered %d, %v; want the same", same[0], same[1], order, err)
		}
	}
	for _, rising := range [][2]string{{"2.7.8", "2.7.10"}, {"2.7.10", "3.0.5.0"}, {"2.5.10.0", "2.6.2"}, {"5.15.57.1", "5.15.62.1"}, {"5.15.62.1", "6.18.58.1"}, {"3.0.5.0", "3.0.5.1"}} {
		if order, err := WSL(rising[0], rising[1]); err != nil || order >= 0 {
			t.Errorf("%q against %q is ordered %d, %v; want below", rising[0], rising[1], order, err)
		}
		if order, err := WSL(rising[1], rising[0]); err != nil || order <= 0 {
			t.Errorf("%q against %q is ordered %d, %v; want above", rising[1], rising[0], order, err)
		}
	}
	for _, version := range []string{"", "2.7.10-rc1", "6.18.58.1-microsoft-standard-WSL2", "3.0.5.0.1", "3..5", "3.0.", "v3.0.5"} {
		if order, err := WSL(version, "3.0.5"); err == nil || !strings.Contains(err.Error(), "wsl: ") {
			t.Errorf("%q was ordered %d, %v", version, order, err)
		}
	}
	if compare, ok := For("wsl"); !ok || compare == nil {
		t.Error("no order is known for wsl")
	}
	if order, err := LinuxKernel("6.18-rc1", "6.18"); err == nil || !strings.Contains(err.Error(), "linux-kernel: ") {
		t.Errorf("the kernel's order names its refusal %d, %v", order, err)
	}
}

// A version of macOS is ordered as Apple numbers its releases, in one to
// three numbers, as its releases page writes 27, 15.8, and 15.8.3; a number
// left out is zero, and anything else is refused, as a fourth number, a
// build, and the letter of a Background Security Improvement. A kernel's
// four numbers are still ordered by its own order.
func TestMacOSOrdersApplesReleases(t *testing.T) {
	for _, same := range [][2]string{{"26", "26.0"}, {"26", "26.0.0"}, {"15.8", "15.8.0"}, {"15.8.3", "15.8.3"}} {
		if order, err := MacOS(same[0], same[1]); err != nil || order != 0 {
			t.Errorf("%q and %q are ordered %d, %v; want the same", same[0], same[1], order, err)
		}
	}
	for _, rising := range [][2]string{{"15.8.1", "15.8.3"}, {"15.8.3", "15.9"}, {"15.8.3", "26"}, {"26.7.3", "27.2.1"}, {"12.7.3", "12.7.10"}, {"15.8", "15.8.1"}} {
		if order, err := MacOS(rising[0], rising[1]); err != nil || order >= 0 {
			t.Errorf("%q against %q is ordered %d, %v; want below", rising[0], rising[1], order, err)
		}
		if order, err := MacOS(rising[1], rising[0]); err != nil || order <= 0 {
			t.Errorf("%q against %q is ordered %d, %v; want above", rising[1], rising[0], order, err)
		}
	}
	for _, version := range []string{"", "15.8.3.1", "24H241", "26.3.1 (a)", "26.3.1a", "10.16-compat", "15..3", "15.8.", "v15.8.3"} {
		if order, err := MacOS(version, "15.8.3"); err == nil || !strings.Contains(err.Error(), "macos: ") {
			t.Errorf("%q was ordered %d, %v", version, order, err)
		}
	}
	if order, err := MacOS("15.8.3.1", "15.8.3"); err == nil || !strings.Contains(err.Error(), "it is more than 3 numbers") {
		t.Errorf("a fourth number gave %d, %v", order, err)
	}
	if order, err := LinuxKernel("6.18.58.1", "6.18.58"); err != nil || order <= 0 {
		t.Errorf("a kernel's four numbers are ordered %d, %v", order, err)
	}
	if compare, ok := For("macos"); !ok || compare == nil {
		t.Error("no order is known for macos")
	}
}
