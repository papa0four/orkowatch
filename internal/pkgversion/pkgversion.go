// internal/pkgversion/pkgversion.go

// Package pkgversion orders the versions of installed packages as each
// package manager orders its own, and Windows builds as Microsoft orders
// them. Whether a package is affected by a
// vulnerability comes down to whether its version is older than the one that
// fixed it, and every manager has its own rules for that: epochs, release
// suffixes, and marks that sort a version before or after the one it is
// attached to. Each comparison here is written from its manager's own
// specification or source and none by analogy with another. Each order a
// tool gives is tested against that tool's recorded answers, a manager's
// own, .NET's for Windows builds, and GNU sort's for the kernel's releases;
// those of WSL, macOS, and applications against the versions their
// publishers write.
package pkgversion

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/papa0four/orkowatch/internal/radix"
	"github.com/papa0four/orkowatch/internal/softwarelist"
)

// Compare orders two versions of one scheme: negative when a is older than
// b, zero when they are the same version, positive when a is newer. It
// returns an error when either is not a version of the scheme, and a caller
// then has no order to act on: the package is neither affected nor clear.
type Compare func(a, b string) (int, error)

// orders are the version orders of the package managers whose versions owatch
// compares, of Windows builds, of the Linux kernel's own releases, of
// Microsoft's releases of the Windows Subsystem for Linux, of Apple's
// releases of macOS, and of applications. A manager's order is listed once a
// dataset matching reads names its packages.
var orders = map[string]Compare{
	softwarelist.ManagerDpkg:    Dpkg,
	softwarelist.ManagerRPM:     RPM,
	softwarelist.ManagerAPK:     APK,
	softwarelist.ManagerPkg:     Pkg,
	softwarelist.ManagerWindows: Windows,

	softwarelist.ManagerLinuxKernel: LinuxKernel,
	softwarelist.ManagerWSL:         WSL,
	softwarelist.ManagerMacOS:       MacOS,

	softwarelist.ManagerApplication: Application,
}

// For is the version order of manager's packages, and false for a manager
// none is listed for.
func For(manager string) (Compare, bool) {
	compare, ok := orders[manager]
	return compare, ok
}

// Newest is the newest of candidates above version in compare's order, and
// version itself when none is above it. A candidate that cannot be ordered
// against the newest found is passed over, since it cannot be said to be newer.
func Newest(compare Compare, version string, candidates []string) string {
	newest := version
	for _, c := range candidates {
		if at, err := compare(c, newest); err == nil && at > 0 {
			newest = c
		}
	}
	return newest
}

// unusable reports the first of two strings no scheme can order: an empty
// one, since a package with no version has no order to act on whatever its
// manager makes of that, and one holding a NUL, which no package manager can
// be handed and which would otherwise read as the end of a version.
func unusable(scheme, a, b string) error {
	for _, version := range []string{a, b} {
		switch {
		case version == "":
			return notVersion(scheme, version, "it is empty")
		case strings.IndexByte(version, 0) >= 0:
			return notVersion(scheme, version, "it holds a NUL")
		}
	}
	return nil
}

// notVersion is the error for a string a scheme does not accept.
func notVersion(scheme, version, why string) error {
	return fmt.Errorf("%s: %q is not a version: %s", scheme, version, why)
}

// dotted reads version, numbers joined by dots, into numbers, for scheme:
// as many as numbers holds when every is set, and no more than it holds
// otherwise, one left out staying zero. Each is a 32-bit number written in
// digits alone. count is why a version of another count is refused.
func dotted(scheme, version string, numbers []uint64, every bool, count string) error {
	parts := strings.Split(version, ".")
	if len(parts) > len(numbers) || (every && len(parts) != len(numbers)) {
		return notVersion(scheme, version, count)
	}
	for i, part := range parts {
		n, err := strconv.ParseUint(part, radix.Decimal, 32)
		if err != nil {
			return notVersion(scheme, version, "a part is not a 32-bit number in digits")
		}
		numbers[i] = n
	}
	return nil
}

// releases orders two versions of scheme written as one to most numbers
// joined by dots, the first that differs deciding. A number a version leaves
// out is zero, so 6.13 and 6.13.0 are one version. It refuses anything else.
func releases(scheme string, most int, a, b string) (int, error) {
	if err := unusable(scheme, a, b); err != nil {
		return 0, err
	}
	na, nb := make([]uint64, most), make([]uint64, most)
	count := fmt.Sprintf("it is more than %d numbers", most)
	if err := dotted(scheme, a, na, false, count); err != nil {
		return 0, err
	}
	if err := dotted(scheme, b, nb, false, count); err != nil {
		return 0, err
	}
	return slices.Compare(na, nb), nil
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

func isLetter(c byte) bool { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') }

// compareNumbers orders two runs of digits by the numbers they write,
// whatever their length: leading zeros are dropped, the longer run is then
// the greater, and runs of one length order as text.
func compareNumbers(a, b string) int {
	a, b = trimZeros(a), trimZeros(b)
	switch {
	case len(a) != len(b):
		return sign(len(a) - len(b))
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

func trimZeros(digits string) string {
	for len(digits) > 0 && digits[0] == '0' {
		digits = digits[1:]
	}
	return digits
}

func sign(n int) int {
	switch {
	case n < 0:
		return -1
	case n > 0:
		return 1
	}
	return 0
}
