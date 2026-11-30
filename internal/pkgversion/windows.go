// internal/pkgversion/windows.go

package pkgversion

import (
	"slices"
	"strconv"
	"strings"

	"github.com/papa0four/orkowatch/internal/radix"
)

const windowsScheme = "windows"

// windowsParts is how many numbers a Windows build is written with: the
// major and minor versions, the build, and the update revision, as
// 10.0.26100.9974.
const windowsParts = 4

// windowsRevision is the place of a build's update revision, its last number.
const windowsRevision = windowsParts - 1

// Windows orders two Windows builds as System.Version, Microsoft's type for
// them, orders four numbers: the first number that differs decides. It reads
// only what Windows writes, four numbers in digits, each one a DWORD as
// Windows states them, and refuses what System.Version also reads: fewer
// parts, spaces, and a plus sign.
func Windows(a, b string) (int, error) {
	if err := unusable(windowsScheme, a, b); err != nil {
		return 0, err
	}
	na, err := windowsBuild(a)
	if err != nil {
		return 0, err
	}
	nb, err := windowsBuild(b)
	if err != nil {
		return 0, err
	}
	return slices.Compare(na[:], nb[:]), nil
}

// windowsBuild reads the four numbers of build.
func windowsBuild(build string) ([windowsParts]uint64, error) {
	var numbers [windowsParts]uint64
	parts := strings.Split(build, ".")
	if len(parts) != windowsParts {
		return numbers, notVersion(windowsScheme, build, "it is not four numbers")
	}
	for i, part := range parts {
		n, err := strconv.ParseUint(part, radix.Decimal, 32)
		if err != nil {
			return numbers, notVersion(windowsScheme, build, "a part is not a 32-bit number in digits")
		}
		numbers[i] = n
	}
	return numbers, nil
}

// WindowsBase is the base product version of a Windows build, the build at
// update revision zero, as Microsoft's update data names the product a build
// is of: 10.0.26100.0 for 10.0.26100.9974.
func WindowsBase(build string) (string, error) {
	numbers, err := windowsBuild(build)
	if err != nil {
		return "", err
	}
	numbers[windowsRevision] = 0
	return windowsString(numbers), nil
}

// WindowsOnBase is the build of base, a base product version, at build's
// update revision.
func WindowsOnBase(build, base string) (string, error) {
	numbers, err := windowsBuild(build)
	if err != nil {
		return "", err
	}
	on, err := windowsBuild(base)
	if err != nil {
		return "", err
	}
	on[windowsRevision] = numbers[windowsRevision]
	return windowsString(on), nil
}

// windowsString writes the numbers of a build as Windows does.
func windowsString(numbers [windowsParts]uint64) string {
	parts := make([]string, windowsParts)
	for i, n := range numbers {
		parts[i] = strconv.FormatUint(n, radix.Decimal)
	}
	return strings.Join(parts, ".")
}
