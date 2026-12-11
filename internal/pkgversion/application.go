// internal/pkgversion/application.go

package pkgversion

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
)

const applicationScheme = "application"

// Application orders two versions of an application as the application and
// vulnerability data of it write them, piece by piece: each run of digits is
// a number, each run of letters a word, and what stands between them only
// parts them. The first pieces that differ decide. Numbers order as
// numbers, and one a version leaves out is zero, so 1.2 and 1.2.0 are one
// version; words order by their letters, whatever their case, so rc0 is
// before rc1 and 1.2a before 1.2b. A word where the other version has
// nothing comes after it, as 4.0.5a does 4.0.5, unless it names a
// pre-release, as rc does, or is an a or a b with a digit on each side, which
// is an alpha or a beta, as in 3.13.0b1. A word where the other has a number
// is refused, since nothing orders 6.x and 6.2, unless it names a
// pre-release, which is before every number there. A v before a version, as
// sources write V2.0.3, is no part of it, a version with no number is
// refused, and versions written alike are one version.
func Application(a, b string) (int, error) {
	if err := unusable(applicationScheme, a, b); err != nil {
		return 0, err
	}
	if a == b {
		return 0, nil
	}
	pa, err := applicationPieces(a)
	if err != nil {
		return 0, err
	}
	pb, err := applicationPieces(b)
	if err != nil {
		return 0, err
	}
	for i := 0; i < len(pa) || i < len(pb); i++ {
		var x, y string
		if i < len(pa) {
			x = pa[i]
		}
		if i < len(pb) {
			y = pb[i]
		}
		switch at, ok := comparePieces(x, y); {
		case !ok:
			return 0, fmt.Errorf("%s: %q and %q cannot be ordered: one has a word where the other has a number", applicationScheme, a, b)
		case at != 0:
			return at, nil
		}
	}
	return 0, nil
}

// preReleases are the words that name a version before the release its
// numbers name.
var preReleases = []string{"alpha", "beta", "rc", "pre", "preview", "dev", "snapshot", "nightly"}

// shortPreReleases are the pre-releases a letter between two digits names.
var shortPreReleases = map[string]string{"a": "alpha", "b": "beta"}

// comparePieces orders x and y, the pieces two versions have at one place,
// either of them nothing where its version has ended, and is not ok where a
// word that names no pre-release meets a number.
func comparePieces(x, y string) (at int, ok bool) {
	wx, wy := isWord(x), isWord(y)
	switch {
	case wx && wy:
		return strings.Compare(x, y), true
	case wy:
		at, ok = comparePieces(y, x)
		return -at, ok
	case !wx:
		return compareNumbers(cmp.Or(x, "0"), cmp.Or(y, "0")), true
	case slices.Contains(preReleases, x):
		return -1, true
	}
	return 1, y == ""
}

// isWord reports whether piece, a piece of a version or nothing, is a word.
func isWord(piece string) bool { return piece != "" && !isDigit(piece[0]) }

// applicationPieces are the numbers and the words of version, which is not
// empty, in order, the words in lower case, without a v before its first
// number, and with an a or a b between two digits as the pre-release it
// names.
func applicationPieces(version string) ([]string, error) {
	var pieces []string
	numbered := false
	for i := 0; i < len(version); {
		digit := isDigit(version[i])
		if !digit && !isLetter(version[i]) {
			i++
			continue
		}
		end := i
		for end < len(version) && isDigit(version[end]) == digit && (digit || isLetter(version[end])) {
			end++
		}
		piece := strings.ToLower(version[i:end])
		if named, short := shortPreReleases[piece]; short && i > 0 && isDigit(version[i-1]) && end < len(version) && isDigit(version[end]) {
			piece = named
		}
		// A v that opens the version before a number is no piece of it.
		opens := piece == "v" && len(pieces) == 0 && end < len(version) && isDigit(version[end])
		if !opens {
			pieces = append(pieces, piece)
		}
		numbered = numbered || digit
		i = end
	}
	if !numbered {
		return nil, notVersion(applicationScheme, version, "it holds no number")
	}
	return pieces, nil
}
