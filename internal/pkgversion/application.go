// internal/pkgversion/application.go

package pkgversion

import "strings"

const applicationScheme = "application"

// Application orders two versions of an application as the application and
// vulnerability data of it write them, by the numbers joined by dots at
// their front: the first number that differs decides, and one a version
// leaves out is zero, so 1.2 and 1.2.0 are one version. What follows the
// numbers is not compared, since no rule orders every application's marks:
// 4.0.5a is 4.0.5, 2.44.0-rc0 is 2.44.0, and 7.2.5 (51704) is 7.2.5. A v
// before a version, as sources write V2.0.3, is no part of it. A version
// with no number at its front, or with a dot in what follows its numbers,
// as 1.2.x, 1 . 2 . 6, and 1:4.1-1 have, is refused: its numbers are not
// all at its front. Versions written alike are one version.
func Application(a, b string) (int, error) {
	if err := unusable(applicationScheme, a, b); err != nil {
		return 0, err
	}
	if a == b {
		return 0, nil
	}
	pa, err := applicationNumbers(a)
	if err != nil {
		return 0, err
	}
	pb, err := applicationNumbers(b)
	if err != nil {
		return 0, err
	}
	for i := 0; i < len(pa) || i < len(pb); i++ {
		na, nb := "0", "0"
		if i < len(pa) {
			na = pa[i]
		}
		if i < len(pb) {
			nb = pb[i]
		}
		if at := compareNumbers(na, nb); at != 0 {
			return at, nil
		}
	}
	return 0, nil
}

// applicationNumbers are the numbers joined by dots at the front of
// version, which is not empty, after a v before them.
func applicationNumbers(version string) ([]string, error) {
	rest := version
	if rest[0] == 'v' || rest[0] == 'V' {
		rest = rest[1:]
	}
	var numbers []string
	for {
		end := 0
		for end < len(rest) && isDigit(rest[end]) {
			end++
		}
		if end == 0 {
			break
		}
		numbers, rest = append(numbers, rest[:end]), rest[end:]
		if len(rest) < 2 || rest[0] != '.' || !isDigit(rest[1]) {
			break
		}
		rest = rest[1:]
	}
	switch {
	case len(numbers) == 0:
		return nil, notVersion(applicationScheme, version, "it does not begin with a number")
	case strings.Contains(rest, "."):
		return nil, notVersion(applicationScheme, version, "a dot follows what its numbers end at")
	}
	return numbers, nil
}
