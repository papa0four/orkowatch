// internal/pkgversion/application.go

package pkgversion

import "strings"

const applicationScheme = "application"

// Application orders two versions of an application as the application and
// vulnerability data of it write them, numbers joined by dots: the first
// number that differs decides, and one a version leaves out is zero, so 1.2
// and 1.2.0 are one version. No rule orders every application's versions, so
// a part that is not a number, as the letter of 4.0.5a or the mark of
// 0.11.0-rc1, is refused, unless a number before it has decided: 0.9_rc is
// older than 161.0.1 whatever its mark means. Versions written alike are one
// version. A v before a version, as sources write V2.0.3, and a build in
// parentheses after one, as 7.2.5 (51704), are no part of it.
func Application(a, b string) (int, error) {
	if err := unusable(applicationScheme, a, b); err != nil {
		return 0, err
	}
	if a == b {
		return 0, nil
	}
	pa, pb := applicationParts(a), applicationParts(b)
	for i := 0; i < len(pa) || i < len(pb); i++ {
		na, nb := "0", "0"
		if i < len(pa) {
			na = pa[i]
		}
		if i < len(pb) {
			nb = pb[i]
		}
		for _, part := range []struct{ version, number string }{{a, na}, {b, nb}} {
			if !isNumber(part.number) {
				return 0, notVersion(applicationScheme, part.version, "a part that decides is not a number")
			}
		}
		if at := compareNumbers(na, nb); at != 0 {
			return at, nil
		}
	}
	return 0, nil
}

// applicationParts are the parts of version, which is not empty, between its
// dots, without the v before it and the build in parentheses after it.
func applicationParts(version string) []string {
	if at := strings.Index(version, " ("); at > 0 && strings.HasSuffix(version, ")") {
		version = version[:at]
	}
	if version[0] == 'v' || version[0] == 'V' {
		version = version[1:]
	}
	return strings.Split(version, ".")
}

// isNumber reports whether part is digits alone.
func isNumber(part string) bool {
	if part == "" {
		return false
	}
	for i := 0; i < len(part); i++ {
		if !isDigit(part[i]) {
			return false
		}
	}
	return true
}
