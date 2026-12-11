// internal/pkgversion/application.go

package pkgversion

const applicationScheme = "application"

// Application orders two versions of an application as the application and
// vulnerability data of it write them, by the numbers joined by dots at
// their front: the first number that differs decides, and one a version
// leaves out is zero, so 1.2 and 1.2.0 are one version. What follows the
// numbers is not compared, since no rule orders every application's marks:
// 4.0.5a is 4.0.5, 2.44.0-rc0 is 2.44.0, 2.55.0.windows.3 is 2.55.0, and
// 7.2.5 (51704) is 7.2.5. A v before a version, as sources write V2.0.3, is
// no part of it. A version with no number at its front is refused, and so
// is one with numbers joined by a dot in what follows, as 1:4.1-1 and
// "0 to 13.4.1" have: the numbers at its front are then not its version.
// Versions written alike are one version.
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
		if rest == "" || rest[0] != '.' {
			break
		}
		rest = rest[1:]
	}
	switch {
	case len(numbers) == 0:
		return nil, notVersion(applicationScheme, version, "it does not begin with a number")
	case dottedNumber(rest):
		return nil, notVersion(applicationScheme, version, "numbers joined by a dot follow the numbers at its front")
	}
	return numbers, nil
}

// dottedNumber reports whether text holds two numbers joined by a dot.
func dottedNumber(text string) bool {
	for i := 1; i+1 < len(text); i++ {
		if text[i] == '.' && isDigit(text[i-1]) && isDigit(text[i+1]) {
			return true
		}
	}
	return false
}
