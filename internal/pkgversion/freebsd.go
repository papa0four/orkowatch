// internal/pkgversion/freebsd.go

package pkgversion

import "regexp"

// freebsdRelease is a version freebsd-version gives of a FreeBSD release and
// its patch level: 15.1-RELEASE, or 15.1-RELEASE-p8.
var freebsdRelease = regexp.MustCompile(`^([0-9]+\.[0-9]+)-RELEASE(?:-p([0-9]+))?$`)

// FreeBSDRelease is version, as freebsd-version gives a release and its
// patch level, as VuXML's ranges of the base system and kernel name it, in
// pkg's order: 15.1 for 15.1-RELEASE and 15.1_8 for 15.1-RELEASE-p8, the
// names pkg's base audit gives them. It is false for a version that names no
// release and patch level, as 15.1-STABLE or 16.0-CURRENT, which no range
// places.
func FreeBSDRelease(version string) (string, bool) {
	m := freebsdRelease.FindStringSubmatch(version)
	switch {
	case m == nil:
		return "", false
	case m[2] == "":
		return m[1], true
	}
	return m[1] + "_" + m[2], true
}
