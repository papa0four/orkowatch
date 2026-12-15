// internal/dataset/release.go

package dataset

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// dotted is a version of numbers parted by dots, as 3.20.10 or 9.9.
var dotted = regexp.MustCompile(`^[0-9]{1,4}(\.[0-9]{1,6}){0,3}$`)

// MajorOf reads the major number of a dotted version of distribution, as a
// host reports its release. Every dataset that names a release by its
// numbers reads them here, so a version one refuses none accepts.
func MajorOf(distribution, version string) (int, error) {
	parts, err := ReleaseNumbers(distribution, version)
	if err != nil {
		return 0, err
	}
	return parts[0], nil
}

// MajorMinorOf reads the major and minor numbers of a dotted version of
// distribution, refusing one that states no minor.
func MajorMinorOf(distribution, version string) (major, minor int, err error) {
	parts, err := ReleaseNumbers(distribution, version)
	if err != nil {
		return 0, 0, err
	}
	if len(parts) == 1 {
		return 0, 0, NotRelease(distribution, version)
	}
	return parts[0], parts[1], nil
}

// ReleaseNumbers reads the numbers of a dotted version of distribution.
func ReleaseNumbers(distribution, version string) ([]int, error) {
	if !dotted.MatchString(version) {
		return nil, NotRelease(distribution, version)
	}
	fields := strings.Split(version, ".")
	parts := make([]int, len(fields))
	for i, f := range fields {
		n, err := strconv.Atoi(f)
		if err != nil {
			return nil, NotRelease(distribution, version)
		}
		parts[i] = n
	}
	return parts, nil
}

// NotRelease is the refusal of a version that names no release of
// distribution.
func NotRelease(distribution, version string) error {
	return fmt.Errorf("the version %q names no release of %s", Printable(version), distribution)
}
