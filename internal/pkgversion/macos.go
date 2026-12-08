// internal/pkgversion/macos.go

package pkgversion

const (
	macOSScheme = "macos"

	// macOSParts is the most numbers Apple writes a version of macOS with,
	// as 15.8.3.
	macOSParts = 3
)

// MacOS orders two versions of macOS as Apple numbers its releases and its
// security releases page and advisories write them: one to three numbers
// joined by dots, as 27, 15.8, and 15.8.3. A number a version leaves out is
// zero, so 26 and 26.0 are one version. It refuses anything else, as a
// build, 24H241, and a version with the letter of a Background Security
// Improvement, 26.3.1 (a), whose order no data owatch reads states.
func MacOS(a, b string) (int, error) { return releases(macOSScheme, macOSParts, a, b) }
