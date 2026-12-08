// internal/pkgversion/wsl.go

package pkgversion

const (
	wslScheme = "wsl"

	// wslParts is the most numbers Microsoft writes a version of WSL with.
	wslParts = 4
)

// WSL orders two of Microsoft's versions of the Windows Subsystem for Linux:
// those of the WSL package, three numbers as its releases and Microsoft's
// Security Update Guide write them, 2.7.10, and four as wslinfo prints them,
// 3.0.5.0, and those of Microsoft's WSL 2 kernel, four, 6.18.58.1. A number
// a version leaves out is zero, so 3.0.5 and 3.0.5.0 are one version. It
// refuses anything else, as a pre-release's version.
func WSL(a, b string) (int, error) { return releases(wslScheme, wslParts, a, b) }
