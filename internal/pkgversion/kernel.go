// internal/pkgversion/kernel.go

package pkgversion

const (
	kernelScheme = "linux-kernel"

	// kernelParts is the most numbers kernel.org writes a release with.
	kernelParts = 4
)

// LinuxKernel orders two versions of the Linux kernel as kernel.org numbers
// its releases and the kernel's CVE records write them: one to four numbers
// joined by dots, as 2.6.32.70, 6.18.58, and 6.18, the first of a series. A
// number a version leaves out is zero, so 6.13 and 6.13.0, which the records
// write alike, are one version. It refuses anything else, as a release
// candidate's version or a distribution's own, whose order is not
// kernel.org's.
func LinuxKernel(a, b string) (int, error) { return releases(kernelScheme, kernelParts, a, b) }
