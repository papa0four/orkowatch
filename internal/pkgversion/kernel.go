// internal/pkgversion/kernel.go

package pkgversion

import "slices"

const kernelScheme = "linux-kernel"

// kernelParts is the most numbers a version of the Linux kernel is written
// with, as 2.6.32.70; since 3.0 a release is three, as 6.18.58, and the first
// of a series two, as 6.18.
const kernelParts = 4

// LinuxKernel orders two versions of the Linux kernel as kernel.org numbers
// its releases and the kernel's CVE records write them: one to four numbers
// joined by dots, the first that differs deciding. A number a version leaves
// out is zero, so 6.13 and 6.13.0, which the records write alike, are one
// version. It refuses anything else, as a release candidate's version or a
// distribution's own, whose order is not kernel.org's.
func LinuxKernel(a, b string) (int, error) {
	if err := unusable(kernelScheme, a, b); err != nil {
		return 0, err
	}
	na, err := kernelVersion(a)
	if err != nil {
		return 0, err
	}
	nb, err := kernelVersion(b)
	if err != nil {
		return 0, err
	}
	return slices.Compare(na[:], nb[:]), nil
}

// kernelVersion reads the numbers of version.
func kernelVersion(version string) ([kernelParts]uint64, error) {
	var numbers [kernelParts]uint64
	return numbers, dotted(kernelScheme, version, numbers[:], false, "it is more than four numbers")
}
