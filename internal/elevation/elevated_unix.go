//go:build linux || darwin || freebsd || openbsd || netbsd

// internal/elevation/elevated_unix.go

package elevation

import "os"

// elevateAdvice is how to make a complete report here. It names root as well
// as sudo, which a BSD does not come with.
const elevateAdvice = "For a complete report, run it again with sudo or as root."

// Elevated reports whether the process runs as root, where it can read and
// write anything and a mistake in what it trusts is a privileged one.
func Elevated() bool {
	return os.Geteuid() == rootID
}

// AdministratorInEffect reports whether the process already has what an
// elevated run adds. It is the question for telling a user whether elevating
// would let a run see more, and on Unix has the same answer as Elevated.
func AdministratorInEffect() bool { return Elevated() }
