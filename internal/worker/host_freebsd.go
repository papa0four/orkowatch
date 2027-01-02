// internal/worker/host_freebsd.go

package worker

import "golang.org/x/sys/unix"

// host is what can hold a process here. A read of an NFS mount waits without
// taking a signal unless the mount was made with intr or soft. A FUSE mount is
// told of each directory that is closed, and waited on for its timeout, a
// minute unless it was given another. p9fs, which the host of a virtual machine
// serves, takes no signal for two minutes. autofs holds nothing itself, but
// what it is asked for can be an NFS mount made after the table was read.
var host = risks{types: []string{"nfs", "fusefs", "p9fs", "autofs"}, unseen: jailed}

// rootOnly is the value of security.jail.enforce_statfs in a jail whose
// processes are shown the mount its root is on and no other.
const rootOnly = 2

// jailed reports whether this process is in a jail that hides its mounts. A
// kernel that does not answer has no jails.
func jailed() bool {
	in, err := unix.SysctlUint32("security.jail.jailed")
	if err != nil || in == 0 {
		return false
	}
	shown, err := unix.SysctlUint32("security.jail.enforce_statfs")
	return err != nil || shown == rootOnly
}
