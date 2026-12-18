// internal/hostcmd/hostcmd_linux.go

package hostcmd

// systemDirectories are where a Linux distribution installs its programs:
// under /usr, and in /sbin and /bin where a distribution keeps them apart.
// /usr/local, which holds what was installed by hand, is not among them.
func systemDirectories() ([]string, error) {
	return []string{"/usr/sbin", "/usr/bin", "/sbin", "/bin"}, nil
}
