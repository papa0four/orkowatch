// internal/hostcmd/hostcmd_freebsd.go

package hostcmd

// systemDirectories are the base system's directories, then /usr/local,
// where packages install, pkg and sudo among them, in the order FreeBSD's
// sh searches when it is given no PATH, so a package never stands in for a
// program of the base system.
func systemDirectories() ([]string, error) {
	return []string{"/sbin", "/bin", "/usr/sbin", "/usr/bin", "/usr/local/sbin", "/usr/local/bin"}, nil
}
