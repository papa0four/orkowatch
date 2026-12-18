//go:build openbsd || netbsd

// internal/hostcmd/hostcmd_otherbsd.go

package hostcmd

// systemDirectories are the base system's directories. Packages, under
// /usr/local on OpenBSD and /usr/pkg on NetBSD, are not among them.
func systemDirectories() ([]string, error) {
	return []string{"/sbin", "/usr/sbin", "/bin", "/usr/bin"}, nil
}
