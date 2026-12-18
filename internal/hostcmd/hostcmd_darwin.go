// internal/hostcmd/hostcmd_darwin.go

package hostcmd

// systemDirectories are the directories macOS installs its own programs in,
// which System Integrity Protection keeps. /usr/local is not among them:
// Homebrew gives it to the user who installed it.
func systemDirectories() ([]string, error) {
	return []string{"/usr/bin", "/bin", "/usr/sbin", "/sbin"}, nil
}
