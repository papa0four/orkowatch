//go:build darwin || openbsd || netbsd

// internal/security/checker/permissions_common.go

package checker

// commonCriticalPaths lists the paths macOS, OpenBSD, and NetBSD start their
// critical paths from. Linux and FreeBSD list their own, with what each ships.
func commonCriticalPaths() []criticalPath {
	return []criticalPath{
		{"/etc/passwd", "Password file", permStandardFile, nil},
		{"/etc/shadow", "Shadow password file", permOwnerWriteGroupRead, nil},
		{"/etc/group", "Group file", permStandardFile, nil},
		{"/etc/sudoers", "Sudo configuration", permSudoers, nil},
		{"/etc/ssh/sshd_config", "SSH daemon configuration", permOwnerReadWrite, nil},
		{"/var/log", "Log directory", permGroupWritableDir, nil},
		{"/home", "User home directories", permStandardDir, nil},
	}
}
