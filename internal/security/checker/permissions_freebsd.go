//go:build freebsd

// internal/security/checker/permissions_freebsd.go

package checker

import (
	"context"

	"github.com/papa0four/orkowatch/internal/security/registry"
)

// platformPermissionRules are the rule FreeBSD adds to those every Unix check
// judges.
func platformPermissionRules(registry.OSContext) []registry.FindingKey {
	return []registry.FindingKey{ruleHardLinks}
}

func checkPlatformPermissions(ctx context.Context, _ registry.OSContext, root string, r *report) {
	checkHardLinks(ctx, root, r)
}

// platformLocations adds none: hier(7) puts home directories under /home and
// root's under /root, and temporary files under /tmp and /var/tmp, which the
// common locations already name.
func platformLocations() []pathLocation { return nil }

// criticalPaths lists FreeBSD's own paths rather than adding to the common
// ones, which name files FreeBSD does not have and expect modes stricter than
// the ones it installs. Each expectation is the mode FreeBSD 15.1 installs,
// with the group wheel, which is root's and holds the accounts su admits to
// root: what a mode gives it is accepted while it holds no regular account.
// /home is made with the first account, and was not read.
// The password hashes are in master.passwd and spwd.db, which passwd(5) and
// pwd_mkdb(8) leave readable by root alone, and passwd and pwd.db are their
// copies with the hashes removed. sudo is a package, so its configuration is
// under /usr/local/etc.
func criticalPaths(registry.OSContext) []criticalPath {
	paths := []criticalPath{
		{"/etc/passwd", "Password file", permStandardFile, nil},
		{"/etc/master.passwd", "Password file with password hashes", permOwnerReadWrite, nil},
		{"/etc/pwd.db", "Password database", permStandardFile, nil},
		{"/etc/spwd.db", "Password database with password hashes", permOwnerReadWrite, nil},
		{"/etc/group", "Group file", permStandardFile, nil},
		{"/usr/local/etc/sudoers", "Sudo configuration", permSudoers, nil},
		{"/etc/ssh/sshd_config", "SSH daemon configuration", permStandardFile, nil},
		{"/var/log", "Log directory", permStandardDir, nil},
		{"/home", "User home directories", permStandardDir, nil},
		{"/root", "Root user directory", permGroupReadDir, nil},
		{"/boot", "Boot directory", permStandardDir, nil},
		{"/usr/local/etc", "Local configuration", permStandardDir, nil},
	}
	for i := range paths {
		if paths[i].path != "/home" {
			paths[i].ships = map[registry.Distro][]shipped{registry.DistroFreeBSD: {{paths[i].expected, "wheel"}}}
		}
	}
	return paths
}
