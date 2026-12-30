//go:build linux

// internal/security/checker/permissions_linux.go

package checker

import (
	"context"
	"os"
	"slices"

	"github.com/papa0four/orkowatch/internal/osfingerprint"
	"github.com/papa0four/orkowatch/internal/security/finding"
	"github.com/papa0four/orkowatch/internal/security/registry"
)

// platformPermissionRules are the rules Linux adds to those every Unix check
// judges, with the one only some families define on a host of such a family.
func platformPermissionRules(osCtx registry.OSContext) []registry.FindingKey {
	rules := []registry.FindingKey{ruleSSHDir, ruleHardLinks, ruleSymlinks}
	if _, defined := registry.Lookup(osCtx, ruleSELinux); defined {
		rules = append(rules, ruleSELinux)
	}
	return rules
}

// checkPlatformPermissions concludes them, and those of the host's family.
func checkPlatformPermissions(ctx context.Context, osCtx registry.OSContext, root string, r *report) {
	checkSSHDirs(ctx, root, r)
	checkSELinux(osCtx, root, r)
	checkLinkProtections(ctx, root, r)
}

// guestContainer is what a host that runs another's kernel is named as.
const guestContainer = "container"

// guestKernel names what the host is where it runs another's kernel, a
// container, and is empty for a host with its own.
func guestKernel() string {
	container := osfingerprint.ContainerOf(func(path string) bool {
		_, err := os.Stat(path)
		return err == nil
	})
	if container == nil {
		return ""
	}
	return guestContainer
}

// platformLocations lists the places Linux adds to the common set: /dev/shm is
// the tmpfs POSIX shared memory objects live in, as shm_overview(7) describes.
func platformLocations() []pathLocation {
	return []pathLocation{{"/dev/shm", finding.LocationTemporary}}
}

// The groups the families install a critical path with.
const (
	groupRoot   = "root"
	groupShadow = "shadow"
	groupSyslog = "syslog"
)

// every is one state that each family that was read installs.
func every(mode os.FileMode) map[registry.Distro][]shipped {
	ships := make(map[registry.Distro][]shipped)
	for _, family := range []registry.Distro{registry.DistroDebian, registry.DistroAlpine, registry.DistroRHEL, registry.DistroFedora, registry.DistroArch, registry.DistroSUSE} {
		ships[family] = []shipped{{mode, groupRoot}}
	}
	return ships
}

// criticalPaths lists Linux's paths, each with the most access that is
// accepted and what the families install. The states were read from the
// official images of Debian 12, Ubuntu 22.04 and 24.04, Alpine 3.20, AlmaLinux
// 9, Fedora 43, Arch Linux, and openSUSE Leap 15.6 and Tumbleweed, each with
// sudo and the OpenSSH server installed, and on installed Ubuntu 22.04 and
// 26.04, whose /var/log belongs to rsyslog's group. Alpine's image has no
// /boot. /proc and /sys are the kernel's, and no distribution's.
//
// sshd_config is expected to be kept from other accounts, though Debian,
// Alpine, and Arch install it readable by all: a report says that it is as
// installed. /root may be entered by its group, as Red Hat and Arch install
// it, where the group holds no regular account.
func criticalPaths(osCtx registry.OSContext) []criticalPath {
	root := func(modes ...os.FileMode) []shipped {
		var states []shipped
		for _, mode := range modes {
			states = append(states, shipped{mode, groupRoot})
		}
		return states
	}
	shadowed := []shipped{{permOwnerWriteGroupRead, groupShadow}}
	paths := []criticalPath{
		{"/etc/passwd", "Password file", permStandardFile, every(permStandardFile)},
		{"/etc/shadow", "Shadow password file", permOwnerWriteGroupRead, map[registry.Distro][]shipped{
			registry.DistroDebian: shadowed, registry.DistroAlpine: shadowed, registry.DistroSUSE: shadowed,
			registry.DistroRHEL: root(permNoAccess), registry.DistroFedora: root(permNoAccess), registry.DistroArch: root(permOwnerReadWrite),
		}},
		{"/etc/group", "Group file", permStandardFile, every(permStandardFile)},
		{"/etc/sudoers", "Sudo configuration", permSudoers, every(permSudoers)},
		{"/etc/ssh/sshd_config", "SSH daemon configuration", permOwnerWriteGroupRead, map[registry.Distro][]shipped{
			registry.DistroDebian: root(permStandardFile), registry.DistroAlpine: root(permStandardFile), registry.DistroArch: root(permStandardFile),
			registry.DistroRHEL: root(permOwnerReadWrite), registry.DistroFedora: root(permOwnerReadWrite), registry.DistroSUSE: root(permOwnerWriteGroupRead),
		}},
		{"/var/log", "Log directory", permGroupWritableDir, every(permStandardDir)},
		{"/home", "User home directories", permStandardDir, every(permStandardDir)},
		{"/boot", "Boot directory", permStandardDir, map[registry.Distro][]shipped{
			registry.DistroDebian: root(permStandardDir), registry.DistroArch: root(permStandardDir),
			registry.DistroRHEL: root(permReadOnlyDir), registry.DistroFedora: root(permReadOnlyDir), registry.DistroSUSE: root(permStandardDir, permReadOnlyDir),
		}},
		{"/root", "Root user directory", permGroupReadDir, map[registry.Distro][]shipped{
			registry.DistroDebian: root(permPrivateDir), registry.DistroAlpine: root(permPrivateDir), registry.DistroSUSE: root(permPrivateDir),
			registry.DistroRHEL: root(permGroupEnterDir), registry.DistroFedora: root(permGroupEnterDir), registry.DistroArch: root(permGroupReadDir),
		}},
		{"/proc", "Process information", permReadOnlyDir, nil},
		{"/sys", "System information", permReadOnlyDir, nil},
	}
	for i := range paths {
		switch paths[i].path {
		case "/var/log":
			paths[i].ships[registry.DistroDebian] = append(paths[i].ships[registry.DistroDebian], shipped{permGroupWritableDir, groupSyslog})
		case "/home":
			paths[i].ships[registry.DistroSUSE] = root(permStandardDir, permReadOnlyDir)
		}
	}
	if !slices.Contains(osCtx.Families, registry.DistroSUSE) {
		return paths
	}
	// openSUSE Tumbleweed installs these in place of the two in /etc, which
	// are then an administrator's own. Every Tumbleweed has the same sudoers
	// there, readable by all.
	return append(paths,
		criticalPath{"/usr/etc/sudoers", "Sudo configuration the distribution installs", permReadOnlyFile,
			map[registry.Distro][]shipped{registry.DistroSUSE: root(permReadOnlyFile)}},
		criticalPath{"/usr/etc/ssh/sshd_config", "SSH daemon configuration the distribution installs", permOwnerWriteGroupRead,
			map[registry.Distro][]shipped{registry.DistroSUSE: root(permOwnerWriteGroupRead)}},
	)
}
