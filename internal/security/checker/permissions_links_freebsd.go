//go:build freebsd

// internal/security/checker/permissions_links_freebsd.go

package checker

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/papa0four/orkowatch/internal/fspath"
	"github.com/papa0four/orkowatch/internal/security/finding"
)

// The settings that have the kernel refuse a hard link to a file of another
// account, or of a group the account is not in (sys/kern/vfs_syscalls.c), and
// the one that says the host is a jail.
const (
	hardlinkCheckUID = "security.bsd.hardlink_check_uid"
	hardlinkCheckGID = "security.bsd.hardlink_check_gid"
	jailedSetting    = "security.jail.jailed"
)

// guestJail is what a host that runs another's kernel is named as.
const guestJail = "jail"

// freebsdSysctlPlaces are the files rc.d/sysctl sets values from as the host
// starts (sysctl.conf(5)).
var freebsdSysctlPlaces = sysctlPlaces{
	files:      []string{"etc/sysctl.conf", "etc/sysctl.conf.local"},
	assignment: sysctlConfAssignment,
}

// sysctlConfAssignment reads one line as sysctl(8) reads a file: what follows
// a # is a comment, the name ends at the first = or colon, and the value may
// be in quotes.
func sysctlConfAssignment(line string) (key, value string, ok bool) {
	text, _, _ := strings.Cut(line, "#")
	at := strings.IndexAny(text, "=:")
	if at < 0 {
		return "", "", false
	}
	key = strings.TrimSpace(text[:at])
	return key, strings.Trim(strings.TrimSpace(text[at+1:]), `"'`), key != ""
}

// hardLinkChecks are the two settings as the kernel states them, either of
// which is on at any value but 0.
type hardLinkChecks struct {
	uid, gid uint32
}

// checkHardLinks concludes the rule by the two settings the kernel states.
func checkHardLinks(ctx context.Context, root string, r *report) {
	in, err := unix.SysctlUint32(jailedSetting)
	if err != nil {
		r.inconclusive(finding.ResultError, fmt.Sprintf("%s could not be read: %v", jailedSetting, err), ruleHardLinks)
		return
	}
	guest := ""
	if in != 0 {
		guest = guestJail
	}
	if !judgesKernel(root, guest, "check of hard links", r, ruleHardLinks) {
		return
	}
	var checks hardLinkChecks
	for _, read := range []struct {
		name string
		into *uint32
	}{{hardlinkCheckUID, &checks.uid}, {hardlinkCheckGID, &checks.gid}} {
		if *read.into, err = unix.SysctlUint32(read.name); err != nil {
			r.inconclusive(finding.ResultError, fmt.Sprintf("%s could not be read: %v", read.name, err), ruleHardLinks)
			return
		}
	}
	files := readSysctlFiles(fspath.Host(ctx, "/"), freebsdSysctlPlaces, hardlinkCheckUID, hardlinkCheckGID)
	for _, why := range files.unread {
		r.note(finding.SymbolWarning, "%s", why)
	}
	checks.conclude(files, r)
}

// conclude passes the rule where the check of the owner is on, which refuses
// every file of another account. The check of the group alone does not: an
// account links to a file of a group it is in, as a member of wheel does to a
// file only root can read.
func (c hardLinkChecks) conclude(files sysctlFiles, r *report) {
	stated := func(name string, value uint32) []finding.Evidence {
		state := kernelStateOn
		if value == 0 {
			state = kernelStateOff
		}
		return kernelValueEvidence(name, state, strconv.FormatUint(uint64(value), 10), files.sets[name])
	}
	seen := append(stated(hardlinkCheckUID, c.uid), stated(hardlinkCheckGID, c.gid)...)
	if c.uid == 0 {
		r.observed(ruleHardLinks, seen...)
		return
	}
	r.passOn(seen, ruleHardLinks)
}
