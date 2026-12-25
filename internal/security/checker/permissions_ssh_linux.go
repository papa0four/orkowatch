//go:build linux

// internal/security/checker/permissions_ssh_linux.go

package checker

import (
	"bufio"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"github.com/papa0four/orkowatch/internal/account"
	"github.com/papa0four/orkowatch/internal/fspath"
	"github.com/papa0four/orkowatch/internal/security/finding"
	"github.com/papa0four/orkowatch/internal/security/registry"
)

// ruleSSHDir is the rule on what other accounts can do in an account's ~/.ssh.
const ruleSSHDir registry.FindingKey = "permissions.ssh_dir_permissions"

// What a mode grants others, which a group is granted eight times higher.
const (
	grantsRead  os.FileMode = 0004
	grantsWrite os.FileMode = 0002
	grantsEnter os.FileMode = 0001
	groupShift              = 3
)

// keyFileHead is as much of a file as its first line is looked for in, past
// what the first line of a private key takes.
const keyFileHead = 128

type (
	// sshDirs judges each account's ~/.ssh. unread counts the accounts whose
	// directory could not be examined, judged those whose could, and passed
	// names what was left alone, a link or a filesystem the scan keeps off.
	sshDirs struct {
		members map[uint32][]string
		away    []leftMount
		found   []finding.Evidence
		passed  []string
		judged  int
		unread  int
	}

	// sshFile is one entry of a ~/.ssh: whose directory it is, what it is, and
	// what granting others would let them act as the account.
	sshFile struct {
		owner       account.Account
		path        string
		description string
		expected    os.FileMode
		harms       os.FileMode
	}
)

// checkSSHDirs concludes the rule on each local account whose home lies at or
// beneath root.
func checkSSHDirs(root string, r *report) {
	accounts, err := account.Local()
	if err != nil {
		r.inconclusive(finding.ResultError, fmt.Sprintf("the accounts could not be read: %v", err), ruleSSHDir)
		return
	}
	// What the scan keeps off, as a server that does not answer, is kept off
	// here too. A table that cannot be read names none.
	plan, err := planFor("/")
	if err != nil {
		r.note(finding.SymbolWarning, "Which homes are on a network filesystem was not determined: %v", err)
	}
	s := sshDirs{members: groupMembers(accounts), away: plan.left}

	seen := make(map[string]bool)
	for _, a := range accounts {
		if !filepath.IsAbs(a.Home) || seen[filepath.Clean(a.Home)] || !fspath.Within(filepath.Clean(a.Home), root) {
			continue
		}
		seen[filepath.Clean(a.Home)] = true
		s.judge(a)
	}
	s.conclude(root, r)
}

// conclude concludes the rule from what was found. An account whose directory
// could not be examined leaves it open where no other's fails it.
func (s *sshDirs) conclude(root string, r *report) {
	if len(s.passed) > 0 {
		r.note(finding.SymbolInfo, "Left out of the check of ~/.ssh, a link or on a filesystem that is not walked: %s", strings.Join(s.passed, ", "))
	}
	switch {
	case len(s.found) > 0:
		r.observed(ruleSSHDir, s.found...)
	case s.unread > 0:
		r.inconclusive(finding.ResultError, fmt.Sprintf("accounts whose ~/.ssh could not be examined, since only root may enter each home: %d", s.unread), ruleSSHDir)
	case s.judged == 0:
		r.inconclusive(finding.ResultNotApplicable, "no account whose home lies within "+root+" has a ~/.ssh", ruleSSHDir)
	default:
		r.pass(ruleSSHDir)
	}
}

// judge examines one account's directory, the files sshd reads or runs there,
// and the private keys it holds.
func (s *sshDirs) judge(a account.Account) {
	dir := filepath.Join(filepath.Clean(a.Home), ".ssh")
	if slices.ContainsFunc(s.away, func(l leftMount) bool { return l.reason != leftSame && fspath.Within(dir, l.point) }) {
		s.passed = append(s.passed, dir)
		return
	}
	info, err := os.Lstat(dir)
	switch {
	case errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR):
		return
	case err != nil:
		s.unread++
		return
	case info.Mode()&os.ModeSymlink != 0:
		s.passed = append(s.passed, dir)
		return
	case !info.IsDir():
		return
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		s.unread++
		return
	}
	s.judged++
	s.expose(sshFile{a, dir, "directory sshd takes keys and commands from", permPrivateDir, grantsWrite}, info)

	for _, entry := range entries {
		f := sshFile{owner: a, path: filepath.Join(dir, entry.Name()), expected: permOwnerReadWrite}
		switch name := entry.Name(); {
		case name == "authorized_keys", name == "authorized_keys2":
			f.description, f.harms = "keys that log in as "+a.Name, grantsWrite
		case name == "rc":
			f.description, f.harms = "commands sshd runs when "+a.Name+" logs in", grantsWrite
		case entry.Type().IsRegular() && holdsPrivateKey(f.path):
			f.description, f.harms = "private key", grantsRead
		default:
			continue
		}
		info, err := os.Lstat(f.path)
		switch {
		case err != nil:
			s.unread++
		case info.Mode().IsRegular():
			s.expose(f, info)
		default:
			s.passed = append(s.passed, f.path)
		}
	}
}

// expose records a file that another account can use as harms says, and who
// can.
func (s *sshDirs) expose(f sshFile, info os.FileInfo) {
	uid, gid, _, ok := fileIdentity(info)
	if !ok {
		s.unread++
		return
	}
	who := s.exposedTo(f, info.Mode(), uid, gid)
	if who == "" {
		return
	}
	does := "can change it"
	if f.harms == grantsRead {
		does = "can read it"
	}
	s.found = append(s.found, evidence(finding.KindFile, f.path,
		fact(finding.FactDescription, f.description),
		fact(finding.FactMode, formatMode(info.Mode())),
		fact(finding.FactExpected, formatMode(info.Mode().Type()|f.expected)),
		fact(finding.FactUID, account.FormatID(uid)),
		fact(finding.FactAccess, who+" "+does)))
}

// exposedTo is who other than the account and root can use a file, by its mode
// and those of the directories above it, or empty where no one can. A group is
// no one where it has no other member.
func (s *sshDirs) exposedTo(f sshFile, mode os.FileMode, uid, gid uint32) string {
	others, group := true, true
	for dir := filepath.Dir(f.path); ; dir = filepath.Dir(dir) {
		// One that cannot be read is taken to let others by, as a finding too
		// many is seen and one too few is not.
		if above, err := os.Stat(dir); err == nil {
			_, of, _, _ := fileIdentity(above)
			enter := above.Mode().Perm()&grantsEnter != 0
			others = others && enter
			group = group && (enter || of == gid && above.Mode().Perm()&(grantsEnter<<groupShift) != 0)
		}
		if dir == filepath.Dir(dir) {
			break
		}
	}
	switch {
	case others && mode.Perm()&f.harms != 0:
		return "every account"
	case others && uid != f.owner.UID && uid != rootUID:
		return "its owner, another account,"
	case group && mode.Perm()&(f.harms<<groupShift) != 0 && s.shared(gid, f.owner.Name):
		return "its group"
	}
	return ""
}

// shared reports whether a group has a member other than an account and root.
// One the host's own files do not name may have any.
func (s *sshDirs) shared(gid uint32, owner string) bool {
	members, known := s.members[gid]
	return !known || slices.ContainsFunc(members, func(name string) bool { return name != owner && name != "root" })
}

// groupMembers is the accounts in each local group, by its list or as the
// primary group of one.
func groupMembers(accounts []account.Account) map[uint32][]string {
	members := make(map[uint32][]string)
	data, err := os.ReadFile(unixGroupFile)
	if err != nil {
		return members
	}
	for line := range strings.Lines(string(data)) {
		fields := strings.Split(strings.TrimSpace(line), ":")
		if len(fields) <= groupFieldMembers {
			continue
		}
		if gid, ok := account.ParseID(fields[account.IDField]); ok {
			members[gid] = append(members[gid], strings.FieldsFunc(fields[groupFieldMembers], func(r rune) bool { return r == ',' })...)
		}
	}
	for _, a := range accounts {
		if _, local := members[a.GID]; local {
			members[a.GID] = append(members[a.GID], a.Name)
		}
	}
	return members
}

// holdsPrivateKey reports whether a file's first line begins a private key, in
// any of the forms ssh-keygen writes. No more of it is read, and nothing of it
// is kept. One this run may not read is not known to be one.
func holdsPrivateKey(path string) bool {
	f, err := fspath.OpenRegular(path)
	if err != nil {
		return false
	}
	defer f.Close() //nolint:errcheck // it was only read
	head, err := bufio.NewReaderSize(f, keyFileHead).Peek(keyFileHead)
	if err != nil && len(head) == 0 {
		return false
	}
	first, _, _ := strings.Cut(string(head), "\n")
	return strings.HasPrefix(first, "-----BEGIN ") && strings.HasSuffix(strings.TrimSpace(first), "PRIVATE KEY-----")
}
