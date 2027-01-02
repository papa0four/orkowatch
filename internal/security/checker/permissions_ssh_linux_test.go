//go:build linux

// internal/security/checker/permissions_ssh_linux_test.go

package checker

import (
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/papa0four/orkowatch/internal/account"
	"github.com/papa0four/orkowatch/internal/fspath"
	"github.com/papa0four/orkowatch/internal/security/finding"
	"github.com/papa0four/orkowatch/internal/treewalk"
)

// What another account can use in a ~/.ssh is reported with who can, and what
// it cannot is not: a mode above which a directory keeps it out, a group with
// no one else in it, and a public key or a file ssh does not use.
func TestSSHDirs(t *testing.T) {
	uid, gid := uint32(os.Getuid()), uint32(os.Getgid()) // #nosec G115 -- the identifiers of the account the test runs as
	holding := func(names ...string) hostGroups {
		g := hostGroups{names: map[uint32]string{gid: "staff"}, members: make(map[uint32][]groupMember)}
		for _, name := range names {
			g.add(gid, groupMember{name: name, local: true})
		}
		return g
	}
	alone, joined, unnamed := holding("alice"), holding("alice", "bob"), hostGroups{}
	private, public := begins("OPENSSH PRIVATE KEY")+"\nb3BlbnNzaC1rZXk\n", "ssh-ed25519 AAAA alice\n"
	type file struct {
		content string
		mode    os.FileMode
	}
	for name, tc := range map[string]struct {
		home, dir os.FileMode
		files     map[string]file
		groups    hostGroups
		owner     uint32
		want      []string
	}{
		"as ssh-keygen leaves it":      {0o755, 0o700, map[string]file{"id_ed25519": {private, 0o600}, "id_ed25519.pub": {public, 0o644}, "authorized_keys": {public, 0o600}}, joined, uid, nil},
		"public and readable":          {0o755, 0o755, map[string]file{"id_ed25519.pub": {public, 0o666}, "authorized_keys": {public, 0o644}, "known_hosts": {public, 0o666}}, joined, uid, nil},
		"open to every account":        {0o755, 0o777, nil, alone, uid, []string{".ssh: every account can change it"}},
		"a key every account can read": {0o755, 0o755, map[string]file{"work": {private, 0o644}}, alone, uid, []string{"work: every account can read it"}},
		"a key in a shut directory":    {0o755, 0o700, map[string]file{"work": {private, 0o644}}, joined, uid, nil},
		"a key in a shut home":         {0o700, 0o755, map[string]file{"work": {private, 0o644}}, joined, uid, nil},
		"keys and commands to change":  {0o755, 0o755, map[string]file{"authorized_keys": {public, 0o646}, "rc": {"id\n", 0o622}}, alone, uid, []string{"authorized_keys: every account can change it", "rc: every account can change it"}},
		"a group of one":               {0o755, 0o770, nil, alone, uid, nil},
		"a group of two":               {0o755, 0o770, nil, joined, uid, []string{".ssh: its group can change it"}},
		"a group of two, kept out":     {0o700, 0o770, nil, joined, uid, nil},
		"a group let in by the way":    {0o750, 0o770, nil, joined, uid, []string{".ssh: its group can change it"}},
		"a group no file names":        {0o755, 0o770, nil, unnamed, uid, []string{".ssh: its group can change it"}},
		"another account's directory":  {0o755, 0o755, nil, alone, uid + 1, []string{".ssh: its owner, another account, can change it"}},
	} {
		if uid == rootUID && tc.owner != uid {
			continue // what root owns is no one else's
		}
		home := filepath.Join(openTempDir(t), "alice")
		dir := filepath.Join(home, ".ssh")
		if err := os.MkdirAll(dir, permPrivateDir); err != nil {
			t.Fatal(err)
		}
		for name, f := range tc.files {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(f.content), permOwnerReadWrite); err != nil {
				t.Fatal(err)
			}
			chmod(t, filepath.Join(dir, name), f.mode)
		}
		chmod(t, dir, tc.dir)
		chmod(t, home, tc.home)

		s := sshDirs{host: fspath.Host(t.Context(), "/"), groups: tc.groups}
		s.judge(account.Account{Name: "alice", UID: tc.owner, GID: gid, Home: home})
		var got []string
		for _, e := range s.found {
			got = append(got, filepath.Base(e.Subject)+": "+factValue(e, finding.FactAccess))
		}
		slices.Sort(got)
		if !slices.Equal(got, tc.want) || s.judged != 1 || s.unread != 0 {
			t.Errorf("%s: %q, want %q; judged %d, not read %d", name, got, tc.want, s.judged, s.unread)
		}
	}
}

// A home that keeps others out and lets its group in gives a file's mode for
// others to that group, whatever the file's own group is, where the group has
// another member.
func TestSSHFileInAHomeThatAdmitsAGroup(t *testing.T) {
	uid, gid := uint32(os.Getuid()), uint32(os.Getgid()) // #nosec G115 -- the identifiers of the account the test runs as
	home := filepath.Join(openTempDir(t), "alice")
	if err := os.MkdirAll(filepath.Join(home, ".ssh"), permStandardDir); err != nil {
		t.Fatal(err)
	}
	key := sshFile{owner: account.Account{Name: "alice", UID: uid}, path: filepath.Join(home, ".ssh", "id"), harms: grantsRead}
	held := func(names ...string) hostGroups {
		g := hostGroups{names: map[uint32]string{gid: "team"}, members: make(map[uint32][]groupMember)}
		for _, name := range names {
			g.add(gid, groupMember{name: name, local: true})
		}
		return g
	}
	const fileGroup = 1
	for name, tc := range map[string]struct {
		home   os.FileMode
		mode   os.FileMode
		groups hostGroups
		want   string
	}{
		"a group with another member": {permGroupReadDir, permStandardFile, held("alice", "carol"), "the group of " + home},
		"a group of the account":      {permGroupReadDir, permStandardFile, held("alice"), ""},
		"a key kept to its owner":     {permGroupReadDir, permOwnerReadWrite, held("alice", "carol"), ""},
		"a home shut to its group":    {permPrivateDir, permStandardFile, held("alice", "carol"), ""},
	} {
		chmod(t, home, tc.home)
		s := sshDirs{host: fspath.Host(t.Context(), "/"), groups: tc.groups}
		if got := s.exposedTo(key, tc.mode, uid, gid+fileGroup); got != tc.want {
			t.Errorf("%s: %q, want %q", name, got, tc.want)
		}
	}
}

// A link is not followed, whether it is the directory or in it, and is named,
// as is one on a filesystem the scan keeps off. A home with no ~/.ssh is not
// judged, and neither is one that is a file.
func TestSSHDirsLeavesLinksAlone(t *testing.T) {
	base := t.TempDir()
	home := func(name string) account.Account {
		return account.Account{Name: name, UID: uint32(os.Getuid()), Home: filepath.Join(base, name)} // #nosec G115 -- as above
	}
	for _, dir := range []string{"linked", "within/.ssh", "none", "away/.ssh"} {
		if err := os.MkdirAll(filepath.Join(base, dir), permPrivateDir); err != nil {
			t.Fatal(err)
		}
	}
	for from, to := range map[string]string{"linked/.ssh": "within/.ssh", "within/.ssh/authorized_keys": "file"} {
		if err := os.Symlink(filepath.Join(base, to), filepath.Join(base, from)); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(base, "file"), nil, permOwnerReadWrite); err != nil {
		t.Fatal(err)
	}

	s := sshDirs{host: fspath.Host(t.Context(), "/"), plan: scanPlan{
		left: []leftMount{{point: filepath.Join(base, "away"), reason: leftNetwork}},
	}}
	for _, name := range []string{"linked", "within", "none", "away", "file", "absent"} {
		s.judge(home(name))
	}
	want := []string{
		filepath.Join(base, "linked/.ssh"), filepath.Join(base, "within/.ssh/authorized_keys"),
		filepath.Join(base, "away/.ssh"),
	}
	if !slices.Equal(s.passed, want) || s.judged != 1 || s.unread != 0 || len(s.found) != 0 {
		t.Errorf("left alone %q, want %q; judged %d, not read %d, found %+v", s.passed, want, s.judged, s.unread, s.found)
	}
}

// quietAt is a host on which nothing at or under one name answers.
type quietAt struct {
	fs.ReadLinkFS
	name string
}

func (q quietAt) Lstat(name string) (fs.FileInfo, error) {
	if fspath.Within("/"+name, "/"+q.name) {
		return nil, &fs.PathError{Op: "lstat", Path: name, Err: treewalk.ErrNoAnswer}
	}
	return q.ReadLinkFS.Lstat(name)
}

// A home whose filesystem does not answer leaves its account open, and the
// accounts after it are judged.
func TestSSHDirsPassesAHomeThatDoesNotAnswer(t *testing.T) {
	base := t.TempDir()
	s := sshDirs{host: quietAt{fspath.Host(t.Context(), "/"), fspath.FromRoot(filepath.Join(base, "stuck"))}}
	for _, name := range []string{"stuck", "fine"} {
		if err := os.MkdirAll(filepath.Join(base, name, ".ssh"), permPrivateDir); err != nil {
			t.Fatal(err)
		}
		s.judge(account.Account{Name: name, UID: uint32(os.Getuid()), Home: filepath.Join(base, name)}) // #nosec G115 -- as above
	}
	if s.unread != 1 || s.judged != 1 {
		t.Errorf("not read %d, judged %d, want one of each", s.unread, s.judged)
	}
}

// The rule fails on what was found, is an error where an account could not be
// examined and nothing else was found, does not apply where there is nothing to
// examine, and passes otherwise.
func TestSSHDirsConclude(t *testing.T) {
	seen := []finding.Evidence{evidence(finding.KindFile, "/home/alice/.ssh", fact(finding.FactMode, "drwxrwxrwx"))}
	for want, s := range map[finding.Result]sshDirs{
		finding.ResultFail:          {found: seen, unread: 1, judged: 1},
		finding.ResultError:         {unread: 1, judged: 1},
		finding.ResultNotApplicable: {},
		finding.ResultPass:          {judged: 1},
	} {
		r := newReport(checkIdentity{osCtx: hostContext})
		s.conclude("/", r)
		if got := r.finish(t.Context()).Conditions; len(got) != 1 || got[0].Result != want {
			t.Errorf("%+v, want %s", got, want)
		}
	}
}

// begins is the first line of a file ssh-keygen or openssl writes of a kind.
func begins(kind string) string { return "-----BEGIN " + kind + "-----" }

func TestHoldsPrivateKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "file")
	for content, want := range map[string]bool{
		begins("OPENSSH PRIVATE KEY") + "\nb3Blb": true, begins("RSA PRIVATE KEY") + "\r\nMII": true, begins("ENCRYPTED PRIVATE KEY") + "\n": true,
		begins("PUBLIC KEY") + "\nMII": false, begins("CERTIFICATE") + "\n": false, "ssh-rsa AAAA PRIVATE KEY-----\n": false, "": false,
		strings.Repeat("x", 4096): false,
	} {
		if err := os.WriteFile(path, []byte(content), permOwnerReadWrite); err != nil {
			t.Fatal(err)
		}
		s := sshDirs{host: fspath.Host(t.Context(), "/")}
		if got := s.holdsPrivateKey(path); got != want {
			t.Errorf("%.40q: %t, want %t", content, got, want)
		}
	}
}

// openTempDir is a directory every account can enter, as the way to a home is.
func openTempDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for above := dir; above != os.TempDir() && above != "/"; above = filepath.Dir(above) {
		chmod(t, above, permStandardDir)
	}
	return dir
}

func chmod(t *testing.T, path string, mode os.FileMode) {
	t.Helper()
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

func TestPlanKeepsOff(t *testing.T) {
	plan := planScan("/", []mount{
		local("/", "/", fsRoot), local("/data", "/", fsDisk), local("/data2", "/", fsDisk),
		{point: "/mnt/far", fstype: "nfs", shows: "/", fsid: fsSession, kind: mountNetwork},
	})
	for path, want := range map[string]bool{"/mnt/far": true, "/mnt/far/x": true, "/mnt": false, "/data/x": false, "/data2/x": false} {
		if got := plan.keepsOff(path); got != want {
			t.Errorf("keepsOff(%s) = %t, want %t", path, got, want)
		}
	}
}
