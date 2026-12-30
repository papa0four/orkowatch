//go:build linux || darwin || freebsd || openbsd || netbsd

// internal/security/checker/pathcontrol_test.go

package checker

import (
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/papa0four/orkowatch/internal/account"
	"github.com/papa0four/orkowatch/internal/fspath"
	"github.com/papa0four/orkowatch/internal/security/finding"
	"github.com/papa0four/orkowatch/internal/security/registry"
)

// The accounts and groups of the host the cases below are judged on: alice is
// a regular account, shared holds her, and staff holds no one.
const (
	aliceUID  = 1000
	sharedGID = 50
	staffGID  = 60
	pathHosts = "shared:x:50:alice\nstaff:x:60:\nroot:x:0:\n"
)

var (
	byRoot  = owned{}
	byAlice = owned{uid: aliceUID}
)

// rootDir, rootFile, and ownedLink are a directory, a file, and a link as a
// system installs them: root's, with no write access for anyone else.
func rootDir() *fstest.MapFile  { return &fstest.MapFile{Mode: fs.ModeDir | 0o755, Sys: byRoot} }
func rootFile() *fstest.MapFile { return &fstest.MapFile{Mode: 0o644, Sys: byRoot} }
func ownedLink(target string, by owned) *fstest.MapFile {
	return &fstest.MapFile{Data: []byte(target), Mode: fs.ModeSymlink | 0o777, Sys: by}
}

// rootOwned is a file system with root's directories for every name of extra
// that it does not hold itself.
func rootOwned(extra fstest.MapFS) fstest.MapFS {
	fsys := fstest.MapFS{".": rootDir()}
	maps.Copy(fsys, extra)
	for name := range extra {
		for dir := filepath.ToSlash(filepath.Dir(name)); dir != "."; dir = filepath.ToSlash(filepath.Dir(dir)) {
			if fsys[dir] == nil {
				fsys[dir] = rootDir()
			}
		}
	}
	return fsys
}

func testControl() pathControl {
	accounts := []account.Account{{Name: "alice", UID: aliceUID, GID: aliceUID}}
	return pathControl{
		groups:  parseHostGroups(pathHosts, accounts),
		regular: func(uid uint32) bool { return uid >= aliceUID },
		owner:   ownerOf,
	}
}

// Each component another account controls is held with how, and nothing else
// is: what a system installs, a group that holds no regular account, and the
// write bits of a sticky directory, whose entries are judged by their owners.
func TestControlledPaths(t *testing.T) {
	for name, tc := range map[string]struct {
		fsys  fstest.MapFS
		reads []string
		want  map[string]string
		group string
	}{
		"as installed": {
			fsys:  fstest.MapFS{"etc/shadow": rootFile(), "etc/pam.d/sshd": ownedLink("common", byRoot), "etc/pam.d/common": rootFile()},
			reads: []string{"etc/shadow", "etc/pam.d/sshd"},
		},
		"a link to nothing in an account's directory": {
			fsys:  fstest.MapFS{"etc/sudoers": ownedLink("/home/alice/absent", byRoot), "home/alice": {Mode: fs.ModeDir | 0o700, Sys: byAlice}},
			reads: []string{"etc/sudoers"},
			want:  map[string]string{"home/alice": controlOwner},
		},
		"a link into an account's directory, to root's file": {
			fsys:  fstest.MapFS{"etc/shadow": ownedLink("/home/alice/copy", byRoot), "home/alice": {Mode: fs.ModeDir | 0o700, Sys: byAlice}, "home/alice/copy": rootFile()},
			reads: []string{"etc/shadow"},
			want:  map[string]string{"home/alice": controlOwner},
		},
		"an account's link to its own file": {
			fsys: fstest.MapFS{
				"etc/ssh/sshd_config": ownedLink("/home/alice/conf", byAlice), "home/alice": {Mode: fs.ModeDir | 0o755, Sys: byAlice},
				"home/alice/conf": {Mode: 0o644, Sys: byAlice},
			},
			reads: []string{"etc/ssh/sshd_config"},
			want:  map[string]string{"etc/ssh/sshd_config": controlOwner, "home/alice": controlOwner, "home/alice/conf": controlOwner},
		},
		"a directory and its file owned by an account": {
			fsys:  fstest.MapFS{"etc/pam.d": {Mode: fs.ModeDir | 0o755, Sys: byAlice}, "etc/pam.d/sshd": {Mode: 0o644, Sys: byAlice}},
			reads: []string{"etc/pam.d/sshd"},
			want:  map[string]string{"etc/pam.d": controlOwner, "etc/pam.d/sshd": controlOwner},
		},
		"the root directory owned by an account": {
			fsys:  fstest.MapFS{".": {Mode: fs.ModeDir | 0o755, Sys: byAlice}, "etc/shadow": rootFile()},
			reads: []string{"etc/shadow"},
			want:  map[string]string{".": controlOwner},
		},
		"a directory a group with a regular account can write": {
			fsys:  fstest.MapFS{"etc/app": {Mode: fs.ModeDir | 0o775, Sys: owned{gid: sharedGID}}, "etc/app/conf": rootFile()},
			reads: []string{"etc/app/conf"},
			want:  map[string]string{"etc/app": controlGroup},
			group: "shared, which holds alice",
		},
		"a directory a group with no regular account can write": {
			fsys:  fstest.MapFS{"etc/app": {Mode: fs.ModeDir | 0o775, Sys: owned{gid: staffGID}}, "etc/app/conf": rootFile()},
			reads: []string{"etc/app/conf"},
		},
		"a file a group no file names can write": {
			fsys:  fstest.MapFS{"etc/conf": {Mode: 0o664, Sys: owned{gid: 77}}},
			reads: []string{"etc/conf"},
			want:  map[string]string{"etc/conf": controlGroup},
			group: "gid 77, which the host's files do not name, so who is in it is not known",
		},
		"a directory and a file everyone can write": {
			fsys:  fstest.MapFS{"etc/app": {Mode: fs.ModeDir | 0o777, Sys: byRoot}, "etc/app/conf": {Mode: 0o666, Sys: byRoot}},
			reads: []string{"etc/app/conf"},
			want:  map[string]string{"etc/app": controlEveryone, "etc/app/conf": controlEveryone},
		},
		"root's file in a sticky directory everyone can write": {
			fsys:  fstest.MapFS{"tmp": {Mode: fs.ModeDir | fs.ModeSticky | 0o777, Sys: byRoot}, "tmp/conf": rootFile()},
			reads: []string{"tmp/conf"},
		},
		"an account's file in a sticky directory everyone can write": {
			fsys:  fstest.MapFS{"tmp": {Mode: fs.ModeDir | fs.ModeSticky | 0o777, Sys: byRoot}, "tmp/conf": {Mode: 0o644, Sys: byAlice}},
			reads: []string{"tmp/conf"},
			want:  map[string]string{"tmp/conf": controlOwner},
		},
		"a sticky directory an account owns": {
			fsys:  fstest.MapFS{"tmp": {Mode: fs.ModeDir | fs.ModeSticky | 0o777, Sys: byAlice}, "tmp/conf": rootFile()},
			reads: []string{"tmp/conf"},
			want:  map[string]string{"tmp": controlOwner},
		},
		"root's link that leads nowhere": {
			fsys:  fstest.MapFS{"etc/gshadow": ownedLink("/absent/file", byRoot)},
			reads: []string{"etc/gshadow"},
		},
		"an account's link that leads nowhere": {
			fsys:  fstest.MapFS{"etc/gshadow": ownedLink("/absent/file", byAlice)},
			reads: []string{"etc/gshadow"},
			want:  map[string]string{"etc/gshadow": controlOwner},
		},
		"a link to a link that leads back to itself": {
			fsys:  fstest.MapFS{"etc/first": ownedLink("second", byRoot), "etc/second": ownedLink("second", byRoot)},
			reads: []string{"etc/first"},
		},
		"a path that is not there": {
			fsys:  fstest.MapFS{"etc/passwd": rootFile()},
			reads: []string{"etc/absent"},
		},
	} {
		fsys := rootOwned(tc.fsys)
		held := newControlledPaths(testControl())
		for _, read := range tc.reads {
			trail, _ := fspath.Follow(fsys, read) //nolint:errcheck // a walk that ends for nothing is among the cases, and is judged as far as it went
			held.add("/"+read, trail)
		}
		got := map[string]string{}
		var group string
		for _, e := range held.evidence() {
			got[e.Subject] = factValue(e, finding.FactAccess)
			group += factValue(e, finding.FactGroup)
		}
		if !maps.Equal(got, tc.want) && (len(got) > 0 || len(tc.want) > 0) {
			t.Errorf("%s: controlled %v, want %v", name, got, tc.want)
		}
		if group != tc.group {
			t.Errorf("%s: group %q, want %q", name, group, tc.group)
		}
		if unread := held.unread(); unread != "" {
			t.Errorf("%s: %s", name, unread)
		}
	}
}

// A component many paths lead through is held once and names each of them,
// and what a component is and who owns it is stated.
func TestControlledPathsHoldAComponentOnce(t *testing.T) {
	fsys := rootOwned(fstest.MapFS{
		"etc": {Mode: fs.ModeDir | 0o755, Sys: byAlice}, "etc/passwd": rootFile(), "etc/group": rootFile(),
		"etc/shadow": ownedLink("passwd", byAlice),
	})
	held := newControlledPaths(testControl())
	for _, read := range []string{"etc/passwd", "etc/group", "etc/passwd", "etc/shadow"} {
		trail, err := fspath.Follow(fsys, read)
		_ = err
		held.add("/"+read, trail)
	}
	got := held.evidence()
	if len(got) != 2 || got[0].Subject != "etc" || got[1].Subject != "etc/shadow" {
		t.Fatalf("evidence %+v, want etc and etc/shadow once each", got)
	}
	for fact, want := range map[finding.FactName]string{
		finding.FactSource: "/etc/passwd, /etc/group, /etc/shadow", finding.FactDescription: "directory",
		finding.FactMode: "drwxr-xr-x", finding.FactUID: "1000",
	} {
		if value := factValue(got[0], fact); value != want {
			t.Errorf("etc: %s %q, want %q", fact, value, want)
		}
	}
	if kind := factValue(got[1], finding.FactDescription); kind != "link to passwd" {
		t.Errorf("etc/shadow is described as %q", kind)
	}
}

// A component whose owner cannot be read is neither held nor taken as root's:
// it is named as unread.
func TestControlledPathsOwnerNotKnown(t *testing.T) {
	fsys := rootOwned(fstest.MapFS{"etc/app": {Mode: fs.ModeDir | 0o777}, "etc/app/conf": rootFile()})
	held := newControlledPaths(testControl())
	for range 2 {
		trail, err := fspath.Follow(fsys, "etc/app/conf")
		if err != nil {
			t.Fatal(err)
		}
		held.add("/etc/app/conf", trail)
	}
	if got := held.evidence(); len(got) != 0 {
		t.Errorf("evidence %+v, want none", got)
	}
	if unread := held.unread(); unread != "the owner could not be determined of etc/app" {
		t.Errorf("unread %q", unread)
	}
}

// judgedCritical is the report of the critical path rules over the named
// paths of a Linux host scanned from root.
func judgedCritical(t *testing.T, root string, paths ...string) *report {
	t.Helper()
	linux := registry.OSContext{Platform: registry.PlatformLinux, Families: []registry.Distro{registry.DistroGeneric}}
	p := &UnixPermissionChecker{checkIdentity: checkIdentity{osCtx: linux}}
	for _, path := range paths {
		p.paths = append(p.paths, criticalPath{path: path, description: "file", expected: 0o600})
	}
	r := newReport(p.checkIdentity)
	p.checkCriticalPaths(t.Context(), root, r)
	return r
}

// A critical path that is a link to nothing has no file to judge, which is an
// error naming the link and not the note an absent path gets.
func TestCriticalPathLinkToNothing(t *testing.T) {
	dir := t.TempDir()
	dangling, absent := filepath.Join(dir, "sudoers"), filepath.Join(dir, "absent")
	if err := os.Symlink(filepath.Join(dir, "nothing"), dangling); err != nil {
		t.Fatal(err)
	}
	r := judgedCritical(t, dir, dangling, absent)
	for _, rule := range []registry.FindingKey{ruleExcessMode, ruleNotRootOwned} {
		got := conditions(r)[rule]
		if got.Result != finding.ResultError || !strings.Contains(got.Reason, dangling+" is "+fspath.ErrNowhere.Error()) {
			t.Errorf("%s for a link to nothing: %s, %q", rule, got.Result, got.Reason)
		}
	}
	said := strings.Join(r.result.Details, "\n")
	if !strings.Contains(said, "Path does not exist: "+absent) || strings.Contains(said, "Path does not exist: "+dangling) {
		t.Errorf("noted %q", said)
	}
}

// A link into a directory everyone can write is reported for the directory
// and not for the file it leads to, which the rules on its mode and owner
// judge.
func TestCriticalPathComponents(t *testing.T) {
	dir := t.TempDir()
	open, linked := filepath.Join(dir, "open"), filepath.Join(dir, "shadow")
	if err := os.Mkdir(open, fs.ModePerm); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(open, fs.ModePerm); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(open, "copy"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(open, "copy"), linked); err != nil {
		t.Fatal(err)
	}
	got := conditions(judgedCritical(t, dir, linked))[rulePathControlled]
	if got.Result != finding.ResultFail {
		t.Fatalf("result %s, want fail: %+v", got.Result, got)
	}
	var held bool
	for _, e := range got.Evidence {
		if e.Subject == filepath.Join(open, "copy") {
			t.Errorf("the file the path leads to is reported as a component of it: %+v", e)
		}
		if e.Subject == open {
			held = strings.Contains(factValue(e, finding.FactAccess), controlEveryone) && factValue(e, finding.FactSource) == linked
		}
	}
	if !held {
		t.Errorf("the directory everyone can write is not reported for %s: %+v", linked, got.Evidence)
	}
}
