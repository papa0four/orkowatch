//go:build linux || darwin || freebsd || openbsd || netbsd

// internal/security/checker/pathcontrol_unix_test.go

package checker

import (
	"errors"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/papa0four/orkowatch/internal/account"
	"github.com/papa0four/orkowatch/internal/fspath"
	"github.com/papa0four/orkowatch/internal/security/finding"
	"github.com/papa0four/orkowatch/internal/security/registry"
)

// The accounts and groups of the host the cases below are judged on: alice is
// a regular account and a member of shared, and staff holds no one.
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

// onRoot is the mount table of a host with its root on a disk and the mounts
// made after it, in order.
func onRoot(after ...mount) mountTable {
	return func() ([]mount, bool, error) { return append([]mount{local("/", "/", fsRoot)}, after...), true, nil }
}

// A service account owns its directory and what is under it, and nothing
// beside it; an account that is not it owns nothing there, and neither does
// an account that was not found, whose identifier is not one.
func TestServiceOwner(t *testing.T) {
	const serviceUID = 990
	service := serviceOwner{uid: serviceUID, dir: "/etc/sssd", known: true}
	for path, want := range map[string]bool{"/etc/sssd": true, "/etc/sssd/conf.d": true, "/etc": false, "/etc/sssd.d": false} {
		if got := service.owns(path, serviceUID); got != want {
			t.Errorf("the service account owns %s: %v, want %v", path, got, want)
		}
	}
	if service.owns("/etc/sssd", aliceUID) {
		t.Error("another account owns the service's directory")
	}
	if (serviceOwner{dir: "/etc/sssd"}).owns("/etc/sssd", 0) {
		t.Error("an account that was not found owns the directory")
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
		"a name missing from a sticky directory everyone can write": {
			fsys:  fstest.MapFS{"tmp": {Mode: fs.ModeDir | fs.ModeSticky | 0o777, Sys: byRoot}},
			reads: []string{"tmp/conf"},
			want:  map[string]string{"tmp": controlEveryone},
		},
		"root's link to a name missing from a sticky directory everyone can write": {
			fsys:  fstest.MapFS{"etc/conf": ownedLink("/tmp/absent/conf", byRoot), "tmp": {Mode: fs.ModeDir | fs.ModeSticky | 0o777, Sys: byRoot}},
			reads: []string{"etc/conf"},
			want:  map[string]string{"tmp": controlEveryone},
		},
		"a path that is not there": {
			fsys:  fstest.MapFS{"etc/passwd": rootFile()},
			reads: []string{"etc/absent"},
		},
	} {
		fsys := rootOwned(tc.fsys)
		held := newControlledPaths(testControl(), onRoot())
		for _, read := range tc.reads {
			trail, err := fspath.Follow(fsys, read)
			held.add("/"+read, trail, err)
		}
		got := map[string]string{}
		var group string
		judged := held.judge()
		for _, e := range judged.held {
			got[e.Subject] = factValue(e, finding.FactAccess)
			group += factValue(e, finding.FactGroup)
		}
		if !maps.Equal(got, tc.want) && (len(got) > 0 || len(tc.want) > 0) {
			t.Errorf("%s: controlled %v, want %v", name, got, tc.want)
		}
		if group != tc.group {
			t.Errorf("%s: group %q, want %q", name, group, tc.group)
		}
		if judged.unread != "" {
			t.Errorf("%s: %s", name, judged.unread)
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
	held := newControlledPaths(testControl(), onRoot())
	for _, read := range []string{"etc/passwd", "etc/group", "etc/passwd", "etc/shadow"} {
		trail, err := fspath.Follow(fsys, read)
		held.add("/"+read, trail, err)
	}
	got := held.judge().held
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
	held := newControlledPaths(testControl(), onRoot())
	for range 2 {
		trail, err := fspath.Follow(fsys, "etc/app/conf")
		if err != nil {
			t.Fatal(err)
		}
		held.add("/etc/app/conf", trail, nil)
	}
	judged := held.judge()
	if len(judged.held) != 0 {
		t.Errorf("evidence %+v, want none", judged.held)
	}
	if want := "who controls it could not be determined: etc/app (its owner could not be read)"; judged.unread != want {
		t.Errorf("unread %q, want %q", judged.unread, want)
	}
}

// A path whose walk was cut short is named with why, and one that ends where
// nothing is or at a link to nothing is not: that one was walked as far as it
// goes.
func TestControlledPathsNameAWalkCutShort(t *testing.T) {
	fsys := rootOwned(fstest.MapFS{"etc/app/conf": rootFile(), "etc/gone": ownedLink("absent", byRoot)})
	refused := &fs.PathError{Op: "lstat", Path: "etc/app/conf", Err: fs.ErrPermission}
	held := newControlledPaths(testControl(), onRoot())
	for _, read := range []string{"etc/absent", "etc/gone", "etc/app/conf/under"} {
		trail, err := fspath.Follow(fsys, read)
		if err == nil {
			t.Fatalf("%s was walked to a file", read)
		}
		held.add("/"+read, trail, err)
	}
	if unread := held.judge().unread; unread != "" {
		t.Errorf("walks that went as far as there is: %q", unread)
	}
	held.add("/etc/app/conf", fspath.Trail{}, refused)
	if unread := held.judge().unread; unread != "not walked to its end: /etc/app/conf (permission denied)" {
		t.Errorf("unread %q", unread)
	}
}

// A critical path under a directory the run cannot enter is not walked to
// its end, which leaves the rule on its components in error and not passed.
// The directory is root's own on the host, which a run that is not root's
// cannot enter and whose components are all root's: a directory the test
// makes is the test's, and is reported for that.
func TestCriticalPathNotWalkedToItsEnd(t *testing.T) {
	const under = "/root/file-under-a-directory-not-entered"
	if _, err := os.Lstat(under); !errors.Is(err, fs.ErrPermission) {
		t.Skipf("this run is not refused under /root: %v", err)
	}
	got := conditions(judgedCritical(t, "/", under))[rulePathControlled]
	if want := "not walked to its end: " + under + " (permission denied)"; got.Result != finding.ResultError || !strings.Contains(got.Reason, want) {
		t.Errorf("%s (%s), want an error holding %q", got.Result, got.Reason, want)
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

// controlledBy is how each component the library's files walked is
// controlled, by the path of the component, and the paths read through it.
func controlledBy(files *fspath.Files) (access, source map[string]string) {
	controlled := newControlledPaths(testControl(), onRoot())
	controlled.addWalked(files, "/")
	access, source = map[string]string{}, map[string]string{}
	for _, e := range controlled.judge().held {
		access[e.Subject], source[e.Subject] = factValue(e, finding.FactAccess), factValue(e, finding.FactSource)
	}
	return access, source
}

// A sticky directory everyone can write is held where a reader looks for
// files in it, whether it was asked for before or after a file in it, and not
// where it is only gone through.
func TestAWalkedStickyDirectoryIsListed(t *testing.T) {
	sticky := &fstest.MapFile{Mode: fs.ModeDir | fs.ModeSticky | 0o777, Sys: byRoot}
	for name, tc := range map[string]struct {
		asked []string
		want  map[string]string
	}{
		"gone through":            {[]string{"tmp/conf"}, map[string]string{}},
		"listed":                  {[]string{"tmp"}, map[string]string{"/tmp": controlEveryone}},
		"gone through and listed": {[]string{"tmp/conf", "tmp"}, map[string]string{"/tmp": controlEveryone}},
		"listed and gone through": {[]string{"tmp", "tmp/conf"}, map[string]string{"/tmp": controlEveryone}},
	} {
		files := fspath.In(rootOwned(fstest.MapFS{"tmp": sticky, "tmp/conf": rootFile()}))
		for _, asked := range tc.asked {
			if asked == "tmp" {
				files.Search(asked, fspath.SeeksFile)
			} else {
				files.Walk(asked)
			}
		}
		if access, _ := controlledBy(files); !maps.Equal(access, tc.want) {
			t.Errorf("%s: held %v, want %v", name, access, tc.want)
		}
	}
}

// Whoever can add to a directory a pattern is looked for in decides what it
// matches, which an account was seen to do with sshd's Include in each of
// these: the directory is held before anything is there. What it owns of the
// wrong kind for the pattern gave it nothing and is not held.
func TestWhereAPatternLooksIsControlled(t *testing.T) {
	dir := func(mode fs.FileMode, owner owned) *fstest.MapFile {
		return &fstest.MapFile{Mode: fs.ModeDir | mode, Sys: owner}
	}
	for name, tc := range map[string]struct {
		pattern string
		host    fstest.MapFS
		want    map[string]string
	}{
		"a matched directory without the file": {"w/*/x.conf",
			fstest.MapFS{"w/a/x.conf": rootFile(), "w/b": dir(0o777, byRoot)}, map[string]string{"/w/b": controlEveryone}},
		"a sticky one": {"w/*/x.conf",
			fstest.MapFS{"w/b": dir(fs.ModeSticky|0o777, byRoot)}, map[string]string{"/w/b": controlEveryone}},
		"a link that is matched": {"w/*/x.conf",
			fstest.MapFS{"w/l": ownedLink("../own", byRoot), "own": dir(0o755, byAlice)},
			map[string]string{"/own": controlOwner}},
		"two wildcards":              {"w/*/*/x.conf", fstest.MapFS{"w/a": dir(0o777, byRoot)}, map[string]string{"/w/a": controlEveryone}},
		"a name after the wildcard":  {"w/*/in/x.conf", fstest.MapFS{"w/a": dir(0o777, byRoot)}, map[string]string{"/w/a": controlEveryone}},
		"wildcards in both":          {"w/*/*.conf", fstest.MapFS{"w/a": dir(0o777, byRoot)}, map[string]string{"/w/a": controlEveryone}},
		"the wildcard's directory":   {"w/*/x.conf", fstest.MapFS{"w": dir(0o777, byRoot)}, map[string]string{"/w": controlEveryone}},
		"none an account can add to": {"w/*/x.conf", fstest.MapFS{"w/a": dir(0o755, byRoot)}, map[string]string{}},
		"a file for a directory":     {"w/*/x.conf", fstest.MapFS{"w/f": {Mode: 0o666, Sys: byAlice}}, map[string]string{}},
		"a directory for a file":     {"w/*.conf", fstest.MapFS{"w/d.conf": dir(0o777, byAlice)}, map[string]string{}},
	} {
		files := fspath.In(rootOwned(tc.host))
		matches, err := files.Glob(tc.pattern)
		if err != nil {
			t.Errorf("%s: %v", name, err)
		}
		for _, match := range matches {
			files.Walk(match)
		}
		if access, _ := controlledBy(files); !maps.Equal(access, tc.want) {
			t.Errorf("%s: held %v, want %v", name, access, tc.want)
		}
	}
}

// Linux-PAM's reader walks what libpam opens: each service directory that is
// there, though it holds no file, each module directory, a module named by a
// path as written, and any other in each module directory whether or not it
// is there. What an account controls of them is held, and nothing else.
func TestLinuxPAMWalksWhatLibpamLoads(t *testing.T) {
	const multiarch = "usr/lib/x86_64-linux-gnu/security"
	fsys := rootOwned(fstest.MapFS{
		"etc/pam.d/su":                 {Data: []byte("auth required pam_unix.so\nauth required /home/alice/pam_own.so\nauth required pam_absent.so\n"), Mode: 0o644, Sys: byRoot},
		"usr/lib/security/pam_unix.so": rootFile(),
		multiarch:                      {Mode: fs.ModeDir | 0o777, Sys: byRoot},
		"usr/etc/pam.d":                {Mode: fs.ModeDir | 0o755, Sys: byAlice},
		"home/alice":                   {Mode: fs.ModeDir | 0o755, Sys: byAlice},
		"home/alice/pam_own.so":        rootFile(),
	})
	lib := newLinuxPAM(fsys, pamLayoutFor(nil))
	if stack := readPAMStack(lib, nil); len(stack.problems) != 0 || len(lib.unjudged()) != 0 {
		t.Fatalf("problems %q, unjudged %q", stack.problems, lib.unjudged())
	}
	access, source := controlledBy(lib.files)
	want := map[string]string{"/usr/etc/pam.d": controlOwner, "/" + multiarch: controlEveryone, "/home/alice": controlOwner}
	if !maps.Equal(access, want) {
		t.Errorf("held %v, want %v", access, want)
	}
	for _, read := range []string{"/" + multiarch, "/" + multiarch + "/pam_unix.so", "/" + multiarch + "/pam_absent.so"} {
		if !slices.Contains(strings.Split(source["/"+multiarch], ", "), read) {
			t.Errorf("the module directory is a component of %q, which lacks %s", source["/"+multiarch], read)
		}
	}
	if source["/home/alice"] != "/home/alice/pam_own.so" {
		t.Errorf("the account's directory is a component of %q, want the module in it", source["/home/alice"])
	}
}

// Two periods in a module's path or an included name go up from where a link
// before them leads, as libpam was seen to open both, so the account that
// controls what is there is reported and the file their text alone names is
// not read.
func TestLinuxPAMGoesUpFromWhereALinkLeads(t *testing.T) {
	const own = "/srv/mod/../own.so"
	policy := func(rules string) *fstest.MapFile {
		return &fstest.MapFile{Data: []byte(rules), Mode: 0o644, Sys: byRoot}
	}
	for name, module := range map[string]string{"absolute": own, "relative": "../../.." + own} {
		lib := newLinuxPAM(rootOwned(fstest.MapFS{
			"etc/pam.d/su":            policy("auth required " + module + "\nauth include /srv/lnk/../rules\naccount include ../../srv/lnk/../rules\n"),
			"usr/lib/security/pam.so": rootFile(),
			"srv/lnk":                 ownedLink("/opt/far/in", byRoot),
			"srv/own.so":              rootFile(),
			"srv/rules":               policy("auth required pam_decoy.so\n"),
			"srv/mod":                 ownedLink("/home/alice/in", byRoot),
			"home/alice":              {Mode: fs.ModeDir | 0o755, Sys: byAlice},
			"home/alice/in":           rootDir(),
			"home/alice/own.so":       rootFile(),
			"opt/far/in":              rootDir(),
			"opt/far/rules":           policy("auth required pam_real.so\naccount required pam_real.so\n"),
		}), pamLayoutFor(nil))
		stack := readPAMStack(lib, []string{"pam_real.so", "pam_decoy.so"})
		if real, decoy := stack.wiring("pam_real.so"), stack.wiring("pam_decoy.so"); len(real) != 2 || len(decoy) != 0 {
			t.Errorf("%s: wiring %+v and %+v, want two rules from the file the link leads to; problems %q", name, real, decoy, stack.problems)
		}
		if access, _ := controlledBy(lib.files); access["/home/alice"] != controlOwner {
			t.Errorf("%s: held %v, want the directory of the account that holds the module", name, access)
		}
	}
}

// A module path that holds $ISA is walked as written and stated: what libpam
// reads in its place was not established.
func TestLinuxPAMStatesAModulePathItCannotResolve(t *testing.T) {
	fsys := rootOwned(fstest.MapFS{
		"etc/pam.d/su": {Data: []byte("auth required /lib/security/$ISA/pam_unix.so\n"), Mode: 0o644, Sys: byRoot},
	})
	lib := newLinuxPAM(fsys, pamLayoutFor(nil))
	readPAMStack(lib, nil)
	if got := lib.unjudged(); len(got) != 1 || !strings.Contains(got[0], "/etc/pam.d/su:1") || !strings.Contains(got[0], pamISA) {
		t.Errorf("unjudged %q, want the rule at /etc/pam.d/su:1 and %s", got, pamISA)
	}
}

// openPAMOther is a policy of the other service with a rule of every
// facility, which OpenPAM needs for a service that has none of its own.
const openPAMOther = "auth required pam_permit.so\naccount required pam_permit.so\nsession required pam_permit.so\npassword required pam_permit.so\n"

// OpenPAM's reader judges each policy and module by the file its walk met and
// asks for neither a second time, and walks what OpenPAM opens: a module
// named by a path, which OpenPAM accepts as root's file whatever directory
// holds it, and a policy directory that holds no file.
func TestOpenPAMWalksWhatItLoads(t *testing.T) {
	const policy, permit = "etc/pam.d/su", "usr/lib/pam_permit.so"
	trusted := func(data string) *fstest.MapFile {
		return &fstest.MapFile{Data: []byte(data), Mode: 0o444, Sys: byRoot}
	}
	fsys := statCounted{stats: map[string]int{}, ReadLinkFS: rootOwned(fstest.MapFS{
		policy:                  trusted("auth required /home/alice/pam_own.so\n"),
		"etc/pam.d/other":       trusted(openPAMOther),
		permit:                  trusted(""),
		"usr/local/etc/pam.d":   {Mode: fs.ModeDir | 0o755, Sys: byAlice},
		"home/alice":            {Mode: fs.ModeDir | 0o755, Sys: byAlice},
		"home/alice/pam_own.so": trusted(""),
	})}
	lib := newOpenPAM(fsys, freeBSDPAM, ownerOf)
	stack := readPAMStack(lib, []string{"pam_own.so"})
	if len(stack.problems) != 0 || len(stack.wiring("pam_own.so")) != 1 {
		t.Fatalf("problems %q, wiring %+v: OpenPAM uses root's module in an account's directory", stack.problems, stack.wiring("pam_own.so"))
	}
	for _, file := range []string{policy, permit, "home/alice/pam_own.so"} {
		if fsys.stats[file] != 0 {
			t.Errorf("%s was asked for %d times beside its walk, want none", file, fsys.stats[file])
		}
	}
	access, _ := controlledBy(lib.files)
	if want := map[string]string{"/usr/local/etc/pam.d": controlOwner, "/home/alice": controlOwner}; !maps.Equal(access, want) {
		t.Errorf("held %v, want %v", access, want)
	}
}

// A pam.conf is read once however often its services are asked for, and the
// path to it is among what was walked.
func TestOpenPAMReadsPAMConfOnce(t *testing.T) {
	const conf = "etc/pam.conf"
	fsys := opened{times: map[string]int{}, ReadLinkFS: rootOwned(fstest.MapFS{
		conf:                    {Data: []byte("login auth required pam_permit.so\n"), Mode: 0o644, Sys: byAlice},
		"usr/lib/pam_permit.so": {Mode: 0o444, Sys: byRoot},
	})}
	lib := newOpenPAM(fsys, freeBSDPAM, ownerOf)
	for range pamTypes {
		if got := lib.services(); !slices.Equal(got, []string{"login"}) {
			t.Fatalf("services %q, want login", got)
		}
		lib.policyOf("login")
	}
	if fsys.times[conf] != 1 {
		t.Errorf("%s was opened %d times, want once", conf, fsys.times[conf])
	}
	if access, _ := controlledBy(lib.files); access["/"+conf] != controlOwner {
		t.Errorf("held %v, want the account's %s", access, conf)
	}
}
