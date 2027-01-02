//go:build linux || darwin || freebsd || openbsd || netbsd

// internal/security/checker/permissions_unix_test.go

package checker

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/papa0four/orkowatch/internal/account"
	"github.com/papa0four/orkowatch/internal/fspath"
	"github.com/papa0four/orkowatch/internal/security/finding"
	"github.com/papa0four/orkowatch/internal/security/registry"
)

// A critical path more permissive than expected records the expected mode
// with the path's own type, so a directory's expectation reads as a directory
// beside its observed mode.
func TestCriticalPathExpectedModeHasPathType(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for path, mode := range map[string]os.FileMode{dir: 0o755, file: 0o644} {
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
	}

	linux := registry.OSContext{Platform: registry.PlatformLinux, Families: []registry.Distro{registry.DistroGeneric}}
	for _, tc := range []struct {
		cp   criticalPath
		want string
	}{
		{criticalPath{path: dir, description: "directory", expected: 0o750}, "drwxr-x---"},
		{criticalPath{path: file, description: "file", expected: 0o600}, "-rw-------"},
	} {
		r := newReport(checkIdentity{osCtx: linux})
		pathJudge{regular: func(uint32) bool { return true }}.check(fspath.OnHost(t.Context()), tc.cp, newControlledPaths(pathControl{owner: hostOwner}, onRoot()), r)
		var expected string
		for _, e := range conditions(r)[ruleExcessMode].Evidence {
			for _, f := range e.Facts {
				if f.Name == finding.FactExpected {
					expected = f.Value
				}
			}
		}
		if expected != tc.want {
			t.Errorf("%s: expected=%q, want %q", tc.cp.description, expected, tc.want)
		}
	}
}

// What a mode gives a group is accepted of one that is trusted, and of any other
// only where everyone is given as much.
func TestAccepted(t *testing.T) {
	for _, tc := range []struct {
		expected os.FileMode
		trusted  bool
		want     os.FileMode
	}{
		{0o640, true, 0o640}, {0o640, false, 0o600}, {0o644, false, 0o644}, {0o750, false, 0o700},
		{0o775, false, 0o755}, {0o775, true, 0o775}, {0o440, false, 0o400}, {0o555, false, 0o555},
	} {
		if got := accepted(tc.expected, tc.trusted); got != tc.want {
			t.Errorf("%o, trusted %t: %o, want %o", tc.expected, tc.trusted, got, tc.want)
		}
	}
}

// A group's access is judged by who is in the group. One that holds a regular
// account, lists one the host does not know, or is not named by the host's
// files is given no more than everyone, and is named as the reason. One that
// holds no one, or a system account, is trusted. The evidence states what the
// host's family installs, and a state that passes and is not as installed is
// said to be.
func TestCriticalPathGroup(t *testing.T) {
	file := filepath.Join(t.TempDir(), "shadow")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(file)
	if err != nil {
		t.Fatal(err)
	}
	_, gid, _, _ := fileIdentity(info)
	accounts := []account.Account{{Name: "alice", UID: 1000, GID: gid + 1}, {Name: "syslog", UID: 104, GID: gid}}
	regular := func(uid uint32) bool { return uid >= 1000 }
	line := func(members string) string { return "shadow:x:" + account.FormatID(gid) + ":" + members + "\n" }
	ships := map[registry.Distro][]shipped{registry.DistroDebian: {{0o640, "shadow"}}, registry.DistroRHEL: {{0, "root"}}}
	debian, rhel := []registry.Distro{registry.DistroDebian, registry.DistroGeneric}, []registry.Distro{registry.DistroRHEL, registry.DistroFedora, registry.DistroGeneric}

	for name, tc := range map[string]struct {
		mode     os.FileMode
		groups   string
		families []registry.Distro
		fails    bool
		group    string
		shipped  string
		noted    string
	}{
		"as Debian installs it":         {0o640, line(""), debian, false, "", "", ""},
		"a system account in the group": {0o640, line("syslog"), debian, false, "", "", ""},
		"a regular account in it":       {0o640, line("alice"), debian, true, "shadow, which holds alice", "-rw-r----- root:shadow", ""},
		"an account no file holds":      {0o640, line("carol"), debian, true, "shadow, which holds carol", "-rw-r----- root:shadow", ""},
		"a group no file names":         {0o640, "", debian, true, "gid " + account.FormatID(gid) + ", which the host's files do not name, so who is in it is not known", "-rw-r----- root:shadow", ""},
		"more than is expected":         {0o644, line(""), debian, true, "", "-rw-r----- root:shadow", ""},
		"stricter than expected":        {0o600, line("alice"), debian, false, "", "", "is not as debian installs it: -rw-r----- root:shadow"},
		"not as Red Hat installs it":    {0o640, line(""), rhel, false, "", "", "is not as rhel installs it: ---------- root:root"},
		"a family that was not read":    {0o644, line(""), []registry.Distro{registry.DistroGeneric}, true, "", "", ""},
	} {
		if err := os.Chmod(file, tc.mode); err != nil {
			t.Fatal(err)
		}
		r := newReport(checkIdentity{osCtx: registry.OSContext{Platform: registry.PlatformLinux, Families: []registry.Distro{registry.DistroGeneric}}})
		j := pathJudge{groups: parseHostGroups(tc.groups, accounts), regular: regular, families: tc.families}
		j.check(fspath.OnHost(t.Context()), criticalPath{path: file, description: "file", expected: 0o640, ships: ships}, newControlledPaths(pathControl{groups: j.groups, regular: regular, owner: hostOwner}, onRoot()), r)

		observed := conditions(r)[ruleExcessMode].Evidence
		if failed := len(observed) == 1; failed != tc.fails {
			t.Errorf("%s: fails %t, want %t: %+v", name, failed, tc.fails, observed)
			continue
		}
		if tc.fails && (factValue(observed[0], finding.FactGroup) != tc.group || factValue(observed[0], finding.FactShipped) != tc.shipped) {
			t.Errorf("%s: group %q and shipped %q, want %q and %q", name, factValue(observed[0], finding.FactGroup), factValue(observed[0], finding.FactShipped), tc.group, tc.shipped)
		}
		if said := strings.Join(r.result.Details, "\n"); strings.Contains(said, "is not as") != (tc.noted != "") || !strings.Contains(said, tc.noted) {
			t.Errorf("%s: noted %q, want %q", name, said, tc.noted)
		}
	}
}

// A group holds the accounts it lists and those whose primary group it is, each
// once, whether or not it lists any, and a line too short to state a group is passed over.
func TestParseHostGroups(t *testing.T) {
	accounts := []account.Account{{Name: "root", UID: 0, GID: 0}, {Name: "alice", UID: 1000, GID: 100}, {Name: "svc", UID: 99, GID: 42}, {Name: "bob", UID: 1001, GID: 7}}
	g := parseHostGroups("root:x:0:\nshadow:x:42:alice,carol\nusers:x:100:alice\nbad:x\nwheel:*:0:root\nempty:x:7\n", accounts)
	regular := func(uid uint32) bool { return uid >= 1000 }
	for gid, want := range map[uint32]heldGroup{
		0:   {gid: 0, name: "root", known: true},
		42:  {gid: 42, name: "shadow", regular: []string{"alice", "carol"}, known: true},
		100: {gid: 100, name: "users", regular: []string{"alice"}, known: true},
		7:   {gid: 7, name: "empty", regular: []string{"bob"}, known: true},
		9:   {gid: 9},
	} {
		if got := g.held(gid, regular); !reflect.DeepEqual(got, want) {
			t.Errorf("gid %d: %+v, want %+v", gid, got, want)
		}
	}
	for _, tc := range []struct {
		gid   uint32
		owner string
		want  bool
	}{{0, "alice", false}, {42, "alice", true}, {100, "alice", false}, {9, "alice", true}} {
		if got := g.sharedBeyond(tc.gid, tc.owner); got != tc.want {
			t.Errorf("gid %d beyond %s: %t, want %t", tc.gid, tc.owner, got, tc.want)
		}
	}
}

// Of two records for one group, as Directory Services gives one for each
// source that holds it, the members of both are counted. Where the groups or
// the accounts could not be read no group is trusted, and it is said why.
func TestHostGroupsOfTwoRecordsAndOfNone(t *testing.T) {
	const admin, alice = 80, 501
	regular := func(uid uint32) bool { return uid >= alice }
	g := newHostGroups([]account.Group{{Name: "admin", GID: admin, Members: []string{"root"}}, {Name: "admin", GID: admin, Members: []string{"root", "alice"}}},
		[]account.Account{{Name: "root"}, {Name: "alice", UID: alice, GID: alice}})
	if got, want := g.held(admin, regular), (heldGroup{gid: admin, name: "admin", regular: []string{"alice"}, known: true}); !reflect.DeepEqual(got, want) {
		t.Errorf("admin: %+v, want %+v", got, want)
	}

	why := errors.New("read /etc/passwd: permission denied")
	held := hostGroups{unread: why}.held(rootGID, regular)
	if held.trusted() || !strings.HasSuffix(held.String(), "whose members are not known: "+why.Error()) {
		t.Errorf("a group of a host whose accounts were not read: trusted %t, %q", held.trusted(), held)
	}
}

// A path is recorded as lying in a temporary or home location only when it is
// at or beneath one, on path boundaries, so a sibling that shares a prefix is
// not taken for a child.
func TestLocationOf(t *testing.T) {
	for path, want := range map[string]string{
		"/tmp":                finding.LocationTemporary,
		"/tmp/a/b":            finding.LocationTemporary,
		"/var/tmp/x":          finding.LocationTemporary,
		"/home/alice/.bashrc": finding.LocationHome,
		"/root/.profile":      finding.LocationHome,
		"/tmpfiles/x":         "",
		"/homes/alice":        "",
		"/usr/bin/su":         "",
		"/var/tmpx":           "",
	} {
		if got := locationOf(path); got != want {
			t.Errorf("locationOf(%q) = %q, want %q", path, got, want)
		}
	}
}

// A scanned entry carries its location as a fact when it has one and carries
// no such fact otherwise, so the common entry adds nothing.
func TestScanEntryEvidenceLocation(t *testing.T) {
	names := func(e finding.Evidence) map[finding.FactName]string {
		facts := map[finding.FactName]string{}
		for _, f := range e.Facts {
			facts[f.Name] = f.Value
		}
		return facts
	}

	temp := names(scanEntry{path: "/tmp/dropper", mode: 0o4755}.evidence())
	if temp[finding.FactLocation] != finding.LocationTemporary || temp[finding.FactMode] == "" {
		t.Errorf("a setuid file in /tmp lacks its location or mode: %v", temp)
	}

	system := names(scanEntry{path: "/usr/bin/su", mode: fs.FileMode(0o4755)}.evidence())
	if _, ok := system[finding.FactLocation]; ok {
		t.Errorf("an entry in neither place has a location fact: %v", system)
	}
}

// An identifier the name service answers it does not hold is unknown, and
// one it could not be asked of is neither known nor unknown: the entry is not
// called unowned, the error says why, and the identifier is asked of once.
func TestResolutionOfAnIdentifierNotAsked(t *testing.T) {
	failed := errors.New("getent passwd 1000: signal: killed, run with no environment")
	asked := map[uint32]int{}
	ids := &identityCache{
		users:  map[uint32]lookup{0: {known: true}},
		groups: map[uint32]lookup{0: {known: true}},
		ask: func(_ context.Context, _ identityKind, id uint32) (bool, error) {
			asked[id]++
			if id == 1000 {
				return false, failed
			}
			return false, nil
		},
	}
	for range 2 {
		if user, group, err := ids.resolution(context.Background(), 1000, 0); !user || !group || !errors.Is(err, failed) {
			t.Errorf("a user not asked of: known %v and %v, %v", user, group, err)
		}
	}
	if user, group, err := ids.resolution(context.Background(), 2000, 0); user || !group || err != nil {
		t.Errorf("a user the name service does not hold: known %v and %v, %v", user, group, err)
	}
	if asked[1000] != 1 || asked[2000] != 1 {
		t.Errorf("asked %v, want each identifier once", asked)
	}
}

// Entries whose owner could not be looked up leave the unowned rule
// inconclusive, saying how many and why, where no entry was found unowned;
// the other rules are judged as they would be.
func TestReportScanWithOwnersNotAsked(t *testing.T) {
	linux := registry.OSContext{Platform: registry.PlatformLinux, Families: []registry.Distro{registry.DistroGeneric}}
	r := newReport(checkIdentity{osCtx: linux})
	reportScan(r, fsScan{unasked: 2, lookupErr: errors.New("getent passwd 1000: exit status 1"), scanned: 3}, nil)
	got := conditions(r)
	want := "the owner or group of 2 entries could not be looked up, so whether they have one is not known: getent passwd 1000: exit status 1"
	if unowned := got[ruleUnowned]; unowned.Result != finding.ResultError || unowned.Reason != want {
		t.Errorf("unowned rule = %s (%s), want an error saying %q", unowned.Result, unowned.Reason, want)
	}
	if setID := got[ruleSetID]; setID.Result != finding.ResultPass {
		t.Errorf("setuid rule = %s (%s), want a pass", setID.Result, setID.Reason)
	}
}

// Who holds root's group, where it could not be read, is said with why, so
// an entry marked undetermined for it carries its reason in the report.
func TestReportScanSaysWhyRootsGroupWasNotRead(t *testing.T) {
	linux := registry.OSContext{Platform: registry.PlatformLinux, Families: []registry.Distro{registry.DistroGeneric}}
	r := newReport(checkIdentity{osCtx: linux})
	reportScan(r, fsScan{reachErr: errors.New("getent passwd: exit status 1"), scanned: 1}, nil)
	want := finding.SymbolWarning + " who holds root's group could not be read, so an entry beneath a directory only root's group can traverse is marked undetermined: getent passwd: exit status 1"
	if !slices.Contains(r.result.Details, want) {
		t.Errorf("details %q lack %q", r.result.Details, want)
	}
}

// Every account can change a file, or what a directory holds, by its mode for
// others, but for a directory with the sticky bit. A link's mode, a socket's,
// and a device's do not say so.
// A directory an account other than root owns is reached by it whatever its
// bits, since it can set the one it lacks, and one root owns that no bit opens
// is not.
func TestConferredByADirectoryItsOwnerCanOpen(t *testing.T) {
	const owner = 1000
	w, dir := &fsWalk{denied: &deniedJudge{}}, t.TempDir()
	for _, perm := range []fs.FileMode{permNoAccess, permOwnerReadWrite, permPrivateDir, permGroupEnterDir} {
		mode := fs.ModeDir | perm
		if got := w.conferred(context.Background(), dir, reachNonRoot, mode, owner, owner); got != reachNonRoot {
			t.Errorf("%s of an account other than root confers %d, want %d", formatMode(mode), got, reachNonRoot)
		}
		if got := w.conferred(context.Background(), dir, reachNonRoot, mode, owner, rootGID); got != reachNonRoot {
			t.Errorf("%s of an account other than root and root's group confers %d, want %d", formatMode(mode), got, reachNonRoot)
		}
	}
	if got := w.conferred(context.Background(), dir, reachNonRoot, fs.ModeDir|permPrivateDir, rootUID, rootGID); got == reachNonRoot {
		t.Errorf("drwx------ of root confers %d, want it kept from other accounts", got)
	}
}

func TestChangeableByAll(t *testing.T) {
	for mode, want := range map[os.FileMode]bool{
		0o644: false, 0o666: true, 0o602: true, 0o664: false, os.ModeSticky | 0o666: true,
		os.ModeDir | 0o755: false, os.ModeDir | 0o775: false, os.ModeDir | 0o777: true, os.ModeDir | os.ModeSticky | 0o777: false,
		os.ModeSymlink | 0o777: false, os.ModeSocket | 0o777: false, os.ModeDevice | os.ModeCharDevice | 0o666: false, os.ModeNamedPipe | 0o666: false,
	} {
		if got := changeableByAll(mode); got != want {
			t.Errorf("%s: %t, want %t", mode, got, want)
		}
	}
}

// The setuid rule rests on each file the scan found set, and the rules that
// judge a file's mode and owner rest on nothing.
func TestReportScanRestsOnTheSetIDFiles(t *testing.T) {
	linux := registry.OSContext{Platform: registry.PlatformLinux, Families: []registry.Distro{registry.DistroGeneric}}
	dir := t.TempDir()
	var entries []scanEntry
	var want []finding.RestsOn
	for _, name := range []string{"first", "second"} {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, nil, permOwnerReadWrite); err != nil {
			t.Fatal(err)
		}
		entries = append(entries, scanEntry{path: path, mode: os.ModeSetuid | permStandardFile, userKnown: true, groupKnown: true})
		want = append(want, finding.RestsOn{Kind: finding.RestProgram, Name: path})
	}

	r := newReport(checkIdentity{osCtx: linux})
	reportScan(r, fsScan{suid: entries, worldWrite: entries, scanned: len(entries)}, nil)
	for _, condition := range r.finish(context.Background()).Conditions {
		switch registry.FindingKey(condition.Key) {
		case ruleSetID:
			if !slices.Equal(condition.RestsOn, want) {
				t.Errorf("%s rests on %+v, want %+v", condition.Key, condition.RestsOn, want)
			}
		default:
			if condition.RestsOn != nil {
				t.Errorf("%s rests on %+v, want nothing", condition.Key, condition.RestsOn)
			}
		}
	}
}

// A scan root an operator named through a link is the directory it leads to.
func TestEffectiveRootIsResolved(t *testing.T) {
	real, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(real, "link")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	p := &UnixPermissionChecker{scanRoot: link}
	if got, err := p.effectiveRoot(t.Context()); err != nil || got != real {
		t.Errorf("the root is %q, %v, want %q", got, err, real)
	}
}

func TestScanRootAccessible(t *testing.T) {
	dir := t.TempDir()
	if err := ScanRootAccessible(context.Background(), dir); err != nil {
		t.Errorf("a directory that is there: %v", err)
	}
	err := ScanRootAccessible(context.Background(), filepath.Join(dir, "gone"))
	if err == nil || !strings.HasPrefix(err.Error(), "path is not accessible: ") || !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a path that is not there: %v, want it named not accessible", err)
	}
	ended, cancel := context.WithCancel(context.Background())
	cancel()
	if err := ScanRootAccessible(ended, dir); !errors.Is(err, context.Canceled) || strings.Contains(err.Error(), "did not answer") {
		t.Errorf("a run that was canceled: %v, want it to say so and not that the path did not answer", err)
	}
}

// A FUSE mount nothing could judge leaves each scan rule that found nothing
// without a pass, and one kept to the account that mounted it does not: no
// other account, root among them, can reach what is on it.
func TestReportScanOfFUSEMounts(t *testing.T) {
	linux := registry.OSContext{Platform: registry.PlatformLinux, Families: []registry.Distro{registry.DistroGeneric}}
	r := newReport(checkIdentity{osCtx: linux})
	reportScan(r, fsScan{scanned: 1, left: []leftMount{{point: "/run/user/1000/doc", fstype: "fuse.portal", reason: leftPrivate}}}, nil)
	details := strings.Join(r.finish(context.Background()).Details, "\n")
	if want := "[*] Not walked, only the account that mounted it can reach it: /run/user/1000/doc (fuse.portal)"; !strings.Contains(details, want) {
		t.Errorf("the report lacks %q:\n%s", want, details)
	}
	if got := conditions(r)[ruleSetID].Result; got != finding.ResultPass {
		t.Errorf("setuid rule = %s with only a private mount left out, want pass", got)
	}

	r = newReport(checkIdentity{osCtx: linux})
	reportScan(r, fsScan{scanned: 1, left: []leftMount{{point: "/mnt/bind", fstype: "fuse", reason: leftFUSE}}}, nil)
	details = strings.Join(r.finish(context.Background()).Details, "\n")
	if want := "[!] Not walked, FUSE filesystem that could not be judged local: /mnt/bind (fuse)"; !strings.Contains(details, want) {
		t.Errorf("the report lacks %q:\n%s", want, details)
	}
	for _, key := range []registry.FindingKey{ruleSetID, ruleWorldWritable, ruleUnowned} {
		if got := conditions(r)[key]; got.Result != finding.ResultError || !strings.Contains(got.Reason, "1 filesystems beneath the scan root could not be judged") {
			t.Errorf("%s = %s (%s) with a FUSE mount unjudged, want an error", key, got.Result, got.Reason)
		}
	}
}
