//go:build linux || darwin || freebsd || openbsd || netbsd

// internal/security/checker/permissions_unix_test.go

package checker

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"testing"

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
		checkCriticalPath(tc.cp, r)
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
