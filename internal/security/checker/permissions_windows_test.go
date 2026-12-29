//go:build windows

// internal/security/checker/permissions_windows_test.go

package checker

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/papa0four/orkowatch/internal/fspath"
	"github.com/papa0four/orkowatch/internal/security/finding"
	"github.com/papa0four/orkowatch/internal/security/registry"
	"github.com/papa0four/orkowatch/internal/winfolder"
)

// scanOf runs the access control scan over root and returns its report.
func scanOf(t *testing.T, root string) finding.AuditResult {
	t.Helper()

	p := NewPermissionChecker(registry.OSContext{Platform: registry.PlatformWindows}, root, nil)
	r := newReport(p.checkIdentity)
	p.scanACLs(context.Background(), volumeScan{roots: []string{root}}, r)
	return r.finish(context.Background())
}

// A scan root is a directory walked with what lies under it, or a file judged
// alone. Neither is unreadable to the account that made it.
func TestScanRootIsADirectoryOrAFile(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "file.txt")
	if err := os.WriteFile(file, []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}

	for _, tt := range []struct {
		name, root, scanned string
	}{
		{"a file", file, finding.SymbolInfo + " Scanned 1 entries"},
		{"a directory holding one file", dir, finding.SymbolInfo + " Scanned 2 entries"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			result := scanOf(t, tt.root)
			if !slices.Contains(result.Details, tt.scanned) {
				t.Errorf("details %q lack %q", result.Details, tt.scanned)
			}
			for _, condition := range result.Conditions {
				if condition.Result == finding.ResultError {
					t.Errorf("%s: %s", condition.Key, condition.Reason)
				}
			}
		})
	}
}

// A root that cannot be examined is counted and named, and the others are
// walked; the rules that found nothing are then an error and not a pass.
func TestScanWalksTheOtherRootsOfOneItCannotExamine(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "file.txt"), []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	gone := filepath.Join(dir, "gone")

	p := NewPermissionChecker(registry.OSContext{Platform: registry.PlatformWindows}, "", nil)
	r := newReport(p.checkIdentity)
	p.scanACLs(context.Background(), volumeScan{roots: []string{gone, dir}}, r)
	result := r.finish(context.Background())

	// The root that is gone, the directory, and the file in it.
	if want := finding.SymbolInfo + " Scanned 3 entries"; !slices.Contains(result.Details, want) {
		t.Errorf("details %q lack %q", result.Details, want)
	}
	if !slices.ContainsFunc(result.Details, func(line string) bool { return strings.Contains(line, gone+" could not be examined") }) {
		t.Errorf("details %q do not name %s", result.Details, gone)
	}
	for _, condition := range result.Conditions {
		if slices.Contains(aclRules, registry.FindingKey(condition.Key)) && (condition.Result != finding.ResultError || !strings.HasPrefix(condition.Reason, "1 paths under ")) {
			t.Errorf("%s is %s (%s), want an error that counts one unreadable path", condition.Key, condition.Result, condition.Reason)
		}
	}
}

// A scan root is resolved to the path Windows records for it, however it was
// spelled: through a junction, in another case, or with a trailing dot. A
// file resolves to itself, and a path in extended-length form is refused.
func TestScanRootIsResolved(t *testing.T) {
	base, err := fspath.Real(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(base, "Target")
	if err := os.Mkdir(target, 0700); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(target, "file.txt")
	if err := os.WriteFile(file, []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	junction := filepath.Join(base, "junction")
	shell, err := winfolder.System.Path("cmd.exe")
	if err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(shell, "/c", "mklink", "/J", junction, target).CombinedOutput(); err != nil { // #nosec G204 -- the system's own cmd.exe, on paths this test made
		t.Fatalf("the junction could not be made: %v: %s", err, out)
	}

	for _, tt := range []struct {
		name, root, want string
	}{
		{"a junction", junction, target},
		{"another case", strings.ToUpper(target), target},
		{"a trailing dot", target + ".", target},
		{"a file through a junction", filepath.Join(junction, "file.txt"), file},
	} {
		t.Run(tt.name, func(t *testing.T) {
			p := NewPermissionChecker(registry.OSContext{Platform: registry.PlatformWindows}, tt.root, nil)
			if got, err := p.effectiveRoot(); err != nil || got != tt.want {
				t.Errorf("effectiveRoot of %q = %q, %v, want %q", tt.root, got, err, tt.want)
			}
		})
	}

	p := NewPermissionChecker(registry.OSContext{Platform: registry.PlatformWindows}, `\\?\`+target, nil)
	if _, err := p.effectiveRoot(); !errors.Is(err, fspath.ErrDevicePath) {
		t.Errorf("a root in extended-length form gave %v, want it refused as a device path", err)
	}
}

// A folder a volume is mounted in is entered from the plan or not at all. One
// the plan holds is passed over without a word, and one it does not hold is
// named as left out, which leaves the rules that found nothing without a
// judgment. A junction, which is a reparse point too, is passed over.
func TestScanMeetsAMountPoint(t *testing.T) {
	base, err := fspath.Real(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(base, "target")
	if err := os.Mkdir(target, 0700); err != nil {
		t.Fatal(err)
	}
	shell, err := winfolder.System.Path("cmd.exe")
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(base, "root")
	point := filepath.Join(root, "mounted")
	if err := os.Mkdir(root, 0700); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(shell, "/c", "mklink", "/J", point, target).CombinedOutput(); err != nil { // #nosec G204 -- the system's own cmd.exe, on paths this test made
		t.Fatalf("the reparse point could not be made: %v: %s", err, out)
	}

	for name, tc := range map[string]struct {
		mounted bool
		planned bool
		named   bool
	}{
		"a junction":                     {false, false, false},
		"a mount point the plan holds":   {true, true, false},
		"a mount point it does not hold": {true, false, true},
	} {
		p := NewPermissionChecker(registry.OSContext{Platform: registry.PlatformWindows}, root, nil)
		p.mounted = func(string) bool { return tc.mounted }
		scan := volumeScan{scanPlan: scanPlan{stops: map[string]struct{}{}, stray: leftUnlisted}, roots: []string{root}}
		if tc.planned {
			scan.stops[strings.ToLower(point)] = struct{}{}
		}
		r := newReport(p.checkIdentity)
		p.scanACLs(context.Background(), scan, r)
		result := r.finish(context.Background())

		said := finding.SymbolWarning + " Not walked, not in the mount table when the scan began: " + point
		if got := slices.Contains(result.Details, said); got != tc.named {
			t.Errorf("%s: named as left out %t, want %t: %q", name, got, tc.named, result.Details)
		}
		for _, condition := range result.Conditions {
			if errored := condition.Result == finding.ResultError; errored != tc.named {
				t.Errorf("%s: %s is %s", name, condition.Key, condition.Result)
			}
		}
		if !slices.Contains(result.Details, finding.SymbolInfo+" Scanning "+root) || !slices.Contains(result.Details, finding.SymbolInfo+" Scanned 1 entries") {
			t.Errorf("%s: the root alone is not said to be scanned: %q", name, result.Details)
		}
	}
}

// A volume without access control lists is reported once, as open to every
// account, and not walked. With nothing else to walk, nothing is said to be
// scanned. A volume that could not be judged leaves the rules that found
// nothing without a judgment.
func TestScanOfVolumesNotWalked(t *testing.T) {
	p := NewPermissionChecker(registry.OSContext{Platform: registry.PlatformWindows}, "", nil)
	open := leftMount{point: `F:\`, fstype: "exFAT", reason: leftNoACLs}
	r := newReport(p.checkIdentity)
	p.scanACLs(context.Background(), volumeScan{scanPlan: scanPlan{left: []leftMount{open}}, open: []leftMount{open}}, r)
	result := r.finish(context.Background())

	for _, detail := range result.Details {
		if strings.Contains(detail, "Scanning") {
			t.Errorf("nothing is walked, and the report says %q", detail)
		}
	}
	for _, condition := range result.Conditions {
		switch registry.FindingKey(condition.Key) {
		case ruleEveryoneFull:
			want := "the exFAT filesystem keeps no access control lists"
			if condition.Result != finding.ResultFail || len(condition.Evidence) != 1 || condition.Evidence[0].Subject != open.point || factValue(condition.Evidence[0], finding.FactScope) != want {
				t.Errorf("%s: %s on %+v, want it to fail once on %s", condition.Key, condition.Result, condition.Evidence, open.point)
			}
		default:
			if condition.Result != finding.ResultPass {
				t.Errorf("%s: %s, want it to pass", condition.Key, condition.Result)
			}
		}
	}

	r = newReport(p.checkIdentity)
	locked := leftMount{point: `L:\`, reason: leftUnread}
	p.scanACLs(context.Background(), volumeScan{scanPlan: scanPlan{left: []leftMount{locked}}}, r)
	for _, condition := range r.finish(context.Background()).Conditions {
		if condition.Result != finding.ResultError || !strings.Contains(condition.Reason, "could not be judged") {
			t.Errorf("%s: %s %q, want an error that says a volume could not be judged", condition.Key, condition.Result, condition.Reason)
		}
	}
}

func TestScanRootThatIsGone(t *testing.T) {
	result := scanOf(t, filepath.Join(t.TempDir(), "gone"))

	var errored int
	for _, condition := range result.Conditions {
		if condition.Result == finding.ResultError {
			errored++
		}
	}
	if errored != len(aclRules) {
		t.Errorf("%d rules report an error for a root that does not exist, want %d", errored, len(aclRules))
	}
}

// A share the system keeps for administration is recorded under the rule by
// its type, whatever its name, with its name, path, and remark where it has
// them, and every other share is narrated under one heading. Nothing else
// is: the shares are read as records and not from a tool's printed lines. A
// host with no other share has no heading.
func TestSharesAreJudgedByType(t *testing.T) {
	p := NewPermissionChecker(registry.OSContext{Platform: registry.PlatformWindows}, "", nil)
	r := newReport(p.checkIdentity)
	judgeShares([]windowsShare{
		{name: "D$", path: `D:\`, remark: "Default share", special: true},
		{name: "IPC$", remark: "Remote IPC", special: true},
		{name: "ADMIN$", special: true},
		{name: "Public", path: `C:\Public`},
		{name: "C$", path: `C:\Data`, remark: "named as a volume's share is"},
	}, r)
	result := r.finish(context.Background())

	if len(result.Conditions) != 1 || result.Conditions[0].Result != finding.ResultFail {
		t.Fatalf("conditions %+v, want the rule failed", result.Conditions)
	}
	var got []string
	for _, e := range result.Conditions[0].Evidence {
		got = append(got, e.Subject+"|"+e.Facts[0].Value)
	}
	want := []string{`D$|D$  D:\  Default share`, "IPC$|IPC$  Remote IPC", "ADMIN$|ADMIN$"}
	if !slices.Equal(got, want) {
		t.Errorf("administrative shares %q, want %q", got, want)
	}
	narrated := []string{"", "Network Shares:", `[*] Public  C:\Public`, `[*] C$  C:\Data  named as a volume's share is`}
	if !slices.Equal(result.Details, narrated) {
		t.Errorf("narration %q, want %q", result.Details, narrated)
	}

	r = newReport(p.checkIdentity)
	judgeShares(nil, r)
	if result := r.finish(context.Background()); len(result.Conditions) != 1 || result.Conditions[0].Result != finding.ResultPass || len(result.Details) != 0 {
		t.Errorf("a host that exports nothing: %+v", result)
	}
}

// The administrative share rule rests on the SMB server where the shares
// were listed, whatever it concludes, and on nothing where they were not.
func TestAdminShareRuleRestsOnTheSMBServer(t *testing.T) {
	p := NewPermissionChecker(registry.OSContext{Platform: registry.PlatformWindows}, "", nil)
	r := newReport(p.checkIdentity)
	p.checkNetworkShares(r)
	result := r.finish(context.Background())
	if len(result.Conditions) != 1 {
		t.Fatalf("conditions %+v, want the one rule", result.Conditions)
	}
	condition := result.Conditions[0]
	var want []finding.RestsOn
	if condition.Result != finding.ResultError {
		want = []finding.RestsOn{{Kind: finding.RestComponent, Name: "windows-smb-server", Title: "The Windows SMB server"}}
	}
	if !slices.Equal(condition.RestsOn, want) {
		t.Errorf("%s (%s) rests on %+v, want %+v", condition.Key, condition.Result, condition.RestsOn, want)
	}
}
