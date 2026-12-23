//go:build windows

// internal/report/report_windows_test.go

package report

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/papa0four/orkowatch/internal/fspath"
	"github.com/papa0four/orkowatch/internal/winfolder"
)

// A report is refused inside the Windows folder, the program folders and every
// Startup location, and only there. That the locations do not follow the
// environment is winfolder's to prove, in a process started with it changed.
func TestRefusedLocations(t *testing.T) {
	bases, err := refusedBases()
	if err != nil {
		t.Fatal(err)
	}
	if len(bases) < len(refusedFolders)+2 {
		t.Fatalf("refused locations %q lack the system folders or a Startup folder", bases)
	}
	for _, base := range bases {
		if reason := refusedReason(filepath.Join(base, "report.json")); reason != base {
			t.Errorf("a report in %s was not refused: reason %q", base, reason)
		}
	}

	if reason := refusedReason(filepath.Join(t.TempDir(), "report.json")); reason != "" {
		t.Errorf("a report in a temporary directory was refused: %q", reason)
	}
	data, err := winfolder.ProgramData.Path()
	if err != nil {
		t.Fatal(err)
	}
	if reason := refusedReason(filepath.Join(data, "owatch", "report.json")); reason != "" {
		t.Errorf("ProgramData outside its Startup folder was refused: %q", reason)
	}
}

// A destination given in extended-length or device form is refused as a
// protected location, in the words the refusal has always used.
func TestWriteRefusesDevicePath(t *testing.T) {
	const want = "destination is a protected location: extended-length or device path"
	for _, prefix := range []string{`\\?\`, `\\.\`} {
		err := Write(prefix+filepath.Join(t.TempDir(), "report.json"), []byte("{}"), Options{})
		if !errors.Is(err, ErrRefusedLocation) || err.Error() != want {
			t.Errorf("a %s path gave %v, want %q", prefix, err, want)
		}
	}
}

// A refused location given through a junction is where the junction leads,
// as a destination is, and one that does not exist is left out.
func TestRefusedLocationsAreResolved(t *testing.T) {
	dir, err := fspath.Real(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(dir, "target")
	if err := os.Mkdir(target, 0o700); err != nil {
		t.Fatal(err)
	}
	system, err := winfolder.System.Path()
	if err != nil {
		t.Fatal(err)
	}
	junction := filepath.Join(dir, "junction")
	if out, err := exec.Command(filepath.Join(system, "cmd.exe"), "/c", "mklink", "/J", junction, target).CombinedOutput(); err != nil {
		t.Fatalf("mklink: %v: %s", err, out)
	}

	bases, err := resolveLocations([]string{junction, filepath.Join(dir, "absent")})
	if err != nil {
		t.Fatal(err)
	}
	if len(bases) != 1 || bases[0] != target {
		t.Errorf("the junction and an absent location resolved to %q, want %q alone", bases, target)
	}
}

// A directory of Windows' own is refused before a run as Write refuses it,
// and nothing is created in it.
func TestValidateDirJudgesAsWriteDoes(t *testing.T) {
	windows, err := winfolder.Windows.Path()
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateDir(windows, Options{AllowElevatedWrite: true}); !errors.Is(err, ErrRefusedLocation) {
		t.Errorf("%s: %v, want ErrRefusedLocation", windows, err)
	}
	if left, err := filepath.Glob(filepath.Join(windows, checkPattern)); err != nil || len(left) != 0 {
		t.Errorf("left %q, %v", left, err)
	}
}
