//go:build linux || darwin || freebsd || openbsd || netbsd

// internal/report/report_unix_test.go

package report

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/papa0four/orkowatch/internal/fspath"
)

// linkedHome is a home reached through a link, holding .ssh and a link to
// it: it returns the home as the link gives it, and .ssh as the filesystem
// resolves it.
func linkedHome(t *testing.T) (home, realSSH string) {
	t.Helper()
	dir, err := fspath.Real(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	realSSH = filepath.Join(dir, "real", ".ssh")
	if err := os.MkdirAll(realSSH, 0o700); err != nil {
		t.Fatal(err)
	}
	home = filepath.Join(dir, "link")
	if err := os.Symlink(filepath.Join(dir, "real"), home); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(realSSH, filepath.Join(dir, "real", ".bashrc")); err != nil {
		t.Fatal(err)
	}
	return home, realSSH
}

// A refused location is resolved as a destination is, so one under a home
// that is a link, and one that is itself a link, are both where the links
// lead. A location that does not exist, or that lies under a file, is left
// out.
func TestRefusedLocationsAreResolved(t *testing.T) {
	home, realSSH := linkedHome(t)
	if err := os.WriteFile(filepath.Join(home, ".config"), nil, 0o600); err != nil {
		t.Fatal(err)
	}

	bases, err := resolveLocations(locationsUnder([]string{home}))
	if err != nil {
		t.Fatal(err)
	}
	if n := len(bases) - len(slices.DeleteFunc(slices.Clone(bases), func(base string) bool { return base == realSSH })); n != 2 {
		t.Errorf("%s is among the resolved locations %d times, want once for .ssh and once for the link to it: %q", realSSH, n, bases)
	}
	for _, base := range bases {
		if fspath.Within(base, home) {
			t.Errorf("%s is given through the link", base)
		}
	}
	if !slices.ContainsFunc(bases, func(base string) bool { return fspath.Within(filepath.Join(realSSH, "report.json"), base) }) {
		t.Errorf("a report in %s lies in none of %q", realSSH, bases)
	}
	if slices.ContainsFunc(bases, func(base string) bool {
		return fspath.Within(filepath.Join(filepath.Dir(realSSH), "report.json"), base)
	}) {
		t.Errorf("a report in the home itself lies in one of %q", bases)
	}
}

// A location that cannot be resolved, for a reason other than that it does
// not exist, is an error and not a location passed over.
func TestUnresolvableLocationIsAnError(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("the superuser reads every directory")
	}
	closed := filepath.Join(t.TempDir(), "closed")
	if err := os.Mkdir(closed, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(closed, ".ssh"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(closed, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(closed, 0o700) }) //nolint:errcheck // the temporary directory's removal reports what is left
	if bases, err := resolveLocations([]string{filepath.Join(closed, ".ssh")}); err == nil {
		t.Errorf("a location in a directory that cannot be searched resolved to %q", bases)
	}
}

// The homes are the ones the account records state: a run started with HOME
// changed is judged against the same homes.
func TestOperatorHomesIgnoreTheEnvironment(t *testing.T) {
	recorded, err := operatorHomes()
	if err != nil {
		t.Fatal(err)
	}
	elsewhere := t.TempDir()
	t.Setenv("HOME", elsewhere)
	changed, err := operatorHomes()
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(recorded, changed) || slices.Contains(changed, elsewhere) {
		t.Errorf("with HOME changed the homes are %q, where they were %q", changed, recorded)
	}
}

// A report into a system location is refused as a protected location, named
// as the filesystem resolves it, and one into a temporary directory is
// written.
func TestWriteRefusesSystemLocation(t *testing.T) {
	etc, err := fspath.Real("/etc")
	if err != nil {
		t.Fatal(err)
	}
	err = Write("/etc/owatch-report.json", []byte("{}"), Options{})
	if want := "destination is a protected location: " + etc; !errors.Is(err, ErrRefusedLocation) || err.Error() != want {
		t.Errorf("a report in /etc gave %v, want %q", err, want)
	}
	if err := Write(filepath.Join(t.TempDir(), "report.json"), []byte("{}"), Options{AllowElevatedWrite: true}); err != nil {
		t.Errorf("a report in a temporary directory was refused: %v", err)
	}
}

// A destination directory the run may not search is not reported as missing:
// the refusal says it could not be resolved and gives the system's reason.
func TestWriteSaysWhyADirectoryCouldNotBeResolved(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("the superuser reads every directory")
	}
	closed := filepath.Join(t.TempDir(), "closed")
	if err := os.MkdirAll(filepath.Join(closed, "out"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(closed, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(closed, 0o700) }) //nolint:errcheck // the temporary directory's removal reports what is left
	err := Write(filepath.Join(closed, "out", "report.json"), []byte("{}"), Options{})
	if errors.Is(err, ErrParentMissing) || !errors.Is(err, fs.ErrPermission) || !strings.HasPrefix(err.Error(), "destination directory could not be resolved: ") {
		t.Errorf("a directory that cannot be searched gave %v, want the permission refused and not a missing directory", err)
	}
}

// A directory is judged before a run as Write judges it: a system location is
// refused as one, and a directory the account cannot write is refused before
// a report is lost to it.
func TestValidateDirJudgesAsWriteDoes(t *testing.T) {
	if err := ValidateDir("/etc", Options{AllowElevatedWrite: true}); !errors.Is(err, ErrRefusedLocation) {
		t.Errorf("/etc: %v, want ErrRefusedLocation", err)
	}
	if os.Geteuid() == 0 {
		t.Skip("the superuser can write every directory")
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o500); err != nil { // #nosec G302 -- a directory, searched and not written
		t.Fatal(err)
	}
	if err := ValidateDir(dir, Options{}); !errors.Is(err, fs.ErrPermission) || !strings.HasPrefix(err.Error(), "directory cannot be written: ") {
		t.Errorf("a directory that cannot be written: %v", err)
	}
}
