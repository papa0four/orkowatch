// internal/hostcmd/hostcmd_test.go

package hostcmd

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

// helperArg is the argument that runs the test binary as the program Run
// runs, so the tests need none of the host's.
const helperArg = "hostcmd-helper"

// failedStatus is the status the helper exits with when it is asked to fail.
const failedStatus = 3

// TestMain runs the helper when the binary is run with helperArg: "env"
// prints its environment, one variable to a line, "fail" prints why on
// stderr and exits with failedStatus, "silent" exits with it saying
// nothing, and "kill" has the system kill it, as a signal does on Unix.
func TestMain(m *testing.M) {
	if len(os.Args) > 2 && os.Args[1] == helperArg {
		switch os.Args[2] {
		case "env":
			fmt.Println(strings.Join(os.Environ(), "\n"))
		case "fail":
			fmt.Fprintln(os.Stderr, "  the reason it failed  ")
			os.Exit(failedStatus)
		case "silent":
			os.Exit(failedStatus)
		case "kill":
			self, err := os.FindProcess(os.Getpid())
			if err == nil {
				err = self.Kill()
			}
			fmt.Fprintln(os.Stderr, "not killed:", err)
			os.Exit(failedStatus)
		}
		return
	}
	os.Exit(m.Run())
}

// helper is the absolute path of the test binary.
func helper(t *testing.T) string {
	t.Helper()
	path, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	return path
}

// A program is given no environment: neither a variable the caller set nor
// PATH reaches it. Windows is given SYSTEMROOT, which Go adds there.
func TestRunGivesNoEnvironment(t *testing.T) {
	t.Setenv("HOSTCMD_STEERED", "steered")
	printed, err := Run(context.Background(), helper(t), helperArg, "env")
	if err != nil {
		t.Fatal(err)
	}
	for _, variable := range strings.Fields(printed) {
		if !strings.HasPrefix(variable, "SYSTEMROOT=") {
			t.Errorf("the program was given %q", variable)
		}
	}
}

// A program that fails says why: its error is the exit status and what it
// printed to stderr, and is still the exit error.
func TestRunStatesWhyAProgramFailed(t *testing.T) {
	_, err := Run(context.Background(), helper(t), helperArg, "fail")
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != failedStatus {
		t.Fatalf("failed with %v, want exit status %d", err, failedStatus)
	}
	if want := fmt.Sprintf("exit status %d: the reason it failed", failedStatus); err.Error() != want {
		t.Errorf("failed with %q, want %q", err, want)
	}
}

// A program named by a path that is not absolute is refused, since it would
// be searched for through PATH or the working directory: the test binary,
// which runs when named from its own directory, is not run so, and neither is
// a name alone or none.
func TestRunRefusesARelativePath(t *testing.T) {
	path := helper(t)
	t.Chdir(filepath.Dir(path))
	for _, relative := range []string{"." + string(filepath.Separator) + filepath.Base(path), filepath.Base(path), ""} {
		if printed, err := Run(context.Background(), relative, helperArg, "env"); err == nil || printed != "" {
			t.Errorf("%q ran, printing %q", relative, printed)
		}
	}
}

// An error that is not a program's exit, or one with nothing on stderr, is
// returned as it is, and no error is none.
func TestFailureKeepsWhatHasNoReason(t *testing.T) {
	plain := errors.New("not started")
	_, silent := helperCommand(t, "silent").Output()
	var exit *exec.ExitError
	if !errors.As(silent, &exit) {
		t.Fatalf("the silent helper ended with %v", silent)
	}
	for _, err := range []error{nil, plain, silent} {
		if got := failure(err, true); got != err {
			t.Errorf("failure(%v) is %v", err, got)
		}
	}
}

// helperCommand is the helper, run with mode as Command gives it.
func helperCommand(t *testing.T, mode string) *exec.Cmd {
	t.Helper()
	cmd, err := Command(context.Background(), helper(t), helperArg, mode)
	if err != nil {
		t.Fatal(err)
	}
	return cmd
}

// A program named alone runs from the system's directories, as Find finds
// it, and one in none of them is not installed.
func TestRunProgram(t *testing.T) {
	name, args := "sh", []string{"-c", "echo found"}
	if runtime.GOOS == "windows" {
		name, args = "cmd.exe", []string{"/c", "echo found"}
	}
	if printed, err := RunProgram(context.Background(), name, args...); err != nil || strings.TrimSpace(printed) != "found" {
		t.Errorf("%s printed %q, %v", name, printed, err)
	}
	if printed, err := RunProgram(context.Background(), "owatch-no-such-program"); !errors.Is(err, fs.ErrNotExist) || printed != "" {
		t.Errorf("a program in no system directory printed %q, %v", printed, err)
	}
}

// A program's exit is its status; any other error, and none, is no exit.
func TestExitCode(t *testing.T) {
	_, err := Run(context.Background(), helper(t), helperArg, "fail")
	if code, exited := ExitCode(err); !exited || code != failedStatus {
		t.Errorf("the failed program exited %d, %v", code, exited)
	}
	for _, err := range []error{nil, errors.New("not started")} {
		if code, exited := ExitCode(err); exited || code != 0 {
			t.Errorf("%v exited %d", err, code)
		}
	}
}

// A program is found in the system's own directories, by its absolute path
// there; one in none of them is not installed, though PATH holds it; and
// what is not a name alone is refused as no program's name.
func TestFind(t *testing.T) {
	dirs, err := systemDirectories()
	if err != nil {
		t.Fatal(err)
	}
	present := "sh"
	if runtime.GOOS == "windows" {
		present = "cmd.exe"
	}
	path, err := Find(present)
	if err != nil || !filepath.IsAbs(path) || !slices.Contains(dirs, filepath.Dir(path)) {
		t.Errorf("%s found at %q, %v, want one of %q", present, path, err, dirs)
	}

	onPath := t.TempDir()
	name := "owatch-path-only"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	binary, err := os.ReadFile(helper(t))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(onPath, name), binary, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", onPath)
	if _, err := exec.LookPath(name); err != nil {
		t.Fatalf("PATH does not hold %s: %v", name, err)
	}
	if path, err := Find(name); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("a program PATH alone holds was found at %q, %v", path, err)
	}

	for _, refused := range []string{"", ".", "..", filepath.Join("bin", "sh"), filepath.Join(string(filepath.Separator), "bin", "sh")} {
		if path, err := Find(refused); err == nil || errors.Is(err, fs.ErrNotExist) {
			t.Errorf("%q found at %q, %v, want it refused", refused, path, err)
		}
	}
}
