// internal/hostcmd/hostcmd_test.go

package hostcmd

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// helperArg is the argument that runs the test binary as the program Run
// runs, so the tests need none of the host's.
const helperArg = "hostcmd-helper"

// failedStatus is the status the helper exits with when it is asked to fail.
const failedStatus = 3

// TestMain runs the helper when the binary is run with helperArg: "env"
// prints its environment, one variable to a line, and "fail" prints why on
// stderr and exits with failedStatus.
func TestMain(m *testing.M) {
	if len(os.Args) > 2 && os.Args[1] == helperArg {
		switch os.Args[2] {
		case "env":
			fmt.Println(strings.Join(os.Environ(), "\n"))
		case "fail":
			fmt.Fprintln(os.Stderr, "  the reason it failed  ")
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
	silent := &exec.ExitError{}
	for _, err := range []error{nil, plain, silent} {
		if got := Failure(err); got != err {
			t.Errorf("Failure(%v) is %v", err, got)
		}
	}
}
