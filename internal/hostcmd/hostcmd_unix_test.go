//go:build !windows

// internal/hostcmd/hostcmd_unix_test.go

package hostcmd

import (
	"context"
	"errors"
	"os/exec"
	"strings"
	"testing"
)

// A program a signal killed gave no status, so it is no answer: its end is
// an error naming the signal, and that it ran with no environment, where a
// program that cannot run without one dies. One given a variable is not
// said to have run with none.
func TestAKilledProgramIsNoStatus(t *testing.T) {
	_, err := Run(context.Background(), helper(t), helperArg, "kill")
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.Exited() {
		t.Fatalf("the killed program ended with %v", err)
	}
	if code, exited := ExitCode(err); exited {
		t.Errorf("a killed program exited with status %d", code)
	}
	if want := "signal: killed, run with no environment"; err.Error() != want {
		t.Errorf("the killed program failed with %q, want %q", err, want)
	}

	_, complaint, err := RunWith(context.Background(), []string{"LC_ALL=C"}, helper(t), helperArg, "kill")
	if got := failure(err, complaint, false); got.Error() != "signal: killed" {
		t.Errorf("a program given a variable failed with %q", got)
	}
}

// A program that runs others by their names finds those of the system's own
// directories and none of the caller's PATH, and is given nothing else.
func TestRunWithPath(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	t.Setenv("OWATCH_TEST", "seen")
	sh, err := Find("sh")
	if err != nil {
		t.Fatal(err)
	}
	dirs, err := systemDirectories()
	if err != nil {
		t.Fatal(err)
	}
	got, err := RunWithPath(context.Background(), sh, "-c", `echo "$PATH$OWATCH_TEST" && uname >/dev/null`)
	if want := strings.Join(dirs, ":") + "\n"; err != nil || got != want {
		t.Errorf("printed %q, %v, want %q", got, err, want)
	}
	if _, err := RunWithPath(context.Background(), sh, "-c", "owatch-no-such-program"); err == nil || strings.Contains(err.Error(), "no environment") {
		t.Errorf("a program that failed gave %v", err)
	}
}
