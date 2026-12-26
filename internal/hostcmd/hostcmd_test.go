// internal/hostcmd/hostcmd_test.go

package hostcmd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

// helperArg is the argument that runs the test binary as the program Run
// runs, so the tests need none of the host's.
const helperArg = "hostcmd-helper"

// hangTime is the longest a helper that hangs does, past any time a test gives
// it. It ends sooner, once the file its test holds is gone, so none outlives
// the tests and keeps their binary in use.
const hangTime = 20 * time.Second

// failedStatus is the status the helper exits with when it is asked to fail.
const failedStatus = 3

// TestMain runs the helper when the binary is run with helperArg.
func TestMain(m *testing.M) {
	if len(os.Args) > 2 && os.Args[1] == helperArg {
		if err := helpers[os.Args[2]](); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(failedStatus)
		}
		return
	}
	os.Exit(m.Run())
}

// helpers are what the helper does, by the argument that asks it to: "env"
// prints its environment, one variable to a line, "fail" prints why on
// stderr and exits with failedStatus, "silent" exits with it saying nothing,
// and "kill" has the system kill it, as a signal does on Unix. "hang" hangs,
// "leave" prints and ends with one it started hanging and holding its output,
// "stuck" waits for such a one, and "flood" prints without end.
var helpers = map[string]func() error{
	"env": func() error {
		fmt.Println(strings.Join(os.Environ(), "\n"))
		return nil
	},
	"fail": func() error { return errors.New("  the reason it failed  ") },
	"silent": func() error {
		os.Exit(failedStatus)
		return nil
	},
	"kill": func() error {
		self, err := os.FindProcess(os.Getpid())
		if err == nil {
			err = self.Kill()
		}
		return fmt.Errorf("not killed: %w", err)
	},
	"hang": func() error {
		for end := time.Now().Add(hangTime); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
			if _, err := os.Stat(os.Args[3]); err != nil {
				return nil
			}
		}
		return nil
	},
	"leave": func() error {
		_, err := startHanging()
		return err
	},
	"stuck": func() error {
		child, err := startHanging()
		if err != nil {
			return err
		}
		return child.Wait()
	},
	"flood": func() error {
		for {
			if _, err := fmt.Println(strings.Repeat("x", 1<<10)); err != nil {
				return err
			}
		}
	},
}

// startHanging prints, and starts a helper that hangs and holds the output of
// this one.
func startHanging() (*exec.Cmd, error) {
	fmt.Println("printed")
	child := exec.Command(os.Args[0], helperArg, "hang", os.Args[3]) // #nosec G204 -- the test binary itself
	child.Stdout = os.Stdout
	return child, child.Start()
}

// held is a file a helper hangs for as long as it is there, which is as long
// as the test runs.
func held(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "held")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.Remove(path); err != nil {
			t.Error(err)
		}
		time.Sleep(200 * time.Millisecond)
	})
	return path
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
	_, _, silent := RunWith(context.Background(), nil, helper(t), helperArg, "silent")
	var exit *exec.ExitError
	if !errors.As(silent, &exit) {
		t.Fatalf("the silent helper ended with %v", silent)
	}
	for _, err := range []error{nil, plain, silent} {
		if got := failure(err, nil, true); got != err {
			t.Errorf("failure(%v) is %v", err, got)
		}
	}
}

// tight are limits a test can wait out.
var tight = limits{run: time.Second, grace: 200 * time.Millisecond, printed: 64 << 10}

// A program that hangs, one that waits for another that does, and one that
// never stops printing are each stopped at the limit it passes, and the error
// says which that was.
func TestAProgramIsHeldToItsLimits(t *testing.T) {
	flooded := tight
	flooded.run = hangTime // so only what it prints can stop it, however slow the host
	for mode, want := range map[string]error{"hang": errTooLong, "stuck": errTooLong, "flood": errTooMuch} {
		given := tight
		if mode == "flood" {
			given = flooded
		}
		began := time.Now()
		stdout, _, err := given.program(context.Background(), nil, helper(t), helperArg, mode, held(t))
		if !errors.Is(err, want) {
			t.Errorf("a program that would %s ended with %v, want %v", mode, err, want)
		}
		if took := time.Since(began); took > hangTime/2 {
			t.Errorf("a program that would %s held owatch %s", mode, took)
		}
		if len(stdout) > tight.printed {
			t.Errorf("a program that would %s left %d bytes, past the %d it may print", mode, len(stdout), tight.printed)
		}
		if _, exited := ExitCode(err); exited {
			t.Errorf("a program stopped at a limit is read as one that answered: %v", err)
		}
	}
}

// A run that ends stops the program, whatever it waits for, and the error is
// the run's own end.
func TestAProgramEndsWithTheRun(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	began := time.Now()
	_, err := Run(ctx, helper(t), helperArg, "stuck", held(t))
	if !errors.Is(err, context.DeadlineExceeded) || time.Since(began) > hangTime/2 {
		t.Errorf("a run that ended gave %v after %s", err, time.Since(began))
	}
}

// What a program printed is read once it ends well, though one it started
// still holds its output.
func TestAProgramLeftRunningIsNotWaitedFor(t *testing.T) {
	began := time.Now()
	printed, err := Run(context.Background(), helper(t), helperArg, "leave", held(t))
	if err != nil || strings.TrimSpace(printed) != "printed" || time.Since(began) > hangTime/2 {
		t.Errorf("printed %q, %v, after %s", printed, err, time.Since(began))
	}
}

// A program the system cannot end is left once it was given the time to.
func TestAProgramThatCannotBeEndedIsLeft(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if ended, err := tight.await(ctx, make(chan error)); ended {
		t.Errorf("a program that never ended is read as one that did, with %v", err)
	}
}

// A program is given the variables its caller states and no other.
func TestRunWithGivesItsVariablesAlone(t *testing.T) {
	t.Setenv("HOSTCMD_STEERED", "steered")
	printed, _, err := RunWith(context.Background(), []string{"LC_ALL=C"}, helper(t), helperArg, "env")
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Fields(string(printed)); !slices.Contains(got, "LC_ALL=C") || slices.Contains(got, "HOSTCMD_STEERED=steered") {
		t.Errorf("the program was given %q", got)
	}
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

// A program that is started is read as it prints, with no environment, and
// has ended once it is left.
func TestStartReadsAProgramAsItPrints(t *testing.T) {
	t.Setenv("OWATCH_TEST_VARIABLE", "set by the caller")
	running, err := Start(helper(t), helperArg, "env")
	if err != nil {
		t.Fatal(err)
	}
	printed, err := io.ReadAll(running.Out)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(printed), "OWATCH_TEST_VARIABLE") || strings.Contains(string(printed), "PATH=") {
		t.Errorf("the program was given the caller's environment: %q", printed)
	}
	if !running.Leave() || running.PID() == 0 || running.Complaint() != "" {
		t.Errorf("left with pid %d and complaint %q, want it ended and silent", running.PID(), running.Complaint())
	}
}

// A program still running when it is left is ended, and what it complained
// of is there once it has.
func TestLeaveEndsAProgram(t *testing.T) {
	began := time.Now()
	running, err := Start(helper(t), helperArg, "hang", held(t))
	if err != nil {
		t.Fatal(err)
	}
	if !running.Leave() || time.Since(began) > hangTime/2 {
		t.Errorf("a hanging program was not ended, after %s", time.Since(began))
	}

	running, err = Start(helper(t), helperArg, "fail")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadAll(running.Out); err != nil {
		t.Fatal(err)
	}
	if got := running.Complaint(); got != "" {
		t.Errorf("a program not yet left gave its complaint: %q", got)
	}
	if !running.Leave() || running.Complaint() != "the reason it failed" {
		t.Errorf("complaint %q, want the reason it failed", running.Complaint())
	}
}

func TestStartRefusesARelativePath(t *testing.T) {
	if running, err := Start("sh", "-c", "true"); err == nil || running != nil || !strings.Contains(err.Error(), "not an absolute path") {
		t.Errorf("Start of a bare name = %v, %v", running, err)
	}
}
