// internal/hostcmd/hostcmd.go

// Package hostcmd runs the host's own programs by the absolute paths they
// are installed at, with no environment or one the caller states, so neither
// PATH nor a variable of owatch's own environment chooses the program or steers
// what it reports.
// A program is named by its path, or found by its name in the system's own
// directories, never through PATH. It is the one place owatch runs a program of
// the host.
package hostcmd

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// limits bound what a program of the host may take, so one that hangs or
// never stops printing cannot hold owatch or fill its memory.
type limits struct {
	// run is how long a program may run.
	run time.Duration
	// grace is how long is waited, once a program ended or was killed, for
	// a program it started to let go of its output, and then for the
	// system to end one that a kill has not.
	grace time.Duration
	// printed is the most a program may print to stdout, and to stderr.
	printed int
}

// standard is what every program is given. Those owatch runs answer within
// seconds and print a few megabytes at the most, so it ends only one that is
// not going to answer.
var standard = limits{run: 2 * time.Minute, grace: 2 * time.Second, printed: 64 << 20}

var (
	errTooLong = errors.New("it did not finish in the time a program is given")
	errTooMuch = errors.New("it printed more than a program may")
)

// Run runs the program at path with args and no environment, and returns
// what it printed. A program that fails returns an error carrying what it
// printed to stderr, which says why where its exit status does not.
func Run(ctx context.Context, path string, args ...string) (string, error) {
	out, complaint, err := RunWith(ctx, nil, path, args...)
	return string(out), failure(err, complaint, true)
}

// RunWithPath runs the program at path as Run does, but with PATH naming the
// system's own directories, for a program that runs others by their names. The
// caller's own PATH still chooses nothing.
func RunWithPath(ctx context.Context, path string, args ...string) (string, error) {
	variable, err := SystemPath()
	if err != nil {
		return "", err
	}
	out, complaint, err := RunWith(ctx, []string{variable}, path, args...)
	return string(out), failure(err, complaint, false)
}

// SystemPath is the PATH variable naming the system's own directories, for a
// caller of RunWith whose program needs one.
func SystemPath() (string, error) {
	dirs, err := systemDirectories()
	if err != nil {
		return "", fmt.Errorf("hostcmd: the system's directories: %w", err)
	}
	return "PATH=" + strings.Join(dirs, string(filepath.ListSeparator)), nil
}

// RunWith runs the program at path with args and only the variables env
// states, and returns what it printed to stdout and to stderr. A path that is
// not absolute is refused, since it would be searched for. A program that runs
// or prints past what one is given is killed, as one still running when ctx
// ends is, and the error says so.
func RunWith(ctx context.Context, env []string, path string, args ...string) (stdout, stderr []byte, err error) {
	return standard.program(ctx, env, path, args...)
}

func (l limits) program(ctx context.Context, env []string, path string, args ...string) (stdout, stderr []byte, err error) {
	if !filepath.IsAbs(path) {
		return nil, nil, fmt.Errorf("hostcmd: %q is not an absolute path", path)
	}
	ctx, stop := context.WithCancelCause(ctx)
	defer stop(nil)
	timer := time.AfterFunc(l.run, func() { stop(fmt.Errorf("%w, %s", errTooLong, l.run)) })
	defer timer.Stop()

	out := &bounded{left: l.printed, over: stop}
	complaint := &bounded{left: l.printed, over: stop}
	cmd := exec.CommandContext(ctx, path, args...) // #nosec G204 -- an absolute path the caller fixes, run with the environment it states
	// Not nil, which would give the program owatch's own environment.
	cmd.Env = append([]string{}, env...)
	cmd.Stdout, cmd.Stderr = out, complaint
	// A program it started may hold its output open after it ended.
	cmd.WaitDelay = l.grace

	done := make(chan error, 1)
	go func() { done <- cmd.Run() }()
	ended, err := l.await(ctx, done)
	switch {
	case !ended:
		// Its output is still being written, so none of it is read.
		return nil, nil, fmt.Errorf("%s was stopped and has not ended: %w", path, context.Cause(ctx))
	case err != nil && ctx.Err() != nil:
		return out.kept.Bytes(), complaint.kept.Bytes(), fmt.Errorf("%s was stopped: %w", path, context.Cause(ctx))
	case errors.Is(err, exec.ErrWaitDelay):
		// It ended well, and only a program it left running held its output.
		err = nil
	}
	return out.kept.Bytes(), complaint.kept.Bytes(), err
}

// await is whether the program done reports on has ended, and how. Once ctx
// ends the program is killed, and one the system cannot end, as one waiting on
// a disk that does not answer, is left after the grace for its output and the
// grace for its end.
func (l limits) await(ctx context.Context, done <-chan error) (ended bool, err error) {
	select {
	case err := <-done:
		return true, err
	case <-ctx.Done():
	}
	select {
	case err := <-done:
		return true, err
	case <-time.After(2 * l.grace):
		return false, nil
	}
}

// bounded keeps what a program prints until it has printed what is left, and
// then has the program stopped. The buffer is a field and not embedded, since
// its own ReadFrom would take a copy past Write and what it counts.
type bounded struct {
	kept bytes.Buffer
	left int
	over func(cause error)
}

func (b *bounded) Write(p []byte) (int, error) {
	if len(p) > b.left {
		b.over(errTooMuch)
		return 0, errTooMuch
	}
	b.left -= len(p)
	return b.kept.Write(p)
}

// RunProgram runs the program name, at the path Find gives it, as Run does.
func RunProgram(ctx context.Context, name string, args ...string) (string, error) {
	path, err := Find(name)
	if err != nil {
		return "", err
	}
	return Run(ctx, path, args...)
}

// Find is the path of the program name in the first of the system's own
// directories that holds it, those its base system installs programs in,
// which only an administrator can write. A program in none of them is
// fs.ErrNotExist, which is how a caller tells one not installed.
func Find(name string) (string, error) {
	if name == "" || name == "." || name == ".." || filepath.Base(name) != name {
		return "", fmt.Errorf("hostcmd: %q is not a program's name", name)
	}
	dirs, err := systemDirectories()
	if err != nil {
		return "", fmt.Errorf("hostcmd: the system's directories: %w", err)
	}
	for _, dir := range dirs {
		if path, err := exec.LookPath(filepath.Join(dir, name)); err == nil {
			return path, nil
		}
	}
	return "", fmt.Errorf("hostcmd: %s is in none of %s: %w", name, strings.Join(dirs, ", "), fs.ErrNotExist)
}

// ExitCode is the status a program exited with, when err is a program that
// exited, as some programs answer by their status. A program a signal killed
// gave no status, so its end is no answer and the caller is left its error.
func ExitCode(err error) (int, bool) {
	var exit *exec.ExitError
	if errors.As(err, &exit) && exit.Exited() {
		return exit.ExitCode(), true
	}
	return 0, false
}

// failure is err with complaint, what the program printed to stderr. A program
// a signal killed that was run with no environment says so, since a program
// that cannot run without one dies that way.
func failure(err error, complaint []byte, noEnvironment bool) error {
	var exit *exec.ExitError
	if !errors.As(err, &exit) {
		return err
	}
	if !exit.Exited() && noEnvironment {
		err = fmt.Errorf("%w, run with no environment", err)
	}
	if why := bytes.TrimSpace(complaint); len(why) > 0 {
		return fmt.Errorf("%w: %s", err, why)
	}
	return err
}
