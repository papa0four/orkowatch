// internal/hostcmd/hostcmd.go

// Package hostcmd runs the host's own programs by the absolute paths they
// are installed at, with no environment, so neither PATH nor a variable the
// caller's environment holds chooses the program or steers what it reports.
// A program is named by its path, or found by its name in the system's own
// directories, never through PATH. It is the one place owatch runs a program.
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
)

// Command is the program at path, to be run with args and no environment;
// a caller that needs a variable adds it to Env itself. A path that is not
// absolute is refused, since it would be searched for.
func Command(ctx context.Context, path string, args ...string) (*exec.Cmd, error) {
	if !filepath.IsAbs(path) {
		return nil, fmt.Errorf("hostcmd: %q is not an absolute path", path)
	}
	cmd := exec.CommandContext(ctx, path, args...) // #nosec G204 -- an absolute path the caller fixes, run with no environment
	cmd.Env = []string{}
	return cmd, nil
}

// Run runs the program at path with args, as Command gives it, and returns
// what it printed. A program that fails returns an error carrying what it
// printed to stderr, which says why where its exit status does not.
func Run(ctx context.Context, path string, args ...string) (string, error) {
	cmd, err := Command(ctx, path, args...)
	if err != nil {
		return "", err
	}
	out, err := cmd.Output()
	return string(out), failure(err, len(cmd.Env) == 0)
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

// failure is err with what the program printed to stderr, which exec.Cmd's
// Output keeps. A program a signal killed that was run with no environment
// says so, since a program that cannot run without one dies that way.
func failure(err error, noEnvironment bool) error {
	var exit *exec.ExitError
	if !errors.As(err, &exit) {
		return err
	}
	if !exit.Exited() && noEnvironment {
		err = fmt.Errorf("%w, run with no environment", err)
	}
	if why := bytes.TrimSpace(exit.Stderr); len(why) > 0 {
		return fmt.Errorf("%w: %s", err, why)
	}
	return err
}
