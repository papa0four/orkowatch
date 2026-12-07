// internal/hostcmd/hostcmd.go

// Package hostcmd runs the host's own programs by the absolute paths they
// are installed at, with no environment, so neither PATH nor a variable the
// caller's environment holds chooses the program or steers what it reports.
package hostcmd

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
)

// Run runs the program at path with args and returns what it printed. A
// path that is not absolute is refused, since it would be searched for. A
// program that fails returns an error carrying what it printed to stderr.
func Run(ctx context.Context, path string, args ...string) (string, error) {
	if !filepath.IsAbs(path) {
		return "", fmt.Errorf("hostcmd: %q is not an absolute path", path)
	}
	cmd := exec.CommandContext(ctx, path, args...) // #nosec G204 -- an absolute path the caller fixes, run with no environment
	cmd.Env = []string{}
	out, err := cmd.Output()
	return string(out), Failure(err)
}

// Failure is err with what the program printed to stderr, which says why it
// failed where err says only its exit status. It reads the stderr that
// exec.Cmd.Output keeps; a command run any other way keeps none.
func Failure(err error) error {
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		if why := bytes.TrimSpace(exit.Stderr); len(why) > 0 {
			return fmt.Errorf("%w: %s", err, why)
		}
	}
	return err
}
