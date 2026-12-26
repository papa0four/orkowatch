// internal/hostcmd/running.go

package hostcmd

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os/exec"
	"path/filepath"
)

// Running is a program that was started and is read as it prints, for a
// caller that cannot wait for it to end: one that may never end, and whose
// output is wanted for as long as it does come.
type Running struct {
	// Out is what the program prints to stdout, as it prints it.
	Out io.Reader

	cmd       *exec.Cmd
	complaint *bounded
	limits    limits
	ended     bool
}

// Start starts the program at path with args and no environment. Its caller
// reads Out for as long as it wants what the program prints, and then calls
// Leave. Nothing ends the program before that: how long it may go quiet is
// its caller's to say.
func Start(path string, args ...string) (*Running, error) {
	return standard.start(path, args...)
}

func (l limits) start(path string, args ...string) (*Running, error) {
	if !filepath.IsAbs(path) {
		return nil, fmt.Errorf("hostcmd: %q is not an absolute path", path)
	}
	cmd := exec.Command(path, args...) // #nosec G204 -- an absolute path the caller fixes, run with no environment
	// Not nil, which would give the program owatch's own environment.
	cmd.Env = []string{}
	complaint := &bounded{left: l.printed, over: func(error) {
		_ = cmd.Process.Kill() //nolint:errcheck // one that has already ended is what is wanted
	}}
	cmd.Stderr = complaint
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, fmt.Errorf("hostcmd: %s: %w", path, err)
	}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("hostcmd: %s: %w", path, err)
	}
	return &Running{Out: out, cmd: cmd, complaint: complaint, limits: l}, nil
}

// Leave ends the program and reports whether it ended. One the system cannot
// end, as one waiting on a filesystem that does not answer, is left once it
// was given the time to, and stays until what holds it lets go. Out is not
// read after Leave.
func (r *Running) Leave() bool {
	_ = r.cmd.Process.Kill() //nolint:errcheck // one that has already ended is what is wanted
	done := make(chan error, 1)
	go func() { done <- r.cmd.Wait() }()

	over, cancel := context.WithCancel(context.Background())
	cancel()
	r.ended, _ = r.limits.await(over, done) //nolint:errcheck // it was killed: how it ended says nothing
	return r.ended
}

// PID is the program's process, which is how a caller names one it left.
func (r *Running) PID() int { return r.cmd.Process.Pid }

// Complaint is what the program printed to stderr, once Leave has ended it.
// Of one that was left it is empty, since it may be printing still.
func (r *Running) Complaint() string {
	if !r.ended {
		return ""
	}
	return string(bytes.TrimSpace(r.complaint.kept.Bytes()))
}
