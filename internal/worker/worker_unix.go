//go:build linux || freebsd || openbsd || netbsd

// internal/worker/worker_unix.go

package worker

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/papa0four/orkowatch/internal/mounttable"
	"github.com/papa0four/orkowatch/internal/treewalk"
)

// command is the argument a worker is started with, before those owatch was
// given. It is not a command of owatch: without the pipe a worker is handed it
// is refused as any other unknown one.
const command = "run-apart"

// risks are what on a host can hold a process that reads it.
type risks struct {
	// types are the filesystem types that can, by the name the mount table
	// gives each, without a subtype.
	types []string
	// unseen reports whether mounts may be there that the table does not
	// show.
	unseen func() bool
}

const (
	// statusPipe is the descriptor a worker writes its status to, the first
	// after the standard three.
	statusPipe = 3

	// failed is the status of a run that gave none, and signaled what a shell
	// adds to a signal's number for the status of a process it ended.
	failed   = 1
	signaled = 128

	// endsWithin is how long a worker that has given its status has to end
	// before it is named as held: a process that is not held ends in less.
	endsWithin = 2 * time.Second

	// sameRequest is how long after a signal another is the same request and
	// not a second one. timeout and sudo send theirs with nothing between
	// them, and a person does not press twice within it.
	sameRequest = time.Second

	// delivery is how long this process waits for a signal it sent itself,
	// which ends it before the wait is over.
	delivery = time.Second
)

// stops are the signals that ask owatch to end.
var stops = []os.Signal{syscall.SIGHUP, syscall.SIGINT, syscall.SIGQUIT, syscall.SIGTERM}

// parent is how the first process waits for its worker.
type parent struct {
	risky func() bool
	said  io.Writer

	// ends is how long a worker that is done has to end before it is taken
	// to be held.
	ends time.Duration
	// stops is how long a worker has to end once owatch was asked to: a read
	// of its own may go unanswered for as long as one is given.
	stops time.Duration
	// repeats is how long after the first signal another is a second request
	// to end. Sooner, it is the first one again: timeout and sudo can each
	// send one to the process and one to its group.
	repeats time.Duration
}

// Run does work with args and returns the status to exit with. Where a mount
// of the host can hold the process that reads it, a worker does the work.
func Run(args []string, work func(args []string) int) int {
	p := parent{risky: risky, said: os.Stderr, ends: endsWithin, stops: treewalk.ReadBound, repeats: sameRequest}
	return p.run(args, work)
}

// risky reports whether the mount table names a filesystem that can hold a
// process. A table that cannot be read names none, and owatch then runs as it
// does on a host without one.
func risky() bool {
	if host.unseen != nil && host.unseen() {
		return true
	}
	mounts, err := mounttable.Read()
	return err == nil && slices.ContainsFunc(mounts, func(m mounttable.Entry) bool { return host.names(m.Type) })
}

// names reports whether a filesystem type is one of the risks. A FUSE mount
// can have the name of its program after a period.
func (r risks) names(fstype string) bool {
	base, _, _ := strings.Cut(fstype, ".")
	return slices.Contains(r.types, base)
}

func (p parent) run(args []string, work func([]string) int) int {
	if len(args) > 0 && args[0] == command && isPipe(statusPipe) {
		return serve(args[1:], work)
	}
	if !p.risky() {
		return work(args)
	}
	// Asked for before the worker starts, so none is missed once it has. One
	// this process was started to ignore, as nohup does, is left ignored.
	asked := make(chan os.Signal, len(stops))
	for _, s := range stops {
		if !signal.Ignored(s) {
			signal.Notify(asked, s)
		}
	}
	defer signal.Stop(asked)

	w, err := start(args)
	if err != nil {
		p.say("a mounted filesystem could keep owatch from ending, and the process that would read it in its place did not start: %v", err)
		signal.Stop(asked)
		return work(args)
	}
	return p.wait(w, asked)
}

func (p parent) say(format string, args ...any) {
	_, _ = fmt.Fprintf(p.said, "owatch: "+format+"\n", args...) //nolint:errcheck // nothing is left to report a failed write to
}

// isPipe reports whether fd is open and a pipe.
func isPipe(fd int) bool {
	var info syscall.Stat_t
	return syscall.Fstat(fd, &info) == nil && uint32(info.Mode)&syscall.S_IFMT == syscall.S_IFIFO
}

// serve is the worker: it does the work, lets go of the input and the output,
// so that whoever reads them sees their end even if this process is held, and
// then says with what status it ended.
func serve(args []string, work func([]string) int) int {
	// A program owatch runs must not hold the pipe open after it.
	syscall.CloseOnExec(statusPipe)
	status := work(args)
	for _, f := range []int{syscall.Stdin, syscall.Stdout, syscall.Stderr} {
		_ = syscall.Close(f) //nolint:errcheck // one that was closed already is let go of
	}
	said := []byte{byte(status)}                        // #nosec G115 -- a process's status has as many bits
	_, _ = os.NewFile(statusPipe, "status").Write(said) //nolint:errcheck // with the first process gone there is no one to tell
	return status
}

// process is a worker that was started. status gives what it said its status
// is, and is closed without a value where it let go of the pipe saying
// nothing. ended gives how it ended, once it has.
type process struct {
	*os.Process
	status <-chan int
	ended  <-chan *os.ProcessState
}

// start starts owatch again as a worker on this process's input and output.
func start(args []string) (process, error) {
	self, err := os.Executable()
	if err != nil {
		return process{}, err
	}
	hear, tell, err := os.Pipe()
	if err != nil {
		return process{}, err
	}
	cmd := exec.Command(self, append([]string{command}, args...)...) // #nosec G204 -- owatch itself, with the arguments it was given
	cmd.Stdin, cmd.Stdout, cmd.Stderr, cmd.ExtraFiles = os.Stdin, os.Stdout, os.Stderr, []*os.File{tell}
	err = errors.Join(cmd.Start(), tell.Close())
	if err != nil {
		return process{}, errors.Join(err, hear.Close())
	}

	status, ended := make(chan int, 1), make(chan *os.ProcessState, 1)
	go func() {
		defer close(status)
		said := make([]byte, 1)
		if _, err := io.ReadFull(hear, said); err == nil {
			status <- int(said[0])
		}
	}()
	go func() {
		_ = cmd.Wait() //nolint:errcheck // how it ended is in its state
		ended <- cmd.ProcessState
	}()
	return process{Process: cmd.Process, status: status, ended: ended}, nil
}

// wait waits for the worker and returns the status to exit with. A request to
// end is the worker's to answer, which has the report to leave whole and the
// terminal to restore, so each is passed on.
func (p parent) wait(w process, asked <-chan os.Signal) int {
	var (
		stop  syscall.Signal
		first time.Time
		late  <-chan time.Time
	)
	for {
		select {
		case status, given := <-w.status:
			if given {
				p.leave(w, p.ends)
				return status
			}
			// Nothing more comes of it but its end.
			w.status, late = nil, time.After(p.ends)
		case state := <-w.ended:
			return p.statusOf(w, state)
		case s := <-asked:
			again := !first.IsZero() && time.Since(first) >= p.repeats
			if first.IsZero() {
				stop, first, late = s.(syscall.Signal), time.Now(), time.After(p.stops)
			}
			_ = w.Signal(s) //nolint:errcheck // one that has already ended is what is wanted
			if again {
				p.leave(w, 0)
				return endBy(stop)
			}
		case <-late:
			p.leave(w, 0)
			if stop != 0 {
				return endBy(stop)
			}
			return failed
		}
	}
}

// leave gives a worker the time to end, and names one that has not.
func (p parent) leave(w process, within time.Duration) {
	select {
	case <-w.ended:
	case <-time.After(within):
		p.say("process %d is held by a filesystem that does not answer; it ends once the filesystem answers or is unmounted", w.Pid)
	}
}

// statusOf is the status of a worker that ended: the one it gave, or else how
// it ended. Without one given that is never a success: it did not get to the
// end of its work.
func (p parent) statusOf(w process, state *os.ProcessState) int {
	// The channel is nil once it is known that none was given.
	if w.status != nil {
		if status, given := <-w.status; given {
			return status
		}
	}
	if how, ok := state.Sys().(syscall.WaitStatus); ok && how.Signaled() {
		return endBy(how.Signal())
	}
	if code := state.ExitCode(); code != 0 {
		return code
	}
	p.say("the process that reads the host ended before its work did")
	return failed
}

// endBy ends this process as the signal that ended its worker ends one, so
// that a shell or a service manager sees what it would of owatch alone. It
// returns, with the status a shell gives for the signal, for one that Go does
// not let end it.
func endBy(s syscall.Signal) int {
	switch s {
	case syscall.SIGHUP, syscall.SIGINT, syscall.SIGTERM, syscall.SIGKILL:
		signal.Reset(s)
		if syscall.Kill(os.Getpid(), s) == nil {
			time.Sleep(delivery)
		}
	}
	return signaled + int(s)
}
