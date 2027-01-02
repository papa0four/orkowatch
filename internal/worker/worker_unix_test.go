//go:build linux || freebsd || openbsd || netbsd

// internal/worker/worker_unix_test.go

package worker

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

const (
	// parentArg has the test binary run as owatch does where a mount is
	// risky, with what follows it as the arguments.
	parentArg = "parent"

	// gaveStatus is a status no failure of the test binary gives.
	gaveStatus = 7

	// patience is the longest a test waits for what is to happen at once.
	patience = 15 * time.Second

	// The waits of quick, in place of those owatch runs with: each long
	// enough to tell apart on a machine that is busy, and short enough to
	// wait out.
	quickEnds    = 300 * time.Millisecond
	quickStops   = 3 * time.Second
	quickRepeats = 500 * time.Millisecond

	// soon is a gap within quickRepeats that the kernel still keeps two
	// signals apart over, and after is one past it.
	soon  = quickRepeats / 5
	after = 2 * quickRepeats

	// held is how long a test's stand-in for a process that is held stays,
	// past every wait of a test, and poll how often it looks whether to.
	held = 2 * patience
	poll = 20 * time.Millisecond

	// drained is how long the rest of a pipe a worker may still hold is read
	// for.
	drained = 100 * time.Millisecond

	// leeway is how much later than a bound a busy machine may end a parent.
	leeway = 2 * time.Second
)

// left is how many seconds the program a worker leaves running stays, which
// is held.
var left = strconv.Itoa(int(held / time.Second))

// quick is a parent whose waits a test can wait out.
var quick = parent{
	risky: func() bool { return true }, said: os.Stderr,
	ends: quickEnds, stops: quickStops, repeats: quickRepeats,
}

// TestMain runs the binary as a parent or as its worker when it is started as
// one. A worker whose work is "held" stays after it has given its status, for
// as long as the file named after it is there.
func TestMain(m *testing.M) {
	if len(os.Args) < 2 || os.Args[1] != parentArg && os.Args[1] != command {
		// A signal the tests were started to ignore, as under nohup, would be
		// ignored by what they start. One that is caught here is not.
		for _, s := range stops {
			if signal.Ignored(s) {
				signal.Notify(make(chan os.Signal, 1), s)
			}
		}
		os.Exit(m.Run())
	}
	args := os.Args[1:]
	if args[0] == parentArg {
		args = args[1:]
	}
	status := quick.run(args, work)
	if len(args) > 2 && args[0] == command && args[1] == "held" {
		stay(args[2])
	}
	os.Exit(status)
}

// stay waits for as long as the file at path is there.
func stay(path string) {
	for end := time.Now().Add(held); time.Now().Before(end); time.Sleep(poll) {
		if _, err := os.Stat(path); err != nil {
			return
		}
	}
}

// work is what the worker of a test does, by its first argument.
func work(args []string) int {
	switch args[0] {
	case "report":
		in, _ := io.ReadAll(os.Stdin) //nolint:errcheck // what was read is what the test compares
		fmt.Printf("%s read %q", strings.Join(args, " "), in)
		fmt.Fprint(os.Stderr, "a warning")
	case "held":
		fmt.Print("the report")
	case "exit":
		os.Exit(0)
	case "fail":
		os.Exit(gaveStatus)
	case "killed":
		_ = syscall.Kill(os.Getpid(), syscall.SIGKILL) //nolint:errcheck // the test fails if it did not
		time.Sleep(patience)
	case "orphan":
		// A program left running must not keep the pipe open.
		sleep := exec.Command("/bin/sleep", left) // #nosec G204 -- a wait the test states
		_ = sleep.Start()                         //nolint:errcheck // the test fails if it did not
		os.Exit(0)
	case "wait":
		fmt.Println("waiting")
		stay(args[1])
	case "deaf":
		signal.Ignore(syscall.SIGTERM)
		fmt.Println("waiting")
		stay(args[1])
	case "restore":
		asked := make(chan os.Signal, 1)
		signal.Notify(asked, syscall.SIGTERM)
		fmt.Println("waiting")
		<-asked
		fmt.Println("restored")
	}
	return gaveStatus
}

// ran is a parent that was started.
type ran struct {
	*exec.Cmd
	out  *bytes.Buffer
	said *bytes.Buffer
}

// parentOf starts the test binary as a parent, by the shell where before is
// what the shell does first.
func parentOf(t *testing.T, before string, args ...string) ran {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	line := append([]string{self, parentArg}, args...)
	if before != "" {
		line = append([]string{"/bin/sh", "-c", before + `; exec "$@"`, "sh"}, line...)
	}
	r := ran{Cmd: exec.Command(line[0], line[1:]...), out: new(bytes.Buffer), said: new(bytes.Buffer)} // #nosec G204 -- the test binary
	r.Stdin, r.Stderr = strings.NewReader("what was typed"), r.said
	return r
}

// run runs the parent to its end. Its output is a file and not a pipe of the
// test's, which would wait for a held worker too.
func (r ran) run(t *testing.T) *os.ProcessState {
	t.Helper()
	out, err := os.Create(filepath.Join(t.TempDir(), "out"))
	if err != nil {
		t.Fatal(err)
	}
	said, err := os.Create(out.Name() + ".said")
	if err != nil {
		t.Fatal(err)
	}
	r.Stdout, r.Stderr = out, said
	if err := r.Run(); err != nil && !errors.As(err, new(*exec.ExitError)) {
		t.Fatal(err)
	}
	for file, into := range map[*os.File]*bytes.Buffer{out: r.out, said: r.said} {
		text, err := os.ReadFile(file.Name())
		if err != nil {
			t.Fatal(err)
		}
		into.Write(text)
	}
	return r.ProcessState
}

// mark is a file that is there until the test is over.
func mark(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "mark")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// The worker has the input, the output, and the arguments of the process that
// started it, and its status is that process's.
func TestWorkerStandsInForItsParent(t *testing.T) {
	r := parentOf(t, "", "report", "--as", "asked")
	state := r.run(t)
	if want := `report --as asked read "what was typed"`; r.out.String() != want || r.said.String() != "a warning" {
		t.Errorf("printed %q and %q, want %q and a warning", r.out, r.said, want)
	}
	if state.ExitCode() != gaveStatus {
		t.Errorf("exited with %d, want %d", state.ExitCode(), gaveStatus)
	}
}

// Without a risky mount the work is done here, and no process is started.
func TestNoWorkerWithoutARisk(t *testing.T) {
	p := quick
	p.risky = func() bool { return false }
	var by int
	if status := p.run([]string{"x"}, func(args []string) int { by = os.Getpid(); return len(args) }); status != 1 || by != os.Getpid() {
		t.Errorf("status %d from process %d, want 1 from %d", status, by, os.Getpid())
	}
}

// The argument a worker is started with means nothing without its pipe: it
// reaches the work, for the commands to refuse, and what follows it is not
// done.
func TestWorkerArgumentWithoutThePipe(t *testing.T) {
	r := parentOf(t, "exec 3>&-", command, "report")
	if state := r.run(t); state.ExitCode() != gaveStatus || r.out.Len() != 0 {
		t.Errorf("ended with %v printing %q, want the work to be given the argument", state, r.out)
	}
}

// A worker that is held does not hold its parent, which ends with the status
// it was given and names the worker, nor whoever reads the output, which ends
// before the worker does.
func TestHeldWorkerIsLeftAndNamed(t *testing.T) {
	r := parentOf(t, "", "held", mark(t))
	read, write, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	said, err := os.Create(filepath.Join(t.TempDir(), "said"))
	if err != nil {
		t.Fatal(err)
	}
	r.Stdout, r.Stderr = write, said
	began := time.Now()
	if err := errors.Join(r.Start(), write.Close()); err != nil {
		t.Fatal(err)
	}
	printed, err := io.ReadAll(read)
	if err != nil || string(printed) != "the report" {
		t.Errorf("read %q, %v", printed, err)
	}
	_ = r.Wait() //nolint:errcheck // its status is compared
	if took := time.Since(began); r.ProcessState.ExitCode() != gaveStatus || took > patience {
		t.Errorf("ended with %v after %s, want status %d at once", r.ProcessState, took, gaveStatus)
	}
	named, err := os.ReadFile(said.Name())
	if err != nil || !strings.Contains(string(named), "is held by a filesystem that does not answer") {
		t.Errorf("said %q, %v, want the worker named", named, err)
	}
}

// A worker can end before the status it gave is looked at. It is still the one
// that counts, a success included.
func TestStatusOfAWorkerSeenToEndFirst(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	done := exec.Command(self, "-test.run=^$") // #nosec G204 -- the test binary
	if err := done.Run(); err != nil {
		t.Fatal(err)
	}
	for _, want := range []int{0, gaveStatus} {
		given := make(chan int, 1)
		given <- want
		if status := quick.statusOf(process{status: given}, done.ProcessState); status != want {
			t.Errorf("status %d, want the %d it gave", status, want)
		}
	}
}

// A worker that ends without giving a status is never a success.
func TestWorkerThatGivesNoStatus(t *testing.T) {
	for what, want := range map[string]int{"exit": failed, "orphan": failed, "fail": gaveStatus} {
		r := parentOf(t, "", what)
		began := time.Now()
		if state := r.run(t); state.ExitCode() != want || time.Since(began) > patience {
			t.Errorf("%s: %v after %s, want status %d", what, state, time.Since(began), want)
		}
		if said := strings.Contains(r.said.String(), "ended before its work did"); said != (want == failed) {
			t.Errorf("%s: said %q", what, r.said)
		}
	}
	r := parentOf(t, "", "killed")
	if how := r.run(t).Sys().(syscall.WaitStatus); !how.Signaled() || how.Signal() != syscall.SIGKILL {
		t.Errorf("a worker that was killed: the parent ended with %v, want it killed", how)
	}
}

// signalling starts a parent, waits until its worker is at work, sends each
// signal with a pause before it, and returns how the parent ended, after how
// long, and what was printed.
func signalling(t *testing.T, before, what string, pause time.Duration, signals ...syscall.Signal) (how syscall.WaitStatus, took time.Duration, printed, said string) {
	t.Helper()
	r := parentOf(t, before, what, mark(t))
	read, write, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	complaint, err := os.Create(filepath.Join(t.TempDir(), "said"))
	if err != nil {
		t.Fatal(err)
	}
	r.Stdout, r.Stderr = write, complaint
	if err := errors.Join(r.Start(), write.Close()); err != nil {
		t.Fatal(err)
	}
	ready := make([]byte, len("waiting\n"))
	if _, err := io.ReadFull(read, ready); err != nil {
		t.Fatal(err)
	}
	began := time.Now()
	for i, s := range signals {
		if i > 0 {
			time.Sleep(pause)
		}
		if err := r.Process.Signal(s); err != nil {
			t.Fatal(err)
		}
	}
	_ = r.Wait() //nolint:errcheck // how it ended is returned
	took = time.Since(began)
	// Only what is there: a worker left behind may hold the pipe.
	if err := read.SetReadDeadline(time.Now().Add(drained)); err != nil {
		t.Fatal(err)
	}
	rest, _ := io.ReadAll(read) //nolint:errcheck // it ends with the deadline where a worker is left
	text, err := os.ReadFile(complaint.Name())
	if err != nil {
		t.Fatal(err)
	}
	return r.ProcessState.Sys().(syscall.WaitStatus), took, string(rest), string(text)
}

// A request to end reaches the worker, and the parent ends as the worker did:
// by the signal, or with the status of one that put things right first.
func TestStopIsPassedOn(t *testing.T) {
	for _, s := range []syscall.Signal{syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP} {
		if how, took, _, _ := signalling(t, "", "wait", 0, s); !how.Signaled() || how.Signal() != s || took > quick.stops {
			t.Errorf("%v: ended with %v after %s, want the signal, at once", s, how, took)
		}
	}
	how, _, printed, _ := signalling(t, "", "restore", 0, syscall.SIGTERM)
	if how.ExitStatus() != gaveStatus || printed != "restored\n" {
		t.Errorf("a worker that restores: %v, %q, want its status", how, printed)
	}
}

// A worker that does not end when asked is given the time of one read, and no
// longer than until a second request. The same request sent twice within
// moments, as timeout can send it, is one. The kernel makes one of two sent
// with nothing between them, so they are a little apart here.
func TestStopOfAHeldWorker(t *testing.T) {
	how, took, _, said := signalling(t, "", "deaf", 0, syscall.SIGTERM)
	if how.Signal() != syscall.SIGTERM || took < quick.stops || took > quick.stops+leeway || !strings.Contains(said, "is held") {
		t.Errorf("one request: %v after %s saying %q, want it ended after %s", how, took, said, quick.stops)
	}
	if how, took, _, _ := signalling(t, "", "deaf", soon, syscall.SIGTERM, syscall.SIGTERM); how.Signal() != syscall.SIGTERM || took < quick.stops {
		t.Errorf("one sent twice: %v after %s, want it taken for one", how, took)
	}
	if how, took, _, _ := signalling(t, "", "deaf", after, syscall.SIGTERM, syscall.SIGTERM); how.Signal() != syscall.SIGTERM || took >= quick.stops {
		t.Errorf("a second request: %v after %s, want it ended before %s", how, took, quick.stops)
	}
}

// A signal owatch was started to ignore, as nohup does, ends neither process.
func TestIgnoredSignalStaysIgnored(t *testing.T) {
	how, took, _, _ := signalling(t, "trap '' HUP", "wait", after, syscall.SIGHUP, syscall.SIGTERM)
	if how.Signal() != syscall.SIGTERM || took < after {
		t.Errorf("ended with %v after %s, want the termination to have ended it", how, took)
	}
}

// What starts a worker is the type alone, whatever program is named after it,
// and a type that only begins like one does not.
func TestRisksName(t *testing.T) {
	for _, known := range host.types {
		if !host.names(known) || !host.names(known+".program") {
			t.Errorf("%s does not start a worker", known)
		}
		if host.names(known + "ctl") {
			t.Errorf("%sctl starts a worker", known)
		}
	}
	for _, fstype := range []string{"", "tmpfs", "ext4", "ufs", "ffs", "zfs"} {
		if host.names(fstype) {
			t.Errorf("%q starts a worker", fstype)
		}
	}
}
