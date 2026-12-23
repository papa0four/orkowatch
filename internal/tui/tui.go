// internal/tui/tui.go

// Package tui draws owatch's terminal interface. Run shows a long scan's
// progress while it happens: which tasks are running, which have finished
// and with what result, the findings as they arrive, and the time elapsed.
// The work being shown knows nothing about the display; it reports through
// a Reporter and is otherwise unchanged, so the same work runs silently, or
// with plain progress lines, when there is no terminal to draw on. Browse
// opens a finished run's Report in the results browser: its sources as tabs
// of records, narrowed by filters and a search, records that lead to one
// another, and the full report. Everything either is given is made safe for
// the terminal before it is drawn.
package tui

import (
	"context"
	"errors"
	"fmt"
	"io"

	tea "charm.land/bubbletea/v2"

	"github.com/papa0four/orkowatch/internal/security/finding"
)

// The ways the work Run shows comes to an end.
const (
	// Finished means the work returned of its own accord with its deadline
	// not yet passed.
	Finished Ending = iota

	// Interrupted means the work was stopped before it returned: by the
	// operator from the display, by a signal that ended the display, or by
	// the caller. The work has returned by then, with whatever it finished.
	Interrupted

	// TimedOut means the deadline of the context Run was given had passed
	// when the work returned.
	TimedOut
)

type (
	// Ending is how the work Run showed came to an end. It is read at the
	// moment the work returns, so nothing a caller does with the results
	// afterward, such as showing them for as long as the operator reads,
	// is counted against the work's deadline.
	Ending uint8

	// Task is one unit of work the display has a row for. Skipped marks a
	// task the operator excluded: it keeps its row, so the display accounts
	// for everything the run could have done.
	Task struct {
		ID      string
		Label   string
		Skipped bool
	}

	// Finding is one finding as the live feed shows it.
	Finding struct {
		Severity string
		Title    string
	}

	// Outcome is how a task ended. Reason is shown under the task's row when
	// it gave no findings, each of its lines on a line of its own.
	Outcome struct {
		Result   finding.Result
		Reason   string
		Findings []Finding
	}

	// Reporter is how running work tells the display what it is doing. The
	// methods may be called from several goroutines at once.
	// Progress attaches a short note to a running task, such as how much it
	// has read; the latest note stays on the task's row.
	Reporter interface {
		Start(id string)
		Progress(id string, note string)
		Finish(id string, outcome Outcome)
	}

	// Options configures a run. Interactive selects the live display, which
	// needs a person at a terminal, on standard input and output, as
	// render.AtTerminal says. Without it, Lines receives one
	// plain line per task as it starts, or nothing when Lines is nil.
	// Verbose adds the live findings feed to the display.
	Options struct {
		Title       string
		Tasks       []Task
		Interactive bool
		Verbose     bool
		Lines       io.Writer
	}

	// programReporter forwards reports to a running display.
	programReporter struct {
		program *tea.Program
	}

	// lineReporter writes the plain progress lines used without a terminal.
	lineReporter struct {
		w      io.Writer
		labels map[string]string
	}
)

// Run calls work and shows its progress until it returns, and says how it
// ended. The context passed to work is canceled when the operator interrupts
// from the display or a signal ends it, and Run returns once work has. The
// ending is whichever came first, the work's return, its interrupt, or its
// deadline, so nothing that happens after the work has returned changes it.
// The error is work's own, or the display's, and the ending says nothing then.
func Run(ctx context.Context, opts Options, work func(context.Context, Reporter) error) (Ending, error) {
	if !opts.Interactive {
		return ended(ctx, newLineReporter(opts), work)
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	program := tea.NewProgram(newModel(opts, cancel))

	// The display ends when the work does: the work's goroutine sends the
	// message that makes the program quit, so by the time Run on the program
	// returns normally, workErr and ending have been written and are safe to
	// read.
	var workErr error
	var ending Ending
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		ending, workErr = ended(ctx, programReporter{program: program}, work)
		program.Send(workDoneMsg{})
	}()

	_, err := program.Run()

	// Whatever ended the display, the work is stopped and waited for before
	// Run returns, so nothing is left running behind it. After a normal end
	// the work has already returned and canceling it changes nothing.
	cancel()
	<-finished

	switch {
	case workErr != nil:
		return ending, workErr
	case err != nil && !errors.Is(err, tea.ErrInterrupted):
		return ending, fmt.Errorf("progress display: %w", err)
	default:
		// An interrupt signal ends the display with an error of its own, which
		// the ending already says where it stopped the work.
		return ending, nil
	}
}

// ended calls work under ctx and says how it ended, read from ctx the moment
// work returns: a context canceled by then, whatever canceled it, stopped the
// work, and one whose deadline passed first cut it short.
func ended(ctx context.Context, reporter Reporter, work func(context.Context, Reporter) error) (Ending, error) {
	err := work(ctx, reporter)
	switch {
	case ctx.Err() == nil:
		return Finished, err
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		return TimedOut, err
	default:
		return Interrupted, err
	}
}

func (r programReporter) Start(id string) {
	r.program.Send(taskStartedMsg{id: id})
}

func (r programReporter) Progress(id string, note string) {
	r.program.Send(taskProgressMsg{id: id, note: note})
}

func (r programReporter) Finish(id string, outcome Outcome) {
	r.program.Send(taskFinishedMsg{id: id, outcome: outcome})
}

// newLineReporter announces the skipped tasks at once, since nothing will
// ever start them, and returns the reporter that announces the rest.
func newLineReporter(opts Options) lineReporter {
	opts = opts.safe()
	r := lineReporter{w: opts.Lines, labels: make(map[string]string, len(opts.Tasks))}
	for _, task := range opts.Tasks {
		r.labels[task.ID] = task.Label
		if task.Skipped && r.w != nil {
			_, _ = fmt.Fprintf(r.w, "[*] Skipping %s...\n", task.Label) //nolint:errcheck // progress line; a failed write must not fail the scan
		}
	}
	return r
}

func (r lineReporter) Start(id string) {
	if r.w != nil {
		_, _ = fmt.Fprintf(r.w, "[*] Running %s...\n", r.labels[id]) //nolint:errcheck // progress line; a failed write must not fail the scan
	}
}

func (lineReporter) Progress(string, string) {}

func (lineReporter) Finish(string, Outcome) {}
