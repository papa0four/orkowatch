//go:build linux || darwin || freebsd || openbsd || netbsd

// internal/security/checker/scan_apart_unix.go

// The walk of served filesystems, which another owatch process makes. A read
// of a filesystem a program serves can wait where no signal ends it, and a
// process holding such a read cannot exit. The process that reports must not
// be that process, so it starts one to do the reading, takes what it found
// as it goes, and leaves it behind if it cannot end.

package checker

import (
	"cmp"
	"context"
	"encoding/gob"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"slices"
	"sync"
	"time"

	"github.com/papa0four/orkowatch/internal/fspath"
	"github.com/papa0four/orkowatch/internal/hostcmd"
	"github.com/papa0four/orkowatch/internal/treewalk"
)

// ApartCommand is the command owatch runs itself as to walk the served
// filesystems of a scan. It takes the scan root and writes what it finds to
// standard output for the owatch that started it, and is no use to anyone
// else.
const ApartCommand = "scan-apart"

// apartBeats is how many times in one bound the reader says it is alive when
// it has nothing else to say, so that a directory it is slow to read is not
// taken for a reader that has stopped.
const apartBeats = 3

type (
	// apartMessage is one thing the reader tells the owatch that started it:
	// what one entry or directory gave, nothing but that it is alive, or,
	// with Done, that the walk is over and how it ended.
	apartMessage struct {
		Found    *apartScan
		Err      string
		ReachErr string
		Done     bool
	}

	// apartScan, apartEntry, and apartLeft are fsScan, scanEntry, and
	// leftMount as they cross between the two processes, an error as its
	// text.
	apartScan struct {
		Suid       []apartEntry
		WorldWrite []apartEntry
		Unowned    []apartEntry
		Left       []apartLeft
		LookupErr  string
		Unasked    int
		Unreadable int
		Scanned    int
	}

	apartEntry struct {
		Path       string
		Mode       fs.FileMode
		UID        uint32
		GID        uint32
		UserKnown  bool
		GroupKnown bool
		Reach      reachability
	}

	apartLeft struct {
		Point  string
		Fstype string
		Detail string
		Reason leftReason
	}

	// apartEnd is how a walk by another process ended: why who holds root's
	// group could not be read there, and the reader's process where it had
	// not ended when it was left.
	apartEnd struct {
		reachErr error
		held     int
	}

	// apartReader walks the served filesystems of a scan of root and hands
	// collect what it finds.
	apartReader func(ctx context.Context, root string, collect func(fsScan)) (apartEnd, error)
)

// WalkApart walks the served filesystems of a scan of root and writes what
// it finds to out. It is the reader's side: each read is held to the bound
// here, so a filesystem that stops answering is given up on and reported
// like any other, and the walk ends whether or not this process then can.
func WalkApart(ctx context.Context, root string, out io.Writer) error {
	w := newFSWalk()
	to := newApartSender(out, w.bound)
	return to.end(w.walkApart(ctx, root, to), w.denied.failure())
}

// walkApart plans the scan of root as the owatch that asked did, and walks
// what that plan gives another process. A served root was left for this
// process to resolve, and where its links lead is what is walked.
func (w *fsWalk) walkApart(ctx context.Context, root string, to *apartSender) error {
	plan, err := planFor(ctx, root)
	if err != nil {
		return fmt.Errorf("the mount table could not be read: %w", err)
	}
	if plan.rootApart {
		if root, err = resolveRoot(ctx, root); err != nil {
			return err
		}
		if plan, err = planFor(ctx, root); err != nil {
			return fmt.Errorf("the mount table could not be read: %w", err)
		}
		plan.rootApart = true
	}
	w.plan = plan
	return w.walk(ctx, root, plan.apartPoints(root), func(found fsScan) {
		to.send(apartMessage{Found: found.apart()})
	})
}

// apartSender writes what a reader says, and a word that it is alive
// whenever the bound would otherwise pass without one. It says so from the
// start: the reads before the walk, of the mount table and of the root, can
// each take the bound too.
type apartSender struct {
	mu      sync.Mutex
	encoder *gob.Encoder
	err     error
	over    chan struct{}
	quiet   chan struct{}
}

func newApartSender(out io.Writer, bound time.Duration) *apartSender {
	to := &apartSender{encoder: gob.NewEncoder(out), over: make(chan struct{}), quiet: make(chan struct{})}
	go func() {
		defer close(to.quiet)
		beat := time.NewTicker(bound / apartBeats)
		defer beat.Stop()
		for {
			select {
			case <-to.over:
				return
			case <-beat.C:
				to.send(apartMessage{})
			}
		}
	}()
	return to
}

// send writes one message. A failure to write is kept for end to return.
func (to *apartSender) send(message apartMessage) {
	to.mu.Lock()
	defer to.mu.Unlock()
	to.err = errors.Join(to.err, to.encoder.Encode(message))
}

// end says how the walk ended, and returns only a failure to write: how the
// walk went is in what was written.
func (to *apartSender) end(walkErr, reachErr error) error {
	close(to.over)
	<-to.quiet
	to.send(apartMessage{Done: true, Err: errText(walkErr), ReachErr: errText(reachErr)})
	return to.err
}

// readApart starts another owatch to walk the served filesystems of a scan
// of root, and takes what it finds.
func readApart(ctx context.Context, root string, collect func(fsScan)) (apartEnd, error) {
	self, err := os.Executable()
	if err != nil {
		return apartEnd{}, fmt.Errorf("the reader of served filesystems could not be started: %w", err)
	}
	reader, err := hostcmd.Start(self, ApartCommand, root)
	if err != nil {
		return apartEnd{}, fmt.Errorf("the reader of served filesystems could not be started: %w", err)
	}

	end, err := takeApart(ctx, treewalk.ReadBound, reader.Out, collect)
	if !reader.Leave() {
		end.held = reader.PID()
	}
	if err == nil {
		return end, nil
	}
	if said := reader.Complaint(); said != "" {
		err = fmt.Errorf("%w: %s", err, said)
	}
	return end, fmt.Errorf("the reader of served filesystems: %w", err)
}

// takeApart takes what a reader says until it says it is done, handing
// collect each thing it found. The reader is held to bound for each thing it
// says: one that goes quiet, or ends before it says it is done, is a walk
// that did not complete, and nothing it says afterward is taken.
func takeApart(ctx context.Context, bound time.Duration, said io.Reader, collect func(fsScan)) (apartEnd, error) {
	var taking sync.Mutex
	open := true
	last, answered := treewalk.Within(ctx, bound, func(alive func()) apartMessage {
		decoder := gob.NewDecoder(said)
		for {
			var message apartMessage
			if err := decoder.Decode(&message); err != nil {
				return apartMessage{Err: fmt.Sprintf("it ended before its walk did: %v", err)}
			}
			alive()
			taking.Lock()
			if open && message.Found != nil {
				collect(message.Found.scan())
			}
			taking.Unlock()
			if message.Done {
				return message
			}
		}
	})
	taking.Lock()
	open = false
	taking.Unlock()

	end := apartEnd{reachErr: textErr(last.ReachErr)}
	switch {
	case !answered:
		return end, cmp.Or(ctx.Err(), fmt.Errorf("it said nothing for %s", bound))
	case last.Err != "":
		return end, errors.New(last.Err)
	}
	return end, nil
}

// apartPoints returns the points of a scan of root that another process
// walks: the root where its own filesystem is served, and each served
// filesystem beneath it.
func (p *scanPlan) apartPoints(root string) []string {
	if p.rootApart {
		return append([]string{root}, p.apart...)
	}
	return p.apart
}

// herePoints returns the points of a scan of root that this process walks.
func (p *scanPlan) herePoints(root string) []string {
	if p.rootApart {
		return p.starts
	}
	return append([]string{root}, p.starts...)
}

// keepsOff reports whether path lies on a filesystem this process must not
// read: one the scan leaves out, or one another process walks. A mount left
// out only because its files are walked elsewhere is not one.
func (p *scanPlan) keepsOff(path string) bool {
	if slices.ContainsFunc(p.apart, func(point string) bool { return fspath.Within(path, point) }) {
		return true
	}
	return slices.ContainsFunc(p.left, func(l leftMount) bool { return l.reason != leftSame && fspath.Within(path, l.point) })
}

// errText is an error's text, and empty for none.
func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// textErr is the error a text was, and none for empty.
func textErr(text string) error {
	if text == "" {
		return nil
	}
	return errors.New(text)
}

// apart returns the scan as it crosses to the owatch that asked for it.
func (s fsScan) apart() *apartScan {
	entries := func(found []scanEntry) []apartEntry {
		sent := make([]apartEntry, 0, len(found))
		for _, e := range found {
			sent = append(sent, apartEntry{
				Path: e.path, Mode: e.mode, UID: e.uid, GID: e.gid,
				UserKnown: e.userKnown, GroupKnown: e.groupKnown, Reach: e.reach,
			})
		}
		return sent
	}
	left := make([]apartLeft, 0, len(s.left))
	for _, l := range s.left {
		left = append(left, apartLeft{Point: l.point, Fstype: l.fstype, Detail: l.detail, Reason: l.reason})
	}
	return &apartScan{
		Suid: entries(s.suid), WorldWrite: entries(s.worldWrite), Unowned: entries(s.unowned), Left: left,
		LookupErr: errText(s.lookupErr), Unasked: s.unasked, Unreadable: s.unreadable, Scanned: s.scanned,
	}
}

// scan returns what crossed as the scan it was.
func (a *apartScan) scan() fsScan {
	entries := func(sent []apartEntry) []scanEntry {
		var found []scanEntry
		for _, e := range sent {
			found = append(found, scanEntry{
				path: e.Path, mode: e.Mode, uid: e.UID, gid: e.GID,
				userKnown: e.UserKnown, groupKnown: e.GroupKnown, reach: e.Reach,
			})
		}
		return found
	}
	var left []leftMount
	for _, l := range a.Left {
		left = append(left, leftMount{point: l.Point, fstype: l.Fstype, detail: l.Detail, reason: l.Reason})
	}
	return fsScan{
		suid: entries(a.Suid), worldWrite: entries(a.WorldWrite), unowned: entries(a.Unowned), left: left,
		lookupErr: textErr(a.LookupErr), unasked: a.Unasked, unreadable: a.Unreadable, scanned: a.Scanned,
	}
}
