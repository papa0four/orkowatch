//go:build linux || darwin || freebsd || openbsd || netbsd

// internal/security/checker/scan_apart_unix_test.go

package checker

import (
	"bytes"
	"context"
	"encoding/gob"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/papa0four/orkowatch/internal/security/finding"
	"github.com/papa0four/orkowatch/internal/security/registry"
)

// A scan crosses between the two processes with nothing of it lost. The
// counts of fields hold the two shapes together: a field added to what is
// scanned and not to what crosses fails here.
func TestApartScanCrossesWhole(t *testing.T) {
	entry := func(path string) scanEntry {
		return scanEntry{path: path, mode: os.ModeSetuid | 0o755, uid: 7, gid: 8, userKnown: true, groupKnown: true, reach: reachRootOnly}
	}
	sent := fsScan{
		suid:       []scanEntry{entry("/a")},
		worldWrite: []scanEntry{entry("/b"), entry("/c")},
		unowned:    []scanEntry{entry("/d")},
		left:       []leftMount{{point: "/mnt", fstype: "oddfs", detail: "why", reason: leftStalled}},
		lookupErr:  errors.New("no name service"),
		unasked:    2,
		unreadable: 3,
		scanned:    4,
	}

	var wire bytes.Buffer
	if err := gob.NewEncoder(&wire).Encode(apartMessage{Found: sent.apart()}); err != nil {
		t.Fatal(err)
	}
	var message apartMessage
	if err := gob.NewDecoder(&wire).Decode(&message); err != nil {
		t.Fatal(err)
	}
	got := message.Found.scan()
	if got.lookupErr == nil || got.lookupErr.Error() != sent.lookupErr.Error() {
		t.Errorf("the lookup error crossed as %v, want %v", got.lookupErr, sent.lookupErr)
	}
	got.lookupErr, sent.lookupErr = nil, nil
	if !reflect.DeepEqual(got, sent) {
		t.Errorf("crossed as\n%+v\nwant\n%+v", got, sent)
	}

	for _, pair := range []struct{ scanned, crosses any }{
		{scanEntry{}, apartEntry{}},
		{leftMount{}, apartLeft{}},
	} {
		if a, b := reflect.TypeOf(pair.scanned).NumField(), reflect.TypeOf(pair.crosses).NumField(); a != b {
			t.Errorf("%T has %d fields and %T, which crosses for it, %d", pair.scanned, a, pair.crosses, b)
		}
	}
	// What a walk finds as it goes: the table's and the reach judge's errors
	// and the process held are of the whole scan, and cross at its end or
	// not at all.
	const ofTheWholeScan = 3
	if a, b := reflect.TypeOf(fsScan{}).NumField()-ofTheWholeScan, reflect.TypeOf(apartScan{}).NumField(); a != b {
		t.Errorf("a walk finds %d fields of fsScan and %d cross", a, b)
	}
}

// apartTree is a directory holding a file every account can change.
func apartTree(t *testing.T) (root, open string) {
	t.Helper()
	root = t.TempDir()
	open = filepath.Join(root, "sub", "open")
	if err := os.Mkdir(filepath.Dir(open), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(open, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(open, 0o666); err != nil { // #nosec G302 -- the finding the test plants
		t.Fatal(err)
	}
	return root, open
}

// sendWalk walks from points as a reader does, writing to out.
func sendWalk(w *fsWalk, root string, points []string, out io.Writer) error {
	to := newApartSender(out, w.bound)
	err := w.walk(context.Background(), root, points, func(found fsScan) {
		to.send(apartMessage{Found: found.apart()})
	})
	return to.end(err, w.denied.failure())
}

// A reader says it is alive from before its walk begins, and stops saying so
// once it has said how the walk ended.
func TestApartSenderSaysItIsAlive(t *testing.T) {
	reads, writes := io.Pipe()
	to := newApartSender(writes, stallBound)
	go func() {
		time.Sleep(2 * stallBound)
		_ = to.end(errors.New("resolve scan root /gone: no answer"), nil) //nolint:errcheck // a pipe's write end takes it
		_ = writes.Close()                                                //nolint:errcheck // a pipe's write end closes without one
	}()

	decoder := gob.NewDecoder(reads)
	var beats int
	for {
		var message apartMessage
		if err := decoder.Decode(&message); err != nil {
			t.Fatalf("the reader's words ended with %v before it said it was done", err)
		}
		if message.Done {
			if message.Err != "resolve scan root /gone: no answer" {
				t.Errorf("it ended saying %q", message.Err)
			}
			break
		}
		beats++
	}
	if beats < apartBeats {
		t.Errorf("it said it was alive %d times in two bounds, want at least %d", beats, apartBeats)
	}
	var after apartMessage
	if err := decoder.Decode(&after); !errors.Is(err, io.EOF) {
		t.Errorf("after it was done it said %+v, %v", after, err)
	}
}

// What the reader's walk finds arrives at the owatch that asked, through
// what the one writes and the other reads.
func TestWalkCrossesFromReader(t *testing.T) {
	root, open := apartTree(t)
	reads, writes := io.Pipe()
	sent := make(chan error, 1)
	go func() {
		w := newFSWalk()
		sent <- sendWalk(w, root, []string{root}, writes)
		_ = writes.Close() //nolint:errcheck // a pipe's write end closes without one
	}()

	var scan fsScan
	end, err := takeApart(context.Background(), stallBound, reads, scan.merge)
	if err != nil || end.reachErr != nil || end.held != 0 {
		t.Fatalf("took %+v, %v, want a walk that ended well", end, err)
	}
	if err := <-sent; err != nil {
		t.Fatal(err)
	}
	if scan.scanned != 3 || len(scan.worldWrite) != 1 || scan.worldWrite[0].path != open {
		t.Errorf("scanned %d entries and found %+v, want 3 and %s", scan.scanned, scan.worldWrite, open)
	}
}

// A filesystem that stops answering the reader is given up on there and named
// here, and the reader's word that it is alive keeps it from being taken for
// one that stopped while it waits the bound out.
func TestReaderGivesUpOnAFilesystemAndIsNotGivenUpOn(t *testing.T) {
	w, root, point := stalling(t)
	reads, writes := io.Pipe()
	go func() {
		_ = sendWalk(w, root, []string{root, point}, writes) //nolint:errcheck // told by what crosses
		_ = writes.Close()                                   //nolint:errcheck // a pipe's write end closes without one
	}()

	var scan fsScan
	if _, err := takeApart(context.Background(), stallBound, reads, scan.merge); err != nil {
		t.Fatalf("the reader was given up on while it waited on a filesystem: %v", err)
	}
	if len(scan.left) != 1 || scan.left[0].point != point || scan.left[0].reason != leftStalled {
		t.Errorf("left %+v, want %s given up on", scan.left, point)
	}
}

// said returns what a reader wrote as the owatch that started it reads it.
func said(t *testing.T, messages ...apartMessage) io.Reader {
	t.Helper()
	var wire bytes.Buffer
	encoder := gob.NewEncoder(&wire)
	for _, message := range messages {
		if err := encoder.Encode(message); err != nil {
			t.Fatal(err)
		}
	}
	return &wire
}

func TestTakeApartOfAReaderThatFails(t *testing.T) {
	found := apartMessage{Found: (fsScan{scanned: 2}).apart()}
	tests := []struct {
		name      string
		said      io.Reader
		wantErr   string
		wantReach string
	}{
		{"ended early", said(t, found), "it ended before its walk did", ""},
		{"said nothing it could read", strings.NewReader("not a walk"), "it ended before its walk did", ""},
		{"its walk failed", said(t, found, apartMessage{Done: true, Err: "stat scan root /gone: no such file"}), "stat scan root /gone", ""},
		{"ended well", said(t, found, apartMessage{Done: true, ReachErr: "no group file"}), "", "no group file"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var scan fsScan
			end, err := takeApart(context.Background(), stallBound, tt.said, scan.merge)
			if (err == nil) != (tt.wantErr == "") || (err != nil && !strings.Contains(err.Error(), tt.wantErr)) {
				t.Errorf("took with %v, want an error holding %q", err, tt.wantErr)
			}
			if got := errText(end.reachErr); got != tt.wantReach {
				t.Errorf("the reach error is %q, want %q", got, tt.wantReach)
			}
			// What it found before it failed is kept: the walk is reported
			// as one that did not complete, and not as one that found
			// nothing.
			if tt.name != "said nothing it could read" && scan.scanned != 2 {
				t.Errorf("scanned %d, want the 2 it found first", scan.scanned)
			}
		})
	}
}

// A reader that goes quiet is given up on, and what it says afterward is not
// taken.
func TestTakeApartGivesUpOnAQuietReader(t *testing.T) {
	reads, writes := io.Pipe()
	defer writes.Close() //nolint:errcheck // a pipe's write end closes without one

	var scan fsScan
	began := time.Now()
	_, err := takeApart(context.Background(), stallBound, reads, scan.merge)
	if err == nil || !strings.Contains(err.Error(), "it said nothing for "+stallBound.String()) {
		t.Fatalf("took with %v after %s, want it given up on", err, time.Since(began))
	}

	late := gob.NewEncoder(writes)
	if err := late.Encode(apartMessage{Found: (fsScan{scanned: 9}).apart()}); err != nil {
		t.Fatal(err)
	}
	if err := late.Encode(apartMessage{Done: true}); err != nil {
		t.Fatal(err)
	}
	if scan.scanned != 0 {
		t.Errorf("took %d entries from a reader after giving up on it", scan.scanned)
	}
}

func TestTakeApartEndsWithItsContext(t *testing.T) {
	reads, writes := io.Pipe()
	defer writes.Close() //nolint:errcheck // a pipe's write end closes without one
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	if _, err := takeApart(ctx, time.Hour, reads, func(fsScan) {}); !errors.Is(err, context.Canceled) {
		t.Errorf("took with %v, want the cancellation", err)
	}
}

// The scan walks what its plan gives this process and hands the rest to the
// reader: what both found is one scan.
func TestScanPlannedWalksHereAndApart(t *testing.T) {
	root, open := apartTree(t)
	point := filepath.Join(root, "served")
	if err := os.Mkdir(point, 0o755); err != nil {
		t.Fatal(err)
	}
	reachErr := errors.New("no group file")
	var asked []string
	reader := func(_ context.Context, root string, collect func(fsScan)) (apartEnd, error) {
		asked = append(asked, root)
		collect(fsScan{suid: []scanEntry{{path: filepath.Join(point, "tool")}}, scanned: 5})
		return apartEnd{reachErr: reachErr, held: 4242}, nil
	}
	planned := func(plan scanPlan) *fsWalk {
		w := newFSWalk()
		w.plan = plan
		return w
	}
	stops := map[string]struct{}{point: {}}

	var progress int
	p := &UnixPermissionChecker{apart: reader, progress: func(scanned int) { progress = scanned }}
	scan, err := p.scanPlanned(context.Background(), root, planned(scanPlan{apart: []string{point}, stops: stops}))
	if err != nil {
		t.Fatal(err)
	}
	// The root, sub, and the file here, and the five the reader counted. The
	// served mount point is the reader's to count.
	if scan.scanned != 8 || progress != 8 || len(scan.worldWrite) != 1 || scan.worldWrite[0].path != open ||
		len(scan.suid) != 1 || scan.held != 4242 || !errors.Is(scan.reachErr, reachErr) {
		t.Errorf("scan = %+v with progress %d, want both walks in it, the reader held, and its reach error", scan, progress)
	}
	if len(asked) != 1 || asked[0] != root {
		t.Errorf("the reader was asked for %v, want the scan root once", asked)
	}

	// A served root is the reader's alone, and nothing of it is read here.
	asked = nil
	scan, err = p.scanPlanned(context.Background(), root, planned(scanPlan{rootApart: true, stops: stops}))
	if err != nil || scan.scanned != 5 || len(scan.worldWrite) != 0 || len(asked) != 1 {
		t.Errorf("a served root: %d scanned, %d found here, reader asked %d times, %v; want the reader's 5 alone",
			scan.scanned, len(scan.worldWrite), len(asked), err)
	}

	// With nothing served, no reader is started.
	asked = nil
	if _, err := p.scanPlanned(context.Background(), root, planned(scanPlan{stops: stops})); err != nil || len(asked) != 0 {
		t.Errorf("with nothing served the reader was asked %d times, %v", len(asked), err)
	}

	// A reader that fails is a scan that did not complete, with what this
	// process found kept.
	p.apart = func(context.Context, string, func(fsScan)) (apartEnd, error) {
		return apartEnd{}, errors.New("the reader of served filesystems: it ended before its walk did")
	}
	scan, err = p.scanPlanned(context.Background(), root, planned(scanPlan{apart: []string{point}, stops: stops}))
	if err == nil || len(scan.worldWrite) != 1 {
		t.Errorf("a failed reader: %v with %d found here, want an error and the finding kept", err, len(scan.worldWrite))
	}
	linux := registry.OSContext{Platform: registry.PlatformLinux, Families: []registry.Distro{registry.DistroGeneric}}
	r := newReport(checkIdentity{osCtx: linux})
	reportScan(r, scan, err)
	if got := conditions(r)[ruleSetID]; got.Result != finding.ResultError || !strings.Contains(got.Reason, "it ended before its walk did") {
		t.Errorf("setuid rule = %s (%s), want an error saying the reader failed", got.Result, got.Reason)
	}
	if got := conditions(r)[ruleWorldWritable]; got.Result != finding.ResultFail {
		t.Errorf("world-writable rule = %s, want the finding this process made", got.Result)
	}
}

// A reader that could not be ended is named with its process, since it stays
// until the filesystem holding it is unmounted.
func TestReportScanNamesAReaderLeftBehind(t *testing.T) {
	linux := registry.OSContext{Platform: registry.PlatformLinux, Families: []registry.Distro{registry.DistroGeneric}}
	r := newReport(checkIdentity{osCtx: linux})
	reportScan(r, fsScan{scanned: 1, held: 4242}, nil)
	details := strings.Join(r.finish(context.Background()).Details, "\n")
	if want := "could not be ended (process 4242); it ends when that filesystem is unmounted"; !strings.Contains(details, want) {
		t.Errorf("the report lacks %q:\n%s", want, details)
	}

	r = newReport(checkIdentity{osCtx: linux})
	reportScan(r, fsScan{scanned: 1}, nil)
	if details := strings.Join(r.finish(context.Background()).Details, "\n"); strings.Contains(details, "could not be ended") {
		t.Errorf("a scan whose reader ended names one left behind:\n%s", details)
	}
}

// A scan root on a served filesystem is taken as it was named, with nothing
// of it read here: a link in it is left for the reader to resolve. Any other
// root is resolved.
func TestEffectiveRootOfAServedRoot(t *testing.T) {
	dir := t.TempDir()
	real, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(real, "link")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}

	for served, want := range map[bool]string{true: link, false: real} {
		p := &UnixPermissionChecker{scanRoot: link, served: func(_ context.Context, path string) (string, bool) {
			return path, served
		}}
		if got, err := p.effectiveRoot(context.Background()); err != nil || got != want {
			t.Errorf("served %t: the root is %q, %v, want %q", served, got, err, want)
		}
	}

	// What the host's own mount table says of a directory that is not on one.
	if named, served := servedRoot(context.Background(), real); served || named != real {
		t.Errorf("servedRoot(%s) = %q, %t, want it not served", real, named, served)
	}
}

func TestScanRootAccessible(t *testing.T) {
	dir := t.TempDir()
	if err := ScanRootAccessible(context.Background(), dir); err != nil {
		t.Errorf("a directory that is there: %v", err)
	}
	err := ScanRootAccessible(context.Background(), filepath.Join(dir, "gone"))
	if err == nil || !strings.HasPrefix(err.Error(), "path is not accessible: ") || !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a path that is not there: %v, want it named not accessible", err)
	}
	ended, cancel := context.WithCancel(context.Background())
	cancel()
	if err := ScanRootAccessible(ended, dir); !errors.Is(err, context.Canceled) || strings.Contains(err.Error(), "did not answer") {
		t.Errorf("a run that was canceled: %v, want it to say so and not that the path did not answer", err)
	}
}

// A FUSE mount nothing could judge leaves each scan rule that found nothing
// without a pass, and one kept to the account that mounted it does not: no
// other account, root among them, can reach what is on it.
func TestReportScanOfFUSEMounts(t *testing.T) {
	linux := registry.OSContext{Platform: registry.PlatformLinux, Families: []registry.Distro{registry.DistroGeneric}}
	r := newReport(checkIdentity{osCtx: linux})
	reportScan(r, fsScan{scanned: 1, left: []leftMount{{point: "/run/user/1000/doc", fstype: "fuse.portal", reason: leftPrivate}}}, nil)
	details := strings.Join(r.finish(context.Background()).Details, "\n")
	if want := "[*] Not walked, only the account that mounted it can reach it: /run/user/1000/doc (fuse.portal)"; !strings.Contains(details, want) {
		t.Errorf("the report lacks %q:\n%s", want, details)
	}
	if got := conditions(r)[ruleSetID].Result; got != finding.ResultPass {
		t.Errorf("setuid rule = %s with only a private mount left out, want pass", got)
	}

	r = newReport(checkIdentity{osCtx: linux})
	reportScan(r, fsScan{scanned: 1, left: []leftMount{{point: "/mnt/bind", fstype: "fuse", reason: leftFUSE}}}, nil)
	details = strings.Join(r.finish(context.Background()).Details, "\n")
	if want := "[!] Not walked, FUSE filesystem that could not be judged local: /mnt/bind (fuse)"; !strings.Contains(details, want) {
		t.Errorf("the report lacks %q:\n%s", want, details)
	}
	for _, key := range []registry.FindingKey{ruleSetID, ruleWorldWritable, ruleUnowned} {
		if got := conditions(r)[key]; got.Result != finding.ResultError || !strings.Contains(got.Reason, "1 filesystems beneath the scan root could not be judged") {
			t.Errorf("%s = %s (%s) with a FUSE mount unjudged, want an error", key, got.Result, got.Reason)
		}
	}
}
