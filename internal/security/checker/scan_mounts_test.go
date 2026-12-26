//go:build linux || darwin || freebsd || openbsd || netbsd

// internal/security/checker/scan_mounts_test.go

package checker

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/papa0four/orkowatch/internal/security/finding"
	"github.com/papa0four/orkowatch/internal/security/registry"
	"github.com/papa0four/orkowatch/internal/treewalk"
)

// Filesystem identities for the tables below. Only their being equal or not
// matters.
const (
	fsRoot uint64 = iota + 1
	fsDisk
	fsDev
	fsShm
	fsRun
	fsSession
	fsOther
)

func local(point, shows string, fsid uint64) mount {
	return mount{point: point, fstype: "ext4", shows: shows, fsid: fsid, kind: mountLocal}
}

func other(point, fstype string, kind mountKind) mount {
	return mount{point: point, fstype: fstype, shows: "/", fsid: fsOther, kind: kind}
}

// left returns the mounts a plan left out as "point: reason[, detail]".
func left(plan scanPlan) []string {
	var got []string
	for _, l := range plan.left {
		line := l.point + ": " + leftReasons[l.reason].text
		if l.detail != "" {
			line += ", " + l.detail
		}
		got = append(got, line)
	}
	slices.Sort(got)
	return got
}

func TestPlanScan(t *testing.T) {
	// The shape of the mount table read from an Ubuntu host: the root
	// filesystem bound onto itself at two paths and mounted again beneath a
	// memory filesystem, one memory filesystem at two paths, a subtree of
	// another at a third, and a mount covered by a later one.
	host := []mount{
		local("/", "/", fsRoot),
		local("/snap", "/snap", fsRoot),
		local("/var/lib/docker", "/var/lib/docker", fsRoot),
		local("/dev", "/", fsDev),
		local("/dev/shm", "/", fsShm),
		local("/run", "/", fsRun),
		local("/run/shm", "/", fsShm),
		{point: "/run/user", fstype: "tmpfs", shows: "/", fsid: fsOther, kind: mountLocal, hidden: true},
		local("/run/user", "/run/user", fsSession),
		local("/mnt/wslg", "/", fsSession),
		local("/mnt/wslg/distro", "/", fsRoot),
		local("/tmp/.X11-unix", "/.X11-unix", fsSession),
		other("/proc", "proc", mountPseudo),
		other("/proc/sys/fs/binfmt_misc", "binfmt_misc", mountPseudo),
		other("/mnt/c", "9p", mountNetwork),
		other("/snap/core22/2139", "fuse.snapfuse", mountFUSE),
		other("/srv/odd", "oddfs", mountUnjudged),
	}

	// One image mounted, mounted again, bound whole and bound by a
	// subdirectory, beside a memory filesystem.
	made := []mount{
		local("/", "/", fsRoot),
		local("/tmp/obs/disk", "/", fsDisk),
		local("/tmp/obs/bind", "/sub", fsDisk),
		local("/tmp/obs/twice", "/", fsDisk),
		local("/tmp/obs/whole", "/", fsDisk),
		local("/tmp/obs/mem", "/", fsShm),
	}

	// A FreeBSD table: an alias of a directory on a second filesystem, an
	// alias of one outside the jail it is mounted in, and an alias of a
	// directory on a network mount.
	aliases := []mount{
		local("/", "/", fsRoot),
		local("/mnt/disk", "/", fsDisk),
		{point: "/mnt/null", fstype: "nullfs", shows: "/", source: "/mnt/disk/sub", fsid: fsDev, kind: mountAlias},
		{point: "/jail/src", fstype: "nullfs", shows: "/", source: "/usr/src", fsid: fsShm, kind: mountAlias},
		other("/mnt/nfs", "nfs", mountNetwork),
		{point: "/mnt/far", fstype: "nullfs", shows: "/", source: "/mnt/nfs/share", fsid: fsRun, kind: mountAlias},
	}

	tests := []struct {
		name       string
		root       string
		mounts     []mount
		wantStarts []string
		wantLeft   []string
	}{
		{
			name: "a whole host", root: "/", mounts: host,
			wantStarts: []string{"/dev", "/dev/shm", "/mnt/wslg", "/run", "/snap", "/var/lib/docker"},
			wantLeft: []string{
				"/mnt/c: network filesystem",
				"/mnt/wslg/distro: same filesystem as another path, walked at /",
				"/proc/sys/fs/binfmt_misc: pseudo-filesystem",
				"/proc: pseudo-filesystem",
				"/run/shm: same filesystem as another path, walked at /dev/shm",
				"/run/user: hidden beneath another mount",
				"/run/user: same filesystem as another path, walked at /mnt/wslg",
				"/snap/core22/2139: FUSE filesystem that could not be judged local",
				"/srv/odd: no judgment for the filesystem type",
				"/tmp/.X11-unix: same filesystem as another path, walked at /mnt/wslg",
			},
		},
		{
			name: "a subtree whose whole filesystem lies outside the root", root: "/tmp", mounts: host,
			wantStarts: []string{"/tmp/.X11-unix"},
		},
		{
			name: "the root is itself a second mount of the root filesystem", root: "/mnt/wslg/distro", mounts: host,
		},
		{
			name: "one filesystem at four paths", root: "/tmp/obs", mounts: made,
			wantStarts: []string{"/tmp/obs/disk", "/tmp/obs/mem"},
			wantLeft: []string{
				"/tmp/obs/bind: same filesystem as another path, walked at /tmp/obs/disk",
				"/tmp/obs/twice: same filesystem as another path, walked at /tmp/obs/disk",
				"/tmp/obs/whole: same filesystem as another path, walked at /tmp/obs/disk",
			},
		},
		{
			name: "a subtree bind inside the scan root's own filesystem", root: "/",
			mounts:   []mount{local("/", "/", fsRoot), local("/srv/www", "/var/www", fsRoot)},
			wantLeft: []string{"/srv/www: same filesystem as another path, walked at /"},
		},
		{
			name: "a subtree the root's walk cannot arrive at", root: "/",
			mounts: []mount{
				local("/", "/", fsRoot), other("/var", "nfs", mountNetwork), local("/srv/www", "/var/www", fsRoot),
			},
			wantStarts: []string{"/srv/www"},
			wantLeft:   []string{"/var: network filesystem"},
		},
		{
			name: "a local filesystem beneath a mount that is not walked", root: "/",
			mounts:     []mount{local("/", "/", fsRoot), other("/mnt/c", "9p", mountNetwork), local("/mnt/c/disk", "/", fsDisk)},
			wantStarts: []string{"/mnt/c/disk"},
			wantLeft:   []string{"/mnt/c: network filesystem"},
		},
		{
			name: "aliases across a whole host", root: "/", mounts: aliases,
			wantStarts: []string{"/mnt/disk", "/mnt/far"},
			wantLeft: []string{
				"/jail/src: same filesystem as another path, shows /usr/src",
				"/mnt/nfs: network filesystem",
				"/mnt/null: same filesystem as another path, shows /mnt/disk/sub",
			},
		},
		{
			name: "an alias of a directory outside the scan root", root: "/jail", mounts: aliases,
			wantStarts: []string{"/jail/src"},
		},
		{
			name: "the shorter of two paths to one filesystem", root: "/",
			mounts:     []mount{local("/", "/", fsRoot), local("/a/long/way/down", "/", fsDisk), local("/z", "/", fsDisk)},
			wantStarts: []string{"/z"},
			wantLeft:   []string{"/a/long/way/down: same filesystem as another path, walked at /z"},
		},
		{
			name: "no mount table", root: "/", mounts: nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			plan := planScan(tt.root, tt.mounts)
			if !slices.Equal(plan.starts, tt.wantStarts) {
				t.Errorf("walked from %v, want %v", plan.starts, tt.wantStarts)
			}
			if got := left(plan); !slices.Equal(got, tt.wantLeft) {
				t.Errorf("left out:\n  %s\nwant:\n  %s", strings.Join(got, "\n  "), strings.Join(tt.wantLeft, "\n  "))
			}
			for _, start := range plan.starts {
				if _, ok := plan.stops[start]; !ok {
					t.Errorf("the descent does not stop at %s, which is walked from the plan", start)
				}
			}
		})
	}
}

// The mount walked of several is the same whatever order the table lists
// them in.
// A served filesystem is walked like a local one, once, but by another
// process: it is planned apart, and the root is too where it lies on one.
func TestPlanScanOfServedFilesystems(t *testing.T) {
	served := func(point, shows string, fsid uint64) mount {
		return mount{point: point, fstype: "fuse.snapfuse", shows: shows, fsid: fsid, kind: mountLocal, served: true}
	}
	host := []mount{
		local("/", "/", fsRoot),
		local("/data", "/", fsDisk),
		served("/snap/a", "/", fsDev),
		served("/snap/again", "/", fsDev),
		local("/snap/a/inner", "/", fsShm),
		{point: "/home/u/doc", fstype: "fuse.portal", shows: "/", fsid: fsRun, kind: mountPrivate, served: true},
		{point: "/mnt/far", fstype: "fuse.sshfs", shows: "/", fsid: fsSession, kind: mountNetwork, served: true},
	}

	plan := planScan("/", host)
	if !slices.Equal(plan.starts, []string{"/data", "/snap/a/inner"}) || !slices.Equal(plan.apart, []string{"/snap/a"}) || plan.rootApart {
		t.Errorf("walks %v here and %v apart (root %t), want /data and /snap/a/inner here and /snap/a apart", plan.starts, plan.apart, plan.rootApart)
	}
	wantLeft := []string{
		"/home/u/doc: only the account that mounted it can reach it",
		"/mnt/far: network filesystem",
		"/snap/again: same filesystem as another path, walked at /snap/a",
	}
	if got := left(plan); !slices.Equal(got, wantLeft) {
		t.Errorf("left out %q, want %q", got, wantLeft)
	}
	if got := plan.herePoints("/"); !slices.Equal(got, []string{"/", "/data", "/snap/a/inner"}) {
		t.Errorf("this process walks %v, want the root and the two local mounts", got)
	}
	if got := plan.apartPoints("/"); !slices.Equal(got, []string{"/snap/a"}) {
		t.Errorf("another process walks %v, want /snap/a", got)
	}
	for path, want := range map[string]bool{
		"/snap/a/bin": true, "/home/u/doc/x": true, "/mnt/far": true,
		"/snap/again": false, "/data/x": false, "/home/u": false,
	} {
		if got := plan.keepsOff(path); got != want {
			t.Errorf("keepsOff(%s) = %t, want %t", path, got, want)
		}
	}

	// A root an operator named on a served filesystem, of whatever kind, is
	// walked by the other process, and a local mount beneath it by this one.
	for _, root := range []string{"/snap/a", "/mnt/far"} {
		plan = planScan(root, host)
		if !plan.rootApart || !slices.Equal(plan.apartPoints(root), []string{root}) {
			t.Errorf("root %s: apart %t walking %v, want it walked apart", root, plan.rootApart, plan.apartPoints(root))
		}
	}
	plan = planScan("/snap/a", host)
	if got := plan.herePoints("/snap/a"); !slices.Equal(got, []string{"/snap/a/inner"}) {
		t.Errorf("beneath a served root this process walks %v, want the local mount alone", got)
	}
}

func TestPlanScanIsStable(t *testing.T) {
	mounts := []mount{
		local("/", "/", fsRoot), local("/b", "/", fsDisk), local("/a", "/", fsDisk), local("/c", "/sub", fsDisk),
	}
	want := planScan("/", mounts).starts
	slices.Reverse(mounts)
	if got := planScan("/", mounts).starts; !slices.Equal(got, want) || !slices.Equal(got, []string{"/a"}) {
		t.Errorf("walked from %v and, with the table reversed, %v; want [/a] both times", want, got)
	}
}

// Each reason is stated once with every mount left out for it, and the scan
// rules pass over a pseudo-filesystem left out but not over a filesystem
// nothing judged.
func TestReportScanNamesWhatWasLeft(t *testing.T) {
	linux := registry.OSContext{Platform: registry.PlatformLinux, Families: []registry.Distro{registry.DistroGeneric}}
	meant := []leftMount{
		{point: "/sys", fstype: "sysfs", reason: leftPseudo},
		{point: "/proc", fstype: "proc", reason: leftPseudo},
		{point: "/mnt/c", fstype: "9p", reason: leftNetwork},
		{point: "/run/shm", fstype: "tmpfs", reason: leftSame, detail: "walked at /dev/shm"},
	}

	r := newReport(checkIdentity{osCtx: linux})
	reportScan(r, fsScan{left: slices.Clone(meant), scanned: 3}, nil)
	details := strings.Join(r.finish(context.Background()).Details, "\n")
	for _, want := range []string{
		"[*] Not walked, pseudo-filesystem: /proc (proc), /sys (sysfs)",
		"[*] Not walked, network filesystem: /mnt/c (9p)",
		"[*] Not walked, same filesystem as another path: /run/shm (tmpfs, walked at /dev/shm)",
	} {
		if !strings.Contains(details, want) {
			t.Errorf("the report lacks %q:\n%s", want, details)
		}
	}
	for _, key := range []registry.FindingKey{ruleSetID, ruleWorldWritable, ruleUnowned} {
		if got := conditions(r)[key].Result; got != finding.ResultPass {
			t.Errorf("%s = %s with only mounts left out as meant, want pass", key, got)
		}
	}

	gaps := append(slices.Clone(meant),
		leftMount{point: "/srv/odd", fstype: "oddfs", reason: leftUnjudged},
		leftMount{point: "/media/late", reason: leftUnlisted})
	r = newReport(checkIdentity{osCtx: linux})
	reportScan(r, fsScan{left: gaps, scanned: 3}, nil)
	details = strings.Join(r.finish(context.Background()).Details, "\n")
	for _, want := range []string{
		"[!] Not walked, no judgment for the filesystem type: /srv/odd (oddfs)",
		"[!] Not walked, not in the mount table when the scan began: /media/late",
	} {
		if !strings.Contains(details, want) {
			t.Errorf("the report lacks %q:\n%s", want, details)
		}
	}
	for _, key := range []registry.FindingKey{ruleSetID, ruleWorldWritable, ruleUnowned} {
		got := conditions(r)[key]
		if got.Result != finding.ResultError || !strings.Contains(got.Reason, "2 filesystems beneath the scan root could not be judged") {
			t.Errorf("%s = %s (%s) with two filesystems unjudged, want an error naming them", key, got.Result, got.Reason)
		}
	}
}

// A mount table that could not be read leaves every rule with nothing found
// inconclusive, whether or not the walk met another filesystem.
func TestReportScanWithoutAMountTable(t *testing.T) {
	linux := registry.OSContext{Platform: registry.PlatformLinux, Families: []registry.Distro{registry.DistroGeneric}}
	r := newReport(checkIdentity{osCtx: linux})
	reportScan(r, fsScan{tableErr: os.ErrPermission, scanned: 1}, nil)
	if got := conditions(r)[ruleSetID]; got.Result != finding.ResultError || !strings.Contains(got.Reason, "mount table could not be read") {
		t.Errorf("setuid rule = %s (%s), want an error naming the mount table", got.Result, got.Reason)
	}
}

// The descent passes over a mount point the plan decided, without reading
// it, and records a directory on a filesystem the plan does not name.
func TestReadDirStopsAtMounts(t *testing.T) {
	dir := t.TempDir()
	for _, sub := range []string{"kept", "planned"} {
		if err := os.Mkdir(filepath.Join(dir, sub), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "file"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(dir)
	if err != nil {
		t.Fatal(err)
	}
	_, _, dev, ok := fileIdentity(info)
	if !ok {
		t.Fatal("no filesystem identity for the temporary directory")
	}

	w := newFSWalk()
	w.plan = scanPlan{stops: map[string]struct{}{filepath.Join(dir, "planned"): {}}, stray: leftUnlisted}
	var answers int
	alive := func() { answers++ }
	here := treewalk.Dir[walkState]{Path: dir, State: walkState{from: dir, dev: dev}}
	subdirs, found := w.readDir(context.Background(), here, alive)
	if len(subdirs) != 1 || subdirs[0].Path != filepath.Join(dir, "kept") || found.scanned != 2 || len(found.left) != 0 {
		t.Errorf("read %d entries into %v and left %v, want kept and the file", found.scanned, subdirs, found.left)
	}
	if subdirs[0].State.dev != dev || subdirs[0].State.from != dir {
		t.Errorf("kept carries device %d walked from %q, want its filesystem's %d and %q",
			subdirs[0].State.dev, subdirs[0].State.from, dev, dir)
	}
	// The directory opened, its one batch, the call that said there were no
	// more, and the two entries that were asked about: the mount point the
	// plan decided is not asked.
	if answers != 5 {
		t.Errorf("the walk was told of %d answers, want 5", answers)
	}

	// Read as though it were on another filesystem, a directory the plan
	// does not name is one the scan must say it left out. The file is
	// classified all the same: an overlay gives its files the device of the
	// layer beneath, so a file's device marks no boundary.
	elsewhere := treewalk.Dir[walkState]{Path: dir, State: walkState{dev: dev + 1}}
	subdirs, found = w.readDir(context.Background(), elsewhere, alive)
	if len(subdirs) != 0 || found.scanned != 1 || len(found.left) != 1 ||
		found.left[0].point != filepath.Join(dir, "kept") || found.left[0].reason != leftUnlisted {
		t.Errorf("read %d entries into %v and left %v, want kept left out as unlisted", found.scanned, subdirs, found.left)
	}
}

// A mount point the plan walks from is classified and handed to the walk as
// a directory; a file is the whole of its mount, and one that is gone is
// counted unreadable.
func TestEnterMountPoint(t *testing.T) {
	root := t.TempDir()
	point := filepath.Join(root, "a", "mnt")
	if err := os.MkdirAll(point, 0o755); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(root, "a", "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}

	w := newFSWalk()
	in, err := w.enter(context.Background(), root, point)
	if err != nil || !in.walk || in.start.Path != point || in.start.State.reach != reachNonRoot ||
		in.start.State.from != point || in.found.scanned != 1 {
		t.Errorf("enter(%s) = %+v, %v, want the directory, reachable, walked from itself, 1 scanned", point, in, err)
	}
	if in, err := w.enter(context.Background(), root, file); err != nil || in.walk || in.found.scanned != 1 {
		t.Errorf("a file mount point = %+v, %v, want it classified and not handed to the walk", in, err)
	}
	if in, err := w.enter(context.Background(), root, filepath.Join(root, "gone")); err == nil || in.walk {
		t.Errorf("a missing mount point = %+v, %v, want an error", in, err)
	}
}

// A mount point that cannot be entered is counted unreadable and the walk
// goes on; a scan root that cannot is the walk's failure.
func TestWalkOfAPointThatCannotBeEntered(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "file"), nil, 0o600); err != nil {
		t.Fatal(err)
	}

	var scan fsScan
	err := newFSWalk().walk(context.Background(), root, []string{root, filepath.Join(root, "gone")}, scan.merge)
	if err != nil || scan.unreadable != 1 || scan.scanned != 2 {
		t.Errorf("walk = %v with %d unreadable and %d scanned, want no error, 1, and 2", err, scan.unreadable, scan.scanned)
	}

	gone := filepath.Join(root, "gone")
	err = newFSWalk().walk(context.Background(), gone, []string{gone}, scan.merge)
	if err == nil || !strings.Contains(err.Error(), "stat scan root "+gone) {
		t.Errorf("walk of a missing root = %v, want an error naming it", err)
	}
}

// stalling returns a tree with a root, a filesystem mounted at its mnt whose
// two directories named stuck never answer, and a walk of both. The reads
// left waiting end with the test.
func stalling(t *testing.T) (w *fsWalk, root, point string) {
	t.Helper()
	root = t.TempDir()
	point = filepath.Join(root, "mnt")
	for _, dir := range []string{filepath.Join(root, "kept"), filepath.Join(point, "stuck"), filepath.Join(point, "stuck too"), filepath.Join(point, "fine")} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, file := range []string{filepath.Join(root, "kept", "file"), filepath.Join(point, "fine", "file")} {
		if err := os.WriteFile(file, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	w = newFSWalk()
	w.bound = stallBound
	w.plan = scanPlan{stops: map[string]struct{}{point: {}}, stray: leftUnlisted}
	w.list = func(dir string, alive func()) ([]os.DirEntry, error) {
		if strings.HasPrefix(filepath.Base(dir), "stuck") {
			<-release
		}
		return listDir(dir, alive)
	}
	return w, root, point
}

// A directory is listed whole however many batches it takes, with the walk
// told of each, and one that cannot be opened gives an error and no entries.
func TestListDirReadsInBatches(t *testing.T) {
	dir := t.TempDir()
	const files = 2*listBatch + 1
	for i := range files {
		if err := os.WriteFile(filepath.Join(dir, strconv.Itoa(i)), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	var answers int
	entries, err := listDir(dir, func() { answers++ })
	if err != nil || len(entries) != files {
		t.Fatalf("listed %d entries, %v, want %d", len(entries), err, files)
	}
	// Opening it, three batches that held entries, and the one that said
	// there were no more.
	if answers != 5 {
		t.Errorf("the walk was told of %d answers, want 5", answers)
	}
	names := make(map[string]bool, files)
	for _, entry := range entries {
		names[entry.Name()] = true
	}
	if len(names) != files {
		t.Errorf("listed %d distinct names, want %d", len(names), files)
	}

	if entries, err := listDir(filepath.Join(dir, "gone"), func() {}); err == nil || entries != nil {
		t.Errorf("a missing directory listed %d entries, %v, want an error and none", len(entries), err)
	}
}

// stallBound is short enough to wait out in a test and long enough that a
// read of a temporary directory is never taken for one that stopped.
const stallBound = 200 * time.Millisecond

// A filesystem that stops answering does not hold the walk: it is given up
// on and named once with where it stopped, and the rest is scanned.
func TestWalkGivesUpOnAFilesystemThatStopsAnswering(t *testing.T) {
	w, root, point := stalling(t)

	var scan fsScan
	began := time.Now()
	err := w.walk(context.Background(), root, []string{root, point}, scan.merge)
	if err != nil {
		t.Fatal(err)
	}
	if waited := time.Since(began); waited > 10*stallBound {
		t.Errorf("the walk took %s with a bound of %s", waited, stallBound)
	}

	// Two of its directories did not answer, and it is named once, with
	// whichever of them the walk gave up at first.
	at := "no answer within " + stallBound.String() + " at " + filepath.Join(point, "stuck")
	if len(scan.left) != 1 || scan.left[0].point != point || scan.left[0].reason != leftStalled ||
		!strings.HasPrefix(scan.left[0].detail, at) {
		t.Errorf("left %+v, want only %s, given up on, with %q", scan.left, point, at)
	}
	// root, kept and its file, and mnt with the three directories in it. What
	// was beneath fine depends on whether it was read before the other gave
	// up, so it is not counted on.
	if scan.scanned < 6 {
		t.Errorf("scanned %d entries, want the root's filesystem whole and the other as far as it answered", scan.scanned)
	}
	if !w.quit.has(point) || w.quit.has(root) {
		t.Errorf("given up on: mount %t, root %t, want the mount alone", w.quit.has(point), w.quit.has(root))
	}
}

// Once a filesystem is given up on, a directory of it still waiting is not
// read, one of another filesystem is, and it is named once however many of
// its directories did not answer.
func TestReadDirPassesOverAFilesystemGivenUpOn(t *testing.T) {
	w, root, point := stalling(t)
	var read []string
	list := w.list
	w.list = func(dir string, alive func()) ([]os.DirEntry, error) {
		read = append(read, dir)
		return list(dir, alive)
	}

	if found := w.giveUp(point, filepath.Join(point, "stuck")); len(found.left) != 1 {
		t.Fatalf("the first directory that did not answer left %+v, want the filesystem", found.left)
	}
	if found := w.giveUp(point, filepath.Join(point, "stuck too")); len(found.left) != 0 {
		t.Errorf("a filesystem given up on was named again: %+v", found.left)
	}

	alive := func() {}
	fine := treewalk.Dir[walkState]{Path: filepath.Join(point, "fine"), State: walkState{from: point}}
	if subdirs, found := w.readDir(context.Background(), fine, alive); len(read) != 0 || len(subdirs) != 0 || found.scanned != 0 {
		t.Errorf("a directory of a filesystem given up on was read: %v", read)
	}
	kept := treewalk.Dir[walkState]{Path: filepath.Join(root, "kept"), State: walkState{from: root}}
	if _, found := w.readDir(context.Background(), kept, alive); found.scanned != 1 {
		t.Errorf("a directory of another filesystem scanned %d entries, want 1", found.scanned)
	}
}

// A walk that is canceled while a read waits ends with the cancellation, and
// does not call the filesystem one that stopped answering.
func TestWalkCanceledWhileAReadWaits(t *testing.T) {
	w, root, point := stalling(t)
	w.bound = time.Hour
	ctx, cancel := context.WithTimeout(context.Background(), stallBound)
	defer cancel()

	var scan fsScan
	err := w.walk(ctx, root, []string{root, point}, scan.merge)
	if !errors.Is(err, context.DeadlineExceeded) || len(scan.left) != 0 {
		t.Errorf("walk = %v leaving %+v, want the deadline and nothing given up on", err, scan.left)
	}
}

// A filesystem given up on is named apart from those not walked, and leaves
// each scan rule that found nothing without a pass.
func TestReportScanNamesWhatWasGivenUpOn(t *testing.T) {
	linux := registry.OSContext{Platform: registry.PlatformLinux, Families: []registry.Distro{registry.DistroGeneric}}
	r := newReport(checkIdentity{osCtx: linux})
	reportScan(r, fsScan{scanned: 3, left: []leftMount{
		{point: "/sys", fstype: "sysfs", reason: leftPseudo},
		{point: "/srv/odd", fstype: "oddfs", reason: leftUnjudged},
		{point: "/mnt/slow", detail: "no answer within 30s at /mnt/slow/a", reason: leftStalled},
	}}, nil)

	details := strings.Join(r.finish(context.Background()).Details, "\n")
	if want := "[!] Given up on, stopped answering: /mnt/slow (no answer within 30s at /mnt/slow/a)"; !strings.Contains(details, want) {
		t.Errorf("the report lacks %q:\n%s", want, details)
	}
	const reason = "1 filesystems beneath the scan root could not be judged and went unscanned; " +
		"filesystems that stopped answering and were scanned only in part: 1"
	for _, key := range []registry.FindingKey{ruleSetID, ruleWorldWritable, ruleUnowned} {
		if got := conditions(r)[key]; got.Result != finding.ResultError || got.Reason != reason {
			t.Errorf("%s = %s (%s), want an error saying %q", key, got.Result, got.Reason, reason)
		}
	}
}
