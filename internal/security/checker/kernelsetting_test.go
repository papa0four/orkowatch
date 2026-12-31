//go:build linux || freebsd

// internal/security/checker/kernelsetting_test.go

package checker

import (
	"io/fs"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/papa0four/orkowatch/internal/security/finding"
)

// A setting of the kernel is judged on a scan of the whole host that has a
// kernel of its own, and nowhere else.
func TestJudgesKernel(t *testing.T) {
	for name, tc := range map[string]struct {
		root, guest string
		judged      bool
		says        string
	}{
		"the whole host":     {"/", "", true, ""},
		"one tree":           {"/home", "", false, "the check of links is the whole host's, and the scan is of /home"},
		"another's kernel":   {"/", "jail", false, "a jail is confined by its host's kernel, whose check of links is the host's to set"},
		"one tree of a jail": {"/home", "jail", false, "the scan is of /home"},
	} {
		r := newReport(checkIdentity{osCtx: hostContext})
		judged := judgesKernel(tc.root, tc.guest, "check of links", r, ruleHardLinks)
		got := r.finish(t.Context()).Conditions
		switch {
		case judged != tc.judged:
			t.Errorf("%s: judged %t, want %t", name, judged, tc.judged)
		case tc.judged && len(got) != 0:
			t.Errorf("%s: %+v, want no conclusion before the setting is read", name, got)
		case !tc.judged && (len(got) != 1 || got[0].Result != finding.ResultNotApplicable || !strings.Contains(got[0].Reason, tc.says)):
			t.Errorf("%s: %+v, want it not to apply and to say %q", name, got, tc.says)
		}
	}
}

// testAssignment reads name=value and nothing else.
func testAssignment(line string) (key, value string, ok bool) {
	key, value, ok = strings.Cut(line, "=")
	return key, value, ok
}

// Every line that sets a value asked for is kept, in the order of the places
// and of the names in a directory, and a file is read once however many names
// lead to it.
func TestReadSysctlFiles(t *testing.T) {
	const asked, other = "fs.asked", "fs.other"
	fsys := fstest.MapFS{
		"etc/sysctl.conf":                {Data: []byte("fs.other=5\nfs.asked=0\n")},
		"etc/sysctl.d/20-b.conf":         {Data: []byte("fs.asked=1\nfs.asked=0\n")},
		"etc/sysctl.d/10-a.conf":         {Data: []byte("fs.unasked=0\nfs.as*=2\nfs.[!o]sked=3\n")},
		"etc/sysctl.d/30-link.conf":      linkTo("../sysctl.conf"),
		"etc/sysctl.d/40-gone.conf":      linkTo("absent"),
		"etc/sysctl.d/50-self.conf":      linkTo("50-self.conf"),
		"etc/sysctl.d/60-notes.txt":      {Data: []byte("fs.asked=9\n")},
		"etc/sysctl.d/70-dir.conf/inner": {Data: []byte("fs.asked=9\n")},
		"usr/lib/sysctl.d/50-v.conf":     {Data: []byte("fs.asked=1\n")},
		"lib":                            linkTo("usr/lib"),
	}
	places := sysctlPlaces{
		files:      []string{"etc/sysctl.conf", "etc/absent.conf"},
		dirs:       []string{"etc/sysctl.d", "run/sysctl.d", "usr/lib/sysctl.d", "lib/sysctl.d"},
		assignment: testAssignment,
		patterns:   true,
	}
	at := func(lines []sysctlLine) []string {
		var where []string
		for _, line := range lines {
			where = append(where, line.at()+" "+line.value+" "+line.pattern)
		}
		return where
	}

	read := readSysctlFiles(fsys, places, asked, other)
	want := []string{
		"/etc/sysctl.conf:2 0 ",
		"/etc/sysctl.d/10-a.conf:2 2 fs.as*",
		"/etc/sysctl.d/10-a.conf:3 3 fs.[!o]sked",
		"/etc/sysctl.d/20-b.conf:1 1 ",
		"/etc/sysctl.d/20-b.conf:2 0 ",
		"/usr/lib/sysctl.d/50-v.conf:1 1 ",
	}
	if got := at(read.sets[asked]); !slices.Equal(got, want) {
		t.Errorf("lines that set %s:\n got %q\nwant %q", asked, got, want)
	}
	if got, want := at(read.sets[other]), []string{"/etc/sysctl.conf:1 5 "}; !slices.Equal(got, want) {
		t.Errorf("lines that set %s: %q, want %q", other, got, want)
	}
	wantUnread := []string{
		"/etc/sysctl.d/40-gone.conf is a link that leads nowhere",
		"/etc/sysctl.d/50-self.conf is a link that leads back to itself",
	}
	if !slices.Equal(read.unread, wantUnread) {
		t.Errorf("unread: %q, want %q", read.unread, wantUnread)
	}

	places.patterns = false
	if got := at(readSysctlFiles(fsys, places, asked).sets[asked]); slices.Contains(got, want[1]) {
		t.Errorf("a reader that takes no pattern kept %q", want[1])
	}
}

// A file that cannot be read and a directory that cannot be listed are said
// to be, a directory that is not there is not, and the rest are read.
func TestReadSysctlFilesSaysWhatItCouldNotRead(t *testing.T) {
	fsys := refusing{MapFS: fstest.MapFS{
		"etc/sysctl.d/10-kept.conf":    {Data: []byte("fs.asked=1\n")},
		"etc/sysctl.d/20-refused.conf": {Data: []byte("fs.asked=0\n")},
		"etc/sysctl.d/30-hidden.conf":  {Data: []byte("fs.asked=0\n")},
		"run/sysctl.d/10-shut.conf":    {Data: []byte("fs.asked=0\n")},
	}, unopened: "etc/sysctl.d/20-refused.conf", unseen: "etc/sysctl.d/30-hidden.conf", unlisted: "run/sysctl.d"}
	read := readSysctlFiles(fsys, sysctlPlaces{dirs: []string{"etc/sysctl.d", "run/sysctl.d", "usr/lib/sysctl.d"}, assignment: testAssignment}, "fs.asked")
	want := []string{
		"/run/sysctl.d could not be listed: permission denied",
		"/etc/sysctl.d/20-refused.conf could not be read: permission denied",
		"/etc/sysctl.d/30-hidden.conf could not be examined: permission denied",
	}
	if len(read.sets["fs.asked"]) != 1 || !slices.Equal(read.unread, want) {
		t.Errorf("read %+v, unread %q; want one line and %q", read.sets, read.unread, want)
	}
}

// refusing is a file system that refuses to open one of its files, to say
// what another is, and to list one of its directories.
type refusing struct {
	fstest.MapFS
	unopened, unseen, unlisted string
}

func (r refusing) ReadDir(name string) ([]fs.DirEntry, error) {
	if name == r.unlisted {
		return nil, &fs.PathError{Op: "readdir", Path: name, Err: fs.ErrPermission}
	}
	return r.MapFS.ReadDir(name)
}

func (r refusing) Open(name string) (fs.File, error) {
	if name == r.unopened {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrPermission}
	}
	return r.MapFS.Open(name)
}

func (r refusing) Lstat(name string) (fs.FileInfo, error) {
	if name == r.unseen {
		return nil, &fs.PathError{Op: "lstat", Path: name, Err: fs.ErrPermission}
	}
	return r.MapFS.Lstat(name)
}
