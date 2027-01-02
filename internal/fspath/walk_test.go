// internal/fspath/walk_test.go

package fspath

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"testing"
	"testing/fstest"
)

// link is a MapFS entry that is a link holding target.
func link(target string) *fstest.MapFile {
	return &fstest.MapFile{Data: []byte(target), Mode: fs.ModeSymlink}
}

// walked is a tree with one file, and every kind of link that leads to it,
// to nothing, and back to itself.
var walked = fstest.MapFS{
	"etc/pam.d/real":     {Data: []byte("rule")},
	"etc/pam.d/beside":   link("real"),
	"etc/pam.d/chained":  link("beside"),
	"etc/pam.d/rooted":   link("/etc/pam.d/real"),
	"etc/pam.d/climbs":   link("../pam.d/./real"),
	"etc/alias":          link("pam.d"),
	"etc/pam.d/nowhere":  link("absent"),
	"etc/pam.d/far":      link("../absent/real"),
	"etc/pam.d/itself":   link("itself"),
	"etc/pam.d/one":      link("other"),
	"etc/pam.d/other":    link("one"),
	"etc/pam.d/overroot": link("../../../etc/pam.d/real"),
}

func TestFollowReturnsTheFileEveryNameLeadsTo(t *testing.T) {
	const file = "etc/pam.d/real"
	names := []string{
		file, "etc/pam.d/beside", "etc/pam.d/chained", "etc/pam.d/rooted", "etc/pam.d/climbs",
		"etc/alias/real", "etc/alias/chained", "etc/pam.d/overroot",
	}
	for _, name := range names {
		trail, err := Follow(walked, name)
		if err != nil || trail.File != file {
			t.Errorf("Follow(%q) = %q, %v; want %q", name, trail.File, err, file)
		}
	}
}

func TestFollowRecordsEachElementMet(t *testing.T) {
	trail, err := Follow(walked, "etc/alias/chained")
	if err != nil {
		t.Fatal(err)
	}
	type met struct {
		path, link string
		isLink     bool
	}
	var got []met
	for _, step := range trail.Steps {
		got = append(got, met{step.Path, step.Link, step.Info.Mode()&fs.ModeSymlink != 0})
	}
	want := []met{
		{".", "", false},
		{"etc", "", false},
		{"etc/alias", "pam.d", true},
		{"etc/pam.d", "", false},
		{"etc/pam.d/chained", "beside", true},
		{"etc/pam.d/beside", "real", true},
		{"etc/pam.d/real", "", false},
	}
	if !slices.Equal(got, want) {
		t.Errorf("steps = %v, want %v", got, want)
	}
}

func TestFollowNamesALinkToNowhereAndALinkToItself(t *testing.T) {
	cases := []struct {
		name    string
		is, not []error
	}{
		{"etc/pam.d/nowhere", []error{ErrNowhere, fs.ErrNotExist}, []error{ErrLoop}},
		{"etc/pam.d/far", []error{ErrNowhere, fs.ErrNotExist}, []error{ErrLoop}},
		{"etc/pam.d/itself", []error{ErrLoop}, []error{ErrNowhere, fs.ErrNotExist}},
		{"etc/pam.d/one", []error{ErrLoop}, []error{ErrNowhere, fs.ErrNotExist}},
		{"etc/pam.d/absent", []error{fs.ErrNotExist}, []error{ErrNowhere, ErrLoop}},
		{"etc/absent/real", []error{fs.ErrNotExist}, []error{ErrNowhere, ErrLoop}},
		{"", []error{fs.ErrInvalid}, []error{fs.ErrNotExist}},
		{"/etc", []error{fs.ErrInvalid}, []error{fs.ErrNotExist}},
	}
	for _, c := range cases {
		trail, err := Follow(walked, c.name)
		if err == nil {
			t.Errorf("Follow(%q) = %q, want an error", c.name, trail.File)
			continue
		}
		for _, want := range c.is {
			if !errors.Is(err, want) {
				t.Errorf("Follow(%q) = %v, want it to be %v", c.name, err, want)
			}
		}
		for _, other := range c.not {
			if errors.Is(err, other) {
				t.Errorf("Follow(%q) = %v, which is not to be %v", c.name, err, other)
			}
		}
	}
}

// A walk that ends for want of a name says which directory it was looked for
// in and what would be found there, for a name of the path and one a
// link gives, and says nothing where it ends otherwise.
func TestFollowSaysWhereANameIsAbsent(t *testing.T) {
	for name, want := range map[string]Absent{
		"etc/pam.d/absent":        {In: "etc/pam.d", Sought: SeeksFile},
		"etc/alias/absent/deeper": {In: "etc/pam.d", Sought: SeeksDirectory},
		"etc/absent/":             {In: "etc", Sought: SeeksDirectory},
		"absent":                  {In: ".", Sought: SeeksFile},
		"etc/pam.d/nowhere":       {In: "etc/pam.d", Sought: SeeksFile},
		"etc/pam.d/far":           {In: "etc", Sought: SeeksDirectory},
		"etc/pam.d/real":          {},
		"etc/pam.d/real/more":     {},
		"etc/pam.d/itself":        {},
	} {
		if trail, err := Follow(walked, name); trail.Absent != want {
			t.Errorf("Follow(%q) is absent %+v, want %+v; %v", name, trail.Absent, want, err)
		}
	}
	if on := (Trail{Absent: Absent{In: "etc", Sought: SeeksDirectory}}).OnHost("/"); on.Absent.In != HostPath("/", "etc") || on.Absent.Sought != SeeksDirectory {
		t.Errorf("on the host %+v", on.Absent)
	}
}

func TestFollowNamesOnlyALinksOwnTextALinkToNowhere(t *testing.T) {
	// etc/alias is a good link, so a name that is absent below it is absent,
	// and the link leads somewhere.
	for _, name := range []string{"etc/alias/absent", "etc/alias/absent/deeper"} {
		if _, err := Follow(walked, name); !errors.Is(err, fs.ErrNotExist) || errors.Is(err, ErrNowhere) {
			t.Errorf("Follow(%q) = %v, want fs.ErrNotExist and not ErrNowhere", name, err)
		}
	}
}

func TestFollowRefusesWhatTheSystemRefuses(t *testing.T) {
	fsys := fstest.MapFS{
		"etc/real":    {Data: []byte("rule")},
		"etc/empty":   link(""),
		"etc/through": link("real/.."),
		"etc/under":   link("real/more"),
		"etc/dot":     link("real/."),
		"etc/slashed": link("real/"),
	}
	cases := []struct {
		name string
		want error
	}{
		{"etc/empty", ErrNowhere},
		{"etc/through", syscall.ENOTDIR},
		{"etc/under", syscall.ENOTDIR},
		{"etc/dot", syscall.ENOTDIR},
		{"etc/slashed", syscall.ENOTDIR},
		{"etc/real/more", syscall.ENOTDIR},
	}
	for _, c := range cases {
		if trail, err := Follow(fsys, c.name); !errors.Is(err, c.want) {
			t.Errorf("Follow(%q) = %q, %v; want %v", c.name, trail.File, err, c.want)
		}
	}
}

// chain is a tree of count links, each to the next and the last to a file,
// and the name of the first.
func chain(count int) (fstest.MapFS, string) {
	fsys := fstest.MapFS{"file": {Data: []byte("rule")}}
	target := "file"
	for i := count; i > 0; i-- {
		name := fmt.Sprintf("link%d", i)
		fsys[name] = link(target)
		target = name
	}
	return fsys, target
}

func TestFollowStopsWhereTheSystemStops(t *testing.T) {
	fsys, first := chain(maxLinks)
	if trail, err := Follow(fsys, first); err != nil || trail.File != "file" {
		t.Errorf("%d links = %q, %v; want the file", maxLinks, trail.File, err)
	}
	fsys, first = chain(maxLinks + 1)
	if _, err := Follow(fsys, first); !errors.Is(err, ErrLoop) {
		t.Errorf("%d links = %v, want ErrLoop", maxLinks+1, err)
	}
}

// planted is a directory of the host holding dir/real.
func planted(t *testing.T) (root, file string) {
	t.Helper()
	root, err := Real(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	file = filepath.Join(root, "dir", "real")
	if err := os.Mkdir(filepath.Dir(file), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte(plantedRule), 0o600); err != nil {
		t.Fatal(err)
	}
	return root, file
}

// symlink makes a link at path holding target, or skips the test where the
// host does not let one be made.
func symlink(t *testing.T, target, path string) {
	t.Helper()
	if err := os.Symlink(target, path); err != nil {
		t.Skipf("this host does not let a link be made: %v", err)
	}
}

// The walk and the system agree on how many links one path may cross. The
// system is asked, so a limit written down wrong for a platform fails here.
func TestHostPathsFollowCrossesAsManyLinksAsTheSystem(t *testing.T) {
	root, file := planted(t)
	for _, count := range []int{maxLinks, maxLinks + 1} {
		dir := filepath.Join(root, fmt.Sprintf("chain%d", count))
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		target := file
		for i := count; i > 0; i-- {
			name := filepath.Join(dir, fmt.Sprintf("link%d", i))
			symlink(t, target, name)
			target = name
		}
		_, system := os.Stat(target)
		trail, err := OnHost(t.Context()).Follow(target)
		switch {
		case (system == nil) != (err == nil):
			t.Errorf("%d links: the system says %v and the walk %v", count, system, err)
		case err != nil && !errors.Is(err, ErrLoop):
			t.Errorf("%d links: the walk says %v, want ErrLoop", count, err)
		case err == nil && trail.File != file:
			t.Errorf("%d links lead to %q, want %q", count, trail.File, file)
		}
	}
}

func TestHostPathsFollowFollowsTheLinksOfAHost(t *testing.T) {
	root, file := planted(t)
	for name, target := range map[string]string{
		"beside":   filepath.Join("dir", "real"),
		"rooted":   file,
		"alias":    "dir",
		"nowhere":  "absent",
		"itself":   "itself",
		"dir/back": filepath.Join("..", "dir", "real"),
	} {
		symlink(t, target, filepath.Join(root, filepath.FromSlash(name)))
	}

	for _, name := range []string{"beside", "rooted", "alias/real", "dir/back", "dir/real"} {
		trail, err := OnHost(t.Context()).Follow(filepath.Join(root, filepath.FromSlash(name)))
		if err != nil || trail.File != file {
			t.Errorf("HostPaths.Follow(%s) = %q, %v; want %q", name, trail.File, err, file)
			continue
		}
		if last := trail.Steps[len(trail.Steps)-1].Path; last != file {
			t.Errorf("HostPaths.Follow(%s) ends its steps at %q, want %q", name, last, file)
		}
		if first, want := trail.Steps[0].Path, filepath.VolumeName(root)+string(filepath.Separator); first != want {
			t.Errorf("HostPaths.Follow(%s) begins its steps at %q, want %q", name, first, want)
		}
	}
	if trail, err := OnHost(t.Context()).Follow(filepath.Join(root, "nowhere")); !errors.Is(err, ErrNowhere) || trail.Dead != filepath.Join(root, "nowhere") {
		t.Errorf("a link to nothing = %v at %q, want ErrNowhere at the link", err, trail.Dead)
	}
	if _, err := OnHost(t.Context()).Follow(filepath.Join(root, "itself")); !errors.Is(err, ErrLoop) {
		t.Errorf("a link to itself = %v, want ErrLoop", err)
	}
	if _, err := OnHost(t.Context()).Follow(filepath.Join(root, "absent")); !errors.Is(err, fs.ErrNotExist) || errors.Is(err, ErrNowhere) {
		t.Errorf("an absent name = %v, want fs.ErrNotExist and not ErrNowhere", err)
	}
}

// The walk leads where the system leads, and fails where the system fails,
// for every shape of link a host was given. The system is asked for each.
func TestHostPathsFollowAgreesWithTheSystem(t *testing.T) {
	root, file := planted(t)
	if err := os.MkdirAll(filepath.Join(root, "sub", "deep"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "sub", "real"), []byte("other"), 0o600); err != nil {
		t.Fatal(err)
	}
	links := []struct{ name, text string }{
		{"beside", filepath.Join("dir", "real")},
		{"rooted", file},
		{"alias", "dir"},
		{"chained", "beside"},
		{"nowhere", "absent"},
		{"itself", "itself"},
		{"dir/back", filepath.Join("..", "dir", "real")},
		{"through", filepath.Join("dir", "real", "..")},
		{"under", filepath.Join("dir", "real", "more")},
		{"dotted", filepath.Join("dir", ".", "real")},
		{"far", filepath.Join("sub", "deep")},
		{"slashed", "dir" + string(filepath.Separator) + "real" + string(filepath.Separator)},
		{"dirslash", "dir" + string(filepath.Separator)},
		{"climbs", filepath.Join("far", "..", "real")},
		// A whole path that goes up after a link: the link is crossed first.
		{"rootedclimbs", root + string(filepath.Separator) + "far" + string(filepath.Separator) + ".." + string(filepath.Separator) + "real"},
		{"over", filepath.Join("..", "..", "..", "..", "..", "..", "..", "..", "..", "..", "..", "..", "..", "..", "..", "..", "absent")},
	}
	for _, l := range links {
		symlink(t, l.text, filepath.Join(root, filepath.FromSlash(l.name)))
	}
	names := []string{
		"dir/real", "absent", "alias/real", "alias/absent", "dir/real/more",
		"far/../real", "dir/real/../real", "alias/../dir/real", "./dir/./real",
		"dir/real/", "dir/", "alias/", "beside/", "dirslash/real",
	}
	for _, l := range links {
		names = append(names, l.name)
	}
	for _, name := range names {
		// The name is joined as written: filepath.Join would reduce it.
		path := root + string(filepath.Separator) + filepath.FromSlash(name)
		system, systemErr := os.Stat(path)
		trail, err := OnHost(t.Context()).Follow(path)
		if (systemErr == nil) != (err == nil) {
			t.Errorf("%s: the system says %v and the walk %v", name, systemErr, err)
			continue
		}
		if err != nil {
			continue
		}
		walked, statErr := os.Lstat(trail.File)
		if statErr != nil || !os.SameFile(system, walked) {
			t.Errorf("%s: the walk leads to %q (%v), which is not what the system opens", name, trail.File, statErr)
		}
	}
}

func TestHostRefusesALinkThatLeadsOutFromUnderItsRoot(t *testing.T) {
	_, file := planted(t)
	inside, _ := planted(t)
	symlink(t, file, filepath.Join(inside, "out"))
	_, err := Follow(Host(t.Context(), inside), "out")
	var link Outside
	if !errors.Is(err, ErrOutside) || !errors.As(err, &link) || link.Text != file {
		t.Errorf("a link out of the root = %v holding %q, want ErrOutside holding %q", err, link.Text, file)
	}
}

// A link that holds another name the host has for a path under the root is
// followed to that path, and the trail names it.
func TestHostLeadingFollowsALinkByWhereItLeads(t *testing.T) {
	_, elsewhere := planted(t)
	inside, file := planted(t)
	symlink(t, elsewhere, filepath.Join(inside, "out"))
	leads := func(held string) string {
		if held == elsewhere {
			return file
		}
		return held
	}
	trail, err := Follow(HostLeading(t.Context(), inside, leads), "out")
	if want := filepath.ToSlash(file[len(inside)+1:]); err != nil || trail.File != want {
		t.Errorf("the walk leads to %q (%v), want %q", trail.File, err, want)
	}
}

// The link a walk ends at for nothing is the one whose text names what is not
// there, which is not the last link met where that text passes through
// another link first.
func TestFollowNamesTheLinkThatLeadsNowhere(t *testing.T) {
	fsys := fstest.MapFS{
		"etc/pam.d/real":   {Data: []byte("rule")},
		"etc/alias":        link("pam.d"),
		"etc/through":      link("alias/absent"),
		"etc/direct":       link("/absent/file"),
		"etc/chain":        link("direct"),
		"etc/pam.d/itself": link("itself"),
		"etc/empty":        link(""),
	}
	for name, want := range map[string]string{
		"etc/through": "etc/through", "etc/direct": "etc/direct", "etc/chain": "etc/direct",
		"etc/pam.d/itself": "etc/pam.d/itself", "etc/empty": "etc/empty",
		"etc/alias/real": "", "etc/absent": "",
	} {
		if trail, err := Follow(fsys, name); trail.Dead != want {
			t.Errorf("Follow(%q) ends at the link %q, want %q (%v)", name, trail.Dead, want, err)
		}
	}
}

// Two periods go up from where the walk has led and stop at the root, and a
// period stays where it is, as the system takes both.
func TestFollowWalksPeriods(t *testing.T) {
	for name, want := range map[string]string{
		"../etc":                    "etc",
		"etc/../etc/pam.d/real":     "etc/pam.d/real",
		"etc/pam.d/./real":          "etc/pam.d/real",
		"etc/pam.d/../../../../etc": "etc",
	} {
		if trail, err := Follow(walked, name); err != nil || trail.File != want {
			t.Errorf("Follow(%q) = %q, %v; want %q", name, trail.File, err, want)
		}
	}
}

// A walk is unfinished where it was refused or its name cannot be walked,
// and not where it ended at nothing, under what is no directory, at a link
// to nothing, or at links that lead back to one another.
func TestUnfinished(t *testing.T) {
	fsys := fstest.MapFS{"etc/real": {}, "etc/gone": link("absent"), "etc/self": link("self")}
	for name, want := range map[string]bool{
		"etc/real": false, "etc/absent": false, "etc/real/under": false, "etc/gone": false, "etc/self": false, "": true,
	} {
		if _, err := Follow(fsys, name); Unfinished(err) != want {
			t.Errorf("%q ended with %v, unfinished %t, want %t", name, err, !want, want)
		}
	}
	if refused := (&fs.PathError{Op: "lstat", Path: "etc", Err: fs.ErrPermission}); !Unfinished(refused) {
		t.Errorf("%v is not unfinished", refused)
	}
}

// shutOut is a file system that answers nothing of one name, when it is
// examined or when its link is read.
type shutOut struct {
	fstest.MapFS
	unseen, unread string
}

func (r shutOut) Lstat(name string) (fs.FileInfo, error) {
	if name == r.unseen {
		return nil, &fs.PathError{Op: "lstat", Path: name, Err: fs.ErrPermission}
	}
	return r.MapFS.Lstat(name)
}

func (r shutOut) ReadLink(name string) (string, error) {
	if name == r.unread {
		return "", &fs.PathError{Op: "readlink", Path: name, Err: fs.ErrPermission}
	}
	return r.MapFS.ReadLink(name)
}

// A walk that is refused says at which element, which is not among those it
// met, and one that ends where nothing is or at a link to nothing says none.
func TestFollowSaysWhereItWasStopped(t *testing.T) {
	for name, tc := range map[string]struct {
		fsys fs.ReadLinkFS
		want string
	}{
		"etc/alias/real":    {shutOut{MapFS: walked, unseen: "etc/pam.d"}, "etc/pam.d"},
		"etc/pam.d/real":    {shutOut{MapFS: walked, unseen: "etc/pam.d/real"}, "etc/pam.d/real"},
		"etc/pam.d/beside":  {shutOut{MapFS: walked, unread: "etc/pam.d/beside"}, "etc/pam.d/beside"},
		"etc":               {shutOut{MapFS: walked, unseen: "."}, "."},
		"etc/pam.d/absent":  {walked, ""},
		"etc/pam.d/nowhere": {walked, ""},
		"etc/pam.d/itself":  {walked, ""},
	} {
		trail, err := Follow(tc.fsys, name)
		if err == nil || trail.Stopped != tc.want {
			t.Errorf("Follow(%q) stopped at %q, %v; want %q", name, trail.Stopped, err, tc.want)
		}
		for _, step := range trail.Steps {
			if step.Path == trail.Stopped {
				t.Errorf("Follow(%q) met %s, where it stopped", name, step.Path)
			}
		}
		if on := trail.OnHost("/").Stopped; tc.want != "" && on != HostPath("/", tc.want) {
			t.Errorf("on the host it stopped at %q", on)
		}
	}
}
