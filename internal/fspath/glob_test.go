// internal/fspath/glob_test.go

package fspath

import (
	"errors"
	"io/fs"
	"maps"
	"path/filepath"
	"runtime"
	"slices"
	"testing"
	"testing/fstest"
)

// Glob matches as sshd's Include was seen to on OpenSSH 8.0 and 9.2, which
// takes its matches from glob(3): a name that begins with a period, a file or
// a directory, is matched only by an element that begins with one, and a
// pattern may hold a wildcard in any element. Matching takes every name.
func TestGlobMatchesAsGlob3Does(t *testing.T) {
	fsys := fstest.MapFS{
		"d/a.conf":       {},
		"d/b.conf":       {},
		"d/.hidden.conf": {},
		"d/other":        {},
		"d/[a.conf":      {},
		"[d/a.conf]":     {},
		"sub1/x.conf":    {},
		"sub2/x.conf":    {},
		".h/x.conf":      {},
		"file":           {},
		"d/gone.link":    link("absent"),
		"d/self.link":    link("self.link"),
		"deep/y.conf":    {},
		"deep/in/x.conf": {},
		"to":             link("deep/in"),
	}
	cases := map[string]struct{ glob, matching []string }{
		"d/*.conf":       {[]string{"d/[a.conf", "d/a.conf", "d/b.conf"}, []string{"d/.hidden.conf", "d/[a.conf", "d/a.conf", "d/b.conf"}},
		"d/.*.conf":      {[]string{"d/.hidden.conf"}, []string{"d/.hidden.conf"}},
		"*/x.conf":       {[]string{"sub1/x.conf", "sub2/x.conf", "to/x.conf"}, []string{".h/x.conf", "sub1/x.conf", "sub2/x.conf", "to/x.conf"}},
		"sub[2]/x.conf":  {[]string{"sub2/x.conf"}, []string{"sub2/x.conf"}},
		"sub?/x.conf":    {[]string{"sub1/x.conf", "sub2/x.conf"}, []string{"sub1/x.conf", "sub2/x.conf"}},
		"d/[!a].conf":    {[]string{"d/b.conf"}, []string{"d/b.conf"}},
		"sub[!1]/x.conf": {[]string{"sub2/x.conf"}, []string{"sub2/x.conf"}},
		"d/\\.*.conf":    {[]string{"d/.hidden.conf"}, []string{"d/.hidden.conf"}},
		"d/\\a.conf":     {[]string{"d/a.conf"}, []string{"d/a.conf"}},
		"d/[a.conf":      {[]string{"d/[a.conf"}, []string{"d/[a.conf"}},
		"[d/a.conf]":     {nil, nil},
		"sub1/x.conf":    {[]string{"sub1/x.conf"}, []string{"sub1/x.conf"}},
		"sub1/absent":    {nil, nil},
		"d/gone.link":    {[]string{"d/gone.link"}, []string{"d/gone.link"}},
		"d/self.link":    {[]string{"d/self.link"}, []string{"d/self.link"}},
		"d/*.link":       {[]string{"d/gone.link", "d/self.link"}, []string{"d/gone.link", "d/self.link"}},
		"absent/*.conf":  {nil, nil},
		"file/*.conf":    {nil, nil},
		"file/x.conf":    {nil, nil},
		"d/*.conf/below": {nil, nil},
		// A name looked for past a loop is not there, as every sshd went on
		// past one.
		"d/self.link/x": {nil, nil},
		"d/*.link/x":    {nil, nil},
		// Two periods after a link go up from where the link leads, and a
		// match is named as the pattern is written.
		"to/../*.conf": {[]string{"to/../y.conf"}, []string{"to/../y.conf"}},
		"to/../y.conf": {[]string{"to/../y.conf"}, []string{"to/../y.conf"}},
		"sub1/../d/b*": {[]string{"sub1/../d/b.conf"}, []string{"sub1/../d/b.conf"}},
		"d/..":         {[]string{"d/.."}, []string{"d/.."}},
		"file/..":      {nil, nil},
		"d//b.conf":    {[]string{"d/b.conf"}, []string{"d/b.conf"}},
		// A slash at the end asks for a directory.
		"d/b.conf/":   {nil, nil},
		"d/b.c*/":     {nil, nil},
		"sub1/":       {[]string{"sub1/."}, []string{"sub1/."}},
		"../d/b.conf": {[]string{"../d/b.conf"}, []string{"../d/b.conf"}},
	}
	for pattern, want := range cases {
		for name, run := range map[string]func() ([]string, error){
			"Glob":     func() ([]string, error) { return Glob(fsys, pattern) },
			"Matching": func() ([]string, error) { return Matching(fsys, pattern) },
		} {
			expected := want.glob
			if name == "Matching" {
				expected = want.matching
			}
			if got, err := run(); err != nil || !slices.Equal(got, expected) {
				t.Errorf("%s(%q) = %q, %v, want %q", name, pattern, got, err, expected)
			}
		}
	}
}

// Paths are in the order of their whole text, where a hyphen and a period
// come before a slash: sshd was seen to take the value in a-b/x.conf over the
// one in a/x.conf.
func TestGlobOrdersWholePaths(t *testing.T) {
	fsys := fstest.MapFS{"a/x.conf": {}, "a-b/x.conf": {}, "a.b/x.conf": {}, "B/x.conf": {}}
	want := []string{"B/x.conf", "a-b/x.conf", "a.b/x.conf", "a/x.conf"}
	if got, err := Glob(fsys, "*/x.conf"); err != nil || !slices.Equal(got, want) {
		t.Errorf("got %q, %v, want %q", got, err, want)
	}
}

// A wildcard after a period reaches the directory itself and the one it is in
// where a listing holds them, as sshd was seen to read all three files on Linux
// and the last alone on Windows. One that names no period reaches neither.
func TestGlobReachesWhatADirectoryListsOfItself(t *testing.T) {
	fsys := fstest.MapFS{"x.conf": {}, "d/x.conf": {}, "d/.h/x.conf": {}, "d/v/x.conf": {}}
	want := []string{"d/../x.conf", "d/./x.conf", "d/.h/x.conf"}
	if runtime.GOOS == "windows" {
		want = want[2:]
	}
	if got, err := Glob(fsys, "d/.*/x.conf"); err != nil || !slices.Equal(got, want) {
		t.Errorf("got %q, %v, want %q", got, err, want)
	}
	if got, err := Glob(fsys, "d/[.]*/x.conf"); err != nil || len(got) != 0 {
		t.Errorf("a bracket reached %q, %v", got, err)
	}
}

// A directory a wildcard has to list whose links lead back to one another is
// an error beside what was matched, and holds nothing to a caller that passes
// the error over. Passing one over leaves every other an error.
func TestGlobPassesOverALoop(t *testing.T) {
	fsys := fstest.MapFS{
		"w/good/x.conf": {},
		"w/self":        link("self"),
		"w/a":           link("b"),
		"w/b":           link("a"),
	}
	for pattern, want := range map[string][]string{"w/*/*.conf": {"w/good/x.conf"}, "w/self/*.conf": nil, "w/self/*/x.conf": nil} {
		for name, run := range map[string]func() ([]string, error){
			"Glob":                   func() ([]string, error) { return Glob(fsys, pattern) },
			"Matching":               func() ([]string, error) { return Matching(fsys, pattern) },
			"Glob past other errors": func() ([]string, error) { return In(fsys).Glob(pattern, fs.ErrPermission) },
		} {
			if got, err := run(); !errors.Is(err, ErrLoop) || !slices.Equal(got, want) {
				t.Errorf("%s(%q) = %q, %v, want %q and ErrLoop", name, pattern, got, err, want)
			}
		}
		if got, err := In(fsys).Glob(pattern, ErrLoop); err != nil || !slices.Equal(got, want) {
			t.Errorf("Glob(%q) past loops = %q, %v, want %q", pattern, got, err, want)
		}
	}
}

func TestHostPathsGlobOfARootIsTheRoot(t *testing.T) {
	root := filepath.VolumeName(t.TempDir()) + string(filepath.Separator)
	if got, err := OnHost(t.Context()).Glob(root); err != nil || !slices.Equal(got, []string{root}) {
		t.Errorf("HostPaths.Glob(%q) = %q, %v; want the root alone", root, got, err)
	}
}

// What a pattern is matched against is among the walks: each directory a
// wildcard is matched in, with what a name there would have to be, and each
// path the last name is looked for by, with the directory it is missing from.
func TestGlobRecordsWhereItLooked(t *testing.T) {
	fsys := fstest.MapFS{
		"w/a/other":   {},
		"w/b/x.conf":  {},
		"w/b/in/y":    {},
		"w/.h/x.conf": {},
		"w/file":      {},
		"w/gone":      link("../far/absent"),
		"w/to":        link("../own"),
		"own/other":   {},
		"far/other":   {},
	}
	type looked struct {
		sought Sought
		absent Absent
	}
	missing := func(dir string, sought Sought) looked { return looked{absent: Absent{In: dir, Sought: sought}} }
	for pattern, want := range map[string]map[string]looked{
		"w/*/x.conf": {
			"w":             {sought: SeeksDirectory},
			"w/a/x.conf":    missing("w/a", SeeksFile),
			"w/b/x.conf":    {},
			"w/file/x.conf": {},
			"w/gone/x.conf": missing("far", SeeksDirectory),
			"w/to/x.conf":   missing("own", SeeksFile),
		},
		"w/[ab]/*.conf": {
			"w":   {sought: SeeksDirectory},
			"w/a": {sought: SeeksFile},
			"w/b": {sought: SeeksFile},
		},
		"w/[ab]/in/y": {
			"w":        {sought: SeeksDirectory},
			"w/a/in/y": missing("w/a", SeeksDirectory),
			"w/b/in/y": {},
		},
		"w/[ab]/*/y": {
			"w":        {sought: SeeksDirectory},
			"w/a":      {sought: SeeksDirectory},
			"w/b":      {sought: SeeksDirectory},
			"w/b/in/y": {},
			// A file that is matched is asked for what is under it.
			"w/a/other/y":  {},
			"w/b/x.conf/y": {},
		},
		"w/none/*.conf": {"w/none": {sought: SeeksFile, absent: Absent{In: "w", Sought: SeeksDirectory}}},
		"w/none/x.conf": {"w/none/x.conf": missing("w", SeeksDirectory)},
		"w/none":        {"w/none": missing("w", SeeksFile)},
	} {
		files := In(fsys)
		if _, err := files.Glob(pattern); err != nil {
			t.Errorf("%s: %v", pattern, err)
		}
		got := map[string]looked{}
		for walked := range files.Walks() {
			got[walked.Name] = looked{walked.Sought, walked.Trail.Absent}
		}
		if !maps.Equal(got, want) {
			t.Errorf("%s was looked for in %+v, want %+v", pattern, got, want)
		}
	}
}

// A name is made of what a program opens with nothing reduced, so the walk
// is what reads two periods in it.
func TestNamesAsWritten(t *testing.T) {
	for path, want := range map[string]string{
		"/etc/link/../x": "etc/link/../x", "//etc//x": "etc//x", "/etc/x/": "etc/x/", "/": ".",
	} {
		if got := FromRoot(path); got != want {
			t.Errorf("FromRoot(%q) = %q, want %q", path, got, want)
		}
	}
	for _, tc := range []struct{ dir, name, want string }{
		{"etc/pam.d", "su", "etc/pam.d/su"},
		{"etc/pam.d", "../link/../x", "etc/pam.d/../link/../x"},
		{"etc/krb5.conf.d/", "x", "etc/krb5.conf.d/x"},
		{".", "etc", "etc"},
	} {
		if got := Below(tc.dir, tc.name); got != tc.want {
			t.Errorf("Below(%q, %q) = %q, want %q", tc.dir, tc.name, got, tc.want)
		}
	}
}
