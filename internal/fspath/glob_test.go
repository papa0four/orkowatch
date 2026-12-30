// internal/fspath/glob_test.go

package fspath

import (
	"errors"
	"path"
	"path/filepath"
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
		"d/*.conf":       {[]string{"d/a.conf", "d/b.conf"}, []string{"d/.hidden.conf", "d/a.conf", "d/b.conf"}},
		"d/.*.conf":      {[]string{"d/.hidden.conf"}, []string{"d/.hidden.conf"}},
		"*/x.conf":       {[]string{"sub1/x.conf", "sub2/x.conf", "to/x.conf"}, []string{".h/x.conf", "sub1/x.conf", "sub2/x.conf", "to/x.conf"}},
		"sub[2]/x.conf":  {[]string{"sub2/x.conf"}, []string{"sub2/x.conf"}},
		"sub?/x.conf":    {[]string{"sub1/x.conf", "sub2/x.conf"}, []string{"sub1/x.conf", "sub2/x.conf"}},
		"sub1/x.conf":    {[]string{"sub1/x.conf"}, []string{"sub1/x.conf"}},
		"sub1/absent":    {nil, nil},
		"d/gone.link":    {[]string{"d/gone.link"}, []string{"d/gone.link"}},
		"d/self.link":    {[]string{"d/self.link"}, []string{"d/self.link"}},
		"d/*.link":       {[]string{"d/gone.link", "d/self.link"}, []string{"d/gone.link", "d/self.link"}},
		"absent/*.conf":  {nil, nil},
		"file/*.conf":    {nil, nil},
		"file/x.conf":    {nil, nil},
		"d/*.conf/below": {nil, nil},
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
	if _, err := Glob(fsys, "d/[.conf"); !errors.Is(err, path.ErrBadPattern) {
		t.Errorf("a malformed pattern gave %v, want path.ErrBadPattern", err)
	}
}

func TestHostPathsGlobOfARootIsTheRoot(t *testing.T) {
	root := filepath.VolumeName(t.TempDir()) + string(filepath.Separator)
	if got, err := OnHost(t.Context()).Glob(root); err != nil || !slices.Equal(got, []string{root}) {
		t.Errorf("HostPaths.Glob(%q) = %q, %v; want the root alone", root, got, err)
	}
}

// The directory of a pattern is where its first element that is more than a
// name is looked for, and the directory of the name where none is.
func TestGlobDir(t *testing.T) {
	for pattern, want := range map[string]string{
		"etc/ssh/sshd_config.d/*.conf": "etc/ssh/sshd_config.d",
		"etc/*/x.conf":                 "etc",
		"etc/ssh/extra.conf":           "etc/ssh",
		"etc/ss[hx]/extra.conf":        "etc",
		"*.conf":                       ".",
		"extra.conf":                   ".",
		"etc/link/../x.d/*.conf":       "etc/link/../x.d",
		"etc/link/../x.conf":           "etc/link/..",
		"etc//ssh/":                    "etc/ssh",
		".":                            ".",
	} {
		if got := GlobDir(pattern); got != want {
			t.Errorf("GlobDir(%q) = %q, want %q", pattern, got, want)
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
