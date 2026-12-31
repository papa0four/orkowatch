// internal/security/checker/openpam_test.go

package checker

import (
	"io/fs"
	"reflect"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
)

// A policy is split into words as openpam_readword splits it, each form as su
// read it on FreeBSD 15.1, and a line is numbered where its first word is.
func TestOpenPAMLines(t *testing.T) {
	type line = openPAMLine
	cases := []struct {
		name, data string
		want       []line
		wantErr    bool
	}{
		{name: "words and blanks", data: "auth\t required  pam_unix.so\r\n", want: []line{{1, []string{"auth", "required", "pam_unix.so"}}}},
		{name: "blank lines and comments", data: "\n# note\n  # indented\nauth required a.so # trailing\n",
			want: []line{{4, []string{"auth", "required", "a.so"}}}},
		{name: "a hash inside a word", data: "auth required a.so#x b#\n", want: []line{{1, []string{"auth", "required", "a.so#x", "b#"}}}},
		{name: "brackets are ordinary", data: "auth [a b] c.so [d=\\]e]\n", want: []line{{1, []string{"auth", "[a", "b]", "c.so", "[d=]e]"}}}},
		{name: "double quotes", data: `a "b c" d"e f"g ""` + "\n", want: []line{{1, []string{"a", "b c", "de fg", ""}}}},
		{name: "single quotes keep a backslash", data: `a 'b\c "d"'` + "\n", want: []line{{1, []string{"a", `b\c "d"`}}}},
		{name: "a backslash ending single quotes", data: `x 'a\' b` + "\n", want: []line{{1, []string{"x", `a\`, "b"}}}},
		{name: "a backslash in double quotes", data: `a "b\"c\\d\ee'f"` + "\n", want: []line{{1, []string{"a", `b"c\d\ee'f`}}}},
		{name: "an escaped blank", data: "a b\\ c \\#d\n", want: []line{{1, []string{"a", "b c", "#d"}}}},
		{name: "a joined line", data: "a \\\n b\\\nc\n\nd\n", want: []line{{1, []string{"a", "bc"}}, {5, []string{"d"}}}},
		{name: "a first word after a joined line", data: "\\\n  a b\n", want: []line{{2, []string{"a", "b"}}}},
		{name: "a comment does not join", data: "# note \\\na\n", want: []line{{2, []string{"a"}}}},
		{name: "a quotation over two lines", data: "a \"b\nc\" d\ne\n", want: []line{{1, []string{"a", "b\nc", "d"}}, {3, []string{"e"}}}},
		{name: "no newline at the end", data: "a b", want: []line{{1, []string{"a", "b"}}}},
		{name: "a file ending in a backslash between words", data: "a b\n\\", want: []line{{1, []string{"a", "b"}}}},
		{name: "a quotation never closed", data: "a b\nc \"d\n", want: []line{{1, []string{"a", "b"}}}, wantErr: true},
		{name: "a word ending in a backslash at the end", data: "a b\\", wantErr: true},
	}
	for _, tc := range cases {
		got, err := openPAMLines([]byte(tc.data))
		if !reflect.DeepEqual(got, tc.want) || (err != nil) != tc.wantErr {
			t.Errorf("%s: %+v, %v; want %+v, error %t", tc.name, got, err, tc.want, tc.wantErr)
		}
	}
}

// OpenPAM follows an include however deep it is, as it was seen to 400 deep,
// and a policy is read once for each facility, so policies that each include
// the next one three times come to an end and each rule stands once.
func TestOpenPAMReadsAnIncludedPolicyOnce(t *testing.T) {
	const deep, times = 40, 3
	files := includeLadder("etc/pam.d/t", deep, times, "auth include t%s\n", "auth required pam_unix.so\naccount required pam_unix.so\n")
	files["etc/pam.d/sudo"] = "auth include t1\naccount required pam_unix.so\n"
	entries, why := freeBSDHost(files).chain("sudo", pamAuth)
	if why != "" || len(entries) != 1 || entries[0].file != "etc/pam.d/t40" {
		t.Errorf("%+v, %s", entries, why)
	}
}

// A service's chain is its own policy, then the other service's for each
// facility it has no rule of, and every service with a policy is named.
func TestOpenPAMChain(t *testing.T) {
	lib := freeBSDHost(map[string]string{
		"usr/local/etc/pam.d/sudo": "auth include system\naccount include system\n",
		"etc/pam.conf":             "ftpd auth required pam_unix.so\n",
	})
	if got, want := lib.services(), []string{"ftpd", "other", "su", "sudo", "system"}; !slices.Equal(got, want) {
		t.Errorf("services %q, want %q", got, want)
	}

	rules := func(service, facility string) []string {
		entries, why := lib.chain(service, facility)
		if why != "" {
			t.Fatalf("%s %s: %s", service, facility, why)
		}
		var out []string
		for _, e := range entries {
			out = append(out, e.facility+" "+e.target+" "+e.at())
		}
		return out
	}
	want := []string{
		"auth pam_unix.so /etc/pam.d/system:7",
		"account pam_login_access.so /etc/pam.d/system:10",
		"account pam_unix.so /etc/pam.d/system:11",
		"password pam_permit.so /etc/pam.d/other:6",
		"session pam_permit.so /etc/pam.d/other:5",
	}
	if got := rules("sudo", ""); !slices.Equal(got, want) {
		t.Errorf("the chain of sudo:\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if got, want := rules("ftpd", pamAuth), []string{"auth pam_unix.so /etc/pam.conf:1"}; !slices.Equal(got, want) {
		t.Errorf("the auth chain of ftpd %q, want %q", got, want)
	}

	if _, why := lib.chain("../su", pamAuth); why != `"../su" is not the name of a service` {
		t.Errorf("a service named by a path: %q", why)
	}
}

// The rules naming a module are recorded from OpenPAM's chains as from
// Linux-PAM's, with a service OpenPAM refuses stated.
func TestReadPAMStackOfOpenPAM(t *testing.T) {
	lib := freeBSDHost(map[string]string{"etc/pam.d/broken": "Auth required pam_unix.so\n"})
	stack := readPAMStack(lib, []string{"pam_unix.so"})
	got := map[string]string{}
	for _, w := range stack.wiring("pam_unix.so") {
		got[w.subject+" "+w.line] = w.services
	}
	want := map[string]string{
		"auth pam_unix.so /etc/pam.d/system:7":     "su, system",
		"account pam_unix.so /etc/pam.d/system:11": "su, system",
		"auth pam_unix.so /etc/pam.d/other:1":      "other",
		"account pam_unix.so /etc/pam.d/other:4":   "other",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("wiring %v\nwant %v", got, want)
	}
	if want := []string{`OpenPAM refuses the policy of broken, so it admits no one: /etc/pam.d/broken:1 has the facility "Auth"`}; !slices.Equal(stack.problems, want) {
		t.Errorf("problems %q, want %q", stack.problems, want)
	}
}

// A rule names a module with the .so its file ends in or without, as OpenPAM
// loads either, and is recorded under the file's name with its control and
// options. A path may end in the module's version, which OpenPAM loads as
// written, and Linux-PAM takes the file's name alone.
func TestModuleNamedWithoutItsSuffix(t *testing.T) {
	lib := freeBSDHost(map[string]string{"etc/pam.d/ftpd": "auth sufficient pam_unix no_warn nullok\naccount required /usr/lib/pam_unix.so\nauth required /usr/lib/pam_unix.so.6 nullok\n"})
	var got []string
	for _, w := range readPAMStack(lib, []string{"pam_unix.so"}).wiring("pam_unix.so") {
		if w.services == "ftpd" {
			got = append(got, w.subject+" "+w.line+" "+w.control+" "+strings.Join(w.args, ","))
		}
	}
	want := []string{"auth pam_unix.so /etc/pam.d/ftpd:1 sufficient no_warn,nullok", "account pam_unix.so /etc/pam.d/ftpd:2 required ", "auth pam_unix.so /etc/pam.d/ftpd:3 required nullok"}
	if !slices.Equal(got, want) {
		t.Errorf("rules of ftpd %q, want %q", got, want)
	}

	for target, want := range map[string]bool{"pam_unix.so": true, "pam_unix": true, "/usr/lib/pam_unix.so": true, "/usr/lib/pam_unix.so.6": true, "pam_unix2": false} {
		if got := lib.namesModule(target, "pam_unix.so"); got != want {
			t.Errorf("OpenPAM: %s names pam_unix.so %v, want %v", target, got, want)
		}
	}
	linux := newLinuxPAM(fstest.MapFS{}, pamLayout{})
	for target, want := range map[string]bool{"pam_unix.so": true, "/lib/security/pam_unix.so": true, "pam_unix": false} {
		if got := linux.namesModule(target, "pam_unix.so"); got != want {
			t.Errorf("Linux-PAM: %s names pam_unix.so %v, want %v", target, got, want)
		}
	}
}

// A module directory that cannot be listed leaves the policy undecided: the
// module's file may be in it under a name with a version.
func TestModuleDirectoryNotListed(t *testing.T) {
	lib := freeBSDHost(nil)
	lib.fsys = deniedFS{lib.fsys, []string{"usr/lib"}}
	if _, why := lib.chain(suService, pamAuth); !strings.Contains(why, "open usr/lib: permission denied") {
		t.Errorf("the chain of su was decided with its module directory not listed: %q", why)
	}
}

// A file whose owner cannot be told is not taken as root's, and is not said
// to be refused either: what OpenPAM does with it is unknown. A file it
// refuses whoever owns it is still refused.
func TestOwnerNotDetermined(t *testing.T) {
	unowned := func(fs.FileInfo) (uint32, uint32, bool) { return 0, 0, false }
	const policy = "/etc/pam.d/su could not be examined: its owner could not be determined"

	lib := freeBSDHost(nil)
	lib.owner = unowned
	if _, why := lib.chain(suService, pamAuth); why != policy {
		t.Errorf("a policy with no owner told: %q, want %q", why, policy)
	}
	if !slices.Contains(lib.unseen(), policy) {
		t.Errorf("a policy with no owner told is not among the unseen: %q", lib.unseen())
	}

	lib = freeBSDHost(nil, func(fsys fstest.MapFS) { fsys["etc/pam.d/su"].Mode = 0o664 })
	lib.owner = unowned
	if _, why := lib.chain(suService, pamAuth); why != refusedSU("/etc/pam.d/su can be written by its group or by every account") {
		t.Errorf("a policy its group can write, with no owner told: %q", why)
	}

	lib = freeBSDHost(nil)
	lib.owner = func(info fs.FileInfo) (uint32, uint32, bool) { return 0, 0, info.Name() != "pam_rootok.so.6" }
	const module = "/etc/pam.d/su:7 names the module pam_rootok.so, which could not be examined: its owner could not be determined"
	if _, why := lib.chain(suService, pamAuth); why != module {
		t.Errorf("a module with no owner told: %q, want %q", why, module)
	}
}

// A policy that is a link, as FreeBSD ships ftp for ftpd, is the file it
// leads to, and its rule is one rule. A link that leads to no file is stated
// and is no policy; one that leads back to itself fails the open, which
// OpenPAM refuses the policy for.
func TestOpenPAMPolicyThroughLinks(t *testing.T) {
	lib := freeBSDHost(map[string]string{"etc/pam.d/ftpd": "auth required pam_unix.so\n"}, func(fsys fstest.MapFS) {
		fsys["etc/pam.d/ftp"] = linkTo("ftpd")
		fsys["etc/pam.d/gone"] = linkTo("absent")
		fsys["etc/pam.d/self"] = linkTo("self")
	})
	stack := readPAMStack(lib, []string{"pam_unix.so"})
	got := map[string]string{}
	for _, w := range stack.wiring("pam_unix.so") {
		got[w.subject+" "+w.line] = w.services
	}
	want := map[string]string{
		"auth pam_unix.so /etc/pam.d/ftpd:1":       "ftp, ftpd",
		"auth pam_unix.so /etc/pam.d/system:7":     "su, system",
		"account pam_unix.so /etc/pam.d/system:11": "su, system",
		"auth pam_unix.so /etc/pam.d/other:1":      "gone, other",
		"account pam_unix.so /etc/pam.d/other:4":   "ftp, ftpd, gone, other",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("wiring %v\nwant %v", got, want)
	}
	wantProblems := []string{
		"/etc/pam.d/gone is a link that leads nowhere",
		"OpenPAM refuses the policy of self, so it admits no one: /etc/pam.d/self is a link that leads back to itself",
	}
	if !slices.Equal(stack.problems, wantProblems) {
		t.Errorf("problems %q, want %q", stack.problems, wantProblems)
	}
	if got := lib.policyOf("ftp"); got != "etc/pam.d/ftpd" {
		t.Errorf("the policy of ftp is taken from %q, want the file its link leads to", got)
	}
}

// A policy many services include is read once.
func TestOpenPAMReadsAPolicyOnce(t *testing.T) {
	const (
		shared   = "etc/pam.d/system"
		includes = "auth include system\naccount include system\nsession include system\npassword include system\n"
	)
	policy := func(content string) *fstest.MapFile { return &fstest.MapFile{Data: []byte(content), Mode: 0o644} }
	fsys := opened{times: map[string]int{}, ReadLinkFS: fstest.MapFS{
		"usr/lib/pam_permit.so": {Mode: 0o444},
		shared:                  policy("auth required pam_permit.so\naccount required pam_permit.so\nsession required pam_permit.so\npassword required pam_permit.so\n"),
		"etc/pam.d/login":       policy(includes),
		"etc/pam.d/su":          policy(includes),
	}}
	stack := readPAMStack(newOpenPAM(fsys, freeBSDPAM, ownerInSys), []string{"pam_permit.so"})
	if len(stack.problems) != 0 || len(stack.wiring("pam_permit.so")) != len(pamTypes) {
		t.Fatalf("problems %q, wiring %+v", stack.problems, stack.wiring("pam_permit.so"))
	}
	if fsys.times[shared] != 1 {
		t.Errorf("the policy two services include for each facility was opened %d times, want once", fsys.times[shared])
	}
}

// A policy that is a link back up to a directory is refused as no regular
// file, as OpenPAM refuses the directory it opens.
func TestOpenPAMRefusesAPolicyThatLeadsToADirectory(t *testing.T) {
	lib := newOpenPAM(fstest.MapFS{
		"etc/pam.d/su":          linkTo(".."),
		"usr/lib/pam_permit.so": {Mode: 0o444},
	}, freeBSDPAM, ownerInSys)
	if _, why := lib.chain("su", pamAuth); !strings.Contains(why, "/etc is not a regular file") {
		t.Errorf("the chain of a policy that leads to a directory: %q, want it refused as no regular file", why)
	}
}

// Two periods in a module's path go up from where a link before them leads,
// as OpenPAM was seen to open it on FreeBSD 15.1, and a slash at the end of a
// file's path opens nothing.
func TestOpenPAMModuleGoesUpFromWhereALinkLeads(t *testing.T) {
	fsys := fstest.MapFS{
		"srv/lnk":        linkTo("/opt/far/in"),
		"opt/far/in/x":   {Mode: 0o444},
		"opt/far/own.so": {Mode: 0o444},
		"srv/decoy.so":   {Mode: 0o444},
	}
	lib := newOpenPAM(fsys, freeBSDPAM, ownerInSys)
	for name, opens := range map[string]bool{
		"/srv/lnk/../own.so": true, "//opt//far//own.so": true, "/srv/lnk/../decoy.so": false, "/opt/far/own.so/": false,
	} {
		if err := lib.module(name); (err == nil) != opens {
			t.Errorf("%s: %v, opened %t, want %t", name, err, !opens, opens)
		}
	}
}
