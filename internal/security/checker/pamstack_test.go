// internal/security/checker/pamstack_test.go

package checker

import (
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/papa0four/orkowatch/internal/fspath"
	"github.com/papa0four/orkowatch/internal/security/registry"
)

// A rule is read as libpam assembles and splits it: comments, joined lines,
// bracketed tokens and the line it starts on.
func TestParsePAMRules(t *testing.T) {
	data := "# header\n" +
		"\n" +
		"auth  [success=2 default=ignore]  pam_sss.so use_first_pass # trailing\n" +
		"  account required \\\n" +
		"\n" +
		"   pam_unix.so\n" +
		"password requisite pam_pwq.so [a=\\]b c]\n" +
		"session optional pam_x.so # ends here \\\n" +
		"session optional pam_y.so\n"
	rules, err := parsePAMRules([]byte(data), false)
	if err != nil {
		t.Fatal(err)
	}
	want := []pamRule{
		{line: 3, typ: "auth", control: "success=2 default=ignore", target: "pam_sss.so", args: []string{"use_first_pass"}},
		{line: 4, typ: "account", control: "required", target: "pam_unix.so"},
		{line: 7, typ: "password", control: "requisite", target: "pam_pwq.so", args: []string{"a=]b c"}},
		{line: 8, typ: "session", control: "optional", target: "pam_x.so"},
		{line: 9, typ: "session", control: "optional", target: "pam_y.so"},
	}
	if !reflect.DeepEqual(rules, want) {
		t.Errorf("got %+v\nwant %+v", rules, want)
	}
	if got := pamTokens(`a [b\]c d] e`); !reflect.DeepEqual(got, []string{"a", "b]c d", "e"}) {
		t.Errorf("tokens %q", got)
	}

	rules, err = parsePAMRules([]byte("login auth required pam_unix.so\nauth required \\\n"), true)
	if err == nil || !strings.Contains(err.Error(), "line 2 is continued") || len(rules) != 1 || rules[0].service != "login" {
		t.Errorf("a file ending inside a joined line: %+v, %v", rules, err)
	}
}

// A file is read once for each group its rules are taken of, so files that each
// include the next one three times come to an end. libpam was seen to go 15
// includes deep, 1.7.0 with either control and 1.5.2 with substack, and to fail
// the rule that goes deeper; 1.5.2 followed an include 40 deep, so what is
// deeper is followed and stated.
func TestLinuxPAMGoesAsDeepAsItsIncludes(t *testing.T) {
	const times = 3
	for deep, stated := range map[int]bool{pamIncludeLimit: false, pamIncludeLimit + 1: true, 2 * pamIncludeLimit: true} {
		fsys := fstest.MapFS{"etc/pam.d/su": {Data: []byte("auth include t1\naccount include t1\n")}}
		for name, content := range includeLadder("etc/pam.d/t", deep, times, "auth include t%[1]s\naccount substack t%[1]s\n", "auth required pam_unix.so\naccount required pam_unix.so\n") {
			fsys[name] = &fstest.MapFile{Data: []byte(content)}
		}
		lib := newLinuxPAM(fsys, pamLayout{dirs: []string{"etc/pam.d"}, conf: "etc/pam.conf"})
		entries, _ := lib.chain("su", "")
		if len(entries) != 2 {
			t.Errorf("%d deep: %d rules, want one of each group", deep, len(entries))
		}
		problems := strings.Join(lib.unread(), "; ")
		if got := strings.Contains(problems, "the policy of su goes more than 15 includes deep"); got != stated {
			t.Errorf("%d deep: problems %q", deep, problems)
		}
	}
}

// The services of a pam.conf are read from one file, and each keeps its own
// rules and those of the other service.
func TestLinuxPAMReadsEachServiceOfPAMConf(t *testing.T) {
	lib := newLinuxPAM(fstest.MapFS{"etc/pam.conf": {Data: []byte("su auth required pam_unix.so\nother auth required pam_deny.so\nother account required pam_deny.so\n")}},
		pamLayout{dirs: []string{"etc/pam.d"}, conf: "etc/pam.conf"})
	for facility, want := range map[string]string{pamAuth: "pam_unix.so", "account": "pam_deny.so"} {
		if entries, _ := lib.chain("su", facility); len(entries) != 1 || entries[0].target != want {
			t.Errorf("the %s rules of su: %+v, want %s", facility, entries, want)
		}
	}
}

// The stack is followed through include, substack and, on the Debian family,
// @include; each service comes from the first directory holding it; a rule is
// recorded once with every service that reaches it.
func TestReadPAMStack(t *testing.T) {
	modules := []string{"pam_sss.so", "pam_krb5.so"}
	debian := pamLayout{dirs: []string{"etc/pam.d", "usr/lib/pam.d"}, conf: "etc/pam.conf", atInclude: true}
	fsys := fstest.MapFS{
		"etc/pam.d/login":       {Data: []byte("@include common-auth\nsession include common-session\n")},
		"etc/pam.d/su":          {Data: []byte("auth substack common-auth\naccount include common-auth\n")},
		"etc/pam.d/common-auth": {Data: []byte("auth [success=1 default=ignore] pam_sss.so\naccount required pam_krb5.so\n")},
		"etc/pam.d/loop":        {Data: []byte("auth include loop\n")},
		"etc/pam.d/broken":      {Data: []byte("auth include missing\n")},
		"usr/lib/pam.d/login":   {Data: []byte("auth required pam_krb5.so\n")},
		"usr/lib/pam.d/vendor":  {Data: []byte("-session optional /usr/lib/security/pam_sss.so\n@include common-auth\n")},
	}
	stack := readPAMStack(newLinuxPAM(fsys, debian), modules)
	got := map[string]string{}
	for _, module := range modules {
		for _, w := range stack.wiring(module) {
			got[w.subject+" "+w.line] = w.services
		}
	}
	want := map[string]string{
		"auth pam_sss.so /etc/pam.d/common-auth:1":     "common-auth, login, su, vendor",
		"account pam_krb5.so /etc/pam.d/common-auth:2": "common-auth, login, su, vendor",
		"session pam_sss.so /usr/lib/pam.d/vendor:1":   "vendor",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("wiring %v\nwant %v", got, want)
	}
	problems := strings.Join(stack.problems, "\n")
	for _, p := range []string{
		"/etc/pam.d/loop is included from a file it includes",
		"/etc/pam.d/broken includes missing, which is not present",
		"/etc/pam.d/login includes common-session, which is not present",
	} {
		if !strings.Contains(problems, p) {
			t.Errorf("problems %q lack %q", problems, p)
		}
	}

	// Outside the Debian family @include is a type libpam does not know, and
	// a relative include is looked for in every service directory.
	other := debian
	other.atInclude = false
	fsys = fstest.MapFS{
		"etc/pam.d/login":           {Data: []byte("@include common-auth\nauth include system-auth\n")},
		"usr/lib/pam.d/system-auth": {Data: []byte("auth sufficient pam_sss.so\n")},
		"etc/pam.d/common-auth":     {Data: []byte("auth required pam_krb5.so\n")},
	}
	stack = readPAMStack(newLinuxPAM(fsys, other), modules)
	if w := stack.wiring("pam_krb5.so"); len(w) != 1 || w[0].services != "common-auth" {
		t.Errorf("@include was followed outside the Debian family: %+v", w)
	}
	if w := stack.wiring("pam_sss.so"); len(w) != 1 || w[0].line != "/usr/lib/pam.d/system-auth:1" || w[0].services != "login, system-auth" {
		t.Errorf("a relative include in the vendor directory: %+v", w)
	}

	// A service takes the rules of other for a group it has no rule of, as it
	// did on Debian 12, and its own where it has one.
	fsys = fstest.MapFS{
		"etc/pam.d/bare":  {Data: []byte("account required pam_permit.so\n")},
		"etc/pam.d/own":   {Data: []byte("auth required pam_deny.so\n")},
		"etc/pam.d/other": {Data: []byte("auth required pam_sss.so\n")},
	}
	stack = readPAMStack(newLinuxPAM(fsys, debian), modules)
	if w := stack.wiring("pam_sss.so"); len(w) != 1 || w[0].services != "bare, other" {
		t.Errorf("the rule of other: %+v", w)
	}

	// pam.conf is read only when no service directory exists.
	fsys = fstest.MapFS{"etc/pam.conf": {Data: []byte("sshd auth required pam_sss.so\nother account required pam_krb5.so\n")}}
	stack = readPAMStack(newLinuxPAM(fsys, other), modules)
	if w := stack.wiring("pam_sss.so"); len(w) != 1 || w[0].line != "/etc/pam.conf:1" || w[0].services != "sshd" {
		t.Errorf("pam.conf: %+v", w)
	}
	fsys["usr/lib/pam.d/login"] = &fstest.MapFile{Data: []byte("auth required pam_unix.so\n")}
	if w := readPAMStack(newLinuxPAM(fsys, other), modules).wiring("pam_sss.so"); len(w) != 0 {
		t.Errorf("pam.conf was read beside a service directory: %+v", w)
	}
}

// A file a family ships only to be included is not named among the services
// of a rule a service reaches through it, and is where no service does, so
// that the rule is still reported.
func TestIncludedFileIsNoService(t *testing.T) {
	layout := pamLayoutFor([]registry.Distro{registry.DistroDebian})
	if !slices.Contains(layout.included, "common-auth") || len(pamLayoutFor([]registry.Distro{registry.DistroGeneric}).included) != 0 {
		t.Fatalf("the files Debian ships to be included: %q", layout.included)
	}
	modules := []string{"pam_sss.so"}
	shared := fstest.MapFS{"etc/pam.d/common-auth": {Data: []byte("auth required pam_sss.so\n")}}
	if w := readPAMStack(newLinuxPAM(shared, layout), modules).wiring("pam_sss.so"); len(w) != 1 || w[0].services != "common-auth" {
		t.Errorf("a rule no service reaches: %+v", w)
	}
	shared["etc/pam.d/login"] = &fstest.MapFile{Data: []byte("@include common-auth\n")}
	if w := readPAMStack(newLinuxPAM(shared, layout), modules).wiring("pam_sss.so"); len(w) != 1 || w[0].services != "login" {
		t.Errorf("a rule a service reaches: %+v", w)
	}
}

// A policy reached by a link is the file the link leads to: its rule is
// recorded once, where the file is, with the link among its services, and
// the file is read once however many stacks reach it. A link that leads to
// no file is stated and is no policy, so its service takes the rules of
// other.
func TestReadPAMStackThroughLinks(t *testing.T) {
	const shared = "etc/pam.d/common-auth"
	debian := pamLayout{dirs: []string{"etc/pam.d", "usr/lib/pam.d"}, conf: "etc/pam.conf", atInclude: true}
	fsys := opened{times: map[string]int{}, ReadLinkFS: fstest.MapFS{
		shared:            text("auth required pam_sss.so\n"),
		"etc/pam.d/alias": linkTo("common-auth"),
		"etc/pam.d/login": text("@include alias\n"),
		"etc/pam.d/su":    text("@include common-auth\n"),
		"etc/pam.d/gone":  linkTo("absent"),
		"etc/pam.d/self":  linkTo("self"),
		"etc/pam.d/other": text("account required pam_sss.so\n"),
	}}
	stack := readPAMStack(newLinuxPAM(fsys, debian), []string{"pam_sss.so"})
	got := map[string]string{}
	for _, w := range stack.wiring("pam_sss.so") {
		got[w.subject+" "+w.line] = w.services
	}
	want := map[string]string{
		"auth pam_sss.so /etc/pam.d/common-auth:1": "alias, common-auth, login, su",
		"account pam_sss.so /etc/pam.d/other:1":    "alias, common-auth, gone, login, other, self, su",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("wiring %v\nwant %v", got, want)
	}
	for _, problem := range []string{"/etc/pam.d/gone is a link that leads nowhere", "/etc/pam.d/self is a link that leads back to itself"} {
		if !slices.Contains(stack.problems, problem) {
			t.Errorf("problems %q lack %q", stack.problems, problem)
		}
	}
	if fsys.times[shared] != 1 {
		t.Errorf("the file four services reach was opened %d times, want once", fsys.times[shared])
	}
}

// A hard link is another name of the file, and the rule in it is one rule.
func TestReadPAMStackKnowsAHardLink(t *testing.T) {
	dir := writeConfig(t, map[string]string{
		"etc/pam.d/common-auth": "auth required pam_sss.so\n",
		"etc/pam.d/login":       "@include hard\n",
	})
	policies := filepath.Join(dir, "etc", "pam.d")
	if err := os.Link(filepath.Join(policies, "common-auth"), filepath.Join(policies, "hard")); err != nil {
		t.Skipf("this host does not let a hard link be made: %v", err)
	}
	debian := pamLayout{dirs: []string{"etc/pam.d"}, conf: "etc/pam.conf", atInclude: true}
	wires := readPAMStack(newLinuxPAM(fspath.Host(t.Context(), dir), debian), []string{"pam_sss.so"}).wiring("pam_sss.so")
	if len(wires) != 1 || wires[0].line != "/etc/pam.d/common-auth:1" || wires[0].services != "common-auth, hard, login" {
		t.Errorf("the rule of a file with two names: %+v", wires)
	}
}

// Debian's @include goes up from where a link leads as well, by a path and by
// a name under the first service directory, as libpam 1.7 was seen to open
// both on Debian 13.
func TestDebianIncludeGoesUpFromWhereALinkLeads(t *testing.T) {
	debian := pamLayout{dirs: []string{"etc/pam.d", "usr/lib/pam.d"}, conf: "etc/pam.conf", atInclude: true}
	for _, include := range []string{"/srv/lnk/../rules", "../../srv/lnk/../rules"} {
		stack := readPAMStack(newLinuxPAM(fstest.MapFS{
			"etc/pam.d/su":  text("@include " + include + "\n"),
			"srv/lnk":       linkTo("/opt/far/in"),
			"srv/rules":     text("auth required pam_decoy.so\n"),
			"opt/far/in/x":  {},
			"opt/far/rules": text("auth required pam_real.so\n"),
		}, debian), []string{"pam_real.so", "pam_decoy.so"})
		if real, decoy := stack.wiring("pam_real.so"), stack.wiring("pam_decoy.so"); len(real) != 1 || len(decoy) != 0 {
			t.Errorf("@include %s: wiring %+v and %+v, want the rule of the file the link leads to; problems %q", include, real, decoy, stack.problems)
		}
	}
}
