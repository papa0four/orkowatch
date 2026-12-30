// internal/security/checker/setting_test.go

package checker

import (
	"io/fs"
	"reflect"
	"testing"
	"testing/fstest"

	"github.com/papa0four/orkowatch/internal/fspath"
	"github.com/papa0four/orkowatch/internal/security/finding"
)

// A setting is recorded with its value and where it is, then what else was
// observed of it, and one no file states is recorded as not set. Every
// reader's evidence of a setting is built here, so they cannot differ.
func TestSettingEvidence(t *testing.T) {
	set := setting{value: "never", file: "etc/nslcd.conf", line: 7}
	if got := set.at(); got != "/etc/nslcd.conf:7" {
		t.Errorf("at %q", got)
	}

	got := settingEvidence("tls_reqcert", set, fact(finding.FactVersion, "0.9"))
	want := finding.Evidence{Kind: finding.KindSetting, Subject: "tls_reqcert", Facts: []finding.Fact{
		{Name: finding.FactValue, Value: "never"},
		{Name: finding.FactLine, Value: "/etc/nslcd.conf:7"},
		{Name: finding.FactVersion, Value: "0.9"},
	}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("a setting a file states: %+v, want %+v", got, want)
	}

	got = unsetEvidence("ssl", fact(finding.FactVersion, "0.9"))
	want = finding.Evidence{Kind: finding.KindSetting, Subject: "ssl", Facts: []finding.Fact{
		{Name: finding.FactState, Value: "not set"},
		{Name: finding.FactVersion, Value: "0.9"},
	}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("a setting no file states: %+v, want %+v", got, want)
	}
}

// A release is its major and minor number and the patch number a third part
// begins with, whatever follows them, and text without the first two is not
// one.
func TestParseRelease(t *testing.T) {
	for text, want := range map[string]programRelease{
		"1.19.2":          {major: 1, minor: 19, patch: 2, text: "1.19.2"},
		"2.10":            {major: 2, minor: 10, text: "2.10"},
		"2.9.4-1.el9":     {major: 2, minor: 9, patch: 4, text: "2.9.4-1.el9"},
		"1.5.2-6+deb12u3": {major: 1, minor: 5, patch: 2, text: "1.5.2-6+deb12u3"},
		"1.7.4+git1-1.1":  {major: 1, minor: 7, patch: 4, text: "1.7.4+git1-1.1"},
		"1.6.x":           {major: 1, minor: 6, text: "1.6.x"},
	} {
		got, ok := parseRelease(text)
		if !ok || got != want {
			t.Errorf("%q: %+v %v, want %+v", text, got, ok, want)
		}
	}
	for _, text := range []string{"", "2", "two.ten", "2.x", "v2.10", "2.10-rc1"} {
		if got, ok := parseRelease(text); ok {
			t.Errorf("%q was read as the release %+v", text, got)
		}
	}

	release := programRelease{major: 2, minor: 10}
	for _, tc := range []struct {
		major, minor int
		want         bool
	}{
		{2, 10, true}, {2, 9, true}, {1, 99, true}, {2, 11, false}, {3, 0, false},
	} {
		if got := release.atLeast(tc.major, tc.minor); got != tc.want {
			t.Errorf("2.10 at least %d.%d: %v", tc.major, tc.minor, got)
		}
	}
	patched := programRelease{major: 1, minor: 7, patch: 3}
	for _, tc := range []struct {
		other programRelease
		want  bool
	}{
		{programRelease{major: 1, minor: 7, patch: 3}, true}, {programRelease{major: 1, minor: 7, patch: 2}, true},
		{programRelease{major: 1, minor: 6, patch: 9}, true}, {programRelease{major: 0, minor: 99, patch: 99}, true},
		{programRelease{major: 1, minor: 7, patch: 4}, false}, {programRelease{major: 1, minor: 8}, false},
		{programRelease{major: 2}, false},
	} {
		if got := patched.notBefore(tc.other); got != tc.want {
			t.Errorf("1.7.3 not before %+v: %v", tc.other, got)
		}
	}
	if got := (programRelease{major: 1, minor: 20, text: "1.20.1"}).series(); got != "1.20" {
		t.Errorf("series %q", got)
	}
}

// A file is judged as the walk that found it met it, with who owns it, and
// is not asked for again. A link is judged as the file it leads to, under
// that file's name. Its evidence carries its mode and owner as the account
// databases write them, and what was expected.
func TestOwnedFileOf(t *testing.T) {
	fsys := statCounted{stats: map[string]int{}, ReadLinkFS: fstest.MapFS{
		"etc/secret.conf": {Data: []byte("x"), Mode: 0o640},
		"etc/linked.conf": linkTo("secret.conf"),
	}}
	owner := func(fs.FileInfo) (uint32, uint32, bool) { return 0, 42, true }
	found, err := fspath.In(fsys).Find("etc/linked.conf")
	if err != nil {
		t.Fatal(err)
	}

	file, unread := ownedFileOf(found, owner)
	if len(fsys.stats) != 0 {
		t.Errorf("the file was asked for beside its walk: %v", fsys.stats)
	}
	if unread != "" {
		t.Fatalf("a file that is there: %q", unread)
	}
	if read, write := file.excess(localAccount{}); !read || write {
		t.Errorf("0640 root:42 with no service account: read %v, write %v", read, write)
	}
	if read, _ := file.excess(localAccount{gid: 42, group: true}); read {
		t.Error("0640 root:42 is read as open to others than the service group")
	}
	want := finding.Evidence{Kind: finding.KindFile, Subject: "/etc/secret.conf", Facts: []finding.Fact{
		{Name: finding.FactMode, Value: "-rw-r-----"},
		{Name: finding.FactUID, Value: "0"},
		{Name: finding.FactGID, Value: "42"},
		{Name: finding.FactExpected, Value: expectRootOnly},
		{Name: finding.FactVersion, Value: "2.9"},
	}}
	if got := file.evidence(expectRootOnly, fact(finding.FactVersion, "2.9")); !reflect.DeepEqual(got, want) {
		t.Errorf("evidence %+v, want %+v", got, want)
	}

	unowned := func(fs.FileInfo) (uint32, uint32, bool) { return 0, 0, false }
	if _, unread := ownedFileOf(found, unowned); unread != "/etc/secret.conf ownership could not be determined" {
		t.Errorf("a file with no owner recorded: %q", unread)
	}
}
