// internal/softwarelist/softwarelist_test.go

package softwarelist

import (
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// A report written before an entry said where it came from still reads, and
// an entry with nothing but a name and a version writes nothing more.
func TestEntryReadsAndWritesTheEarlierShape(t *testing.T) {
	earlier := `{"count":1,"packages":[{"name":"openssl","version":"3.0.11"}]}`
	var view SoftwareView
	if err := json.Unmarshal([]byte(earlier), &view); err != nil {
		t.Fatal(err)
	}
	want := SoftwareEntry{Name: "openssl", Version: "3.0.11"}
	if len(view.Packages) != 1 || !view.Packages[0].Equal(want) {
		t.Errorf("read %+v, want one entry %+v", view.Packages, want)
	}

	written, err := json.Marshal(view)
	if err != nil {
		t.Fatal(err)
	}
	if string(written) != earlier {
		t.Errorf("wrote %s, want %s", written, earlier)
	}
}

// An entry from a package manager writes every field it has under the names
// a report carries them by.
func TestEntryWritesWhatItsManagerStates(t *testing.T) {
	entry := SoftwareEntry{
		Name: "bash", Version: "5.2.15-2+b13", Manager: ManagerDpkg,
		Architecture: "amd64", Source: "bash", SourceVersion: "5.2.15-2",
	}
	written, err := json.Marshal(entry)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"name":"bash","version":"5.2.15-2+b13","manager":"dpkg","architecture":"amd64","source":"bash","source_version":"5.2.15-2"}`
	if string(written) != want {
		t.Errorf("wrote %s, want %s", written, want)
	}
}

// A snap's revision writes its revision, that it is disabled, its publisher,
// and where it is mounted, and the text list states the first two beside its
// version; a package with neither is listed by its version alone.
func TestSnapRevisionIsStated(t *testing.T) {
	disabled := SoftwareEntry{Name: "core22", Version: "20261022", Manager: ManagerSnap, Revision: "3129", Disabled: true,
		Publisher: "canonical", Path: "/snap/core22/3129"}
	written, err := json.Marshal(disabled)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"name":"core22","version":"20261022","manager":"snap","publisher":"canonical","path":"/snap/core22/3129","revision":"3129","disabled":true}`
	if string(written) != want {
		t.Errorf("wrote %s, want %s", written, want)
	}
	active := disabled
	active.Version, active.Revision, active.Disabled = "20261106", "3177", false
	var text strings.Builder
	if err := WriteText(&text, View([]SoftwareEntry{{Name: "bash", Version: "5.1-6ubuntu1.1", Manager: ManagerDpkg}, disabled, active})); err != nil {
		t.Fatal(err)
	}
	for _, line := range []string{
		fmt.Sprintf("%-60s %s\n", "bash", "5.1-6ubuntu1.1"),
		fmt.Sprintf("%-60s %s\n", "core22", "20261022 (revision 3129), disabled"),
		fmt.Sprintf("%-60s %s\n", "core22", "20261106 (revision 3177)"),
	} {
		if !strings.Contains(text.String(), line) {
			t.Errorf("the list does not hold %q:\n%s", line, text.String())
		}
	}
}

// The text list writes a plain name and version as they are, and quotes one
// holding a control character, so an installer's name cannot act on the
// terminal.
func TestTextCannotActOnTheTerminal(t *testing.T) {
	for _, tt := range []struct {
		entry SoftwareEntry
		want  string
	}{
		{SoftwareEntry{Name: "bash", Version: "5.1-6ubuntu1.1"}, fmt.Sprintf("%-60s %s\n", "bash", "5.1-6ubuntu1.1")},
		{SoftwareEntry{Name: "evil\x1b[2Jname", Version: "1.0"}, fmt.Sprintf("%-60s %s\n", `"evil\x1b[2Jname"`, "1.0")},
		{SoftwareEntry{Name: "app", Version: "1.0\x1b]0;title\x07"}, fmt.Sprintf("%-60s %s\n", "app", `"1.0\x1b]0;title\a"`)},
	} {
		var text strings.Builder
		if err := WriteText(&text, View([]SoftwareEntry{tt.entry})); err != nil {
			t.Fatal(err)
		}
		if _, line, _ := strings.Cut(text.String(), "\n"); line != tt.want {
			t.Errorf("wrote %q for %q, want %q", line, tt.entry.Name, tt.want)
		}
	}
}

// The running kernel is the entries marked with the host's release; a kernel
// installed beside it, an entry marked with none, and a release not known
// give none.
func TestRunning(t *testing.T) {
	entries := []SoftwareEntry{
		{Name: "linux-image-7.0.0-44-generic", Kernel: "7.0.0-44-generic"},
		{Name: "linux-image-7.0.0-43-generic", Kernel: "7.0.0-43-generic"},
		{Name: "bash"},
	}
	if got := Running(entries, "7.0.0-44-generic"); len(got) != 1 || got[0].Name != "linux-image-7.0.0-44-generic" {
		t.Errorf("Running() = %+v, want the 7.0.0-44 image alone", got)
	}
	for _, release := range []string{"", "6.18.58.1-microsoft-standard-WSL2"} {
		if got := Running(entries, release); got != nil {
			t.Errorf("Running(%q) = %+v, want none", release, got)
		}
	}
}

// An entry is named as its manager's records name it: by its source package
// and that package's version on dpkg and apk, where the manager states them,
// and by its own name and version on rpm and pkg, and where no source is
// stated.
func TestEntryIsNamedAsItsRecordsNameIt(t *testing.T) {
	for name, c := range map[string]struct {
		entry SoftwareEntry
		want  []string
	}{
		"dpkg with a source":       {SoftwareEntry{Name: "libssl3", Version: "3.0.11-1+b1", Manager: ManagerDpkg, Source: "openssl", SourceVersion: "3.0.11-1"}, []string{"openssl", "3.0.11-1"}},
		"dpkg with no source":      {SoftwareEntry{Name: "bash", Version: "5.2.15-2", Manager: ManagerDpkg}, []string{"bash", "5.2.15-2"}},
		"apk with a source":        {SoftwareEntry{Name: "libcrypto3", Version: "3.3.2-r0", Manager: ManagerAPK, Source: "openssl"}, []string{"openssl", "3.3.2-r0"}},
		"rpm, whatever its source": {SoftwareEntry{Name: "kernel-core", Version: "6.19.10-300.fc44", Manager: ManagerRPM, Source: "kernel", SourceVersion: "1"}, []string{"kernel-core", "6.19.10-300.fc44"}},
		"pkg, whatever its origin": {SoftwareEntry{Name: "curl", Version: "8.9.1_1", Manager: ManagerPkg, Source: "ftp/curl"}, []string{"curl", "8.9.1_1"}},
		"an entry of no manager":   {SoftwareEntry{Name: "7-Zip", Version: "23.01"}, []string{"7-Zip", "23.01"}},
	} {
		if n, v := c.entry.Named(); !slices.Equal([]string{n, v}, c.want) {
			t.Errorf("%s: named %q %q, want %q", name, n, v, c.want)
		}
	}
}

// A package pkg states was built from an origin under base/ is FreeBSD's
// base system's, as each of FreeBSD 15.1's pkgbase packages was; a port, and
// another manager's package, are not.
func TestOfFreeBSDBase(t *testing.T) {
	for _, tt := range []struct {
		entry SoftwareEntry
		base  bool
	}{
		{SoftwareEntry{Name: "FreeBSD-kernel-generic", Version: "15.1p8", Manager: ManagerPkg, Source: "base/FreeBSD-kernel-generic"}, true},
		{SoftwareEntry{Name: "FreeBSD-runtime", Version: "15.1", Manager: ManagerPkg, Source: "base/FreeBSD-runtime"}, true},
		{SoftwareEntry{Name: "pkg", Version: "2.4.2", Manager: ManagerPkg, Source: "ports-mgmt/pkg"}, false},
		{SoftwareEntry{Name: "openssl", Version: "3.0.17", Manager: ManagerPkg, Source: "security/openssl"}, false},
		{SoftwareEntry{Name: "base-files", Version: "12.4", Manager: ManagerDpkg, Source: "base/base-files"}, false},
	} {
		if got := tt.entry.OfFreeBSDBase(); got != tt.base {
			t.Errorf("%s from %s of %s: base %v", tt.entry.Name, tt.entry.Source, tt.entry.Manager, got)
		}
	}
}

// Entries are equal when every field is, the addresses each in its place
// and what a snap carries package by package, and unequal when any one field differs, whichever it is: a field added to
// an entry is compared without this test naming it.
func TestEqual(t *testing.T) {
	full := func() SoftwareEntry {
		var e SoftwareEntry
		v := reflect.ValueOf(&e).Elem()
		for i := range v.NumField() {
			switch f := v.Field(i); f.Kind() {
			case reflect.String:
				f.SetString("stated")
			case reflect.Bool:
				f.SetBool(true)
			case reflect.Slice:
				f.Set(reflect.ValueOf([]string{"https://one.example/", "https://two.example/"}))
			case reflect.Pointer:
				f.Set(reflect.ValueOf(&Carried{Release: "stated", Packages: []SoftwareEntry{{Name: "stated"}}}))
			default:
				t.Fatalf("the test sets no field of kind %s, as %s is", f.Kind(), v.Type().Field(i).Name)
			}
		}
		return e
	}
	if a, b := full(), full(); !a.Equal(b) || !(SoftwareEntry{}).Equal(SoftwareEntry{}) {
		t.Error("entries that state the same are not equal")
	}
	for i := range reflect.TypeFor[SoftwareEntry]().NumField() {
		other := full()
		f := reflect.ValueOf(&other).Elem().Field(i)
		f.Set(reflect.Zero(f.Type()))
		if name := reflect.TypeFor[SoftwareEntry]().Field(i).Name; full().Equal(other) || other.Equal(full()) {
			t.Errorf("entries that differ in %s are equal", name)
		}
	}
	swapped := full()
	slices.Reverse(swapped.Addresses)
	if shorter := full(); full().Equal(swapped) || full().Equal(func() SoftwareEntry { shorter.Addresses = shorter.Addresses[:1]; return shorter }()) {
		t.Error("entries whose addresses differ in order or number are equal")
	}
	inside := full()
	inside.Carries.Packages[0].Version = "another"
	if full().Equal(inside) {
		t.Error("entries that carry packages that differ are equal")
	}
}

// The releases snaps list packages of are each named once and in order,
// whichever revision names one and whether or not it is in use; a snap that
// lists no package, or names no release or no distribution, names none, and
// neither does a package that is no snap.
func TestReleasesOf(t *testing.T) {
	snap := func(disabled bool, c *Carried) SoftwareEntry {
		return SoftwareEntry{Name: "a-snap", Manager: ManagerSnap, Disabled: disabled, Carries: c}
	}
	packages := []SoftwareEntry{{Name: "adduser", Version: "3.118ubuntu5", Manager: ManagerDpkg}}
	got := releasesOf([]SoftwareEntry{
		snap(false, &Carried{Distribution: "ubuntu", Release: "22.04", Packages: packages}),
		snap(true, &Carried{Distribution: "ubuntu", Release: "20.04", Packages: packages}),
		snap(true, &Carried{Distribution: "ubuntu", Release: "22.04", Packages: packages}),
		snap(false, &Carried{Distribution: "debian", Release: "13", Packages: packages}),
		snap(false, &Carried{Distribution: "ubuntu", Release: "18.04"}),
		snap(false, &Carried{Release: "16.04", Packages: packages}),
		snap(false, &Carried{Distribution: "ubuntu", Packages: packages}),
		snap(false, &Carried{NotListed: "it records no packages"}),
		{Name: "bash", Manager: ManagerDpkg},
	})
	want := []Release{{"debian", "13"}, {"ubuntu", "20.04"}, {"ubuntu", "22.04"}}
	if !slices.Equal(got, want) {
		t.Errorf("gave %+v, want %+v", got, want)
	}
	if got := (Release{"ubuntu", "22.04"}).String(); got != "ubuntu 22.04" {
		t.Errorf("a release is stated as %q", got)
	}
}
