//go:build freebsd

// internal/softwarelist/softwarelist_freebsd_test.go

package softwarelist

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// The lines are what pkg query printed on FreeBSD 15.1 with its base system
// installed as packages.
func TestParsePkgQuery(t *testing.T) {
	output := "FreeBSD-acct\t15.1\tbase/FreeBSD-acct\tFreeBSD:15:amd64\n" +
		"FreeBSD-acpi-dbg\t15.1\tbase/FreeBSD-acpi-dbg\tFreeBSD:15:amd64\n"
	got, err := parsePkgQuery(output)
	if err != nil {
		t.Fatal(err)
	}
	want := []SoftwareEntry{
		{Name: "FreeBSD-acct", Version: "15.1", Manager: ManagerPkg, Architecture: "FreeBSD:15:amd64", Source: "base/FreeBSD-acct"},
		{Name: "FreeBSD-acpi-dbg", Version: "15.1", Manager: ManagerPkg, Architecture: "FreeBSD:15:amd64", Source: "base/FreeBSD-acpi-dbg"},
	}
	if !slices.EqualFunc(got, want, SoftwareEntry.Equal) {
		t.Errorf("parsePkgQuery() =\n  %+v\nwant\n  %+v", got, want)
	}

	for _, line := range []string{"FreeBSD-acct\t15.1", "\t15.1\tbase/x\tFreeBSD:15:amd64"} {
		if _, err := parsePkgQuery(line + "\n"); err == nil {
			t.Errorf("%q was read as a package", line)
		}
	}
}

// The host the tests run on answers the query, and every entry has a name, a
// version and an origin.
func TestInventoryOfThisHost(t *testing.T) {
	entries, err := getPlatformSoftwareList(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) == 0 {
		t.Fatal("no packages read")
	}
	for _, e := range entries {
		if e.Name == "" || e.Version == "" || e.Source == "" || e.Manager != ManagerPkg {
			t.Errorf("%+v lacks a name, a version, an origin or its package manager", e)
		}
	}
}

// pkg installs its own program, which Owners names as the inventory reads
// it with the file the program is, whether asked for by its path or by a
// link to it; a file no package installs and a path that names no file have
// no entry.
func TestOwnersOnThisHost(t *testing.T) {
	const program = "/usr/local/sbin/pkg"
	if _, err := os.Stat(program); err != nil {
		t.Skipf("pkg is not installed on this host: %v", err)
	}
	dir := t.TempDir()
	unowned := filepath.Join(dir, "unowned")
	if err := os.WriteFile(unowned, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	absent := filepath.Join(dir, "absent")
	link := filepath.Join(dir, "pkg")
	if err := os.Symlink(program, link); err != nil {
		t.Fatal(err)
	}
	owners, err := Owners(context.Background(), program, link, unowned, absent)
	if err != nil {
		t.Fatal(err)
	}
	file, err := filepath.EvalSymlinks(program)
	if err != nil {
		t.Fatal(err)
	}
	for _, asked := range []string{program, link} {
		if len(owners[asked].Packages) != 1 {
			t.Fatalf("%s is installed by %+v, want pkg alone", asked, owners[asked].Packages)
		}
		if e := owners[asked].Packages[0]; e.Name != "pkg" || e.Version == "" || e.Source == "" || e.Manager != ManagerPkg {
			t.Errorf("%s is installed by %+v, want pkg with its version and origin", asked, e)
		}
		if owners[asked].File != file {
			t.Errorf("%s leads to %q, want %q", asked, owners[asked].File, file)
		}
	}
	if _, ok := owners[unowned]; ok {
		t.Errorf("a file no package installs has %+v, want no entry", owners[unowned])
	}
	if _, ok := owners[absent]; ok {
		t.Errorf("a path that names no file has %+v, want no entry", owners[absent])
	}
}
