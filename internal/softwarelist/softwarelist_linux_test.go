//go:build linux

// internal/softwarelist/softwarelist_linux_test.go

package softwarelist

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/papa0four/orkowatch/internal/fspath"
	"github.com/papa0four/orkowatch/internal/hostcmd"
)

// The lines below are what each package manager printed on a host of it:
// dpkg on Debian 12, rpm on AlmaLinux 9 and openSUSE Tumbleweed, apk on
// Alpine 3.20 and pacman on Arch Linux.

func TestParseDpkg(t *testing.T) {
	output := strings.Join([]string{
		"bash\t5.2.15-2+b13\tamd64\tbash\t5.2.15-2\tinstalled",
		"bsdutils\t1:2.38.1-5+deb12u3\tamd64\tutil-linux\t2.38.1-5+deb12u3\tinstalled",
		"libacl1\t2.3.1-3\tamd64\tacl\t2.3.1-3\tinstalled",
		"adduser\t3.134\tall\tadduser\t3.134\tconfig-files",
		"",
	}, "\n")
	got, err := parseDpkg(output)
	if err != nil {
		t.Fatal(err)
	}
	want := []SoftwareEntry{
		// A rebuild: the binary package carries a suffix its source does not.
		{Name: "bash", Version: "5.2.15-2+b13", Manager: ManagerDpkg, Architecture: "amd64", Source: "bash", SourceVersion: "5.2.15-2"},
		// A binary package with an epoch its source does not have.
		{Name: "bsdutils", Version: "1:2.38.1-5+deb12u3", Manager: ManagerDpkg, Architecture: "amd64", Source: "util-linux", SourceVersion: "2.38.1-5+deb12u3"},
		{Name: "libacl1", Version: "2.3.1-3", Manager: ManagerDpkg, Architecture: "amd64", Source: "acl", SourceVersion: "2.3.1-3"},
	}
	if !slices.EqualFunc(got, want, SoftwareEntry.Equal) {
		t.Errorf("parseDpkg() =\n  %+v\nwant\n  %+v", got, want)
	}

	for _, line := range []string{"bash\t5.2.15-2+b13", "\t1.0\tamd64\tx\t1.0\tinstalled", "a\tb\tc\td\te\tf\tg"} {
		if _, err := parseDpkg(line + "\n"); err == nil {
			t.Errorf("%q was read as a package", line)
		}
	}
}

func TestParseRPM(t *testing.T) {
	output := strings.Join([]string{
		"gdbm-libs\t1\t1.23\t1.el9\tx86_64\tgdbm-1.23-1.el9.src.rpm",
		"tzdata\t(none)\t2026f\t1.el9_9\tnoarch\ttzdata-2026f-1.el9_9.src.rpm",
		"python3-setuptools-wheel\t(none)\t53.0.0\t15.el9\tnoarch\tpython-setuptools-53.0.0-15.el9.src.rpm",
		"boost-license1_92_0\t(none)\t1.92.0\t1.1\tnoarch\tboost-base-1.92.0-1.1.src.rpm",
		"gpg-pubkey\t(none)\tb86b3716\t61e69f29\t(none)\t(none)",
		"",
	}, "\n")
	got, err := parseRPM(output)
	if err != nil {
		t.Fatal(err)
	}
	want := []SoftwareEntry{
		{Name: "gdbm-libs", Version: "1:1.23-1.el9", Manager: ManagerRPM, Architecture: "x86_64", Source: "gdbm"},
		{Name: "tzdata", Version: "2026f-1.el9_9", Manager: ManagerRPM, Architecture: "noarch", Source: "tzdata"},
		{Name: "python3-setuptools-wheel", Version: "53.0.0-15.el9", Manager: ManagerRPM, Architecture: "noarch", Source: "python-setuptools"},
		{Name: "boost-license1_92_0", Version: "1.92.0-1.1", Manager: ManagerRPM, Architecture: "noarch", Source: "boost-base"},
	}
	if !slices.EqualFunc(got, want, SoftwareEntry.Equal) {
		t.Errorf("parseRPM() =\n  %+v\nwant\n  %+v", got, want)
	}

	if _, err := parseRPM("tzdata\t(none)\t2026f\n"); err == nil {
		t.Error("a line short of its fields was read as a package")
	}
}

// TestParseRPMReadsModules holds that a package's module label, where rpm
// was asked for it, gives the module and stream it was built for, as Oracle
// Linux 8's rpm printed nodejs 20's on 2026-12-17, that a package of no
// module has none, and that a label of another form or a field past it
// fails the read.
func TestParseRPMReadsModules(t *testing.T) {
	const built = "1.module+el8.10.0+90878+0d41f8c0"
	got, err := parseRPM("nodejs\t1\t20.20.2\t" + built + "\tx86_64\tnodejs-20.20.2-" + built + ".src.rpm\tnodejs:20:8100020260414073138:e155f54d\n" +
		"python39\t(none)\t3.9.25\t2.module+el8.10.0+90700+1b1c3f1a\tx86_64\tpython39-3.9.25-2.module+el8.10.0+90700+1b1c3f1a.src.rpm\tpython39:3.9:8100020260301:d47b87a4\n" +
		"bash\t(none)\t4.4.20\t6.el8_10\tx86_64\tbash-4.4.20-6.el8_10.src.rpm\t(none)\n")
	if err != nil {
		t.Fatal(err)
	}
	want := []SoftwareEntry{
		{Name: "nodejs", Version: "1:20.20.2-" + built, Manager: ManagerRPM, Architecture: "x86_64", Source: "nodejs", Module: "nodejs:20"},
		{Name: "python39", Version: "3.9.25-2.module+el8.10.0+90700+1b1c3f1a", Manager: ManagerRPM, Architecture: "x86_64", Source: "python39", Module: "python39:3.9"},
		{Name: "bash", Version: "4.4.20-6.el8_10", Manager: ManagerRPM, Architecture: "x86_64", Source: "bash"},
	}
	if !slices.EqualFunc(got, want, SoftwareEntry.Equal) {
		t.Errorf("parseRPM() =\n  %+v\nwant\n  %+v", got, want)
	}

	const line = "bash\t(none)\t4.4.20\t6.el8_10\tx86_64\tbash-4.4.20-6.el8_10.src.rpm\t"
	for name, label := range map[string]string{
		"no version or context": "nodejs:20",
		"no context":            "nodejs:20:8100020260414073138",
		"a part too many":       "nodejs:20:8100020260414073138:e155f54d:x86_64",
		"an empty stream":       "nodejs::8100020260414073138:e155f54d",
		"an empty module":       ":20:8100020260414073138:e155f54d",
		"empty":                 "",
	} {
		if _, err := parseRPM(line + label + "\n"); err == nil {
			t.Errorf("a module label with %s was read", name)
		}
	}
	if _, err := parseRPM(line + "(none)\t(none)\n"); err == nil {
		t.Error("a line with a field past the module label was read as a package")
	}
}

// TestRPMInventoryFormatAsksForKnownTags holds that the inventory asks rpm
// for a package's module only where rpm lists that tag, since an rpm that
// does not know it refuses the whole format, as Oracle Linux 7's rpm 4.11.3
// did on 2026-12-17, and that a tag whose name only holds the module tag's
// is not taken for it.
func TestRPMInventoryFormatAsksForKnownTags(t *testing.T) {
	const plain = "%{NAME}\t%{EPOCH}\t%{VERSION}\t%{RELEASE}\t%{ARCH}\t%{SOURCERPM}\n"
	for name, c := range map[string]struct{ tags, want string }{
		"the tag listed":      {"ARCH\nMODULARITYLABEL\nNAME\n", "%{NAME}\t%{EPOCH}\t%{VERSION}\t%{RELEASE}\t%{ARCH}\t%{SOURCERPM}\t%{MODULARITYLABEL}\n"},
		"the tag not listed":  {"ARCH\nNAME\nSOURCERPM\n", plain},
		"a longer tag listed": {"ARCH\nMODULARITYLABELS\nXMODULARITYLABEL\n", plain},
		"nothing listed":      {"", plain},
	} {
		if got := rpmInventoryFormat(c.tags); got != c.want {
			t.Errorf("%s: the format is %q, want %q", name, got, c.want)
		}
	}
}

func TestRPMSourceName(t *testing.T) {
	for file, want := range map[string]string{
		"gdbm-1.23-1.el9.src.rpm":                     "gdbm",
		"python-setuptools-53.0.0-15.el9.src.rpm":     "python-setuptools",
		"openSUSE-release-15.6-lp156.417.4.1.src.rpm": "openSUSE-release",
		"firmware-1.0-2.nosrc.rpm":                    "firmware",
		"(none)":                                      "",
		"":                                            "",
		"1.0-2.src.rpm":                               "",
		"name-only.src.rpm":                           "",
		"gdbm-1.23-1.el9.x86_64.rpm":                  "",
	} {
		if got := rpmSourceName(file); got != want {
			t.Errorf("rpmSourceName(%q) = %q, want %q", file, got, want)
		}
	}
}

func TestParseAPK(t *testing.T) {
	data := strings.Join([]string{
		"C:Q1qKcZ+j23xssAXmgQhkOO8dHnbWw=",
		"P:alpine-baselayout",
		"V:3.6.5-r0",
		"A:x86_64",
		"S:8515",
		"T:Alpine base dir structure and init scripts",
		"U:https://git.alpinelinux.org/cgit/aports/tree/main/alpine-baselayout",
		"o:alpine-baselayout",
		"D:alpine-baselayout-data=3.6.5-r0 /bin/sh",
		"F:etc/profile.d",
		"R:README",
		"a:0:0:600",
		"",
		"P:busybox-binsh",
		"V:1.36.1-r31",
		"A:x86_64",
		"o:busybox",
		"",
		"C:Q1orphan",
		"T:a record with no name",
		"",
	}, "\n")
	want := []SoftwareEntry{
		{Name: "alpine-baselayout", Version: "3.6.5-r0", Manager: ManagerAPK, Architecture: "x86_64", Source: "alpine-baselayout"},
		{Name: "busybox-binsh", Version: "1.36.1-r31", Manager: ManagerAPK, Architecture: "x86_64", Source: "busybox"},
	}
	if got := parseAPK(data); !slices.EqualFunc(got, want, SoftwareEntry.Equal) {
		t.Errorf("parseAPK() =\n  %+v\nwant\n  %+v", got, want)
	}

	// Alpine 3.24's kernel package installs its image in boot, named for its
	// flavor, and its release's modules; a package of modules for that
	// release installs no image and is no kernel.
	kernel := strings.Join([]string{
		"P:linux-virt", "V:6.18.60-r0", "A:x86_64", "o:linux-lts",
		"F:boot", "R:System.map-6.18.60-0-virt", "R:config-6.18.60-0-virt", "R:vmlinuz-virt",
		"F:lib", "F:lib/modules", "F:lib/modules/6.18.60-0-virt", "R:modules.alias",
		"F:lib/modules/6.18.60-0-virt/kernel",
		"",
		"P:zfs-virt", "V:2.3.4-r0", "A:x86_64", "o:zfs-lts",
		"F:lib/modules", "F:lib/modules/6.18.60-0-virt", "F:lib/modules/6.18.60-0-virt/extra", "R:zfs.ko.gz",
		"",
		// Made up: a package of a release's modules that installs a file in
		// boot that is not an image, and one with a file named as an image
		// that is not in boot. Neither installs a kernel.
		"P:boot-file", "V:1-r0", "F:boot", "R:config-6.18.60-0-virt", "F:lib/modules/6.18.60-0-virt",
		"",
		"P:image-named", "V:1-r0", "F:usr/share/doc", "R:vmlinuz-virt", "F:lib/modules/6.18.60-0-virt",
		"",
	}, "\n")
	wantKernel := []SoftwareEntry{
		{Name: "linux-virt", Version: "6.18.60-r0", Manager: ManagerAPK, Architecture: "x86_64", Source: "linux-lts", Kernel: "6.18.60-0-virt"},
		{Name: "zfs-virt", Version: "2.3.4-r0", Manager: ManagerAPK, Architecture: "x86_64", Source: "zfs-lts"},
		{Name: "boot-file", Version: "1-r0", Manager: ManagerAPK},
		{Name: "image-named", Version: "1-r0", Manager: ManagerAPK},
	}
	if got := parseAPK(kernel); !slices.EqualFunc(got, wantKernel, SoftwareEntry.Equal) {
		t.Errorf("parseAPK() of a kernel =\n  %+v\nwant\n  %+v", got, wantKernel)
	}

	// The last record of the file need not end in a blank line.
	if got := parseAPK("P:zlib\nV:1.3.1-r1\nA:x86_64\no:zlib"); len(got) != 1 || got[0].Name != "zlib" {
		t.Errorf("a record at the end of the file was read as %+v", got)
	}
}

// The lines are what dpkg-query -S printed on Ubuntu 26.04.
func TestParseDpkgOwners(t *testing.T) {
	for _, c := range []struct {
		output, path string
		want         []SoftwareEntry
	}{
		{"linux-image-7.0.0-44-generic: /boot/vmlinuz-7.0.0-44-generic\n", "/boot/vmlinuz-7.0.0-44-generic",
			[]SoftwareEntry{{Name: "linux-image-7.0.0-44-generic", Manager: ManagerDpkg}}},
		{"libc6:amd64: /usr/lib/x86_64-linux-gnu/libc.so.6\n", "/usr/lib/x86_64-linux-gnu/libc.so.6",
			[]SoftwareEntry{{Name: "libc6", Manager: ManagerDpkg, Architecture: "amd64"}}},
		{"nginx-common, libc6-dbg:amd64: /usr/share/doc\n", "/usr/share/doc",
			[]SoftwareEntry{{Name: "nginx-common", Manager: ManagerDpkg}, {Name: "libc6-dbg", Manager: ManagerDpkg, Architecture: "amd64"}}},
		{"diversion by libreadline8t64 from: /lib/x86_64-linux-gnu/libhistory.so.8.2\n" +
			"diversion by libreadline8t64 to: /lib/x86_64-linux-gnu/libhistory.so.8.2.usr-is-merged\n",
			"/lib/x86_64-linux-gnu/libhistory.so.8.2", nil},
		{"", "/boot/vmlinuz-6.9.0-custom", nil},
	} {
		if got := parseDpkgOwners(c.output, c.path); !slices.EqualFunc(got, c.want, SoftwareEntry.Equal) {
			t.Errorf("parseDpkgOwners(%q) = %+v, want %+v", c.output, got, c.want)
		}
	}
}

// Each kernel image a package installs marks that package with the image's
// release; an image no package installs, a file not named for a release, a
// directory, and a package that installs no image mark nothing.
func TestMarkKernels(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"vmlinuz-7.0.0-44-generic", "vmlinuz-7.0.0-43-generic", "vmlinuz-6.9.0-custom", "vmlinuz.old", "vmlinuz-"} {
		if err := os.WriteFile(filepath.Join(dir, name), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(filepath.Join(dir, "vmlinuz-x"), 0o700); err != nil {
		t.Fatal(err)
	}
	// The owners rpm names for AlmaLinux 9's image, read through parseRPM,
	// and dpkg's for Ubuntu's.
	alma, err := parseRPM("kernel-core\t(none)\t5.14.0\t741.27.1.el9_9\tx86_64\tkernel-5.14.0-741.27.1.el9_9.src.rpm\n")
	if err != nil {
		t.Fatal(err)
	}
	owners := map[string][]SoftwareEntry{
		"vmlinuz-7.0.0-44-generic": {{Name: "linux-image-7.0.0-44-generic"}},
		"vmlinuz-7.0.0-43-generic": alma,
	}
	var asked []string
	owner := func(_ context.Context, paths []string) (map[string][]SoftwareEntry, error) {
		found := make(map[string][]SoftwareEntry)
		for _, path := range paths {
			asked = append(asked, filepath.Base(path))
			if packages, ok := owners[filepath.Base(path)]; ok {
				found[path] = packages
			}
		}
		return found, nil
	}

	entries := []SoftwareEntry{
		{Name: "kernel-core", Version: "5.14.0-741.27.1.el9_9", Manager: ManagerRPM, Architecture: "x86_64", Source: "kernel"},
		{Name: "kernel-core", Version: "5.14.0-700.1.1.el9_9", Manager: ManagerRPM, Architecture: "x86_64", Source: "kernel"},
		{Name: "linux-image-7.0.0-44-generic", Version: "7.0.0-44.44", Manager: ManagerDpkg, Architecture: "amd64", Source: "linux-signed"},
		{Name: "linux-image-generic", Version: "7.0.0-44.44", Manager: ManagerDpkg, Architecture: "amd64", Source: "linux-meta"},
	}
	if err := markKernels(context.Background(), entries, dir, owner); err != nil {
		t.Fatal(err)
	}
	want := []string{"7.0.0-43-generic", "", "7.0.0-44-generic", ""}
	for i, e := range entries {
		if e.Kernel != want[i] {
			t.Errorf("%s %s is marked %q, want %q", e.Name, e.Version, e.Kernel, want[i])
		}
	}
	slices.Sort(asked)
	if wantAsked := []string{"vmlinuz-6.9.0-custom", "vmlinuz-7.0.0-43-generic", "vmlinuz-7.0.0-44-generic"}; !slices.Equal(asked, wantAsked) {
		t.Errorf("owners were asked of %q, want %q", asked, wantAsked)
	}

	if err := markKernels(context.Background(), entries, filepath.Join(dir, "absent"), owner); err != nil {
		t.Errorf("a host with no boot directory: %v", err)
	}
	failed := errors.New("dpkg-query: database locked")
	if err := markKernels(context.Background(), entries, dir, func(context.Context, []string) (map[string][]SoftwareEntry, error) { return nil, failed }); !errors.Is(err, failed) {
		t.Errorf("an owner query that failed gave %v, want %v", err, failed)
	}
}

// The fields are what Debian 12's image and Ubuntu 22.04's gcp image state.
func TestParseBuiltUsing(t *testing.T) {
	for _, c := range []struct{ field, name, version string }{
		{"linux (= 6.1.192-3)\n", "linux", "6.1.192-3"},
		{"linux-gcp (= 5.15.0-1034.42)", "linux-gcp", "5.15.0-1034.42"},
	} {
		if name, version, ok := parseBuiltUsing(c.field); !ok || name != c.name || version != c.version {
			t.Errorf("parseBuiltUsing(%q) = %q, %q, %v; want %q, %q", c.field, name, version, ok, c.name, c.version)
		}
	}
	for _, field := range []string{"", "\n", "a (= 1), b (= 2)", "linux", "linux (= 6.1.192-3", " (= 1)", "linux (= )"} {
		if name, version, ok := parseBuiltUsing(field); ok {
			t.Errorf("parseBuiltUsing(%q) = %q, %q; want none", field, name, version)
		}
	}
}

// Each entry that installs a kernel image takes the source it states it was
// built using where it states one; another keeps its own and is not asked.
func TestKernelSources(t *testing.T) {
	entries := []SoftwareEntry{
		{Name: "linux-image-6.1.0-57-amd64", Version: "6.1.192-3", Manager: ManagerDpkg, Architecture: "amd64", Source: "linux-signed-amd64", SourceVersion: "6.1.192+3", Kernel: "6.1.0-57-amd64"},
		{Name: "linux-image-7.0.0-44-generic", Version: "7.0.0-44.44", Manager: ManagerDpkg, Architecture: "amd64", Source: "linux-signed", SourceVersion: "7.0.0-44.44", Kernel: "7.0.0-44-generic"},
		{Name: "linux-image-amd64", Version: "6.1.192-3", Manager: ManagerDpkg, Architecture: "amd64", Source: "linux-signed-amd64", SourceVersion: "6.1.192+3"},
	}
	fields := map[string]string{"linux-image-6.1.0-57-amd64": "linux (= 6.1.192-3)\n", "linux-image-amd64": "linux (= 6.1.192-3)\n"}
	var asked []string
	builtUsing := func(_ context.Context, e SoftwareEntry) (string, error) {
		asked = append(asked, e.Name)
		return fields[e.Name], nil
	}
	if err := kernelSources(context.Background(), entries, builtUsing); err != nil {
		t.Fatal(err)
	}
	if want := []string{"linux-image-6.1.0-57-amd64", "linux-image-7.0.0-44-generic"}; !slices.Equal(asked, want) {
		t.Errorf("asked of %q, want %q", asked, want)
	}
	for i, want := range [][2]string{{"linux", "6.1.192-3"}, {"linux-signed", "7.0.0-44.44"}, {"linux-signed-amd64", "6.1.192+3"}} {
		if got := [2]string{entries[i].Source, entries[i].SourceVersion}; got != want {
			t.Errorf("%s has source %q, want %q", entries[i].Name, got, want)
		}
	}

	failed := errors.New("dpkg-query: database locked")
	if err := kernelSources(context.Background(), entries, func(context.Context, SoftwareEntry) (string, error) { return "", failed }); !errors.Is(err, failed) {
		t.Errorf("a query that failed gave %v, want %v", err, failed)
	}
}

// An owner query's exit status of 1 is a file no package installs, and what
// it printed is still its answer for the others; any other failure is an
// error, and a manager that is not installed answers nothing.
func TestOwned(t *testing.T) {
	ctx := context.Background()
	if printed, none, err := owned(ctx, "sh", "-c", "echo 'dpkg: /usr/bin/dpkg'; exit 1"); printed != "dpkg: /usr/bin/dpkg\n" || !none || err != nil {
		t.Errorf("exit status 1 gave %q, %t, %v; want what was printed, none, and no error", printed, none, err)
	}
	if _, _, err := owned(ctx, "sh", "-c", "exit 2"); err == nil {
		t.Error("exit status 2 gave no error")
	}
	if printed, none, err := owned(ctx, "sh", "-c", "echo owner"); printed != "owner\n" || none || err != nil {
		t.Errorf("an answer gave %q, %t, %v", printed, none, err)
	}
	if printed, none, err := owned(ctx, "no-such-package-manager", "-S", "/bin/sh"); printed != "" || !none || err != nil {
		t.Errorf("a manager not installed gave %q, %t, %v; want nothing, none, and no error", printed, none, err)
	}
}

// A manager that names the packages of a file by their names alone is read
// as those packages of that manager, as apk prints busybox and pacman prints
// pacman.
func TestNamedOwners(t *testing.T) {
	got, err := namedOwners(ManagerAPK)("busybox\n")
	if want := []SoftwareEntry{{Name: "busybox", Manager: ManagerAPK}}; err != nil || !slices.EqualFunc(got, want, SoftwareEntry.Equal) {
		t.Errorf("gave %+v, %v; want %+v", got, err, want)
	}
	if got, err := namedOwners(ManagerPacman)(""); got != nil || err != nil {
		t.Errorf("no name gave %+v, %v", got, err)
	}
}

// An owner named alone is replaced by the entry the inventory holds for it,
// which states its version: the one of its manager and name, and of its
// architecture where the owner states one. An owner the inventory does not
// hold stays as it was named.
func TestInventoried(t *testing.T) {
	installed := []SoftwareEntry{
		{Name: "libpam-modules", Manager: ManagerDpkg, Architecture: "i386", Version: "1.5.2-6"},
		{Name: "libpam-modules", Manager: ManagerDpkg, Architecture: "amd64", Version: "1.5.2-6+deb12u3", Source: "pam"},
		{Name: "pam", Manager: ManagerPacman, Version: "1.7.3-1"},
	}
	owners := map[string][]SoftwareEntry{
		"/a": {{Name: "libpam-modules", Manager: ManagerDpkg, Architecture: "amd64"}, {Name: "gone", Manager: ManagerDpkg}},
		"/b": {{Name: "libpam-modules", Manager: ManagerDpkg}},
		"/c": {{Name: "pam", Manager: ManagerAPK}},
	}
	inventoried(owners, installed)
	want := map[string][]SoftwareEntry{
		"/a": {installed[1], {Name: "gone", Manager: ManagerDpkg}},
		"/b": {installed[0]},
		"/c": {{Name: "pam", Manager: ManagerAPK}},
	}
	for file, packages := range want {
		if !slices.EqualFunc(owners[file], packages, SoftwareEntry.Equal) {
			t.Errorf("%s: %+v, want %+v", file, owners[file], packages)
		}
	}
}

// dpkg-query reads a path as a pattern, so one that holds a pattern's
// characters is written to be read as itself, as /usr/bin/[ is.
func TestDpkgLiteral(t *testing.T) {
	for path, want := range map[string]string{"/usr/bin/[": `/usr/bin/\[`, "/usr/sbin/sshd": "/usr/sbin/sshd", `/tmp/a*b?c\d`: `/tmp/a\*b\?c\\d`} {
		if got := dpkgLiteral.Replace(path); got != want {
			t.Errorf("%q is asked for as %q, want %q", path, got, want)
		}
	}
}

// On this host the program of each package manager it has is installed by a
// package, which Owners names with the file the program is, whether asked
// for by its path or by a link to it; a file no package installs and a path
// that names no file have no entry. dpkg-query is dpkg's, rpm is rpm's, apk
// is apk-tools', and pacman is pacman's.
func TestOwnersOnThisHost(t *testing.T) {
	dir := t.TempDir()
	unowned := filepath.Join(dir, "unowned")
	if err := os.WriteFile(unowned, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	absent := filepath.Join(dir, "absent")
	found := 0
	for program, pkg := range map[string]string{"dpkg-query": "dpkg", "rpm": "rpm", "apk": "apk-tools", "pacman": "pacman"} {
		path, err := hostcmd.Find(program)
		if err != nil {
			continue
		}
		found++
		link := filepath.Join(dir, program)
		if err := os.Symlink(path, link); err != nil {
			t.Fatal(err)
		}
		ownedOnThisHost(t, pkg, path, link, unowned, absent)
	}
	if found == 0 {
		t.Skip("no package manager's program is on this host")
	}
}

// ownedOnThisHost asks Owners of path, of link, which leads to it, and of
// none, and reports where pkg, with its version, is not among the packages of
// the first two with the file path is, or where one of none has an entry.
func ownedOnThisHost(t *testing.T, pkg, path, link string, none ...string) {
	t.Helper()
	owners, err := Owners(context.Background(), append([]string{path, link}, none...)...)
	if err != nil {
		t.Fatal(err)
	}
	file, err := filepath.EvalSymlinks(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, asked := range []string{path, link} {
		if !slices.ContainsFunc(owners[asked].Packages, func(e SoftwareEntry) bool { return e.Name == pkg && e.Version != "" }) {
			t.Errorf("%s is installed by %+v, want %s with its version among them", asked, owners[asked].Packages, pkg)
		}
		if owners[asked].File != file {
			t.Errorf("%s leads to %q, want %q", asked, owners[asked].File, file)
		}
	}
	for _, asked := range none {
		if _, ok := owners[asked]; ok {
			t.Errorf("%s has %+v, want no entry", asked, owners[asked])
		}
	}
}

// On a host of dpkg that has merged /bin into /usr, su under /usr/bin has an
// owner whether dpkg records it there or, as Ubuntu 22.04's does, as /bin/su.
func TestOwnersByTheUnmergedPath(t *testing.T) {
	const su = "/usr/bin/su"
	if _, err := hostcmd.Find("dpkg-query"); err != nil {
		t.Skip("this host has no dpkg")
	}
	if file, err := filepath.EvalSymlinks(su); err != nil || file != su {
		t.Skipf("%s leads to %q, %v", su, file, err)
	}
	owners, err := Owners(context.Background(), su)
	if err != nil {
		t.Fatal(err)
	}
	if len(owners[su].Packages) == 0 {
		t.Errorf("%s has no owner", su)
	}
}

// What snap 2.78 printed on Ubuntu 22.04 with no environment: where it
// mounts its snaps, and every revision installed, a line added for a snap
// installed from a file, which has no version, channel, or publisher that a
// broken one states, one for a starred publisher with a note of two words
// after disabled, and one whose only note holds that word inside another.
const (
	snapPaths = "SNAPD_MOUNT=/snap\nSNAPD_BIN=/snap/bin\nSNAPD_LIBEXEC=/usr/lib/snapd\n"
	snapList  = `Name                      Version          Rev    Tracking         Publisher    Notes
bare                      1.0              5      latest/stable    canonical**  base
core22                    20261022         3129   latest/stable    canonical**  base,disabled
core22                    20261106         3177   latest/stable    canonical**  base
gtk-common-themes         0.1-81-g442e511  1535   latest/stable/…  canonical**  -
local                     -                x1     -                -            broken
starred                   2                7      latest/edge      someone*     disabled,not okay,held
typed                     3                8      latest/stable    someone      notdisabled
`
)

// Every revision snap lists is an entry of the snap, mounted under the
// directory snap states, the one whose notes say disabled marked so, with
// its publisher's name without the mark of a verified or starred one; a
// column that holds nothing states nothing.
func TestParseSnaps(t *testing.T) {
	entries, err := parseSnaps(snapPaths, snapList)
	want := []SoftwareEntry{
		{Name: "bare", Version: "1.0", Manager: ManagerSnap, Revision: "5", Publisher: "canonical", Path: "/snap/bare/5"},
		{Name: "core22", Version: "20261022", Manager: ManagerSnap, Revision: "3129", Disabled: true, Publisher: "canonical", Path: "/snap/core22/3129"},
		{Name: "core22", Version: "20261106", Manager: ManagerSnap, Revision: "3177", Publisher: "canonical", Path: "/snap/core22/3177"},
		{Name: "gtk-common-themes", Version: "0.1-81-g442e511", Manager: ManagerSnap, Revision: "1535", Publisher: "canonical", Path: "/snap/gtk-common-themes/1535"},
		{Name: "local", Manager: ManagerSnap, Revision: "x1", Path: "/snap/local/x1"},
		{Name: "starred", Version: "2", Manager: ManagerSnap, Revision: "7", Disabled: true, Publisher: "someone", Path: "/snap/starred/7"},
		{Name: "typed", Version: "3", Manager: ManagerSnap, Revision: "8", Publisher: "someone", Path: "/snap/typed/8"},
	}
	if err != nil || !slices.EqualFunc(entries, want, SoftwareEntry.Equal) {
		t.Errorf("gave %+v, %v; want %+v", entries, err, want)
	}
	if entries, err := parseSnaps("SNAPD_MOUNT=/var/lib/snapd/snap\n", ""); entries != nil || err != nil {
		t.Errorf("a host with no snaps gave %+v, %v; want none and no error", entries, err)
	}
}

// What is not a list of snaps under a mount is refused, each for its own
// reason.
func TestParseSnapsRefuses(t *testing.T) {
	header := "Name  Version  Rev  Tracking  Publisher  Notes\n"
	for name, c := range map[string]struct{ paths, listed, want string }{
		"a mount it could not tell": {"SNAPD_MOUNT=mount-dir-is-unset\n", snapList, `"mount-dir-is-unset", which is no absolute path`},
		"no mount stated":           {"SNAPD_BIN=/snap/bin\n", snapList, `"", which is no absolute path`},
		"other columns":             {snapPaths, "Name  Version  Rev  Publisher  Notes\ncore22  1  2  canonical**  -\n", `begins "Name  Version  Rev  Publisher  Notes", not with the columns`},
		"no columns named":          {snapPaths, "core22  1  2  latest/stable  canonical**  base\n", `begins "core22  1  2  latest/stable  canonical**  base", not with the columns`},
		"a line short of a column":  {snapPaths, header + "core22  1  2  latest/stable  canonical**\n", `unexpected line "core22  1  2  latest/stable  canonical**"`},
		"an empty line":             {snapPaths, header + "\ncore22  1  2  latest/stable  canonical**  -\n", `unexpected line ""`},
		"a name that is a path":     {snapPaths, header + "../etc  1  2  -  -  -\n", `revision "2" of "../etc" is not named as a directory is`},
		"a name of one dot":         {snapPaths, header + ".  1  2  -  -  -\n", `revision "2" of "." is not named as a directory is`},
		"a revision that is a path": {snapPaths, header + "core22  1  1/2  -  -  -\n", `revision "1/2" of "core22" is not named as a directory is`},
		"a revision of two dots":    {snapPaths, header + "core22  1  ..  -  -  -\n", `revision ".." of "core22" is not named as a directory is`},
	} {
		entries, err := parseSnaps(c.paths, c.listed)
		if entries != nil || err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: gave %d entries and %v; want none and an error holding %q", name, len(entries), err, c.want)
		}
	}
}

// A host with no socket of snapd's has no snapd, whether or not it has the
// snap program, which is no failure.
func TestSnapsAtNoSocket(t *testing.T) {
	if entries, present, err := snapsAt(context.Background(), filepath.Join(t.TempDir(), "absent")); entries != nil || present || err != nil {
		t.Errorf("gave %+v, %t, %v; want nothing, absent, and no error", entries, present, err)
	}
}

// snapsHere is the snaps of this host, which a test of them needs some of.
func snapsHere(t *testing.T) []SoftwareEntry {
	t.Helper()
	entries, present, err := readSnaps(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !present || len(entries) == 0 {
		t.Skip("this host has no snaps")
	}
	return entries
}

// On a host with snaps, each one listed is mounted where its entry says,
// holding the snap's own statement of itself, and one revision of each name
// is in use.
func TestSnapsOfThisHost(t *testing.T) {
	inUse := map[string]int{}
	for _, e := range snapsHere(t) {
		if _, err := os.Stat(filepath.Join(e.Path, "meta", "snap.yaml")); err != nil {
			t.Errorf("%s revision %s: %v", e.Name, e.Revision, err)
		}
		if !e.Disabled {
			inUse[e.Name]++
		}
		if e.Manager != ManagerSnap || e.Revision == "" {
			t.Errorf("an entry states %+v", e)
		}
	}
	for name, n := range inUse {
		if n != 1 {
			t.Errorf("%d revisions of %s are in use, want 1", n, name)
		}
	}
}

// On a host with snaps, every revision mounted is an entry, in use or not,
// and the inventory holds each entry with what it carries.
func TestEveryMountedRevisionIsListed(t *testing.T) {
	entries := snapsHere(t)
	mounted, err := filepath.Glob(filepath.Join(filepath.Dir(filepath.Dir(entries[0].Path)), "*", "*", "meta", "snap.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, statement := range mounted {
		at := filepath.Dir(filepath.Dir(statement))
		if fi, err := os.Lstat(at); err != nil || fi.Mode()&os.ModeSymlink != 0 {
			continue
		}
		if !slices.ContainsFunc(entries, func(e SoftwareEntry) bool { return e.Path == at }) {
			t.Errorf("the revision mounted at %s is no entry", at)
		}
	}
	inventory, err := GetInstalledSoftwareList(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if !slices.ContainsFunc(inventory, func(held SoftwareEntry) bool {
			carries := held.Carries
			held.Carries = nil
			return carries != nil && held.Equal(e)
		}) {
			t.Errorf("the inventory does not hold %s revision %s", e.Name, e.Revision)
		}
	}
}

// A file under a revision's mount is that revision's, and one that is not,
// as a file under a mount whose name only begins as the revision's does, the
// mount itself, and a file of no snap, is left for the other managers.
func TestSnapOwners(t *testing.T) {
	disabled := SoftwareEntry{Name: "core22", Manager: ManagerSnap, Revision: "3129", Disabled: true, Path: "/snap/core22/3129"}
	inUse := SoftwareEntry{Name: "core22", Manager: ManagerSnap, Revision: "3177", Path: "/snap/core22/3177"}
	files := []string{"/snap/core22/3177/usr/bin/sudo", "/usr/bin/sudo", "/snap/core22/3129/usr/bin/sudo", "/snap/core22/31770/usr/bin/sudo", "/snap/core22/3177"}
	owners, rest := snapOwners([]SoftwareEntry{disabled, inUse}, files)
	if want := []string{"/usr/bin/sudo", "/snap/core22/31770/usr/bin/sudo", "/snap/core22/3177"}; !slices.Equal(rest, want) {
		t.Errorf("left for the other managers are %v, want %v", rest, want)
	}
	if len(owners) != 2 || !slices.EqualFunc(owners[files[0]], []SoftwareEntry{inUse}, SoftwareEntry.Equal) ||
		!slices.EqualFunc(owners[files[2]], []SoftwareEntry{disabled}, SoftwareEntry.Equal) {
		t.Errorf("the owners are %+v, want the revision in use for %s and the disabled one for %s", owners, files[0], files[2])
	}
	if owners, rest := snapOwners(nil, files); len(owners) != 0 || !slices.Equal(rest, files) {
		t.Errorf("with no snaps, %d files have an owner and %v are left, want every file left", len(owners), rest)
	}
}

// On a host with snaps, a snap's own statement of itself is that revision's,
// asked for under its mount or by the link to the revision in use, and either
// leads to the file under that revision's mount, where the package inside the
// snap is looked for. A file of dpkg's still has its owner beside it.
func TestOwnersOfASnapsFileOnThisHost(t *testing.T) {
	entries := snapsHere(t)
	at := slices.IndexFunc(entries, func(e SoftwareEntry) bool { return !e.Disabled })
	if at < 0 {
		t.Skip("no snap of this host is in use")
	}
	snap := entries[at]
	asked := []string{filepath.Join(snap.Path, "meta", "snap.yaml"), filepath.Join(filepath.Dir(snap.Path), "current", "meta", "snap.yaml")}
	dpkg, err := hostcmd.Find("dpkg-query")
	if err == nil {
		asked = append(asked, dpkg)
	}
	owners, err := Owners(context.Background(), asked...)
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range asked[:2] {
		if !slices.EqualFunc(owners[path].Packages, []SoftwareEntry{snap}, SoftwareEntry.Equal) {
			t.Errorf("%s is installed by %+v, want %+v", path, owners[path].Packages, snap)
		}
		if owners[path].File != asked[0] {
			t.Errorf("%s leads to %q, want %q under the mount of the revision that holds it", path, owners[path].File, asked[0])
		}
	}
	if dpkg != "" && !slices.ContainsFunc(owners[dpkg].Packages, func(e SoftwareEntry) bool { return e.Name == "dpkg" }) {
		t.Errorf("%s is installed by %+v, want dpkg among them", dpkg, owners[dpkg].Packages)
	}
}

// Entries are listed by manager, name, architecture, version, and revision,
// so two revisions of a snap that are of one version are in one order
// whichever is read first.
func TestListed(t *testing.T) {
	older := SoftwareEntry{Name: "core22", Version: "20261106", Manager: ManagerSnap, Revision: "3176"}
	newer := SoftwareEntry{Name: "core22", Version: "20261106", Manager: ManagerSnap, Revision: "3177"}
	bash := SoftwareEntry{Name: "bash", Version: "5.1", Manager: ManagerDpkg, Architecture: "amd64"}
	for _, read := range [][]SoftwareEntry{{older, newer, bash}, {newer, bash, older}} {
		slices.SortFunc(read, listed)
		if want := []SoftwareEntry{bash, older, newer}; !slices.EqualFunc(read, want, SoftwareEntry.Equal) {
			t.Errorf("listed as %+v, want %+v", read, want)
		}
	}
}

// Arguments are asked in runs that each cost no more than the bound, in
// order and none left out, an argument past the bound alone in its run.
func TestBatches(t *testing.T) {
	of := func(n int) string { return strings.Repeat("a", n-argOverhead) }
	for name, c := range map[string]struct {
		args []string
		want []int
	}{
		"none":                 {nil, nil},
		"all within the bound": {[]string{of(40), of(60)}, []int{2}},
		"one more than fits":   {[]string{of(40), of(60), of(10)}, []int{2, 1}},
		"some past the bound":  {[]string{of(101), of(10), of(101)}, []int{1, 1, 1}},
		"a run after a run":    {[]string{of(60), of(60), of(30)}, []int{1, 2}},
	} {
		var got []int
		var joined []string
		for _, run := range batches(c.args, 100) {
			got = append(got, len(run))
			joined = append(joined, run...)
		}
		if !slices.Equal(got, c.want) || !slices.Equal(joined, c.args) {
			t.Errorf("%s: runs of %v holding %d arguments, want %v holding %d", name, got, len(joined), c.want, len(c.args))
		}
	}
}

// On a host of dpkg, files that together are more than one command holds
// are still answered: dpkg-query's own file has its owner among them.
func TestDpkgOwnersOfMoreThanOneCommandHolds(t *testing.T) {
	path, err := hostcmd.Find("dpkg-query")
	if err != nil {
		t.Skip("this host has no dpkg")
	}
	files := []string{path}
	for size := 0; size < maxArguments; size += len(files[len(files)-1]) {
		files = append(files, filepath.Join("/nonexistent", strings.Repeat("d", 200), strconv.Itoa(len(files))))
	}
	owners, err := dpkgOwners(context.Background(), files)
	if err != nil {
		t.Fatal(err)
	}
	if len(owners) != 1 || len(owners[path]) == 0 {
		t.Errorf("%d files of %d have an owner, and %s has %+v; want it alone, with one", len(owners), len(files), path, owners[path])
	}
}

// maxArguments is more than Linux lets a command's arguments be: three
// quarters of its 8 MiB of stack, as execve(2) states.
const maxArguments = 6 << 20

// A file under /usr that dpkg records by the path it had before /bin became
// a link into /usr is asked for by that path too, where the path leads to
// it; one that is not under /usr, or whose other path leads elsewhere, is
// not.
func TestUnmerged(t *testing.T) {
	if alias, ok := unmerged(fspath.OnHost(t.Context()), "/etc/passwd"); ok {
		t.Errorf("/etc/passwd has the unmerged path %q", alias)
	}
	if alias, ok := unmerged(fspath.OnHost(t.Context()), "/usr/no/such/file"); ok {
		t.Errorf("a file that is not there has the unmerged path %q", alias)
	}
	sh, err := filepath.EvalSymlinks("/usr/bin/sh")
	if err != nil {
		t.Skip(err)
	}
	if to, err := filepath.EvalSymlinks("/bin"); err != nil || to != "/usr/bin" {
		t.Skipf("/bin leads to %q, %v; this host has not merged it into /usr", to, err)
	}
	if !strings.HasPrefix(sh, "/usr/bin/") {
		t.Skipf("/usr/bin/sh leads to %s", sh)
	}
	if alias, ok := unmerged(fspath.OnHost(t.Context()), sh); !ok || alias != strings.TrimPrefix(sh, "/usr") {
		t.Errorf("%s has the unmerged path %q, %t", sh, alias, ok)
	}
}

// On a host whose running kernel a package installs, the inventory marks that
// package with the running release. It is installed when its image is in
// bootDir, or on apk, whose images are named for their flavor, when its
// modules are.
func TestRunningKernelOfThisHost(t *testing.T) {
	release, err := os.ReadFile("/proc/sys/kernel/osrelease")
	if err != nil {
		t.Fatal(err)
	}
	running := strings.TrimSpace(string(release))
	image := filepath.Join(bootDir, imagePrefix+running)
	if _, err := os.Stat(apkInstalled); err == nil {
		image = "/" + apkModules + running
	}
	if _, err := os.Stat(image); err != nil {
		t.Skipf("%s: %v; no kernel of this release is installed here", image, err)
	}
	entries, err := getPlatformSoftwareList(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(entries, func(e SoftwareEntry) bool { return e.Kernel == running }) {
		t.Errorf("no package is marked with the running kernel %s, whose image is %s", running, image)
	}
}

func TestParsePacmanDesc(t *testing.T) {
	desc := strings.Join([]string{
		"%NAME%", "ca-certificates-mozilla", "",
		"%VERSION%", "3.133-1", "",
		"%BASE%", "nss", "",
		"%DESC%", "Mozilla's set of trusted CA certificates", "",
		"%ARCH%", "x86_64", "",
		"%DEPENDS%", "ca-certificates-utils>=20181109-3", "",
	}, "\n")
	got, err := parsePacmanDesc(desc)
	want := SoftwareEntry{Name: "ca-certificates-mozilla", Version: "3.133-1", Manager: ManagerPacman, Architecture: "x86_64", Source: "nss"}
	if err != nil || !got.Equal(want) {
		t.Errorf("parsePacmanDesc() = %+v, %v; want %+v", got, err, want)
	}

	epoch, err := parsePacmanDesc("%NAME%\niptables\n\n%VERSION%\n1:1.8.13-1\n\n%BASE%\niptables\n\n%ARCH%\nx86_64\n")
	if err != nil || epoch.Version != "1:1.8.13-1" {
		t.Errorf("a version with an epoch was read as %+v, %v", epoch, err)
	}

	for _, broken := range []string{"", "%NAME%\nacl\n", "%VERSION%\n2.4.0-1\n", "%DESC%\n%NAME%\n"} {
		if _, err := parsePacmanDesc(broken); err == nil {
			t.Errorf("%q was read as a package", broken)
		}
	}
}

// The host the tests run on has a package manager that is read, and every
// entry says which manager it came from and what version it is.
func TestInventoryOfThisHost(t *testing.T) {
	entries, err := getPlatformSoftwareList(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) == 0 {
		t.Fatal("no packages read")
	}
	for _, e := range entries {
		if e.Name == "" || e.Version == "" || e.Manager == "" {
			t.Errorf("%+v lacks a name, a version or its package manager", e)
		}
		if e.Name == rpmPublicKey {
			t.Errorf("a signing key is listed as software: %+v", e)
		}
	}
	if !slices.IsSortedFunc(entries, func(a, b SoftwareEntry) int {
		return strings.Compare(a.Manager+"\x00"+a.Name, b.Manager+"\x00"+b.Name)
	}) {
		t.Error("the inventory is not in order of package manager and name")
	}
}

// A package manager in none of the system's directories is absent, not
// failed; one there is run and what it printed is its answer; and one that
// fails says why, as it printed it to stderr, once.
func TestAsk(t *testing.T) {
	ctx := context.Background()
	if output, present, err := ask(ctx, "owatch-no-such-program"); present || err != nil || output != nil {
		t.Errorf("a manager not installed: %q, present %v, %v", output, present, err)
	}
	if output, present, err := ask(ctx, "sh", "-c", "printf answered"); !present || err != nil || string(output) != "answered" {
		t.Errorf("a manager that answers: %q, present %v, %v", output, present, err)
	}
	_, present, err := ask(ctx, "sh", "-c", "echo the reason >&2; exit 3")
	if !present || err == nil || err.Error() != "sh: exit status 3: the reason" {
		t.Errorf("a manager that fails: present %v, %v", present, err)
	}
}
