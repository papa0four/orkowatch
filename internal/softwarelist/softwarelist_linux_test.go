//go:build linux

// internal/softwarelist/softwarelist_linux_test.go

package softwarelist

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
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
			[]SoftwareEntry{{Name: "linux-image-7.0.0-44-generic"}}},
		{"libc6:amd64: /usr/lib/x86_64-linux-gnu/libc.so.6\n", "/usr/lib/x86_64-linux-gnu/libc.so.6",
			[]SoftwareEntry{{Name: "libc6", Architecture: "amd64"}}},
		{"nginx-common, libc6-dbg:amd64: /usr/share/doc\n", "/usr/share/doc",
			[]SoftwareEntry{{Name: "nginx-common"}, {Name: "libc6-dbg", Architecture: "amd64"}}},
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
	owner := func(_ context.Context, path string) ([]SoftwareEntry, error) {
		asked = append(asked, filepath.Base(path))
		return owners[filepath.Base(path)], nil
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
	if err := markKernels(context.Background(), entries, dir, func(context.Context, string) ([]SoftwareEntry, error) { return nil, failed }); !errors.Is(err, failed) {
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

// An owner query's exit status of 1 is a file no package installs; any other
// failure is an error.
func TestOwned(t *testing.T) {
	if output, err := owned(context.Background(), "sh", "-c", "echo 'file /tmp/x is not owned by any package'; exit 1"); output != nil || err != nil {
		t.Errorf("exit status 1 gave %q, %v; want no answer and no error", output, err)
	}
	if _, err := owned(context.Background(), "sh", "-c", "exit 2"); err == nil {
		t.Error("exit status 2 gave no error")
	}
	if output, err := owned(context.Background(), "sh", "-c", "echo owner"); string(output) != "owner\n" || err != nil {
		t.Errorf("an answer gave %q, %v", output, err)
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
