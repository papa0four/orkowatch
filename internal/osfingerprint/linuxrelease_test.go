// internal/osfingerprint/linuxrelease_test.go

package osfingerprint

import (
	"io/fs"
	"maps"
	"strings"
	"testing"
	"testing/fstest"
)

// releaseFS is a host holding each path paired with its text.
func releaseFS(pairs ...string) fstest.MapFS {
	fsys := make(fstest.MapFS)
	for i := 0; i+1 < len(pairs); i += 2 {
		fsys[pairs[i]] = &fstest.MapFile{Data: []byte(pairs[i+1])}
	}
	return fsys
}

// Every distribution is named, versioned, and given its family from its own
// files. Rows named for a release are the files that release holds, as read
// from its image or, for Kylin and Cumulus, as its vendor prints them; the
// debian_version of those two is not theirs. The other rows hold the form of
// file their branch reads.
func TestLinuxPlatform(t *testing.T) {
	const (
		ubuntuOS  = "NAME=\"Ubuntu\"\nVERSION_ID=\"24.04\"\nID=ubuntu\nID_LIKE=debian\n"
		ubuntuLSB = "DISTRIB_ID=Ubuntu\nDISTRIB_RELEASE=24.04\nDISTRIB_CODENAME=noble\nDISTRIB_DESCRIPTION=\"Ubuntu 24.04.5 LTS\"\n"
	)
	for _, tc := range []struct {
		name                      string
		fsys                      fstest.MapFS
		platform, family, version string
	}{
		{"Ubuntu 24.04", releaseFS("etc/os-release", ubuntuOS, "etc/lsb-release", ubuntuLSB, "etc/debian_version", "trixie/sid\n"), "ubuntu", "debian", "24.04"},
		{"Ubuntu 24.04 without /etc/lsb-release", releaseFS("etc/os-release", ubuntuOS, "etc/debian_version", "trixie/sid\n"), "ubuntu", "debian", "24.04"},
		{"Debian 13", releaseFS("etc/os-release", "ID=debian\nVERSION_ID=\"13\"\n", "etc/debian_version", "13.8\n"), "debian", "debian", "13.8"},
		{"Linux Mint 22.3", releaseFS(
			"usr/lib/os-release", "NAME=\"Linux Mint\"\nID=linuxmint\nID_LIKE=\"ubuntu debian\"\nVERSION_ID=\"22.3\"\n",
			"etc/lsb-release", "DISTRIB_ID=LinuxMint\nDISTRIB_RELEASE=22.3\nDISTRIB_CODENAME=zena\nDISTRIB_DESCRIPTION=\"Linux Mint 22.3 Zena\"\n",
			"etc/debian_version", "trixie/sid\n"), "linuxmint", "debian", "22.3"},
		{"LMDE 7", releaseFS("etc/os-release", "NAME=\"LMDE\"\nVERSION_ID=\"7\"\nID=linuxmint\nID_LIKE=debian\n", "etc/debian_version", "13.0\n"), "debian", "debian", "13.0"},
		{"Deepin 25", releaseFS("etc/os-release", "NAME=\"Deepin\"\nID=deepin\nVERSION_ID=\"25\"\n", "etc/debian_version", "bookworm/sid\n"), "Deepin", "debian", "25"},
		{"Deepin 23", releaseFS("etc/os-release", "NAME=\"Deepin\"\nVERSION_ID=\"23\"\nID=Deepin\n", "etc/debian_version", "bookworm/sid\n"), "Deepin", "debian", "23"},
		{"Kylin V10 SP1", releaseFS(
			"etc/os-release", "NAME=\"Kylin\"\nID=kylin\nID_LIKE=debian\nVERSION_ID=\"v10\"\n",
			"etc/lsb-release", "DISTRIB_ID=Kylin\nDISTRIB_RELEASE=V10\nDISTRIB_CODENAME=kylin\nDISTRIB_DESCRIPTION=\"Kylin V10 SP1\"\n",
			"etc/debian_version", "bullseye/sid\n"), "Kylin", "debian", "V10"},
		{"Cumulus Linux 4.3.1", releaseFS(
			"etc/lsb-release", "DISTRIB_ID=\"Cumulus Linux\"\nDISTRIB_RELEASE=4.3.1\nDISTRIB_DESCRIPTION=\"Cumulus Linux 4.3.1\"\n",
			"etc/debian_version", "10.0\n"), "cumuluslinux", "debian", "4.3.1"},
		{"openKylin 3.0", releaseFS(
			"etc/os-release", "NAME=\"openKylin\"\nID=openkylin\nVERSION_ID=\"3.0\"\n",
			"etc/lsb-release", "DISTRIB_ID=openKylin\nDISTRIB_RELEASE=3.0\n"), "openkylin", "debian", "3.0"},
		{"Raspbian", releaseFS("etc/os-release", "ID=raspbian\n", "etc/debian_version", "12.5\n", "usr/bin/raspi-config", "#!/bin/sh\n"), "raspbian", "debian", "12.5"},
		{"Fedora 44", releaseFS(
			"etc/os-release", "ID=fedora\nVERSION_ID=44\n",
			"etc/redhat-release", "Fedora release 44 (Forty Four)\n",
			"etc/system-release", "Fedora release 44 (Forty Four)\n"), "fedora", "fedora", "44"},
		{"Fedora Rawhide", releaseFS("etc/redhat-release", "Fedora release 45 (Rawhide)\n"), "fedora", "fedora", "rawhide"},
		{"AlmaLinux 9.9", releaseFS("etc/os-release", "ID=\"almalinux\"\nVERSION_ID=\"9.9\"\n", "etc/redhat-release", "AlmaLinux release 9.9 (Chartreuse Bobcat)\n"), "almalinux", "rhel", "9.9"},
		{"Rocky Linux 9.9", releaseFS("etc/os-release", "ID=\"rocky\"\nVERSION_ID=\"9.9\"\n", "etc/redhat-release", "Rocky Linux release 9.9 (Blue Onyx)\n"), "rocky", "rhel", "9.9"},
		{"Red Hat Enterprise Linux 9.9", releaseFS("etc/os-release", "ID=\"rhel\"\nVERSION_ID=\"9.9\"\n", "etc/redhat-release", "Red Hat Enterprise Linux release 9.9 (Plow)\n"), "redhat", "rhel", "9.9"},
		{"Oracle Linux 9.9", releaseFS(
			"etc/os-release", "ID=\"ol\"\nVERSION_ID=\"9.9\"\n",
			"etc/oracle-release", "Oracle Linux Server release 9.9\n",
			"etc/redhat-release", "Red Hat Enterprise Linux release 9.9 (Plow)\n"), "oracle", "rhel", "9.9"},
		{"CentOS Stream 9", releaseFS(
			"etc/os-release", "NAME=\"CentOS Stream\"\nVERSION=\"9\"\nID=\"centos\"\nID_LIKE=\"rhel fedora\"\nVERSION_ID=\"9\"\n",
			"etc/redhat-release", "CentOS Stream release 9\n"), "centos-stream", "rhel", "9"},
		{"CentOS Stream 10", releaseFS(
			"etc/os-release", "NAME=\"CentOS Stream\"\nVERSION=\"10 (Coughlan)\"\nID=\"centos\"\nID_LIKE=\"rhel fedora\"\nVERSION_ID=\"10\"\n",
			"etc/redhat-release", "CentOS Stream release 10 (Coughlan)\n"), "centos-stream", "rhel", "10"},
		{"CentOS Linux 7", releaseFS(
			"etc/os-release", "NAME=\"CentOS Linux\"\nVERSION=\"7 (Core)\"\nID=\"centos\"\nID_LIKE=\"rhel fedora\"\nVERSION_ID=\"7\"\n",
			"etc/redhat-release", "CentOS Linux release 7.9.2009 (Core)\n"), "centos", "rhel", "7.9.2009"},
		{"Oracle Linux 5", releaseFS("etc/enterprise-release", "Enterprise Linux Enterprise Linux Server release 5.11 (Carthage)\n"), "oracle", "rhel", "5.11"},
		{"Amazon Linux 2023", releaseFS("etc/os-release", "ID=\"amzn\"\nVERSION_ID=\"2023\"\n", "etc/system-release", "Amazon Linux release 2023.12.20261127 (Amazon Linux)\n"), "amazon", "rhel", "2023.12.20261127"},
		{"Amazon Linux 2023 by os-release", releaseFS("etc/os-release", "NAME=\"Amazon Linux\"\nID=\"amzn\"\nID_LIKE=\"fedora\"\nVERSION_ID=\"2023\"\n"), "amazon", "rhel", "2023"},
		{"Amazon Linux 2 by os-release", releaseFS("etc/os-release", "NAME=\"Amazon Linux\"\nID=\"amzn\"\nID_LIKE=\"centos rhel fedora\"\nVERSION_ID=\"2\"\n"), "amazon", "rhel", "2"},
		{"Red Hat Enterprise Linux 9.9 by os-release", releaseFS("usr/lib/os-release", "NAME=\"Red Hat Enterprise Linux\"\nID=\"rhel\"\nID_LIKE=\"fedora\"\nVERSION_ID=\"9.9\"\n"), "redhat", "rhel", "9.9"},
		{"Oracle Linux 9.9 by os-release", releaseFS("etc/os-release", "NAME=\"Oracle Linux Server\"\nID=\"ol\"\nID_LIKE=\"fedora\"\nVERSION_ID=\"9.9\"\n"), "oracle", "rhel", "9.9"},
		{"CentOS Stream 9 by os-release", releaseFS("usr/lib/os-release", "NAME=\"CentOS Stream\"\nID=\"centos\"\nID_LIKE=\"rhel fedora\"\nVERSION_ID=\"9\"\n"), "centos-stream", "rhel", "9"},
		{"CentOS Linux 7 by os-release", releaseFS("usr/lib/os-release", "NAME=\"CentOS Linux\"\nID=\"centos\"\nID_LIKE=\"rhel fedora\"\nVERSION_ID=\"7\"\n"), "centos", "rhel", "7"},
		{"AlmaLinux 9.9 by os-release", releaseFS("usr/lib/os-release", "NAME=\"AlmaLinux\"\nID=\"almalinux\"\nID_LIKE=\"rhel centos fedora\"\nVERSION_ID=\"9.9\"\n"), "almalinux", "rhel", "9.9"},
		{"Rocky Linux 9.9 by os-release", releaseFS("usr/lib/os-release", "NAME=\"Rocky Linux\"\nID=\"rocky\"\nID_LIKE=\"rhel centos fedora\"\nVERSION_ID=\"9.9\"\n"), "rocky", "rhel", "9.9"},
		{"Fedora 44 by os-release", releaseFS("usr/lib/os-release", "NAME=\"Fedora Linux\"\nID=fedora\nVERSION_ID=44\n"), "fedora", "fedora", "44"},
		{"Debian 13 by os-release", releaseFS("usr/lib/os-release", "NAME=\"Debian GNU/Linux\"\nVERSION_ID=\"13\"\nID=debian\n"), "debian", "debian", "13"},
		{"Ubuntu 24.04 by os-release", releaseFS("usr/lib/os-release", ubuntuOS), "ubuntu", "debian", "24.04"},
		{"Alpine 3.24 by os-release", releaseFS("usr/lib/os-release", "NAME=\"Alpine Linux\"\nID=alpine\nVERSION_ID=3.24.4\n"), "alpine", "alpine", "3.24.4"},
		{"an os-release of the RHEL family stating no NAME", releaseFS("etc/os-release", "ID=\"rhel\"\nVERSION_ID=\"9.9\"\n"), "rhel", "rhel", "9.9"},
		{"Alpine 3.24", releaseFS("etc/os-release", "ID=alpine\nVERSION_ID=3.24.4\n", "etc/alpine-release", "3.24.4\n"), "alpine", "alpine", "3.24.4"},
		{"openSUSE Leap 15.6", releaseFS("etc/os-release", "ID=\"opensuse-leap\"\nID_LIKE=\"suse opensuse\"\nVERSION_ID=\"15.6\"\n"), "opensuse-leap", "suse", "15.6"},
		{"openSUSE Tumbleweed", releaseFS("usr/lib/os-release", "NAME=\"openSUSE Tumbleweed\"\nID=\"opensuse-tumbleweed\"\nVERSION_ID=\"20261117\"\n"), "opensuse-tumbleweed", "suse", "20261117"},
		{"SLES 15.7", releaseFS("etc/os-release", "ID=\"sles\"\nID_LIKE=\"suse\"\nVERSION_ID=\"15.7\"\n"), "sles", "suse", "15.7"},
		{"SUSE by SuSE-release", releaseFS("etc/SuSE-release", "SUSE Linux Enterprise Server 11 (x86_64)\nVERSION = 11\nPATCHLEVEL = 4\n"), "suse", "suse", "11.4"},
		{"openSUSE by SuSE-release", releaseFS("etc/SuSE-release", "openSUSE 13.2 (x86_64)\nVERSION = 13.2\n"), "opensuse", "suse", "13.2"},
		{"Arch Linux", releaseFS(
			"etc/os-release", "ID=arch\nVERSION_ID=20261108.0.623074\n",
			"etc/arch-release", "",
			"etc/lsb-release", "DISTRIB_ID=\"Arch\"\nDISTRIB_RELEASE=\"rolling\"\n"), "arch", "arch", "20261108.0.623074"},
		{"Gentoo", releaseFS("etc/gentoo-release", "Gentoo Base System release 2.17\n"), "gentoo", "gentoo", "2.17"},
		{"Slackware", releaseFS("etc/slackware-version", "Slackware 15.0\n"), "slackware", "slackware", "15.0"},
		{"/etc/lsb-release alone, a name of its own", releaseFS("etc/lsb-release", "DISTRIB_ID=RedHat\nDISTRIB_RELEASE=6.10\n"), "redhat", "rhel", "6.10"},
		{"/etc/lsb-release alone, another name", releaseFS("etc/lsb-release", "DISTRIB_ID=Exherbo\nDISTRIB_RELEASE=1\n"), "exherbo", "exherbo", "1"},
	} {
		platform, family, version, err := linuxPlatform(tc.fsys)
		if err != nil || platform != tc.platform || family != tc.family || version != tc.version {
			t.Errorf("%s: %q, %q, %q, %v, want %q, %q, %q", tc.name, platform, family, version, err, tc.platform, tc.family, tc.version)
		}
	}
}

// A host no file names fails, as does one with a file that exists and
// cannot be read, which may state what the host is, beside files that would
// otherwise name it.
func TestLinuxPlatformFails(t *testing.T) {
	ubuntu := func(unreadable string) fstest.MapFS {
		fsys := releaseFS("etc/os-release", "ID=ubuntu\nVERSION_ID=24.04\n", "usr/lib/os-release", "ID=ubuntu\nVERSION_ID=24.04\n",
			"etc/lsb-release", "DISTRIB_ID=Ubuntu\nDISTRIB_RELEASE=24.04\n", "etc/debian_version", "trixie/sid\n")
		delete(fsys, unreadable)
		fsys[unreadable+"/x"] = &fstest.MapFile{}
		return fsys
	}
	for name, fsys := range map[string]fstest.MapFS{
		"nothing":                  {},
		"an os-release with no ID": releaseFS("etc/os-release", "NAME=Linux\n"),
		"an unreadable /etc/os-release": {
			"etc/os-release/x":   &fstest.MapFile{},
			"usr/lib/os-release": &fstest.MapFile{Data: []byte("ID=fedora\nVERSION_ID=44\n")},
		},
		"an unreadable os-release beside /etc/lsb-release": {
			"etc/os-release/x": &fstest.MapFile{},
			"etc/lsb-release":  &fstest.MapFile{Data: []byte("DISTRIB_ID=RedHat\nDISTRIB_RELEASE=6.10\n")},
		},
		"an unreadable /etc/lsb-release": ubuntu("etc/lsb-release"),
		"an unreadable debian_version":   ubuntu("etc/debian_version"),
	} {
		if platform, family, version, err := linuxPlatform(fsys); err == nil {
			t.Errorf("%s: %q, %q, %q, want a failure", name, platform, family, version)
		}
	}
}

// os-release is read from /etc, or from /usr/lib where /etc holds none, and
// a host with neither has none.
func TestOSRelease(t *testing.T) {
	both := releaseFS("etc/os-release", "ID=etc\n", "usr/lib/os-release", "ID=lib\n")
	if got, err := osRelease(both); err != nil || got["ID"] != "etc" {
		t.Errorf("both: %v, %v, want /etc's", got, err)
	}
	if got, err := osRelease(releaseFS("usr/lib/os-release", "ID=lib\n")); err != nil || got["ID"] != "lib" {
		t.Errorf("/usr/lib alone: %v, %v", got, err)
	}
	if got, err := osRelease(fstest.MapFS{}); got != nil || err != nil {
		t.Errorf("neither: %v, %v, want nothing", got, err)
	}
	unreadable := fstest.MapFS{"etc/os-release": {Mode: fs.ModeDir}, "usr/lib/os-release": {Data: []byte("ID=lib\n")}}
	if got, err := osRelease(unreadable); err == nil || !strings.HasPrefix(err.Error(), "/etc/os-release could not be read: ") {
		t.Errorf("/etc's unreadable: %v, %v, want why /etc/os-release could not be read", got, err)
	}
}

// A release file's values are read as os-release(5) states them.
func TestAssignments(t *testing.T) {
	got := assignments(strings.Join([]string{
		"# a comment=no",
		"",
		"BARE=rolling",
		`DOUBLE="Cumulus Linux"`,
		`ESCAPED="a \"b\" \$c \\d \x"`,
		`SINGLE='it is "so"'`,
		"no assignment",
		"=no name",
		"CRLF=line\r",
		"EQUALS=a=b",
	}, "\n"))
	want := map[string]string{
		"BARE":    "rolling",
		"DOUBLE":  "Cumulus Linux",
		"ESCAPED": `a "b" $c \d \x`,
		"SINGLE":  `it is "so"`,
		"CRLF":    "line",
		"EQUALS":  "a=b",
	}
	if !maps.Equal(got, want) {
		t.Errorf("assignments = %v, want %v", got, want)
	}
}
