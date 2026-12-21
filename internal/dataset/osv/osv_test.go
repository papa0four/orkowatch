// internal/dataset/osv/osv_test.go

package osv

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"reflect"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/papa0four/orkowatch/internal/dataset"
	"github.com/papa0four/orkowatch/internal/dataset/datasettest"
	"github.com/papa0four/orkowatch/internal/osfingerprint"
	"github.com/papa0four/orkowatch/internal/softwarelist"
	"github.com/papa0four/orkowatch/internal/vulnmatch"
	"github.com/papa0four/orkowatch/internal/vulnrecord"
)

// recordedDump is a recorded excerpt of a dataset's dump: the dataset, the
// file and its SHA-256, a host of the release it is kept for, that release,
// how many records are kept, and records it names.
type recordedDump struct {
	id, file, sum string
	host          osfingerprint.OSInfo
	release       string
	kept          int
	named         []string
}

// The recorded dumps are excerpts, not the dumps as published. Each is records
// copied unchanged from the distribution's dump in OSV's bucket on the date
// its file names:
// the first 25 under 16 KiB that affect the release named, the first 5 under
// 16 KiB that affect only other releases, the first withdrawn record under 16
// KiB, and the records named, in the dump's order, written into a new zip.
// SUSE's three are the same records copied unchanged from SUSE's own archive
// of that date, in its order, with its index cut to them, as a bzip2 tar;
// the record OSV had withdrawn is a file SUSE's index does not list.
// The Linux kernel's is the first 25 of its CVE records under 16 KiB, the
// first 5 of the Global Security Database's, which state no version, the
// first withdrawn record, and the records named.
var recordings = []recordedDump{
	{"osv-alpine", "testdata/alpine-2026-11-24-excerpt.zip",
		"04d845d6f9ba2419575ee867337ad90164ee70a03a5fc02dcb64cb46cd821655",
		osfingerprint.OSInfo{OS: "linux", Platform: "alpine", PlatformVersion: "3.20.10"}, "Alpine:v3.20", 26,
		[]string{"ALPINE-CVE-2018-12126"}},
	{"osv-debian", "testdata/debian-2026-11-30-excerpt.zip",
		"fa74e939a3606203774e8759b7ed6447ad333ae526a3032fd2aaf5efdb994878",
		osfingerprint.OSInfo{OS: "linux", Platform: "debian", PlatformVersion: "12.15"}, "Debian:12", 27,
		[]string{"DSA-5724-1", "DEBIAN-CVE-2024-6387"}},
	{"osv-opensuse-leap", "testdata/opensuse-leap-2026-12-01-excerpt.tar.bz2",
		"69a7af3d02bd26ff0a7c1368bfd587683584444c3d14764ab46387331a061d88",
		osfingerprint.OSInfo{OS: "linux", Platform: "opensuse-leap", PlatformVersion: "15.6"}, "openSUSE:Leap 15.6", 27,
		[]string{"openSUSE-SU-2024:0122-1", "SUSE-FU-2024:2078-1"}},
	{"osv-opensuse-tumbleweed", "testdata/opensuse-tumbleweed-2026-12-01-excerpt.tar.bz2",
		"85356f7431a3e64e77a7754541d33369113cc0a450eda50762638914c2c15ea9",
		osfingerprint.OSInfo{OS: "linux", Platform: "opensuse-tumbleweed", PlatformVersion: "20261128"}, "openSUSE:Tumbleweed", 26,
		[]string{"openSUSE-SU-2024:10002-1"}},
	{"osv-suse", "testdata/suse-2026-12-01-excerpt.tar.bz2",
		"34ca4999a1ef22a1f2afab5468185beb90e000490c5d15a986c3fe51bfd5b478",
		osfingerprint.OSInfo{OS: "linux", Platform: "sles", PlatformVersion: "15.6"}, "SUSE:Linux Enterprise 15 SP6", 30,
		[]string{"SUSE-SU-2026:2690-1", "SUSE-SU-2021:2769-1", "SUSE-SU-2025:3695-1", "SUSE-SU-2026:3714-1", "SUSE-SU-2026:1840-1"}},
	{"osv-suse", "testdata/suse-2026-12-01-excerpt.tar.bz2",
		"34ca4999a1ef22a1f2afab5468185beb90e000490c5d15a986c3fe51bfd5b478",
		osfingerprint.OSInfo{OS: "linux", Platform: "sles", PlatformVersion: "15.7"}, "SUSE:Linux Enterprise 15 SP7", 19,
		[]string{"SUSE-SU-2026:3714-1"}},
	{"osv-almalinux", "testdata/almalinux-2026-11-24-excerpt.zip",
		"dab0def15c25aba0a4daf0ae2f71d2c6fccff877fce5518c2d416203a3376f66",
		osfingerprint.OSInfo{OS: "linux", Platform: "almalinux", PlatformVersion: "9.9"}, "AlmaLinux:9", 25, nil},
	{"osv-rocky", "testdata/rocky-2026-11-24-excerpt.zip",
		"204f9b6109d2b8d960a9bc2011414c1da73eb0ae0be1b93036afff169b2d6317",
		osfingerprint.OSInfo{OS: "linux", Platform: "rocky", PlatformVersion: "9.9"}, "Rocky Linux:9", 25, nil},
	{"osv-redhat", "testdata/redhat-2026-11-24-excerpt.zip",
		"dd5b6e6ba3af9996ebaaf73529db3a77fad18bc40f8f7403274b9622bcf2d3e6",
		osfingerprint.OSInfo{OS: "linux", Platform: "redhat", PlatformVersion: "9.9"}, "Red Hat:enterprise_linux:9", 25,
		[]string{"RHSA-2026:100482", "RHSA-2026:100486", "RHSA-2026:100547"}},
	{"osv-centos-stream", "testdata/redhat-2026-11-24-excerpt.zip",
		"dd5b6e6ba3af9996ebaaf73529db3a77fad18bc40f8f7403274b9622bcf2d3e6",
		osfingerprint.OSInfo{OS: "linux", Platform: "centos-stream", PlatformVersion: "9"}, "Red Hat:enterprise_linux:9 for CentOS Stream", 25, nil},
	{"osv-linux", "testdata/linux-2026-12-05-excerpt.zip",
		"185ffc1650ff68eff415d6e0c7e5a1ef082df53be21a03714d5133516b43ca12",
		osfingerprint.OSInfo{OS: "linux", Platform: "ubuntu", PlatformVersion: "22.04", KernelVersion: "6.18.58.1-microsoft-standard-WSL2",
			WSL: &osfingerprint.WSL{Kernel: osfingerprint.WSLKernelMicrosoft, Upstream: "6.18.58"}}, "Linux", 29,
		[]string{"CVE-2026-31775", "CVE-2026-100007", "CVE-2025-40219", "CVE-2024-27393"}},
	{"osv-ubuntu", "testdata/ubuntu-2026-11-24-excerpt.zip",
		"58cb94773832a5e0ec6ffcd00d603c58ddd69b1499b1573576881eae9de14e87",
		osfingerprint.OSInfo{OS: "linux", Platform: "ubuntu", PlatformVersion: "22.04"}, "Ubuntu:22.04", 26,
		[]string{"UBUNTU-CVE-2025-46336"}},
}

// recording returns the recorded excerpt of the dataset named id.
func recording(t *testing.T, id string) recordedDump {
	t.Helper()
	for _, r := range recordings {
		if r.id == id {
			return r
		}
	}
	t.Fatalf("no recording of %s", id)
	return recordedDump{}
}

// dump returns the dataset named id.
func dump(t *testing.T, id string) Dump {
	t.Helper()
	for _, d := range Datasets() {
		if d.ID() == id {
			return d
		}
	}
	t.Fatalf("no dataset %s", id)
	return Dump{}
}

// recorded returns the recorded excerpt at file, having checked it is the one
// recorded.
func recorded(t *testing.T, file, sum string) []byte {
	t.Helper()
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if got := sha256.Sum256(data); hex.EncodeToString(got[:]) != sum {
		t.Fatalf("%s hashes to %x, not what was recorded", file, got)
	}
	return data
}

// keep keeps from dumped for host and returns what was kept.
func keep(t *testing.T, d Dump, dumped []byte, host *osfingerprint.OSInfo) ([]byte, error) {
	t.Helper()
	var out bytes.Buffer
	err := d.Keep(datasettest.Fetched(dumped, d.Origin(host).Places()[0]), host, &out)
	return out.Bytes(), err
}

// keptIDs lists the identifiers of the records kept data holds.
func keptIDs(t *testing.T, kept []byte) []string {
	t.Helper()
	var ids []string
	for _, line := range keptRecords(t, kept) {
		ids = append(ids, line.ID)
	}
	return ids
}

// keptRecords lists the records kept data holds, without its other lines.
func keptRecords(t *testing.T, kept []byte) []keptLine {
	t.Helper()
	gz, err := gzip.NewReader(bytes.NewReader(kept))
	if err != nil {
		t.Fatal(err)
	}
	var records []keptLine
	dec := json.NewDecoder(gz)
	for dec.More() {
		var line keptLine
		if err := dec.Decode(&line); err != nil {
			t.Fatal(err)
		}
		if line.ID != "" {
			records = append(records, line)
		}
	}
	return records
}

// fixesOf lists every fixed version the ranges of records state.
func fixesOf(records []keptLine) []string {
	var fixes []string
	for _, line := range records {
		for _, a := range line.Affected {
			for _, events := range a.Ranges {
				for _, e := range events {
					if fixed := e[eventFixed]; fixed != "" {
						fixes = append(fixes, fixed)
					}
				}
			}
		}
	}
	return fixes
}

// The distributions are named in order, each fetched from its own directory
// of OSV's bucket under the license OSV states for it, or none where OSV
// states none, and SUSE's three from SUSE's own archive, which states none,
// with room for its dump as measured.
func TestDatasets(t *testing.T) {
	measured := map[string]int64{
		"osv-almalinux": 7_510_140, "osv-alpine": 9_358_767, "osv-debian": 87_473_623, "osv-redhat": 29_832_553, "osv-centos-stream": 29_832_553,
		"osv-opensuse-leap": 29_027_485, "osv-opensuse-tumbleweed": 29_027_485, "osv-suse": 29_027_485,
		"osv-rocky": 6_138_920, "osv-ubuntu": 845_016_925, "osv-ubuntu-kernel": 845_016_925, "osv-linux": 63_573_834,
	}
	var ids []string
	for _, d := range Datasets() {
		ids = append(ids, d.ID())
		if !dataset.ValidID(d.ID()) || d.FetchMaxBytes() < 4*measured[d.ID()] || d.MaxBytes() <= 0 {
			t.Errorf("%s: id %q may fetch %d and keep %d bytes", d.ID(), d.ID(), d.FetchMaxBytes(), d.MaxBytes())
		}
		served := "storage.googleapis.com"
		if strings.Contains(d.ID(), "suse") {
			served = "ftp.suse.com"
		}
		if hosts, err := d.Origin(nil).Hosts(); err != nil || len(hosts) != 1 || hosts[0] != served {
			t.Errorf("%s: hosts %q, %v", d.ID(), hosts, err)
		}
	}
	if want := []string{"osv-almalinux", "osv-alpine", "osv-centos-stream", "osv-debian", "osv-linux", "osv-opensuse-leap", "osv-opensuse-tumbleweed", "osv-redhat", "osv-rocky", "osv-suse", "osv-ubuntu", "osv-ubuntu-kernel"}; !slices.Equal(ids, want) {
		t.Errorf("datasets %q, want %q", ids, want)
	}
	// Each names the packages of its distribution's manager, as read on a
	// host of each.
	for id, want := range map[string]string{
		"osv-almalinux": "rpm", "osv-alpine": "apk", "osv-debian": "dpkg", "osv-redhat": "rpm", "osv-centos-stream": "rpm", "osv-rocky": "rpm", "osv-ubuntu": "dpkg",
		"osv-opensuse-leap": "rpm", "osv-opensuse-tumbleweed": "rpm", "osv-suse": "rpm", "osv-linux": "linux-kernel",
	} {
		if got := dump(t, id).Manager(); got != want {
			t.Errorf("%s: manager %q, want %q", id, got, want)
		}
	}
	for id, want := range map[string][2]string{
		"osv-almalinux": {"https://storage.googleapis.com/osv-vulnerabilities/AlmaLinux/all.zip", "MIT"},
		"osv-alpine":    {"https://storage.googleapis.com/osv-vulnerabilities/Alpine/all.zip", "CC-BY-SA 4.0"},
		"osv-debian":    {"https://storage.googleapis.com/osv-vulnerabilities/Debian/all.zip", "CC-BY 4.0 for Debian's advisories, as OSV's list of its data sources states; none stated for the records converted from Debian's security tracker"},
		"osv-linux":     {"https://storage.googleapis.com/osv-vulnerabilities/Linux/all.zip", "CC-BY 4.0"},
		"osv-opensuse-leap": {"https://ftp.suse.com/pub/projects/security/osv.tar.bz2",
			"CC-BY 4.0, as OSV's list of its data sources states; SUSE's archive states none"},
		"osv-opensuse-tumbleweed": {"https://ftp.suse.com/pub/projects/security/osv.tar.bz2",
			"CC-BY 4.0, as OSV's list of its data sources states; SUSE's archive states none"},
		"osv-suse": {"https://ftp.suse.com/pub/projects/security/osv.tar.bz2",
			"CC-BY 4.0, as OSV's list of its data sources states; SUSE's archive states none"},
		"osv-redhat":        {"https://storage.googleapis.com/osv-vulnerabilities/Red%20Hat/all.zip", "CC-BY 4.0"},
		"osv-centos-stream": {"https://storage.googleapis.com/osv-vulnerabilities/Red%20Hat/all.zip", "CC-BY 4.0"},
		"osv-rocky":         {"https://storage.googleapis.com/osv-vulnerabilities/Rocky%20Linux/all.zip", "BSD"},
		"osv-ubuntu":        {"https://storage.googleapis.com/osv-vulnerabilities/Ubuntu/all.zip", "CC-BY-SA 4.0"},
	} {
		if o := dump(t, id).Origin(nil); o.URL != want[0] || o.License != want[1] || o.Attribution == "" ||
			strings.Contains(o.Attribution, "SUSE") != strings.Contains(id, "suse") {
			t.Errorf("%s: origin %+v", id, o)
		}
	}
}

// A dataset applies to a Linux host of its distribution, as the fingerprint
// names it, and to no other.
func TestAppliesTo(t *testing.T) {
	d := dump(t, "osv-rocky")
	for _, tt := range []struct {
		host osfingerprint.OSInfo
		want bool
	}{
		{osfingerprint.OSInfo{OS: "linux", Platform: "rocky", PlatformVersion: "9.9"}, true},
		{osfingerprint.OSInfo{OS: "linux", Platform: "almalinux", PlatformVersion: "9.9"}, false},
		{osfingerprint.OSInfo{OS: "freebsd", Platform: "rocky"}, false},
	} {
		if got := d.AppliesTo(&tt.host); got != tt.want {
			t.Errorf("%+v: applies %v, want %v", tt.host, got, tt.want)
		}
	}
	if d.AppliesTo(nil) {
		t.Error("applies to no host")
	}
}

// Each distribution's release is named from the version its hosts report,
// as read on a host of each, and takes the ecosystems of that release alone.
func TestRelease(t *testing.T) {
	for _, tt := range []struct {
		release      func(string) (release, error)
		version      string
		name         string
		accepts, not []string
	}{
		{ubuntu, "22.04", "Ubuntu:22.04", []string{"Ubuntu:22.04:LTS", "Ubuntu:22.04", "Ubuntu:Pro:22.04:LTS", "Ubuntu:Pro:22.04"},
			[]string{"Ubuntu:Pro:FIPS:22.04:LTS", "Ubuntu:Pro:Realtime:22.04:LTS", "Ubuntu:Pro:24.04:LTS", "Ubuntu:22.04:LTS:for:NVIDIA:BlueField", "Ubuntu:24.04:LTS"}},
		{ubuntu, "25.10", "Ubuntu:25.10", []string{"Ubuntu:25.10", "Ubuntu:Pro:25.10"}, []string{"Ubuntu:Pro:25.04"}},
		{alpine, "3.20.10", "Alpine:v3.20", []string{"Alpine:v3.20"}, []string{"Alpine:v3.2", "Alpine:v3.21"}},
		{alpine, "3.20", "Alpine:v3.20", []string{"Alpine:v3.20"}, nil},
		{major("AlmaLinux"), "9.9", "AlmaLinux:9", []string{"AlmaLinux:9"}, []string{"AlmaLinux:8", "AlmaLinux:10"}},
		{major("Rocky Linux"), "9.9", "Rocky Linux:9", []string{"Rocky Linux:9"}, []string{"Rocky Linux:8"}},
		{major("Debian"), "12.15", "Debian:12", []string{"Debian:12"}, []string{"Debian:13", "Debian:1", "Debian:12.0"}},
		{leap, "15.6", "openSUSE:Leap 15.6", []string{"openSUSE:Leap 15.6", "openSUSE:Leap 15.6 NonFree",
			"SUSE:Linux Enterprise Server 15 SP6", "SUSE:Linux Enterprise Server 15 SP6-LTSS", "SUSE:Linux Enterprise Module for Basesystem 15 SP6",
			"SUSE:Manager Client Tools 15", "SUSE:Multi Linux Manager Tools SLE-15"},
			[]string{"openSUSE:Leap 15.5", "openSUSE:Leap 15.60", "openSUSE:Leap Micro 5.5", "openSUSE:Tumbleweed",
				"SUSE:Linux Enterprise Server 15 SP5-LTSS", "SUSE:Linux Enterprise Module for Basesystem 15 SP7", "SUSE:Linux Enterprise Server 16.0"}},
		{leap, "15.0", "openSUSE:Leap 15.0", []string{"openSUSE:Leap 15.0", "SUSE:Linux Enterprise Module for Basesystem 15", "SUSE:Linux Enterprise Server 15-LTSS"},
			[]string{"SUSE:Linux Enterprise Module for Basesystem 15 SP1", "openSUSE:Leap 15.1"}},
		{leap, "16.0", "openSUSE:Leap 16.0", []string{"openSUSE:Leap 16.0", "openSUSE:Leap 16.0 NonFree"},
			[]string{"SUSE:Linux Enterprise Server 16.0", "SUSE:Linux Enterprise Module for Basesystem 15 SP6", "openSUSE:Leap 16.1"}},
		{leap, "16.0", "openSUSE:Leap 16.0", []string{"openSUSE:Leap 16.0"}, []string{"openSUSE:Leap 16.1", "openSUSE:Leap 16"}},
		{tumbleweed, "20261128", "openSUSE:Tumbleweed", []string{"openSUSE:Tumbleweed"}, []string{"openSUSE:Leap 15.6", "openSUSE:Tumbleweed:20261128"}},
		{redHat, "9.9", "Red Hat:enterprise_linux:9",
			[]string{"Red Hat:enterprise_linux:9::appstream", "Red Hat:enterprise_linux:9::baseos", "Red Hat:enterprise_linux:9::crb"},
			[]string{"Red Hat:rhel_eus:9.4::appstream", "Red Hat:enterprise_linux:8::appstream", "Red Hat:enterprise_linux:90::baseos", "Red Hat:enterprise_linux:9", ""}},
		{redHat, "9.4", "Red Hat:enterprise_linux:9",
			[]string{"Red Hat:enterprise_linux:9::appstream", "Red Hat:rhel_eus:9.4::appstream", "Red Hat:rhel_eus:9.4::baseos", "Red Hat:rhel_e4s:9.4::sap_hana",
				"Red Hat:rhel_aus:9.4::baseos", "Red Hat:rhel_tus:9.4::nfv", "Red Hat:rhel_eus_long_life:9.4::baseos", "Red Hat:rhel_mission_critical:9.4",
				"Red Hat:rhel_els:9", "Red Hat:rhel_els:9::as"},
			[]string{"Red Hat:rhel_eus:9.6::baseos", "Red Hat:rhel_eus:9.40::baseos", "Red Hat:rhel_eus:8.4::baseos", "Red Hat:rhel_els:8",
				"Red Hat:rhel_extras_rt_els:9", "Red Hat:rhel_extras_sap_els:9", "Red Hat:rhel_extras_eus:9.4", "Red Hat:rhel_eus:9.4::baseos::x", "Red Hat:openshift:4.14::el9"}},
		{redHat, "7.9", "Red Hat:enterprise_linux:7",
			[]string{"Red Hat:enterprise_linux:7::server", "Red Hat:rhel_els:7"},
			[]string{"Red Hat:rhel_els:6", "Red Hat:rhel_eus:7.7::server", "Red Hat:rhel_extras_rt_els:7"}},
		{redHat, "10.3", "Red Hat:enterprise_linux:10.0-10.3",
			[]string{"Red Hat:enterprise_linux:10.3", "Red Hat:enterprise_linux:10.2", "Red Hat:enterprise_linux:10.0", "Red Hat:enterprise_linux:10::fastdatapath"},
			[]string{"Red Hat:enterprise_linux:10.4", "Red Hat:enterprise_linux:10.30", "Red Hat:enterprise_linux:10.03", "Red Hat:enterprise_linux:10.+3",
				"Red Hat:enterprise_linux:10.-1", "Red Hat:enterprise_linux:10.", "Red Hat:enterprise_linux:1.3", "Red Hat:enterprise_linux:100.3"}},
		{redHat, "10.2", "Red Hat:enterprise_linux:10.0-10.2",
			[]string{"Red Hat:enterprise_linux:10.0", "Red Hat:enterprise_linux:10.1", "Red Hat:enterprise_linux:10.2",
				"Red Hat:enterprise_linux_eus:10.2", "Red Hat:enterprise_linux_eus:10.2::baseos", "Red Hat:rhel_els:10"},
			[]string{"Red Hat:enterprise_linux:10.3", "Red Hat:enterprise_linux_eus:10.0", "Red Hat:enterprise_linux_eus:10.20",
				"Red Hat:enterprise_linux_eus:10.2::baseos::x", "Red Hat:enterprise_linux_nvidia:10::el10", "Red Hat:enterprise_linux_eus:9.2"}},
		{redHat, "10.0", "Red Hat:enterprise_linux:10.0-10.0",
			[]string{"Red Hat:enterprise_linux:10.0", "Red Hat:enterprise_linux_eus:10.0"},
			[]string{"Red Hat:enterprise_linux:10.1", "Red Hat:enterprise_linux_eus:10.2"}},
		{centOSStream, "9", "Red Hat:enterprise_linux:9 for CentOS Stream",
			[]string{"Red Hat:enterprise_linux:9::appstream", "Red Hat:enterprise_linux:9::baseos", "Red Hat:enterprise_linux:9::crb"},
			[]string{"Red Hat:rhel_eus:9.4::appstream", "Red Hat:rhel_els:9", "Red Hat:enterprise_linux:8::appstream", "Red Hat:enterprise_linux:90::baseos",
				"Red Hat:enterprise_linux:10.0", "Red Hat:enterprise_linux:9", ""}},
		{centOSStream, "10", "Red Hat:enterprise_linux:10 for CentOS Stream",
			[]string{"Red Hat:enterprise_linux:10.0", "Red Hat:enterprise_linux:10.3", "Red Hat:enterprise_linux:10.9", "Red Hat:enterprise_linux:10::fastdatapath"},
			[]string{"Red Hat:enterprise_linux_eus:10.2", "Red Hat:enterprise_linux_nvidia:10::appstream", "Red Hat:enterprise_linux:10.03",
				"Red Hat:enterprise_linux:9::appstream", "Red Hat:enterprise_linux:1.0"}},
		{suseEnterprise, "15.6", "SUSE:Linux Enterprise 15 SP6",
			[]string{"SUSE:Linux Enterprise Module for Basesystem 15 SP6", "SUSE:Linux Enterprise Server 15 SP6-LTSS",
				"SUSE:Linux Enterprise Server for SAP Applications 15 SP6", "SUSE:Package Hub 15 SP6",
				"SUSE:Linux Enterprise Module for Basesystem 15", "SUSE:Manager Client Tools 15",
				"SUSE:Multi Linux Manager Tools SLE-15", "SUSE:Multi Linux Manager Tools Beta SLE-15"},
			[]string{"SUSE:Linux Enterprise Server 15 SP60", "SUSE:Linux Enterprise Module for Basesystem 15 SP5",
				"SUSE:Linux Enterprise Server 15 SP5-LTSS", "SUSE:Linux Enterprise Server 150", "SUSE:Manager Client Tools 12",
				"SUSE:Multi Linux Manager Tools SLE-Micro-5", "SUSE:Manager Server 4.3", "openSUSE:Leap 15.6"}},
		{suseEnterprise, "15.0", "SUSE:Linux Enterprise 15",
			[]string{"SUSE:Linux Enterprise Module for Basesystem 15", "SUSE:Linux Enterprise Server for SAP Applications 15"},
			[]string{"SUSE:Linux Enterprise Module for Basesystem 15 SP1"}},
		{suseEnterprise, "15", "SUSE:Linux Enterprise 15", []string{"SUSE:Manager Client Tools 15"}, []string{"SUSE:Linux Enterprise Server 15 SP1-BCL"}},
		{suseEnterprise, "12.5", "SUSE:Linux Enterprise 12 SP5",
			[]string{"SUSE:Linux Enterprise Server 12 SP5", "SUSE:Linux Enterprise Server LTSS Extended Security 12 SP5",
				"SUSE:Linux Enterprise Module for Public Cloud 12", "SUSE:Cloud Compute Node for SUSE Linux Enterprise 12"},
			[]string{"SUSE:Linux Enterprise Server 12 SP4-ESPOS", "SUSE:Linux Enterprise Server 15 SP5"}},
		{suseEnterprise, "11.4", "SUSE:Linux Enterprise 11 SP4",
			[]string{"SUSE:Linux Enterprise Server 11 SP4 LTSS EXTREME CORE", "SUSE:Linux Enterprise Server 11 SP4-CLIENT-TOOLS"},
			[]string{"SUSE:Linux Enterprise Server 11 SP3-TERADATA"}},
		{suseEnterprise, "16.0", "SUSE:Linux Enterprise 16.0",
			[]string{"SUSE:Linux Enterprise Server 16.0", "SUSE:Linux Enterprise Server for SAP applications 16.0"},
			[]string{"SUSE:Linux Enterprise Server 16.00", "SUSE:Linux Enterprise Server 16.1", "SUSE:Linux Micro 6.0", "openSUSE:Leap 16.0"}},
	} {
		rel, err := tt.release(tt.version)
		if err != nil || rel.name != tt.name {
			t.Errorf("%s: release %q, %v, want %q", tt.version, rel.name, err, tt.name)
			continue
		}
		for _, eco := range tt.accepts {
			if !rel.accepts(eco) {
				t.Errorf("%s: %s is not taken", tt.name, eco)
			}
		}
		for _, eco := range tt.not {
			if rel.accepts(eco) {
				t.Errorf("%s: %s is taken", tt.name, eco)
			}
		}
	}
	for name, try := range map[string]func() (release, error){
		"Ubuntu with a point release": func() (release, error) { return ubuntu("22.04.5") },
		"Ubuntu by name":              func() (release, error) { return ubuntu("jammy") },
		"Alpine with no minor":        func() (release, error) { return alpine("3") },
		"Alpine edge":                 func() (release, error) { return alpine("edge") },
		"Red Hat with no minor":       func() (release, error) { return redHat("9") },
		"CentOS Stream by name":       func() (release, error) { return centOSStream("stream") },
		"an empty version":            func() (release, error) { return major("AlmaLinux")("") },
		"a version with a slash":      func() (release, error) { return major("AlmaLinux")("9/9") },
		"Debian by name":              func() (release, error) { return major("Debian")("trixie/sid") },
		"Leap with no minor":          func() (release, error) { return leap("15") },
		"Tumbleweed by name":          func() (release, error) { return tumbleweed("latest") },
		"Tumbleweed short a digit":    func() (release, error) { return tumbleweed("2026112") },
		"SUSE by name":                func() (release, error) { return suseEnterprise("15-SP6") },
		"SUSE empty":                  func() (release, error) { return suseEnterprise("") },
	} {
		if _, err := try(); err == nil || !strings.Contains(err.Error(), "names no release") {
			t.Errorf("%s: gave %v, want it refused", name, err)
		}
	}
}

// Red Hat's own streams carry their fixes, and an extended support stream's
// need a subscription, whichever way Red Hat names it.
func TestRedHatTerms(t *testing.T) {
	for eco, want := range map[string]vulnrecord.Terms{
		"Red Hat:enterprise_linux:10.2": vulnrecord.Carried, "Red Hat:enterprise_linux:9::baseos": vulnrecord.Carried,
		"Red Hat:enterprise_linux_eus:10.2": vulnrecord.Subscription, "Red Hat:rhel_eus:9.4::baseos": vulnrecord.Subscription,
	} {
		if _, terms := redHatTerms(eco); terms != want {
			t.Errorf("%s: terms %v, want %v", eco, terms, want)
		}
	}
}

// Each recorded excerpt keeps the records of its release, and no withdrawn
// one, and what is kept passes the check for that release and is refused for
// another.
func TestKeepRecordedExcerpts(t *testing.T) {
	for _, r := range recordings {
		t.Run(r.id, func(t *testing.T) {
			d := dump(t, r.id)
			host := r.host
			kept, err := keep(t, d, recorded(t, r.file, r.sum), &host)
			if err != nil {
				t.Fatalf("the excerpt was refused: %v", err)
			}
			ids := keptIDs(t, kept)
			if len(ids) != r.kept {
				t.Errorf("kept %d records, want %d", len(ids), r.kept)
			}
			// Red Hat's named records are of release 10.3, and are kept for
			// it alone.
			if r.id != "osv-redhat" {
				for _, id := range r.named {
					if !slices.Contains(ids, id) {
						t.Errorf("%s was not kept", id)
					}
				}
			}
			checkKept(t, d, kept, host, r.release)
		})
	}
}

// checkKept judges kept data for host, which it must pass naming release, and
// for another release of the same distribution, or a host the kernel's dump is
// not for, which it must not.
func checkKept(t *testing.T, d Dump, kept []byte, host osfingerprint.OSInfo, release string) {
	t.Helper()
	facts, err := d.Check(bytes.NewReader(kept), &host)
	if err != nil || facts.Version != release || facts.Date.IsZero() {
		t.Errorf("check gave %+v, %v", facts, err)
	}
	other, refusal := host, "not this host's release"
	other.PlatformVersion = "8.1"
	switch host.Platform {
	case "ubuntu":
		other.PlatformVersion = "24.04"
	case "opensuse-tumbleweed":
		// Every snapshot is the one release, so a version that is not a
		// snapshot stands for another.
		refusal = "names no release"
	}
	if d.kernel {
		// The kernel's records are of every version of it, whatever the
		// distribution, so a host they are refused for is one the dump is
		// not for.
		other.WSL, refusal = nil, "osv-linux is for"
	}
	if _, err := d.Check(bytes.NewReader(kept), &other); err == nil || !strings.Contains(err.Error(), refusal) {
		t.Errorf("another release gave %v, want it refused", err)
	}
}

// Red Hat 10.3 keeps the records of its minor release from the same dump,
// and none of 9's.
func TestKeepRedHatByMinorRelease(t *testing.T) {
	r := recording(t, "osv-redhat")
	host := osfingerprint.OSInfo{OS: "linux", Platform: "redhat", PlatformVersion: "10.3"}
	kept, err := keep(t, dump(t, r.id), recorded(t, r.file, r.sum), &host)
	if err != nil {
		t.Fatal(err)
	}
	if ids := keptIDs(t, kept); !slices.Equal(ids, r.named) {
		t.Errorf("kept %q, want %q", ids, r.named)
	}
}

// CentOS Stream keeps Red Hat's fixes as the stream's own builds where the
// two differ only by the minor release Red Hat built for, keeps a rebuild for
// that minor release alone as Red Hat states it, and says whose records they
// are.
func TestKeepCentOSStream(t *testing.T) {
	r := recording(t, "osv-redhat")
	d := dump(t, "osv-centos-stream")
	for _, tt := range []struct {
		version string
		kept    int
		rebuilt bool
	}{
		{"9", 25, false},
		{"10", 3, true},
	} {
		host := osfingerprint.OSInfo{OS: "linux", Platform: "centos-stream", PlatformVersion: tt.version}
		ofMinor := regexp.MustCompile(`\.el` + tt.version + `_[0-9]+$`)
		ofRebuild := regexp.MustCompile(`\.el` + tt.version + `_[0-9]+\.[0-9]+$`)
		kept, err := keep(t, d, recorded(t, r.file, r.sum), &host)
		if err != nil {
			t.Fatal(err)
		}
		records := keptRecords(t, kept)
		own, minor, rebuilt := 0, 0, 0
		for _, fixed := range fixesOf(records) {
			switch {
			case strings.HasSuffix(fixed, ".el"+tt.version):
				own++
			case ofMinor.MatchString(fixed):
				minor++
			case ofRebuild.MatchString(fixed):
				rebuilt++
			}
		}
		if len(records) != tt.kept || own == 0 || minor != 0 || tt.rebuilt != (rebuilt > 0) {
			t.Errorf("%s: kept %d records, %d fixes of the stream's builds, %d of a minor release's, %d rebuilds", tt.version, len(records), own, minor, rebuilt)
		}
		facts, err := d.Check(bytes.NewReader(kept), &host)
		if err != nil || !strings.Contains(facts.Note, "the records are Red Hat's of Red Hat Enterprise Linux "+tt.version+",") ||
			!strings.Contains(facts.Note, "one built past Red Hat's fix is judged to hold it, which it may not") {
			t.Errorf("%s: check gave note %q, %v", tt.version, facts.Note, err)
		}
	}
}

// A store of CentOS Stream's records is refused on a Red Hat Enterprise Linux
// host of the same major release, and the reverse, and neither dataset
// applies to CentOS Linux, which has no data of its own.
func TestCentOSStreamApart(t *testing.T) {
	r := recording(t, "osv-redhat")
	stream := osfingerprint.OSInfo{OS: "linux", Platform: "centos-stream", PlatformVersion: "9"}
	rhel := osfingerprint.OSInfo{OS: "linux", Platform: "redhat", PlatformVersion: "9.9"}
	for _, tt := range []struct {
		id          string
		keptFor, on osfingerprint.OSInfo
	}{
		{"osv-centos-stream", stream, rhel},
		{"osv-redhat", rhel, stream},
	} {
		d := dump(t, tt.id)
		kept, err := keep(t, d, recorded(t, r.file, r.sum), &tt.keptFor)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := d.Check(bytes.NewReader(kept), &tt.on); err == nil || !strings.Contains(err.Error(), tt.id+" is for "+tt.keptFor.Platform+" hosts") {
			t.Errorf("%s kept for %s and checked on %s gave %v", tt.id, tt.keptFor.Platform, tt.on.Platform, err)
		}
	}
	for _, d := range Datasets() {
		for _, version := range []string{"7.9.2009", "8.4.2105"} {
			if d.AppliesTo(&osfingerprint.OSInfo{OS: "linux", Platform: "centos", PlatformVersion: version}) {
				t.Errorf("%s applies to CentOS Linux %s", d.ID(), version)
			}
		}
	}
}

// A withdrawn record is left out, and a score with no type is left out of a
// record that is kept, with the record's other scores.
func TestKeepLeavesOut(t *testing.T) {
	r := recording(t, "osv-ubuntu")
	host := r.host
	kept, err := keep(t, dump(t, r.id), recorded(t, r.file, r.sum), &host)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, line := range keptRecords(t, kept) {
		if line.ID != "UBUNTU-CVE-2025-46336" {
			continue
		}
		found = true
		if len(line.Severity) != 1 || line.Severity[0].Type != "CVSS_V3" {
			t.Errorf("scores %+v, want the CVSS score alone", line.Severity)
		}
	}
	if !found {
		t.Error("the record with an untyped score was not kept")
	}
}

// rec is a record of Alpine 3.20 in OSV's form, changed by edit.
func rec(id string, edit func(map[string]any)) []byte {
	r := map[string]any{
		"id": id, "modified": "2026-11-23T10:00:00Z", "published": "2026-11-01T10:00:00Z",
		"upstream": []string{"CVE-2026-1234"},
		"severity": []map[string]string{{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}},
		"affected": []map[string]any{{
			"package": map[string]string{"name": "openssl", "ecosystem": "Alpine:v3.20"},
			"ranges":  []map[string]any{{"type": "ECOSYSTEM", "events": []map[string]string{{"introduced": "0"}, {"fixed": "3.3.2-r0"}}}},
		}},
		"references": []map[string]string{{"type": "ADVISORY", "url": "https://security.alpinelinux.org/vuln/CVE-2026-1234"}},
	}
	if edit != nil {
		edit(r)
	}
	data, err := json.Marshal(r)
	if err != nil {
		panic(err)
	}
	return data
}

// zipped writes entries, name and content in order, as a zip.
func zipped(t *testing.T, entries ...[2][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	for _, e := range entries {
		f, err := w.Create(string(e[0]))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.Write(e[1]); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// entry is a zip entry named name holding content.
func entry(name string, content []byte) [2][]byte { return [2][]byte{[]byte(name), content} }

// range sets the events of a record's one range.
func withEvents(events ...map[string]string) func(map[string]any) {
	return func(r map[string]any) {
		r["affected"].([]map[string]any)[0]["ranges"] = []map[string]any{{"type": "ECOSYSTEM", "events": events}}
	}
}

// A dump that is not a zip, is cut short, holds an entry that is not one
// record, or holds a record of the release not in the schema's form, is
// refused, naming the record; one with no record of the release is refused,
// naming the releases it holds. A record of another release is not judged.
func TestKeepRefuses(t *testing.T) {
	alpine := &osfingerprint.OSInfo{OS: "linux", Platform: "alpine", PlatformVersion: "3.20.10"}
	good := entry("ALPINE-CVE-2026-1234.json", rec("ALPINE-CVE-2026-1234", nil))
	whole := zipped(t, good)
	elsewhere := func(r map[string]any) {
		r["affected"].([]map[string]any)[0]["package"] = map[string]string{"name": "openssl", "ecosystem": "Alpine:v3.19"}
	}

	if _, err := keep(t, dump(t, "osv-alpine"), whole, alpine); err != nil {
		t.Fatalf("a sound dump was refused: %v", err)
	}
	for name, tt := range map[string]struct {
		data   []byte
		reason string
	}{
		"not a zip":        {[]byte("not a zip"), "not a zip"},
		"cut short":        {whole[:len(whole)-10], "not a zip"},
		"not JSON":         {zipped(t, entry("x.json", []byte("{not json"))), "not an OSV record"},
		"two records":      {zipped(t, entry("x.json", append(rec("A-1", nil), rec("A-2", nil)...))), "text after its record"},
		"a stray brace":    {zipped(t, entry("x.json", append(rec("A-1", nil), '}'))), "text after its record"},
		"a malformed CVE":  {zipped(t, entry("x.json", rec("A-1", func(r map[string]any) { r["upstream"] = []string{"CVE-26-1"} }))), "record A-1: \"CVE-26-1\" is not a CVE"},
		"no introduced":    {zipped(t, entry("x.json", rec("A-1", withEvents(map[string]string{"fixed": "1.0-r0"})))), "no introduced event"},
		"fixed and last":   {zipped(t, entry("x.json", rec("A-1", withEvents(map[string]string{"introduced": "0"}, map[string]string{"fixed": "1"}, map[string]string{"last_affected": "2"})))), "both fixed and last affected"},
		"an unknown event": {zipped(t, entry("x.json", rec("A-1", withEvents(map[string]string{"introduced": "0"}, map[string]string{"patched": "1"})))), "not an event"},
		"two versions":     {zipped(t, entry("x.json", rec("A-1", withEvents(map[string]string{"introduced": "0", "fixed": "1"})))), "names 2 versions"},
		"an empty version": {zipped(t, entry("x.json", rec("A-1", withEvents(map[string]string{"introduced": ""})))), "a version is empty"},
		"a SEMVER range": {zipped(t, entry("x.json", rec("A-1", func(r map[string]any) {
			r["affected"].([]map[string]any)[0]["ranges"].([]map[string]any)[0]["type"] = "SEMVER"
		}))), "of type \"SEMVER\""},
		"no package name": {zipped(t, entry("x.json", rec("A-1", func(r map[string]any) {
			r["affected"].([]map[string]any)[0]["package"] = map[string]string{"ecosystem": "Alpine:v3.20"}
		}))), "a package's name is empty"},
		"no modified time": {zipped(t, entry("x.json", rec("A-1", func(r map[string]any) { delete(r, "modified") }))), "not an RFC 3339 time"},
		"a plain advisory": {zipped(t, entry("x.json", rec("A-1", func(r map[string]any) {
			r["references"] = []map[string]string{{"type": "ADVISORY", "url": "http://a.example/1"}}
		}))), "not an HTTPS address"},
		"an escape": {zipped(t, entry("x.json", rec("A-1", func(r map[string]any) {
			r["affected"].([]map[string]any)[0]["package"] = map[string]string{"name": "ssl\x1b[2J", "ecosystem": "Alpine:v3.20"}
		}))), "control character"},
		"no release record": {zipped(t, entry("x.json", rec("A-1", elsewhere))), "holds no record of Alpine:v3.20; it holds Alpine:v3.19"},
		"a directory":       {zipped(t, entry("records/", nil)), "not a file"},
	} {
		if _, err := keep(t, dump(t, "osv-alpine"), tt.data, alpine); err == nil || !strings.Contains(err.Error(), tt.reason) {
			t.Errorf("%s: gave %v, want it refused naming %q", name, err, tt.reason)
		}
	}

	// A malformed record of another release is not this host's to judge.
	other := zipped(t, good, entry("y.json", rec("A-2", func(r map[string]any) { elsewhere(r); r["upstream"] = []string{"CVE-26-1"} })))
	if _, err := keep(t, dump(t, "osv-alpine"), other, alpine); err != nil {
		t.Errorf("a malformed record of another release refused the dump: %v", err)
	}
	// Nothing is kept for a host of another distribution.
	if _, err := keep(t, dump(t, "osv-alpine"), whole, &osfingerprint.OSInfo{OS: "linux", Platform: "ubuntu", PlatformVersion: "22.04"}); err == nil {
		t.Error("an Ubuntu host kept Alpine's records")
	}
}

// An entry that expands past what is left of the dump's room, or past what a
// record may hold, is refused.
func TestReadEntryBounds(t *testing.T) {
	big := rec("A-1", func(r map[string]any) { r["details"] = strings.Repeat("x", 4<<10) })
	archive, err := zip.NewReader(bytes.NewReader(zipped(t, entry("x.json", big))), int64(len(zipped(t, entry("x.json", big)))))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := readEntry(archive.File[0], 1<<10); err == nil || !strings.Contains(err.Error(), "expands past the 1024 bytes") {
		t.Errorf("an entry past the room left gave %v", err)
	}
	if _, n, err := readEntry(archive.File[0], 1<<20); err != nil || n != int64(len(big)) {
		t.Errorf("an entry within the room gave %d bytes, %v", n, err)
	}
}

// overlapping is a zip's bytes that counts the most reads of them under way
// at once.
type overlapping struct {
	data         *bytes.Reader
	inside, most atomic.Int64
	afterOpening atomic.Bool
}

func (o *overlapping) ReadAt(p []byte, off int64) (int, error) {
	now := o.inside.Add(1)
	defer o.inside.Add(-1)
	for most := o.most.Load(); now > most && !o.most.CompareAndSwap(most, now); most = o.most.Load() {
	}
	if o.afterOpening.Load() {
		time.Sleep(time.Millisecond)
	}
	return o.data.ReadAt(p, off)
}

// The records of a zip are given in the zip's order, each once, with its
// entries read several at a time where the host has more than one
// processor.
func TestZipRecordsInOrder(t *testing.T) {
	const count = 300
	entries := make([][2][]byte, count)
	for i := range entries {
		entries[i] = entry(fmt.Sprintf("%d.json", count-i), rec(fmt.Sprintf("A-%d", i), nil))
	}
	data := zipped(t, entries...)
	source := &overlapping{data: bytes.NewReader(data)}
	var got int
	err := zipRecords(source, int64(len(data)), maxExpanded, func(r record) error {
		source.afterOpening.Store(true)
		if r.ID != fmt.Sprintf("A-%d", got) {
			return fmt.Errorf("record %d was given as %s", got, r.ID)
		}
		got++
		return nil
	})
	if err != nil || got != count {
		t.Errorf("%v after %d records, want all %d", err, got, count)
	}
	if most := source.most.Load(); runtime.GOMAXPROCS(0) > 1 && most < 2 {
		t.Errorf("no more than %d of the zip's entries was read at once", most)
	}
}

// An entry that is no record refuses the dump as the first that is none in
// the zip's order, on every run, after the records before it and none after
// it; and a dump that expands past what it may is refused after the records
// within it.
func TestZipRecordsRefuse(t *testing.T) {
	const count, early, late = 200, 61, 150
	entries := make([][2][]byte, count)
	sizes := make([]int64, count)
	for i := range entries {
		content := rec(fmt.Sprintf("A-%d", i), nil)
		switch i {
		case early:
			content = []byte(`{"id": 1}`)
		case late:
			content = []byte("not a record")
		}
		entries[i], sizes[i] = entry(fmt.Sprintf("%d.json", i), content), int64(len(content))
	}
	data := zipped(t, entries...)
	for range 20 {
		var got int
		err := zipRecords(bytes.NewReader(data), int64(len(data)), maxExpanded, func(record) error { got++; return nil })
		if err == nil || !strings.Contains(err.Error(), "cannot unmarshal number") || got != early {
			t.Fatalf("%v after %d records, want the refusal of entry %d after %d", err, got, early, early)
		}
	}

	var within int64
	const kept = 40
	for _, size := range sizes[:kept] {
		within += size
	}
	var got int
	err := zipRecords(bytes.NewReader(data), int64(len(data)), within, func(record) error { got++; return nil })
	if want := fmt.Sprintf("the dump expands past the %d bytes it may", within); err == nil || err.Error() != want || got != kept {
		t.Errorf("%v after %d records, want %q after %d", err, got, want, kept)
	}
}

// kept returns kept data for Alpine 3.20 written from lines, each a JSON
// value.
func keptData(t *testing.T, lines ...string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	for _, l := range lines {
		if _, err := gz.Write([]byte(l + "\n")); err != nil {
			t.Fatal(err)
		}
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// Kept data's newest publication is the latest time a record was first
// published, whichever was modified last, apart from the data's date, its
// newest change; a record that states none is passed over.
func TestNewestPublished(t *testing.T) {
	alpine := &osfingerprint.OSInfo{OS: "linux", Platform: "alpine", PlatformVersion: "3.20.10"}
	record := func(id, published, modified string) string {
		if published != "" {
			published = `"published":"` + published + `",`
		}
		return `{"id":"` + id + `","cves":["CVE-2026-1234"],` + published + `"modified":"` + modified +
			`","affected":[{"package":"openssl","ecosystem":"Alpine:v3.20","ranges":[[{"introduced":"0"},{"fixed":"3.3.2-r0"}]]}]}`
	}
	data := keptData(t, `{"format":7,"release":"Alpine:v3.20"}`,
		record("A-1", "2026-08-31T22:00:00Z", "2026-11-20T10:00:00Z"),
		record("A-2", "2026-03-01T00:00:00Z", "2026-11-23T10:00:00Z"),
		record("A-3", "", "2026-11-01T10:00:00Z"),
		`{"records":3,"modified":"2026-11-23T10:00:00Z"}`)
	facts, err := dump(t, "osv-alpine").Check(bytes.NewReader(data), alpine)
	if err != nil || facts.Date.Format(time.DateOnly) != "2026-11-23" || !facts.NewestPublished.Equal(time.Date(2026, 8, 31, 22, 0, 0, 0, time.UTC)) {
		t.Errorf("dated %v, newest published %v, %v", facts.Date, facts.NewestPublished, err)
	}
}

// Kept data is refused unless every line is in the form Keep writes: a
// header of this format for the host's release, records of that release, and
// a trailer that counts them, with nothing after it.
func TestCheckRefuses(t *testing.T) {
	alpine := &osfingerprint.OSInfo{OS: "linux", Platform: "alpine", PlatformVersion: "3.20.10"}
	head := `{"format":7,"release":"Alpine:v3.20"}`
	line := `{"id":"A-1","cves":["CVE-2026-1234"],"modified":"2026-11-23T10:00:00Z","affected":[{"package":"openssl","ecosystem":"Alpine:v3.20","ranges":[[{"introduced":"0"},{"fixed":"3.3.2-r0"}]]}]}`
	tail := `{"records":1,"modified":"2026-11-23T10:00:00Z"}`
	d := dump(t, "osv-alpine")

	facts, err := d.Check(bytes.NewReader(keptData(t, head, line, tail)), alpine)
	if err != nil || facts.Version != "Alpine:v3.20" || facts.Date.Format("2006-01-02") != "2026-11-23" {
		t.Fatalf("sound kept data gave %+v, %v", facts, err)
	}
	for name, tt := range map[string]struct {
		lines  []string
		reason string
	}{
		"the form before":               {[]string{`{"format":6,"release":"Alpine:v3.20"}`, line, tail}, "kept OSV records of format 6, where this version of owatch reads 7"},
		"no header":                     {[]string{`{"format":`}, "not kept OSV records: "},
		"another release":               {[]string{`{"format":7,"release":"Alpine:v3.19"}`, line, tail}, "not this host's release"},
		"no trailer":                    {[]string{head, line}, "end before their trailer"},
		"a count too high":              {[]string{head, line, `{"records":2,"modified":"2026-11-23T10:00:00Z"}`}, "2 records are counted where 1 are kept"},
		"fewer than none misnamed":      {[]string{head, line, `{"records":1,"modified":"2026-11-23T10:00:00Z","misnamed":-1}`}, "state a count that cannot be"},
		"fewer than none undescribed":   {[]string{head, line, `{"records":1,"modified":"2026-11-23T10:00:00Z","undescribed":-1}`}, "state a count that cannot be"},
		"more undescribed than records": {[]string{head, line, `{"records":1,"modified":"2026-11-23T10:00:00Z","undescribed":2}`}, "state a count that cannot be"},
		"a newer change":                {[]string{head, line, `{"records":1,"modified":"2026-11-24T10:00:00Z"}`}, "newest change"},
		"text after":                    {[]string{head, line, tail, `{"records":1}`}, "text follows"},
		"a stray brace after":           {[]string{head, line, tail, `}`}, "text follows"},
		"no records":                    {[]string{head, `{"records":0,"modified":""}`}, "no record of Alpine:v3.20"},
		"an unknown field":              {[]string{head, strings.Replace(line, `"id"`, `"extra":1,"id"`, 1), tail}, "unknown field"},
		"a record elsewhere":            {[]string{head, strings.Replace(line, `"Alpine:v3.20"`, `"Alpine:v3.19"`, 1), tail}, "not Alpine:v3.20"},
		"a malformed CVE":               {[]string{head, strings.Replace(line, "CVE-2026-1234", "CVE-26-1", 1), tail}, "not a CVE"},
		"CVEs out of order":             {[]string{head, strings.Replace(line, `["CVE-2026-1234"]`, `["CVE-2026-2","CVE-2026-1"]`, 1), tail}, "once each, in order"},
		"no introduced event":           {[]string{head, strings.Replace(line, `{"introduced":"0"},`, "", 1), tail}, "no introduced event"},
		"a description by someone":      {[]string{head, strings.Replace(line, `"affected"`, `"description":{"text":"a heap overflow","by":"Red Hat"},"affected"`, 1), tail}, `its description is kept with who states it, "Red Hat", which no dataset keeps`},
		"a description with a tab":      {[]string{head, strings.Replace(line, `"affected"`, `"description":{"text":"a heap\toverflow"},"affected"`, 1), tail}, "its description holds a control character"},
		"a description too long":        {[]string{head, strings.Replace(line, `"affected"`, `"description":{"text":"`+strings.Repeat("a", dataset.MaxProse+1)+`"},"affected"`, 1), tail}, "its description is longer than 16384 bytes"},
		"a description cut to nothing":  {[]string{head, strings.Replace(line, `"affected"`, `"description":{"text":"","cut":true},"affected"`, 1), tail}, "said to be cut and holds no text"},
		"a description of another form": {[]string{head, strings.Replace(line, `"affected"`, `"description":"a heap overflow","affected"`, 1), tail}, "unmarshal JSON string into Go vulnrecord.Text"},
		"an empty line":                 {[]string{head, "", line, tail}, "line 1 after the header cannot be read: it is empty"},
		"two records on a line":         {[]string{head, line + line, tail}, "line 1 after the header cannot be read: it holds more than one value"},
		"a record over two lines":       {[]string{head, strings.Replace(line, `,"modified"`, ",\n"+`"modified"`, 1), tail}, "line 1 after the header cannot be read"},
		"a header over two lines":       {[]string{`{"format":7,`, `"release":"Alpine:v3.20"}`, line, tail}, "not kept OSV records: "},
		"a second trailer":              {[]string{head, line, tail, tail}, "text follows"},
		"not gzip":                      {nil, "not kept OSV records"},
	} {
		data := []byte("plain text")
		if tt.lines != nil {
			data = keptData(t, tt.lines...)
		}
		if _, err := d.Check(bytes.NewReader(data), alpine); err == nil || !strings.Contains(err.Error(), tt.reason) || strings.Contains(err.Error(), "<nil>") {
			t.Errorf("%s: gave %v, want it refused naming %q", name, err, tt.reason)
		}
	}

	if _, err := d.Check(bytes.NewReader(keptData(t, head, line, tail, "", " \t")), alpine); err != nil {
		t.Errorf("white space after the trailer gave %v", err)
	}

	whole := keptData(t, head, line, tail)
	for name, data := range map[string][]byte{
		"data after the gzip": append(slices.Clone(whole), "trailing"...),
		"a second member":     append(slices.Clone(whole), whole...),
	} {
		if _, err := d.Check(bytes.NewReader(data), alpine); err == nil || !strings.Contains(err.Error(), "data follows the kept OSV data") {
			t.Errorf("%s: gave %v, want it refused as data following the records", name, err)
		}
	}
}

// Of kept records with more than one line that refuses them, the refusal is
// that of the first such line, on every run, and the records before it were
// given and none after it, though the lines are read several at a time.
func TestRecordsRefuseAtTheFirstLine(t *testing.T) {
	alpine := &osfingerprint.OSInfo{OS: "linux", Platform: "alpine", PlatformVersion: "3.20.10"}
	const count, early, late = 2000, 700, 1500
	lines := []string{`{"format":7,"release":"Alpine:v3.20"}`}
	for i := range count {
		line := fmt.Sprintf(`{"id":"A-%d","cves":["CVE-2026-1234"],"modified":"2026-11-23T10:00:00Z","affected":[{"package":"openssl","ecosystem":"Alpine:v3.20","ranges":[[{"introduced":"0"},{"fixed":"3.3.2-r0"}]]}]}`, i)
		switch i {
		case early:
			line = strings.Replace(line, "CVE-2026-1234", "CVE-26-1", 1)
		case late:
			line = "not a record"
		}
		lines = append(lines, line)
	}
	data := keptData(t, append(lines, fmt.Sprintf(`{"records":%d,"modified":"2026-11-23T10:00:00Z"}`, count))...)
	d := dump(t, "osv-alpine")
	for range 20 {
		given := 0
		_, err := d.Records(bytes.NewReader(data), alpine, func(vulnrecord.Record) error { given++; return nil })
		if want := fmt.Sprintf("record A-%d: ", early); err == nil || !strings.HasPrefix(err.Error(), want) || !strings.Contains(err.Error(), "not a CVE") || given != early {
			t.Fatalf("%v after %d records, want %q after %d", err, given, want, early)
		}
	}
}

// Records gives every kept record, in order, as Check judges it; an error the
// consumer returns ends the read with that error, and records given before a
// trailer that does not count them end in an error, so none may be used.
func TestRecords(t *testing.T) {
	r := recording(t, "osv-alpine")
	host := r.host
	d := dump(t, r.id)
	kept, err := keep(t, d, recorded(t, r.file, r.sum), &host)
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	facts, err := d.Records(bytes.NewReader(kept), &host, func(rec vulnrecord.Record) error {
		ids = append(ids, rec.ID)
		return nil
	})
	if err != nil || !slices.Equal(ids, keptIDs(t, kept)) || facts.Version != r.release {
		t.Errorf("records %q, %+v, %v; want %q", ids, facts, err, keptIDs(t, kept))
	}

	stop := errors.New("enough")
	if _, err := d.Records(bytes.NewReader(kept), &host, func(vulnrecord.Record) error { return stop }); !errors.Is(err, stop) {
		t.Errorf("a consumer's error gave %v", err)
	}

	alpine := &osfingerprint.OSInfo{OS: "linux", Platform: "alpine", PlatformVersion: "3.20.10"}
	head := `{"format":7,"release":"Alpine:v3.20"}`
	line := `{"id":"A-1","cves":[],"modified":"2026-11-23T10:00:00Z","affected":[{"package":"openssl","ecosystem":"Alpine:v3.20","ranges":[[{"introduced":"0"}]]}]}`
	given := 0
	if _, err := d.Records(bytes.NewReader(keptData(t, head, line, `{"records":2,"modified":"2026-11-23T10:00:00Z"}`)), alpine, func(vulnrecord.Record) error {
		given++
		return nil
	}); err == nil || given != 1 {
		t.Errorf("a miscounted trailer gave %v after %d records", err, given)
	}
}

// The rating an advisory's title opens with is kept, as written, and nothing
// else of the title: Rocky Linux's and AlmaLinux's advisories open with one
// and Alpine's records have no title. A title that opens with another word
// gives none, a kept rating that is not one is refused, and records kept
// before ratings were are still read.
func TestRating(t *testing.T) {
	for summary, want := range map[string]string{
		"Important: kernel security update":            "Important",
		"Critical: php:7.2 security update":            "Critical",
		"Moderate: python36:3.6 security update":       "Moderate",
		"Low: libwmf security update":                  "Low",
		"None: kernel bug fix and enhancement update":  "",
		"container-tools bug fix update":               "",
		"Red Hat Security Advisory: quagga security":   "",
		"ALSA-2022:5468: php:8.0 security (Important)": "",
		"Important:kernel with no space":               "",
		"":                                             "",
	} {
		if got := (record{Summary: summary}).rating(); got != want {
			t.Errorf("%q: rating %q, want %q", summary, got, want)
		}
	}

	rocky := recording(t, "osv-rocky")
	host := rocky.host
	kept, err := keep(t, dump(t, rocky.id), recorded(t, rocky.file, rocky.sum), &host)
	if err != nil {
		t.Fatal(err)
	}
	rated := map[string]int{}
	if _, err := dump(t, rocky.id).Records(bytes.NewReader(kept), &host, func(r vulnrecord.Record) error {
		rated[r.Rating]++
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if rated["Important"] == 0 || rated["Moderate"] == 0 || rated[""] != 0 {
		t.Errorf("Rocky Linux's excerpt kept the ratings %v, want every advisory rated", rated)
	}

	alpine := &osfingerprint.OSInfo{OS: "linux", Platform: "alpine", PlatformVersion: "3.20.10"}
	head := `{"format":7,"release":"Alpine:v3.20"}`
	line := `{"id":"A-1","cves":[],"modified":"2026-11-23T10:00:00Z","rating":"Severe","affected":[{"package":"openssl","ecosystem":"Alpine:v3.20","ranges":[[{"introduced":"0"}]]}]}`
	tail := `{"records":1,"modified":"2026-11-23T10:00:00Z"}`
	if _, err := dump(t, "osv-alpine").Check(bytes.NewReader(keptData(t, head, line, tail)), alpine); err == nil || !strings.Contains(err.Error(), "not an advisory's rating") {
		t.Errorf("a kept rating that is not one gave %v", err)
	}
	unrated := strings.Replace(line, `"rating":"Severe",`, "", 1)
	if _, err := dump(t, "osv-alpine").Check(bytes.NewReader(keptData(t, head, unrated, tail)), alpine); err != nil {
		t.Errorf("records kept without a rating were refused: %v", err)
	}
}

// A dump names the release a match of host reads, the Version that match
// carries, and refuses a host it does not apply to or whose version names no
// release.
func TestDumpRelease(t *testing.T) {
	d := dump(t, "osv-ubuntu")
	if got, err := d.Release(&osfingerprint.OSInfo{OS: "linux", Platform: "ubuntu", PlatformVersion: "26.04"}); err != nil || got != "Ubuntu:26.04" {
		t.Errorf("Ubuntu 26.04: %q, %v", got, err)
	}
	for name, host := range map[string]*osfingerprint.OSInfo{
		"another distribution": {OS: "linux", Platform: "debian", PlatformVersion: "12"},
		"no release":           {OS: "linux", Platform: "ubuntu", PlatformVersion: "jammy"},
	} {
		if got, err := d.Release(host); err == nil {
			t.Errorf("%s: %q, want it refused", name, got)
		}
	}
}

// A kept record is given to matching with each event of its ranges the bound
// it names, introduced from, fixed before, last affected up to, and a limit
// the range's end, and with the rest of the record as it was kept.
func TestRecordMatching(t *testing.T) {
	kept := Record{ID: "USN-1-1", CVEs: []string{"CVE-2026-1"}, Published: "2026-11-01T00:00:00Z", Modified: "2026-11-02T00:00:00Z",
		Advisory: "https://ubuntu.com/security/notices/USN-1-1", Rating: "Important",
		Severity: []Severity{{Type: "Ubuntu", Score: "medium"}},
		Affected: []Affected{{Package: "openssl", Ecosystem: "Ubuntu:26.04", Ranges: [][]Event{
			{{"introduced": "0"}, {"fixed": "3.0.2-2"}},
			{{"introduced": "1.0"}, {"last_affected": "1.9"}, {"limit": "2.0"}},
		}}}}
	got := kept.matching(release{})
	want := vulnrecord.Record{ID: "USN-1-1", Vulnerabilities: []string{"CVE-2026-1"}, Published: "2026-11-01T00:00:00Z", Modified: "2026-11-02T00:00:00Z",
		Advisory: "https://ubuntu.com/security/notices/USN-1-1", Rating: "Important",
		Scores: []vulnrecord.Score{{Type: "Ubuntu", Score: "medium"}},
		Affected: []vulnrecord.Affected{{Package: "openssl", Ecosystem: "Ubuntu:26.04", Ranges: [][]vulnrecord.Bound{
			{{Kind: vulnrecord.From, Version: "0"}, {Kind: vulnrecord.Before, Version: "3.0.2-2"}},
			{{Kind: vulnrecord.From, Version: "1.0"}, {Kind: vulnrecord.UpTo, Version: "1.9"}, {Kind: vulnrecord.Limit, Version: "2.0"}},
		}}}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("matching gave\n%+v\nwant\n%+v", got, want)
	}
	kept.Affected[0].Ecosystem = "SUSE:Linux Enterprise Server 15 SP6-LTSS"
	if got := kept.matching(release{products: suseTerms}); len(got.Affected) != 1 || !got.Affected[0].ByProduct || got.Affected[0].Terms != vulnrecord.Subscription {
		t.Errorf("a release whose ecosystems are products gave %+v", got.Affected)
	}
}

// Each SUSE product is held under the terms SUSE states for it on a SUSE
// Linux Enterprise Server host: the server and its modules, Package Hub
// among them, are carried; a support stream of any product, an extension,
// and another product, the SAP Applications module among them, need a
// subscription; and a product SUSE states neither of, or one named in no
// list, has its terms unstated. The names are as SUSE's archive gave them on
// 2026-12-03.
func TestSUSETerms(t *testing.T) {
	for product, want := range map[string]vulnrecord.Terms{
		"SUSE:Linux Enterprise Server 15 SP6":                                              vulnrecord.Carried,
		"SUSE:Linux Enterprise Server 16.0":                                                vulnrecord.Carried,
		"SUSE:Linux Enterprise Module for Basesystem 15 SP6":                               vulnrecord.Carried,
		"SUSE:Linux Enterprise Module for Package Hub 15 SP6":                              vulnrecord.Carried,
		"SUSE:Package Hub 15 SP6":                                                          vulnrecord.Carried,
		"SUSE:Linux Enterprise Server 15 SP6-LTSS":                                         vulnrecord.Subscription,
		"SUSE:Linux Enterprise Server 15 SP1-BCL":                                          vulnrecord.Subscription,
		"SUSE:Linux Enterprise Server 15 SP4-TERADATA":                                     vulnrecord.Subscription,
		"SUSE:Linux Enterprise High Performance Computing 15 SP5-ESPOS":                    vulnrecord.Subscription,
		"SUSE:Linux Enterprise Server 11 SP4 LTSS EXTREME CORE":                            vulnrecord.Subscription,
		"SUSE:Linux Enterprise High Availability Extension 15 SP6":                         vulnrecord.Subscription,
		"SUSE:Linux Enterprise Workstation Extension 15 SP6":                               vulnrecord.Subscription,
		"SUSE:Linux Enterprise Server for SAP Applications 15 SP6":                         vulnrecord.Subscription,
		"SUSE:Linux Enterprise Server for SAP applications 16.0":                           vulnrecord.Subscription,
		"SUSE:Linux Enterprise Module for SAP Applications 15":                             vulnrecord.Subscription,
		"SUSE:Linux Enterprise High Performance Computing 15 SP6":                          vulnrecord.Subscription,
		"SUSE:Linux Enterprise Real Time 15 SP6":                                           vulnrecord.Subscription,
		"SUSE:Real Time Module 15 SP6":                                                     vulnrecord.Subscription,
		"SUSE:Linux Enterprise Server for NVIDIA 15 SP6":                                   vulnrecord.Subscription,
		"SUSE:Linux Enterprise Live Patching 15 SP6":                                       vulnrecord.Unstated,
		"SUSE:Manager Client Tools 15":                                                     vulnrecord.Unstated,
		"SUSE:Manager Client Tools 15-BETA":                                                vulnrecord.Unstated,
		"SUSE:Multi Linux Manager Tools SLE-15":                                            vulnrecord.Unstated,
		"SUSE:Multi Linux Manager Tools Beta SLE-15":                                       vulnrecord.Unstated,
		"SUSE:Linux Enterprise Installer Updates 15 SP6":                                   vulnrecord.Unstated,
		"SUSE:Linux Enterprise Module for Confidential Computing Technical Preview 15 SP6": vulnrecord.Carried,
		"SUSE:A Product Not Yet Named 15 SP6":                                              vulnrecord.Unstated,
	} {
		if byProduct, got := suseTerms(product); !byProduct || got != want {
			t.Errorf("%s: %t, %d, want true, %d", product, byProduct, got, want)
		}
	}
}

// osvRecord is a record in OSV's form: id, naming pkg in eco,
// fixed at fixed with availability stated where it is not empty.
func osvRecord(id, cve, pkg, eco, fixed, availability string) [2][]byte {
	affected := map[string]any{
		"package": map[string]string{"name": pkg, "ecosystem": eco},
		"ranges":  []map[string]any{{"type": "ECOSYSTEM", "events": []map[string]string{{"introduced": "0"}, {"fixed": fixed}}}},
	}
	if availability != "" {
		affected["ecosystem_specific"] = map[string]any{"availability": availability, "binaries": []map[string]string{{"binary_name": pkg, "binary_version": fixed}}}
	}
	data, err := json.Marshal(map[string]any{"id": id, "modified": "2026-12-01T10:00:00Z", "published": "2026-11-01T10:00:00Z",
		"upstream": []string{cve}, "affected": []map[string]any{affected}})
	if err != nil {
		panic(err)
	}
	return entry(id+".json", data)
}

// An Ubuntu release's Ubuntu Pro records are kept beside its own, each Pro
// package with what Canonical states its fix needs and its own with none, and
// its Livepatch notices are left out; its data's note says so. A package whose
// only fix is Pro's is matched as one whose fix needs a subscription, with
// Canonical's words, and one the release fixes as a fix available.
func TestUbuntuProKept(t *testing.T) {
	host := &osfingerprint.OSInfo{OS: "linux", Platform: "ubuntu", PlatformVersion: "22.04"}
	pro := "Available with Ubuntu Pro: https://ubuntu.com/pro"
	d := dump(t, "osv-ubuntu")
	kept, err := keep(t, d, zipped(t,
		osvRecord("UBUNTU-CVE-2026-1001", "CVE-2026-1001", "openssl", "Ubuntu:22.04:LTS", "3.0.2-2", "No subscription required"),
		osvRecord("UBUNTU-CVE-2026-1002", "CVE-2026-1002", "swish-e", "Ubuntu:Pro:22.04:LTS", "2.4.7-7~esm1", pro),
		osvRecord("LSN-0086-1", "CVE-2026-1003", "linux", "Ubuntu:Pro:22.04:LTS", "5.15.0-1008.12", "Livepatch subscription required")), host)
	if err != nil {
		t.Fatal(err)
	}
	if ids := keptIDs(t, kept); !slices.Equal(ids, []string{"UBUNTU-CVE-2026-1001", "UBUNTU-CVE-2026-1002"}) {
		t.Errorf("kept %q, want the release's and Pro's records and no Livepatch notice", ids)
	}
	m, err := vulnmatch.New(softwarelist.ManagerDpkg, d.Combining(), []softwarelist.SoftwareEntry{
		{Name: "openssl", Version: "3.0.2-1", Manager: softwarelist.ManagerDpkg}, {Name: "swish-e", Version: "2.4.7-6", Manager: softwarelist.ManagerDpkg}}, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	var given []string
	facts, err := d.Records(bytes.NewReader(kept), host, func(r vulnrecord.Record) error {
		for _, a := range r.Affected {
			given = append(given, fmt.Sprintf("%s %t %d %q", a.Ecosystem, a.ByProduct, a.Terms, a.Needs))
		}
		return m.Add(r)
	})
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{`Ubuntu:22.04:LTS false 0 ""`, `Ubuntu:Pro:22.04:LTS true 1 "` + pro + `"`}; !slices.Equal(given, want) {
		t.Errorf("given %q, want %q", given, want)
	}
	if !strings.Contains(facts.Note, "the release's Ubuntu Pro records are kept beside its own") {
		t.Errorf("the note is %q", facts.Note)
	}
	got := map[string]string{}
	for _, pkg := range m.Result().Packages {
		for _, found := range pkg.Vulnerabilities {
			got[pkg.Package] = found.Status + ", " + found.FixText()
		}
	}
	want := map[string]string{
		"openssl": "fix available, fixed in 3.0.2-2",
		"swish-e": "fix needs a subscription, fixed in 2.4.7-7~esm1 for Ubuntu:Pro:22.04:LTS (" + pro + ")",
	}
	if !maps.Equal(got, want) {
		t.Errorf("matched %v, want %v", got, want)
	}
	own, err := keep(t, d, zipped(t, osvRecord("UBUNTU-CVE-2026-1001", "CVE-2026-1001", "openssl", "Ubuntu:22.04:LTS", "3.0.2-2", "No subscription required")), host)
	if err != nil {
		t.Fatal(err)
	}
	if facts, err := d.Check(bytes.NewReader(own), host); err != nil || strings.Contains(facts.Note, "Ubuntu Pro") {
		t.Errorf("a release with no Pro record kept is noted %q, %v", facts.Note, err)
	}
}

// A Red Hat Enterprise Linux release's extended support streams are kept
// beside its own, and its data's note says so: on a 7.9 host, a package whose
// only fix is ELS's is matched as one whose fix needs a subscription, named
// with its stream, and one the release fixes as a fix available; the ELS
// stream of an extras repository is not kept.
func TestRedHatStreamsKept(t *testing.T) {
	host := &osfingerprint.OSInfo{OS: "linux", Platform: "redhat", PlatformVersion: "7.9"}
	d := dump(t, "osv-redhat")
	kept, err := keep(t, d, zipped(t,
		osvRecord("RHSA-2024:1001", "CVE-2024-1001", "bash", "Red Hat:enterprise_linux:7::server", "0:4.2.46-35.el7_9", ""),
		osvRecord("RHSA-2026:1002", "CVE-2026-1002", "openssl", "Red Hat:rhel_els:7", "1:1.0.2k-27.el7_9", ""),
		osvRecord("RHSA-2026:1003", "CVE-2026-1003", "kernel-rt", "Red Hat:rhel_extras_rt_els:7", "0:3.10.0-1160.200.1.rt56.1301.el7", "")), host)
	if err != nil {
		t.Fatal(err)
	}
	if ids := keptIDs(t, kept); !slices.Equal(ids, []string{"RHSA-2024:1001", "RHSA-2026:1002"}) {
		t.Errorf("kept %q, want the release's and its ELS stream's records alone", ids)
	}
	m, err := vulnmatch.New(softwarelist.ManagerRPM, d.Combining(), []softwarelist.SoftwareEntry{
		{Name: "bash", Version: "0:4.2.46-34.el7", Manager: softwarelist.ManagerRPM}, {Name: "openssl", Version: "1:1.0.2k-26.el7_9", Manager: softwarelist.ManagerRPM}}, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	facts, err := d.Records(bytes.NewReader(kept), host, m.Add)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(facts.Note, "the release's extended support streams are kept beside its own") {
		t.Errorf("the note is %q", facts.Note)
	}
	got := map[string]string{}
	for _, pkg := range m.Result().Packages {
		for _, found := range pkg.Vulnerabilities {
			got[pkg.Package] = found.Status + ", " + found.FixText()
		}
	}
	want := map[string]string{
		"bash":    "fix available, fixed in 0:4.2.46-35.el7_9",
		"openssl": "fix needs a subscription, fixed in 1:1.0.2k-27.el7_9 for Red Hat:rhel_els:7 (a subscription)",
	}
	if !maps.Equal(got, want) {
		t.Errorf("matched %v, want %v", got, want)
	}
}

// An Ubuntu record of one CVE is kept with the page it lists as a report,
// where what it states is read, beside the notice that is its advisory, and
// matching is given both; a notice, which lists the pages of the CVEs it
// fixes, a record that lists another CVE's page or its own as something
// other than a report, and a record with no description are kept with none,
// as is a record of a release that names no pages.
func TestKeepDescriptionAddress(t *testing.T) {
	jammy := &osfingerprint.OSInfo{OS: "linux", Platform: "ubuntu", PlatformVersion: "22.04"}
	alpine := &osfingerprint.OSInfo{OS: "linux", Platform: "alpine", PlatformVersion: "3.20.10"}
	const page, notice = "https://ubuntu.com/security/CVE-2026-1234", "https://ubuntu.com/security/notices/USN-1-1"
	of := func(eco, details string, refs ...string) func(map[string]any) {
		return func(r map[string]any) {
			r["details"] = details
			r["affected"].([]map[string]any)[0]["package"] = map[string]string{"name": "openssl", "ecosystem": eco}
			listed := []map[string]string{}
			for i := 0; i < len(refs); i += 2 {
				listed = append(listed, map[string]string{"type": refs[i], "url": refs[i+1]})
			}
			r["references"] = listed
		}
	}
	for name, c := range map[string]struct {
		d    Dump
		host *osfingerprint.OSInfo
		id   string
		edit func(map[string]any)
		want vulnrecord.Text
	}{
		"its page beside its notice": {dump(t, "osv-ubuntu"), jammy, "UBUNTU-CVE-2026-1234", of("Ubuntu:22.04:LTS", "A heap overflow", "ADVISORY", notice, "REPORT", "https://www.cve.org/CVERecord?id=CVE-2026-1234", "REPORT", page),
			vulnrecord.Text{Text: "A heap overflow", Address: page}},
		"its page alone": {dump(t, "osv-ubuntu"), jammy, "UBUNTU-CVE-2026-1234", of("Ubuntu:22.04:LTS", "A heap overflow", "REPORT", page),
			vulnrecord.Text{Text: "A heap overflow", Address: page}},
		"a notice": {dump(t, "osv-ubuntu"), jammy, "USN-1-1", of("Ubuntu:22.04:LTS", "openssl vulnerability", "ADVISORY", notice, "REPORT", page),
			vulnrecord.Text{Text: "openssl vulnerability"}},
		"another CVE's page": {dump(t, "osv-ubuntu"), jammy, "UBUNTU-CVE-2026-1234", of("Ubuntu:22.04:LTS", "A heap overflow", "REPORT", "https://ubuntu.com/security/CVE-2026-12345", "REPORT", "https://ubuntu.com/security/CVE-2026-123"),
			vulnrecord.Text{Text: "A heap overflow"}},
		"its page as a web page": {dump(t, "osv-ubuntu"), jammy, "UBUNTU-CVE-2026-1234", of("Ubuntu:22.04:LTS", "A heap overflow", "WEB", page),
			vulnrecord.Text{Text: "A heap overflow"}},
		"no description": {dump(t, "osv-ubuntu"), jammy, "UBUNTU-CVE-2026-1234", of("Ubuntu:22.04:LTS", "", "REPORT", page),
			vulnrecord.Text{}},
		"a release that names no pages": {dump(t, "osv-alpine"), alpine, "UBUNTU-CVE-2026-1234", of("Alpine:v3.20", "A heap overflow", "REPORT", "CVE-2026-1234", "REPORT", page),
			vulnrecord.Text{Text: "A heap overflow"}},
	} {
		kept, err := keep(t, c.d, zipped(t, entry("x.json", rec(c.id, c.edit))), c.host)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		var got []vulnrecord.Record
		if _, err := c.d.Records(bytes.NewReader(kept), c.host, func(r vulnrecord.Record) error {
			got = append(got, r)
			return nil
		}); err != nil || len(got) != 1 || got[0].Description != c.want {
			t.Errorf("%s: read back %+v, %v; want the description %+v", name, got, err, c.want)
		}
	}
}

// Kept Ubuntu data that holds a Livepatch notice, states what a fix needs
// in the release's own stream, or says a description is read somewhere that
// is not its record's page is refused.
func TestUbuntuKeptRefuses(t *testing.T) {
	host := &osfingerprint.OSInfo{OS: "linux", Platform: "ubuntu", PlatformVersion: "22.04"}
	head, tail := `{"format":7,"release":"Ubuntu:22.04"}`, `{"records":1,"modified":"2026-12-01T10:00:00Z"}`
	const described = `{"id":"UBUNTU-CVE-2026-1001","cves":["CVE-2026-1001"],"modified":"2026-12-01T10:00:00Z","description":{"text":"A heap overflow","address":"https://ubuntu.com/security/CVE-2026-1001"},"affected":[{"package":"openssl","ecosystem":"Ubuntu:22.04:LTS","ranges":[[{"introduced":"0"},{"fixed":"3.0.2-2"}]]}]}`
	if _, err := dump(t, "osv-ubuntu").Check(bytes.NewReader(keptData(t, head, described, tail)), host); err != nil {
		t.Fatalf("a description read at its record's page is refused: %v", err)
	}
	for name, tt := range map[string]struct{ line, reason string }{
		"a Livepatch notice": {`{"id":"LSN-0086-1","cves":["CVE-2026-1003"],"modified":"2026-12-01T10:00:00Z","affected":[{"package":"linux","ecosystem":"Ubuntu:Pro:22.04:LTS","ranges":[[{"introduced":"0"},{"fixed":"5.15.0-1008.12"}]]}]}`,
			"not kept"},
		"availability of its own": {`{"id":"UBUNTU-CVE-2026-1001","cves":["CVE-2026-1001"],"modified":"2026-12-01T10:00:00Z","affected":[{"package":"openssl","ecosystem":"Ubuntu:22.04:LTS","ranges":[[{"introduced":"0"},{"fixed":"3.0.2-2"}]],"availability":"No subscription required"}]}`,
			"whose fixes the release carries"},
		"a description read at a notice":           {strings.Replace(described, "CVE-2026-1001\"}", "notices/USN-1-1\"}", 1), "which is not its page"},
		"a description read at another CVE's page": {strings.Replace(described, "CVE-2026-1001\"}", "CVE-2026-1002\"}", 1), "which is not its page"},
		"a description read at another host":       {strings.Replace(described, "https://ubuntu.com/security/", "https://ubuntu.com.example/security/", 1), "which is not its page"},
		"a description read at no CVE's page":      {strings.Replace(described, "CVE-2026-1001\"}", "1001\"}", 1), "which is not its page"},
		"an address of no description":             {strings.Replace(described, `"text":"A heap overflow"`, `"text":""`, 1), "which is not its page"},
	} {
		if _, err := dump(t, "osv-ubuntu").Check(bytes.NewReader(keptData(t, head, tt.line, tail)), host); err == nil || !strings.Contains(err.Error(), tt.reason) {
			t.Errorf("%s: gave %v, want it refused: %s", name, err, tt.reason)
		}
	}
}

// On a SUSE Linux Enterprise Server host, a vulnerability whose only fix is
// published for LTSS and SAP Applications is held as one whose fix needs a
// subscription, and one fixed for a module is a fix available, each fix
// named with its product.
func TestSUSEMatchByTerms(t *testing.T) {
	host := &osfingerprint.OSInfo{OS: "linux", Platform: "sles", PlatformVersion: "15.6"}
	d := binariesDump()
	d.platform, d.release = "sles", suseEnterprise
	dumped := zipped(t,
		suseRecord(t, "SUSE-SU-2026:1-1",
			suseEntry("openssl-3", "SUSE:Linux Enterprise Server 15 SP6-LTSS", "1.2-1", []map[string]string{{"libopenssl3": "1.2-1"}}),
			suseEntry("openssl-3", "SUSE:Linux Enterprise Server for SAP Applications 15 SP6", "1.2-1", []map[string]string{{"libopenssl3": "1.2-1"}})),
		suseRecord(t, "SUSE-SU-2026:2-1",
			suseEntry("curl", "SUSE:Linux Enterprise Module for Basesystem 15 SP6", "8.1-1", []map[string]string{{"curl": "8.1-1"}})))
	kept, err := keep(t, d, dumped, host)
	if err != nil {
		t.Fatal(err)
	}
	m, err := vulnmatch.New(softwarelist.ManagerRPM, d.Combining(), []softwarelist.SoftwareEntry{
		{Name: "libopenssl3", Version: "1.1-1", Manager: softwarelist.ManagerRPM}, {Name: "curl", Version: "8.0-1", Manager: softwarelist.ManagerRPM}}, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Records(bytes.NewReader(kept), host, m.Add); err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, pkg := range m.Result().Packages {
		for _, found := range pkg.Vulnerabilities {
			got[pkg.Package] = found.Status + ", " + found.FixText()
		}
	}
	want := map[string]string{
		"libopenssl3": "fix needs a subscription, fixed in 1.2-1 for SUSE:Linux Enterprise Server 15 SP6-LTSS (a subscription), " +
			"SUSE:Linux Enterprise Server for SAP Applications 15 SP6 (a subscription)",
		"curl": "fix available, fixed in 8.1-1 for SUSE:Linux Enterprise Module for Basesystem 15 SP6",
	}
	if !maps.Equal(got, want) {
		t.Errorf("matched %v, want %v", got, want)
	}
}

// On a Leap 15 host, Leap's own ecosystems carry their fixes, and every
// product of its SUSE Linux Enterprise service pack, a module as much as
// LTSS, needs a subscription, unless SUSE does not state its terms.
func TestLeapTerms(t *testing.T) {
	for eco, want := range map[string]struct {
		byProduct bool
		terms     vulnrecord.Terms
	}{
		"openSUSE:Leap 15.6":                                 {false, vulnrecord.Carried},
		"openSUSE:Leap 15.6 NonFree":                         {false, vulnrecord.Carried},
		"SUSE:Linux Enterprise Module for Basesystem 15 SP6": {true, vulnrecord.Subscription},
		"SUSE:Linux Enterprise Server 15 SP6-LTSS":           {true, vulnrecord.Subscription},
		"SUSE:Linux Enterprise Live Patching 15 SP6":         {true, vulnrecord.Unstated},
		"SUSE:Manager Client Tools 15":                       {true, vulnrecord.Unstated},
	} {
		if byProduct, terms := leapTerms(eco); byProduct != want.byProduct || terms != want.terms {
			t.Errorf("%s: %t, %d, want %t, %d", eco, byProduct, terms, want.byProduct, want.terms)
		}
	}
}

// On a Leap 15.6 host, a fix SUSE publishes for Leap as well as for LTSS is
// one Leap's repositories carry, and one published for LTSS alone needs a
// subscription, named with its products; the data's note names the service
// pack the release is built from. A Leap 16.0 host takes no SUSE Linux
// Enterprise product, and its note says nothing of one.
func TestLeapMatchByTerms(t *testing.T) {
	host := &osfingerprint.OSInfo{OS: "linux", Platform: "opensuse-leap", PlatformVersion: "15.6"}
	d := binariesDump()
	d.release = leap
	dumped := zipped(t,
		suseRecord(t, "SUSE-SU-2026:1840-2",
			suseEntry("kernel-source", "openSUSE:Leap 15.6", "6.4.0-150600.23.103.1", []map[string]string{{"kernel-default": "6.4.0-150600.23.103.1"}}),
			suseEntry("kernel-source", "SUSE:Linux Enterprise Server 15 SP6-LTSS", "6.4.0-150600.23.103.1", []map[string]string{{"kernel-default": "6.4.0-150600.23.103.1"}})),
		suseRecord(t, "SUSE-SU-2026:2310-1",
			suseEntry("kernel-source-azure", "SUSE:Linux Enterprise Server 15 SP6-LTSS", "6.4.0-150600.8.50.1", []map[string]string{{"kernel-azure": "6.4.0-150600.8.50.1"}}),
			suseEntry("kernel-source-azure", "SUSE:Linux Enterprise Server for SAP Applications 15 SP6", "6.4.0-150600.8.50.1", []map[string]string{{"kernel-azure": "6.4.0-150600.8.50.1"}})))
	kept, err := keep(t, d, dumped, host)
	if err != nil {
		t.Fatal(err)
	}
	m, err := vulnmatch.New(softwarelist.ManagerRPM, d.Combining(), []softwarelist.SoftwareEntry{
		{Name: "kernel-default", Version: "6.4.0-150600.23.92.1", Manager: softwarelist.ManagerRPM},
		{Name: "kernel-azure", Version: "6.4.0-150600.8.40.1", Manager: softwarelist.ManagerRPM}}, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	facts, err := d.Records(bytes.NewReader(kept), host, m.Add)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(facts.Note, "the records of SUSE Linux Enterprise 15 SP6, the service pack the release's version names") {
		t.Errorf("the note is %q", facts.Note)
	}
	got := map[string]string{}
	for _, pkg := range m.Result().Packages {
		for _, found := range pkg.Vulnerabilities {
			got[pkg.Package] = found.Status + ", " + found.FixText()
		}
	}
	want := map[string]string{
		"kernel-default": "fix available, fixed in 6.4.0-150600.23.103.1 for openSUSE:Leap 15.6, SUSE:Linux Enterprise Server 15 SP6-LTSS (a subscription)",
		"kernel-azure": "fix needs a subscription, fixed in 6.4.0-150600.8.50.1 for SUSE:Linux Enterprise Server 15 SP6-LTSS (a subscription), " +
			"SUSE:Linux Enterprise Server for SAP Applications 15 SP6 (a subscription)",
	}
	if !maps.Equal(got, want) {
		t.Errorf("matched %v, want %v", got, want)
	}

	sixteen := &osfingerprint.OSInfo{OS: "linux", Platform: "opensuse-leap", PlatformVersion: "16.0"}
	kept, err = keep(t, d, zipped(t, suseRecord(t, "SUSE-SU-2026:3000-1",
		suseEntry("curl", "openSUSE:Leap 16.0", "8.1-1", []map[string]string{{"curl": "8.1-1"}}),
		suseEntry("curl", "SUSE:Linux Enterprise Server 16.0", "8.1-1", []map[string]string{{"curl": "8.1-1"}}))), sixteen)
	if err != nil {
		t.Fatal(err)
	}
	facts, err = d.Records(bytes.NewReader(kept), sixteen, func(r vulnrecord.Record) error {
		for _, a := range r.Affected {
			if a.Ecosystem != "openSUSE:Leap 16.0" {
				t.Errorf("Leap 16.0 takes %s", a.Ecosystem)
			}
		}
		return nil
	})
	if err != nil || strings.Contains(facts.Note, "SUSE Linux Enterprise") {
		t.Errorf("Leap 16.0's note is %q, %v", facts.Note, err)
	}
}

// A Debian release whose kept records hold none of the tracker's records of
// each vulnerability, as Debian 11's, is noted as its advisories alone; one
// that holds any, as the recorded Debian 12 excerpt, and a distribution that
// names no tracker records, are not.
func TestUntrackedReleaseIsNoted(t *testing.T) {
	debian11 := &osfingerprint.OSInfo{OS: "linux", Platform: "debian", PlatformVersion: "11.11"}
	head := `{"format":7,"release":"Debian:11"}`
	dsa := `{"id":"DSA-5000-1","cves":["CVE-2026-0001"],"modified":"2026-11-20T10:00:00Z","affected":[{"package":"openssl","ecosystem":"Debian:11","ranges":[[{"introduced":"0"},{"fixed":"1.1.1w-0+deb11u2"}]]}]}`
	tracker := `{"id":"DEBIAN-CVE-2026-0002","cves":["CVE-2026-0002"],"modified":"2026-11-20T10:00:00Z","affected":[{"package":"openssl","ecosystem":"Debian:11","ranges":[[{"introduced":"0"}]]}]}`
	one := `{"records":1,"modified":"2026-11-20T10:00:00Z"}`
	two := `{"records":2,"modified":"2026-11-20T10:00:00Z"}`
	d := dump(t, "osv-debian")

	facts, err := d.Check(bytes.NewReader(keptData(t, head, dsa, one)), debian11)
	if err != nil || !strings.HasPrefix(facts.Note, "advisories alone: ") || !strings.Contains(facts.Note, "https://security-tracker.debian.org/tracker/data/json") {
		t.Errorf("advisories alone gave %+v, %v", facts, err)
	}
	if strings.Contains(facts.Note, "support ended") || !strings.Contains(facts.Note, "and none that is unfixed") {
		t.Errorf("the note says when the release's support ended, which the system's own lines state: %q", facts.Note)
	}
	if facts, err := d.Check(bytes.NewReader(keptData(t, head, dsa, tracker, two)), debian11); err != nil || facts.Note != "" {
		t.Errorf("advisories with a tracker record gave %+v, %v", facts, err)
	}

	r := recording(t, "osv-debian")
	host := r.host
	kept, err := keep(t, d, recorded(t, r.file, r.sum), &host)
	if err != nil {
		t.Fatal(err)
	}
	if facts, err := d.Check(bytes.NewReader(kept), &host); err != nil || strings.Contains(facts.Note, "advisories alone") {
		t.Errorf("the recorded Debian 12 excerpt gave %+v, %v", facts, err)
	}

	alpine := &osfingerprint.OSInfo{OS: "linux", Platform: "alpine", PlatformVersion: "3.20.10"}
	line := `{"id":"A-1","cves":[],"modified":"2026-11-23T10:00:00Z","affected":[{"package":"openssl","ecosystem":"Alpine:v3.20","ranges":[[{"introduced":"0"}]]}]}`
	tail := `{"records":1,"modified":"2026-11-23T10:00:00Z"}`
	if facts, err := dump(t, "osv-alpine").Check(bytes.NewReader(keptData(t, `{"format":7,"release":"Alpine:v3.20"}`, line, tail)), alpine); err != nil || facts.Note != "" {
		t.Errorf("Alpine's records gave %+v, %v", facts, err)
	}
}

// A Debian package marked unimportant or end-of-life by the tracker is kept
// with that word and given to matching with it, named as Debian's tracker's,
// and the note says what each word present means, as Debian's tracker
// documents it; any other urgency is not kept.
func TestDebianMarkingsKept(t *testing.T) {
	r := recording(t, "osv-debian")
	d := dump(t, r.id)
	host := r.host
	kept, err := keep(t, d, recorded(t, r.file, r.sum), &host)
	if err != nil {
		t.Fatal(err)
	}
	marked := map[string]string{}
	facts, err := d.Records(bytes.NewReader(kept), &host, func(rec vulnrecord.Record) error {
		for _, a := range rec.Affected {
			marked[rec.ID+" "+a.Package] = a.Marked
			if (a.Marked == "") != (a.MarkedBy == "") || (a.Marked != "" && a.MarkedBy != "Debian's security tracker") {
				t.Errorf("%s of %s is marked %q by %q", a.Package, rec.ID, a.Marked, a.MarkedBy)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if marked["DEBIAN-CVE-2001-1534 apache2"] != "unimportant" {
		t.Errorf("apache2 of DEBIAN-CVE-2001-1534 is marked %q, want unimportant", marked["DEBIAN-CVE-2001-1534 apache2"])
	}
	if word, ok := marked["DEBIAN-CVE-2000-0992 openssh"]; !ok || word != "" {
		t.Errorf("openssh of DEBIAN-CVE-2000-0992, urgency low, is marked %q, %v; want kept and not marked", word, ok)
	}
	for key, word := range marked {
		if word != "" && word != "unimportant" {
			t.Errorf("%s is marked %q", key, word)
		}
	}
	wantNote := "marked by Debian's security tracker, https://security-team.debian.org/security_tracker.html: unimportant, " +
		`"the problem does not affect the Debian binary package(s)"`
	if !strings.HasPrefix(facts.Note, wantNote) || strings.Contains(facts.Note, "end-of-life") {
		t.Errorf("the note is %q", facts.Note)
	}
}

// Kept data of a Debian release notes it as advisories alone before what a
// word present means, and kept data marked with a word the distribution's
// records are not kept with is refused, Debian's or Alpine's.
func TestKeptMarkingsChecked(t *testing.T) {
	d := dump(t, "osv-debian")
	debian11 := &osfingerprint.OSInfo{OS: "linux", Platform: "debian", PlatformVersion: "11.11"}
	head := `{"format":7,"release":"Debian:11"}`
	dsa := `{"id":"DSA-5000-1","cves":["CVE-2026-0001"],"modified":"2026-11-20T10:00:00Z","affected":[{"package":"firefox-esr","ecosystem":"Debian:11","ranges":[[{"introduced":"0"},{"fixed":"115.0-1"}]],"marked":"end-of-life"}]}`
	tail := `{"records":1,"modified":"2026-11-20T10:00:00Z"}`
	facts, err := d.Check(bytes.NewReader(keptData(t, head, dsa, tail)), debian11)
	if err != nil || !strings.HasPrefix(facts.Note, "advisories alone: ") ||
		!strings.HasSuffix(facts.Note, `marked by Debian's security tracker, https://security-team.debian.org/security_tracker.html: end-of-life, the package is "not anymore supported by the security team"`) {
		t.Errorf("Debian 11's advisories, one marked end-of-life, gave %+v, %v", facts, err)
	}
	low := strings.Replace(dsa, `"marked":"end-of-life"`, `"marked":"low"`, 1)
	if _, err := d.Check(bytes.NewReader(keptData(t, head, low, tail)), debian11); err == nil || !strings.Contains(err.Error(), `is marked "low"`) {
		t.Errorf("a package kept marked low gave %v, want it refused", err)
	}

	alpine := &osfingerprint.OSInfo{OS: "linux", Platform: "alpine", PlatformVersion: "3.20.10"}
	line := `{"id":"A-1","cves":[],"modified":"2026-11-23T10:00:00Z","affected":[{"package":"openssl","ecosystem":"Alpine:v3.20","ranges":[[{"introduced":"0"}]],"marked":"unimportant"}]}`
	if _, err := dump(t, "osv-alpine").Check(bytes.NewReader(keptData(t, `{"format":7,"release":"Alpine:v3.20"}`, line, `{"records":1,"modified":"2026-11-23T10:00:00Z"}`)), alpine); err == nil {
		t.Error("an Alpine package kept marked was not refused")
	}
}

// An ecosystem-specific part gives the urgency it states when it is a word
// the distribution keeps, nothing otherwise, and is refused when it states no
// urgency as text; a distribution that keeps no words has it left unread.
func TestMarkedOf(t *testing.T) {
	marks := dump(t, "osv-debian").marking
	for specific, want := range map[string]string{`{"urgency":"unimportant"}`: "unimportant", `{"urgency":"low"}`: "", `null`: "", `{}`: ""} {
		if got, err := markedOf(json.RawMessage(specific), marks); err != nil || got != want {
			t.Errorf("%s gave %q, %v; want %q", specific, got, err, want)
		}
	}
	if _, err := markedOf(json.RawMessage(`[1]`), marks); err == nil {
		t.Error("a part that states no urgency as text was read")
	}
	if got, err := markedOf(json.RawMessage(`[1]`), nil); err != nil || got != "" {
		t.Errorf("a distribution that keeps no words read its part: %q, %v", got, err)
	}
}

// binariesDump is a distribution whose records name a source package and
// list its binaries, as SUSE's do, with a release of openSUSE Leap 15.6 and
// no tracker, so every release is noted as advisories alone.
func binariesDump() Dump {
	return Dump{id: "osv-binaries", directory: "openSUSE", platform: "opensuse-leap", manager: "rpm", license: "none",
		fetchMax: 1 << 20, keptMax: 1 << 20, binaries: true, untracked: "advisories alone: the updates SUSE published",
		release: func(string) (release, error) { return exact("openSUSE:Leap 15.6"), nil }}
}

// suseRecord is a record named id whose entries are each a source package,
// an ecosystem, and the binaries it lists, at one range from 0 to fixed.
func suseRecord(t *testing.T, id string, entries ...map[string]any) [2][]byte {
	t.Helper()
	var affected []map[string]any
	for _, e := range entries {
		affected = append(affected, map[string]any{
			"package":            map[string]string{"name": e["source"].(string), "ecosystem": e["ecosystem"].(string)},
			"ranges":             e["ranges"],
			"ecosystem_specific": map[string]any{"binaries": e["binaries"]},
		})
	}
	data, err := json.Marshal(map[string]any{"id": id, "modified": "2026-11-30T10:00:00Z", "published": "2026-11-30T10:00:00Z",
		"upstream": []string{"CVE-2026-1234"}, "affected": affected})
	if err != nil {
		t.Fatal(err)
	}
	return entry(id+".json", data)
}

// suseEntry is one entry of suseRecord.
func suseEntry(source, ecosystem, fixed string, binaries any) map[string]any {
	return map[string]any{"source": source, "ecosystem": ecosystem, "binaries": binaries,
		"ranges": []map[string]any{{"type": "ECOSYSTEM", "events": []map[string]string{{"introduced": "0"}, {"fixed": fixed}}}}}
}

// A distribution whose records list binaries keeps each binary of its
// release's entries at its own fixed version, once, in place of the source
// package the entry names, and its data is noted as advisories alone.
func TestBinariesKept(t *testing.T) {
	leap := &osfingerprint.OSInfo{OS: "linux", Platform: "opensuse-leap", PlatformVersion: "15.6"}
	whole := []map[string]string{{"libopenssl3": "3.1.4-150600.5.1", "openssl-3": "3.1.4-150600.5.1", "libopenssl1_1": "1.1.1w-150600.5.1"}}
	dumped := zipped(t, suseRecord(t, "SUSE-SU-2026:1-1",
		suseEntry("openssl-3", "openSUSE:Leap 15.6", "3.1.4-150600.5.1", whole),
		suseEntry("openssl-1_1", "openSUSE:Leap 15.6", "1.1.1w-150600.5.1", whole),
		suseEntry("openssl-3", "SUSE:Linux Enterprise Server 15 SP6", "3.1.4-150600.5.1", []map[string]string{{"sles-only": "1-1"}})))
	d := binariesDump()
	kept, err := keep(t, d, dumped, leap)
	if err != nil {
		t.Fatal(err)
	}
	fixed := map[string]string{}
	var names []string
	facts, err := d.Records(bytes.NewReader(kept), leap, func(r vulnrecord.Record) error {
		for _, a := range r.Affected {
			if a.ByProduct {
				t.Errorf("%s of openSUSE Leap is given by its product", a.Package)
			}
			fixed[a.Package] = a.Ranges[0][1].Version
			names = append(names, a.Package)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"libopenssl3": "3.1.4-150600.5.1", "openssl-3": "3.1.4-150600.5.1", "libopenssl1_1": "1.1.1w-150600.5.1"}
	if !maps.Equal(fixed, want) || len(names) != len(want) {
		t.Errorf("kept %v as %q, want %v, each once", fixed, names, want)
	}
	if facts.Note != "advisories alone: the updates SUSE published" {
		t.Errorf("the note is %q", facts.Note)
	}
}

// A record whose entry lists its binaries with any range but one from its
// introduction to its fix, names one with a version that is not text, or
// lists one at two versions, refuses the dump, naming it.
func TestBinariesRefused(t *testing.T) {
	leap := &osfingerprint.OSInfo{OS: "linux", Platform: "opensuse-leap", PlatformVersion: "15.6"}
	one := []map[string]string{{"libfoo1": "1.0-1"}}
	twoRanges := suseEntry("foo", "openSUSE:Leap 15.6", "1.0-1", one)
	twoRanges["ranges"] = []map[string]any{twoRanges["ranges"].([]map[string]any)[0], twoRanges["ranges"].([]map[string]any)[0]}
	noFix := suseEntry("foo", "openSUSE:Leap 15.6", "1.0-1", one)
	noFix["ranges"] = []map[string]any{{"type": "ECOSYSTEM", "events": []map[string]string{{"introduced": "0"}, {"last_affected": "1.0-1"}}}}
	for name, tt := range map[string]struct {
		entries []map[string]any
		reason  string
	}{
		"two ranges":         {[]map[string]any{twoRanges}, "not one from its introduction to its fix"},
		"no fix":             {[]map[string]any{noFix}, "not one from its introduction to its fix"},
		"a version not text": {[]map[string]any{suseEntry("foo", "openSUSE:Leap 15.6", "1.0-1", []map[string]any{{"libfoo1": 1}})}, "not named with versions as text"},
		"two versions": {[]map[string]any{suseEntry("foo", "openSUSE:Leap 15.6", "1.0-1", one),
			suseEntry("bar", "openSUSE:Leap 15.6", "1.0-2", []map[string]string{{"libfoo1": "1.0-2"}})}, "libfoo1 is listed at two versions in openSUSE:Leap 15.6"},
	} {
		_, err := keep(t, binariesDump(), zipped(t, suseRecord(t, "SUSE-SU-2026:2-1", tt.entries...)), leap)
		if err == nil || !strings.Contains(err.Error(), "SUSE-SU-2026:2-1") || !strings.Contains(err.Error(), tt.reason) {
			t.Errorf("%s: gave %v, want the record refused: %s", name, err, tt.reason)
		}
	}
}

// Two products of a release that list one binary at versions of their own
// each keep it at their own, and one binary both list at one version is kept
// in each.
func TestBinariesKeptPerProduct(t *testing.T) {
	host := &osfingerprint.OSInfo{OS: "linux", Platform: "sles", PlatformVersion: "15.7"}
	d := binariesDump()
	d.platform, d.release = "sles", suseEnterprise
	dumped := zipped(t, suseRecord(t, "SUSE-SU-2026:3714-1",
		suseEntry("golang-github-prometheus-prometheus", "SUSE:Manager Client Tools 15", "3.5.4-150000.3.75.1",
			[]map[string]string{{"golang-github-prometheus-prometheus": "3.5.4-150000.3.75.1", "shared": "1-1"}}),
		suseEntry("golang-github-prometheus-prometheus", "SUSE:Linux Enterprise Module for Package Hub 15 SP7", "3.5.4-150100.4.37.2",
			[]map[string]string{{"golang-github-prometheus-prometheus": "3.5.4-150100.4.37.2", "shared": "1-1"}})))
	kept, err := keep(t, d, dumped, host)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	if _, err := d.Records(bytes.NewReader(kept), host, func(r vulnrecord.Record) error {
		for _, a := range r.Affected {
			if !a.ByProduct {
				t.Errorf("%s in %s is not given by its product", a.Package, a.Ecosystem)
			}
			got = append(got, a.Package+" "+a.Ecosystem+" "+a.Ranges[0][1].Version)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	slices.Sort(got)
	want := []string{
		"golang-github-prometheus-prometheus SUSE:Linux Enterprise Module for Package Hub 15 SP7 3.5.4-150100.4.37.2",
		"golang-github-prometheus-prometheus SUSE:Manager Client Tools 15 3.5.4-150000.3.75.1",
		"shared SUSE:Linux Enterprise Module for Package Hub 15 SP7 1-1",
		"shared SUSE:Manager Client Tools 15 1-1",
	}
	if !slices.Equal(got, want) {
		t.Errorf("kept %q, want %q", got, want)
	}
}

// openSUSE's recorded excerpts keep binary packages, each at its own fixed
// version, Leap's from its NonFree repository too, and both releases' data is
// noted as advisories alone.
func TestOpenSUSEExcerptsKeepBinaries(t *testing.T) {
	for id, want := range map[string]map[string]string{
		"osv-opensuse-leap": {
			"opera":                     "109.0.5097.45-lp156.2.3.1",
			"erlang26":                  "26.2.1-150300.7.5.1",
			"erlang-rabbitmq-client313": "3.13.1-150600.13.5.3",
			"python311-requests":        "2.31.0-150400.6.15.1",
		},
		"osv-opensuse-tumbleweed": {
			"libXxf86vm1":      "1.1.4-1.7",
			"libXxf86vm-devel": "1.1.4-1.7",
		},
	} {
		r := recording(t, id)
		d, host := dump(t, id), r.host
		kept, err := keep(t, d, recorded(t, r.file, r.sum), &host)
		if err != nil {
			t.Fatal(err)
		}
		fixed := map[string]string{}
		facts, err := d.Records(bytes.NewReader(kept), &host, func(rec vulnrecord.Record) error {
			for _, a := range rec.Affected {
				fixed[a.Package] = a.Ranges[0][1].Version
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		for name, version := range want {
			if fixed[name] != version {
				t.Errorf("%s: %s is kept at %q, want %q", id, name, fixed[name], version)
			}
		}
		if _, ok := fixed["python-requests"]; ok {
			t.Errorf("%s: the source package python-requests is kept in place of its binary python311-requests", id)
		}
		if !strings.HasPrefix(facts.Note, "advisories alone: SUSE publishes its update advisories as OSV records") {
			t.Errorf("%s: the note is %q", id, facts.Note)
		}
	}
}

// SUSE Linux Enterprise's recorded excerpt keeps each binary in each product
// of the host's release that lists it, by its product: 15 SP6 an LTSS fix and
// not 15 SP5's, a product named for 15 alone, and an entry listing no binary
// as its source package; 15 SP7 one binary at the version each of two
// products gives. The note says the data is the advisories alone and that
// each fix is shown with its products.
func TestSUSEExcerptKeepsProducts(t *testing.T) {
	for version, want := range map[string]map[string]string{
		"15.6": {
			"SUSE-SU-2026:2690-1 libsgutils2-1_43-2 SUSE:Linux Enterprise Server 15 SP6-LTSS":              "1.44~763+23.769c9b5b-150300.16.8.1",
			"SUSE-SU-2021:2769-1 haproxy SUSE:Linux Enterprise High Availability Extension 15":             "2.0.14-3.27.1",
			"SUSE-SU-2025:3695-1 python-ldap SUSE:Linux Enterprise Module for Package Hub 15 SP6 (source)": "3.1.0-150100.3.5.1",
			// An advisory OSV's dump lacked, and the build it gives the fix at.
			"SUSE-SU-2026:1840-1 kernel-default SUSE:Linux Enterprise Server 15 SP6-LTSS": "6.4.0-150600.23.103.1",
		},
		"15.7": {
			"SUSE-SU-2026:3714-1 golang-github-prometheus-prometheus SUSE:Manager Client Tools 15":                        "3.5.4-150000.3.75.1",
			"SUSE-SU-2026:3714-1 golang-github-prometheus-prometheus SUSE:Linux Enterprise Module for Package Hub 15 SP7": "3.5.4-150100.4.37.2",
		},
	} {
		got, facts := suseKept(t, version)
		for key, fixed := range want {
			if got[key] != fixed {
				t.Errorf("%s: %s is kept at %q, want %q", version, key, got[key], fixed)
			}
		}
		if _, ok := got["SUSE-SU-2026:2690-1 libsgutils2-1_43-2 SUSE:Linux Enterprise Server 15 SP5-LTSS"]; ok {
			t.Errorf("%s: 15 SP5's LTSS fix is kept", version)
		}
		if !strings.HasPrefix(facts.Note, "advisories alone: SUSE publishes its update advisories as OSV records") ||
			!strings.Contains(facts.Note, "each fix is shown with the products it is published for") ||
			!strings.Contains(facts.Note, "a fix published only for a support stream, an extension, or another product is counted as one that needs a subscription") {
			t.Errorf("%s: the note is %q", version, facts.Note)
		}
	}
}

// suseKept keeps SUSE Linux Enterprise's recorded excerpt for a host of
// version and gives each package kept, by record, package, product, and
// whether it is a source package, at its fix, with the facts; a package not
// given by its product fails the test.
func suseKept(t *testing.T, version string) (map[string]string, dataset.Facts) {
	t.Helper()
	r := recording(t, "osv-suse")
	d, host := dump(t, "osv-suse"), r.host
	host.PlatformVersion = version
	kept, err := keep(t, d, recorded(t, r.file, r.sum), &host)
	if err != nil {
		t.Fatalf("%s: %v", version, err)
	}
	got := map[string]string{}
	facts, err := d.Records(bytes.NewReader(kept), &host, func(rec vulnrecord.Record) error {
		for _, a := range rec.Affected {
			if !a.ByProduct {
				t.Errorf("%s: %s %s is not given by its product", version, rec.ID, a.Package)
			}
			key := rec.ID + " " + a.Package + " " + a.Ecosystem
			if a.Source {
				key += " (source)"
			}
			got[key] = a.Ranges[0][1].Version
		}
		return nil
	})
	if err != nil {
		t.Fatalf("%s: %v", version, err)
	}
	return got, facts
}

// An entry that lists no binary package, as SUSE-SU-2024:3911-1 lists none
// for govulncheck-vulndb, is kept as its source package at its own fix, so
// each installed package built from it is matched, and the note counts the
// records kept so; a release whose records list no binaries keeps no source
// package.
func TestNoBinaryKeptBySource(t *testing.T) {
	leap := &osfingerprint.OSInfo{OS: "linux", Platform: "opensuse-leap", PlatformVersion: "15.6"}
	for name, binaries := range map[string]any{"an empty map": []map[string]string{{}}, "no map": []map[string]string{}, "no list": nil} {
		dumped := zipped(t, suseRecord(t, "SUSE-SU-2024:3911-1", suseEntry("govulncheck-vulndb", "openSUSE:Leap 15.6", "0.0.20241030T212825-150000.1.9.1", binaries)))
		d := binariesDump()
		kept, err := keep(t, d, dumped, leap)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		var got []vulnrecord.Affected
		facts, err := d.Records(bytes.NewReader(kept), leap, func(r vulnrecord.Record) error {
			got = append(got, r.Affected...)
			return nil
		})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if len(got) != 1 || got[0].Package != "govulncheck-vulndb" || !got[0].Source || got[0].Ranges[0][1].Version != "0.0.20241030T212825-150000.1.9.1" {
			t.Errorf("%s: kept %+v, want govulncheck-vulndb as its source at its fix", name, got)
		}
		if !strings.Contains(facts.Note, "1 of the records list no binary package and are matched by the source package they name") {
			t.Errorf("%s: the note is %q", name, facts.Note)
		}
	}

	mixed := zipped(t, suseRecord(t, "SUSE-SU-2026:3-1",
		suseEntry("foo", "openSUSE:Leap 15.6", "1.0-1", []map[string]string{{"foo": "1.0-1"}}),
		suseEntry("foo", "openSUSE:Leap 15.6", "1.0-2", []map[string]string{{}})))
	kept, err := keep(t, binariesDump(), mixed, leap)
	if err != nil {
		t.Fatalf("a binary and a source package of one name: %v", err)
	}
	if ids := keptIDs(t, kept); len(ids) != 1 {
		t.Fatalf("kept %q", ids)
	}
	var both []string
	if _, err := binariesDump().Records(bytes.NewReader(kept), leap, func(r vulnrecord.Record) error {
		for _, a := range r.Affected {
			both = append(both, fmt.Sprintf("%s %v %s", a.Package, a.Source, a.Ranges[0][1].Version))
		}
		return nil
	}); err != nil || !slices.Equal(both, []string{"foo false 1.0-1", "foo true 1.0-2"}) {
		t.Errorf("a binary and a source package of one name kept as %q, %v", both, err)
	}

	debian := &osfingerprint.OSInfo{OS: "linux", Platform: "debian", PlatformVersion: "12.15"}
	line := `{"id":"DSA-1-1","cves":[],"modified":"2026-11-20T10:00:00Z","affected":[{"package":"bash","ecosystem":"Debian:12","ranges":[[{"introduced":"0"}]],"source":true}]}`
	if _, err := dump(t, "osv-debian").Check(bytes.NewReader(keptData(t, `{"format":7,"release":"Debian:12"}`, line, `{"records":1,"modified":"2026-11-20T10:00:00Z"}`)), debian); err == nil ||
		!strings.Contains(err.Error(), "kept as a source package") {
		t.Errorf("a Debian package kept as a source gave %v, want it refused", err)
	}
}

// SUSE's archive gives the records its index lists and no other file: each of
// the excerpts holds one file the index does not list, which is not given,
// and the index itself is no record.
func TestArchiveGivesItsIndexedRecords(t *testing.T) {
	for id, want := range map[string]struct {
		given    int
		unlisted string
	}{
		"osv-opensuse-leap":       {32, "openSUSE-RU-2026:20010-1"},
		"osv-opensuse-tumbleweed": {31, "openSUSE-RU-2026:20010-1"},
		"osv-suse":                {35, "SUSE-SU-2026:20232-1"},
	} {
		r := recording(t, id)
		data := recorded(t, r.file, r.sum)
		var ids []string
		if err := fromTar(bytes.NewReader(data), int64(len(data)), func(rec record) error {
			ids = append(ids, rec.ID)
			return nil
		}); err != nil {
			t.Fatalf("%s: %v", id, err)
		}
		if len(ids) != want.given || slices.Contains(ids, want.unlisted) || slices.Contains(ids, "") {
			t.Errorf("%s: gave %d records, %q among them %v; want %d and not it", id, len(ids), want.unlisted, slices.Contains(ids, want.unlisted), want.given)
		}
	}
}

// An archive is refused when it has no index, its index is not a list, it
// holds an entry that is neither a file nor a directory, a record has text
// after it, it is cut short, or it is not a bzip2 tar; a sound one gives the
// record its index lists, passing over its directory and a file not listed.
func TestArchiveRefuses(t *testing.T) {
	read := func(name string) ([]string, error) {
		data, err := os.ReadFile("testdata/" + name)
		if err != nil {
			t.Fatal(err)
		}
		var ids []string
		return ids, fromTar(bytes.NewReader(data), int64(len(data)), func(rec record) error {
			ids = append(ids, rec.ID)
			return nil
		})
	}
	for name, reason := range map[string]string{
		"made-up-archive-no-index.tar.bz2":         "holds no index of its records",
		"made-up-archive-index-not-a-list.tar.bz2": "is not a list of its records",
		"made-up-archive-link.tar.bz2":             "an entry that is not a file",
		"made-up-archive-text-after.tar.bz2":       "text after its record",
		"made-up-archive-cut-short.tar.bz2":        "not a bzip2 tar",
		"alpine-2026-11-24-excerpt.zip":            "not a bzip2 tar",
	} {
		if _, err := read(name); err == nil || !strings.Contains(err.Error(), reason) {
			t.Errorf("%s: gave %v, want it refused naming %q", name, err, reason)
		}
	}
	data, err := os.ReadFile("testdata/made-up-archive.tar.bz2")
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	if err := fromTar(bytes.NewReader(data), int64(len(data)), func(rec record) error {
		ids = append(ids, rec.ID)
		return nil
	}); err != nil || !slices.Equal(ids, []string{"A-1"}) {
		t.Errorf("a sound archive gave %q, %v; want A-1 alone", ids, err)
	}
}

// A record of the release whose identifier is not one is left out and
// counted in the note, the release's other records kept; one of another
// release is not counted; and a dump whose only record of the release is
// misnamed holds none.
func TestKeepLeavesOutAMisnamedRecord(t *testing.T) {
	elsewhereMisnamed := rec("../C-3", func(r map[string]any) {
		r["affected"].([]map[string]any)[0]["package"] = map[string]string{"name": "openssl", "ecosystem": "Alpine:v3.19"}
	})
	d := dump(t, "osv-alpine")
	alpine := &osfingerprint.OSInfo{OS: "linux", Platform: "alpine", PlatformVersion: "3.20.10"}
	kept, err := keep(t, d, zipped(t, entry("a.json", rec("A-1", nil)), entry("b.json", rec("../B-2", nil)), entry("c.json", elsewhereMisnamed)), alpine)
	if err != nil {
		t.Fatal(err)
	}
	facts, err := d.Check(bytes.NewReader(kept), alpine)
	if err != nil || !slices.Equal(keptIDs(t, kept), []string{"A-1"}) || !strings.Contains(facts.Note, "1 record of the release is left out, its identifier not being a record's") {
		t.Errorf("kept %q, %v, note %q; want A-1 alone and one record left out", keptIDs(t, kept), err, facts.Note)
	}
	kept, err = keep(t, d, zipped(t, entry("a.json", rec("A-1", nil)), entry("b.json", rec("../B-2", nil)), entry("c.json", rec("../D-4", nil))), alpine)
	if facts, cerr := d.Check(bytes.NewReader(kept), alpine); err != nil || cerr != nil || !strings.Contains(facts.Note, "2 records of the release are left out") {
		t.Errorf("two misnamed: %v, %v, note %q", err, cerr, facts.Note)
	}
	if _, err := keep(t, d, zipped(t, entry("b.json", rec("../B-2", nil))), alpine); err == nil || !strings.Contains(err.Error(), "holds no record of Alpine:v3.20") {
		t.Errorf("a dump whose one record of the release is misnamed gave %v", err)
	}
	kept, err = keep(t, d, zipped(t, entry("a.json", rec("A-1", nil))), alpine)
	if facts, cerr := d.Check(bytes.NewReader(kept), alpine); err != nil || cerr != nil || strings.Contains(facts.Note, "left out") {
		t.Errorf("no misnamed record: %v, %v, note %q", err, cerr, facts.Note)
	}
	escaped := rec("../B-2", func(r map[string]any) { r["summary"] = "openssl\x1b[2J update" })
	kept, err = keep(t, d, zipped(t, entry("a.json", rec("A-1", nil)), entry("b.json", escaped)), alpine)
	if facts, cerr := d.Check(bytes.NewReader(kept), alpine); err != nil || cerr != nil || !strings.Contains(facts.Note, "1 record of the release is left out") || strings.Contains(facts.Note, "without") {
		t.Errorf("a misnamed record whose title cannot be kept: %v, %v, note %q; want it left out and not counted as kept without a description", err, cerr, facts.Note)
	}
}

// The data's date is the latest time a record was modified, told as a time:
// records write theirs with and without a fraction of a second, and as text
// one with none follows one with any.
func TestKeepDatesByTheLatestTime(t *testing.T) {
	modified := func(at string) func(map[string]any) {
		return func(r map[string]any) { r["modified"] = at }
	}
	d := dump(t, "osv-alpine")
	alpine := &osfingerprint.OSInfo{OS: "linux", Platform: "alpine", PlatformVersion: "3.20.10"}
	for name, order := range map[string][2]string{
		"the whole second first": {"2026-12-01T10:00:00Z", "2026-12-01T10:00:00.5Z"},
		"the whole second last":  {"2026-12-01T10:00:00.5Z", "2026-12-01T10:00:00Z"},
	} {
		kept, err := keep(t, d, zipped(t, entry("a.json", rec("A-1", modified(order[0]))), entry("b.json", rec("A-2", modified(order[1])))), alpine)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		facts, err := d.Check(bytes.NewReader(kept), alpine)
		if want := time.Date(2026, 12, 1, 10, 0, 0, 500_000_000, time.UTC); err != nil || !facts.Date.Equal(want) {
			t.Errorf("%s: the data's date is %v, %v; want %v", name, facts.Date, err, want)
		}
	}
}

// An archive is unpacked within its limit, the entries passed over with
// those read: one whose unlisted file expands past the limit is refused
// naming it, as a sound one held to less than it expands to is, and a sound
// one within its limit gives its record. An index of more than a record may
// hold is refused by its size, in words of it alone.
func TestArchiveIsUnpackedWithinItsLimit(t *testing.T) {
	read := func(name string, limit int64) ([]string, error) {
		data, err := os.ReadFile("testdata/" + name)
		if err != nil {
			t.Fatal(err)
		}
		var ids []string
		err = tarRecords(bytes.NewReader(data), int64(len(data)), limit, func(rec record) error {
			ids = append(ids, rec.ID)
			return nil
		})
		return ids, err
	}
	for name, limit := range map[string]int64{
		"made-up-archive-expands.tar.bz2": 256 << 10,
		"made-up-archive.tar.bz2":         512,
	} {
		if _, err := read(name, limit); err == nil || !strings.Contains(err.Error(), fmt.Sprintf("expands past the %d bytes it may", limit)) {
			t.Errorf("%s within %d bytes gave %v, want it refused naming the limit", name, limit, err)
		}
	}
	if ids, err := read("made-up-archive.tar.bz2", 1<<20); err != nil || !slices.Equal(ids, []string{"A-1"}) {
		t.Errorf("a sound archive within its limit gave %q, %v; want A-1 alone", ids, err)
	}
	_, err := read("made-up-archive-index-too-large.tar.bz2", suseExpanded)
	if err == nil || !strings.Contains(err.Error(), fmt.Sprintf("holds more than the %d bytes it may", maxRecord)) || strings.Contains(err.Error(), "nil") {
		t.Errorf("an index past a record's size gave %v, want it refused by its size", err)
	}
}

// wslHost is a host of any distribution that runs Microsoft's WSL 2 kernel,
// as its fingerprint states it.
var wslHost = osfingerprint.OSInfo{OS: "linux", Platform: "ubuntu", PlatformVersion: "22.04", KernelVersion: "6.18.58.1-microsoft-standard-WSL2",
	WSL: &osfingerprint.WSL{Kernel: osfingerprint.WSLKernelMicrosoft, Upstream: "6.18.58"}}

// The kernel's own dump applies to a Linux host whose fingerprint states the
// upstream version of its kernel, Microsoft's WSL 2 kernel, whatever its
// distribution, and to no other: not a custom kernel, WSL 1, a host that is
// not under WSL, or one that is not Linux. It names that kernel as the unit
// of the system it judges, at its upstream version, and gives the match of
// the running kernel; a distribution's dump names no unit of its own.
func TestKernelDumpAppliesToAKernelOfAStatedUpstreamVersion(t *testing.T) {
	d := dump(t, "osv-linux")
	arch := wslHost
	arch.Platform, arch.PlatformVersion = "arch", ""
	for name, tt := range map[string]struct {
		host *osfingerprint.OSInfo
		want bool
	}{
		"Microsoft's kernel on Ubuntu":      {&wslHost, true},
		"Microsoft's kernel, no dataset of": {&arch, true},
		"a custom kernel":                   {&osfingerprint.OSInfo{OS: "linux", Platform: "ubuntu", WSL: &osfingerprint.WSL{Kernel: osfingerprint.WSLKernelCustom}}, false},
		"WSL 1":                             {&osfingerprint.OSInfo{OS: "linux", Platform: "ubuntu", WSL: &osfingerprint.WSL{Kernel: osfingerprint.WSLKernelNone}}, false},
		"not under WSL":                     {&osfingerprint.OSInfo{OS: "linux", Platform: "ubuntu", PlatformVersion: "22.04"}, false},
		"not Linux":                         {&osfingerprint.OSInfo{OS: "windows", WSL: &osfingerprint.WSL{Kernel: osfingerprint.WSLKernelMicrosoft, Upstream: "6.18.58"}}, false},
		"no host":                           {nil, false},
	} {
		if got := d.AppliesTo(tt.host); got != tt.want {
			t.Errorf("%s: applies %v, want %v", name, got, tt.want)
		}
		if units, unjudged := d.Systems(tt.host); (len(units) == 1) != tt.want || unjudged != nil {
			t.Errorf("%s: names the units %+v, not judged %+v", name, units, unjudged)
		}
	}
	want := []softwarelist.SoftwareEntry{{Name: "Kernel", Version: "6.18.58", Manager: softwarelist.ManagerLinuxKernel, Kernel: "6.18.58.1-microsoft-standard-WSL2"}}
	if got, _ := d.Systems(&wslHost); !slices.EqualFunc(got, want, softwarelist.SoftwareEntry.Equal) {
		t.Errorf("the kernel's dump names %+v, want %+v", got, want)
	}
	if got := d.Gives(); got != "matching of the running kernel" {
		t.Errorf("the kernel's dump gives %q", got)
	}
	if units, unjudged := dump(t, "osv-ubuntu").Systems(&wslHost); units != nil || unjudged != nil {
		t.Errorf("a distribution's dump names the units %+v, not judged %+v", units, unjudged)
	}
	if _, err := d.Release(&osfingerprint.OSInfo{OS: "linux", Platform: "ubuntu", PlatformVersion: "22.04"}); err == nil || !strings.Contains(err.Error(), "osv-linux is for Microsoft's WSL 2 kernel's hosts") {
		t.Errorf("the release of a host not under WSL gave %v", err)
	}
}

// A host under WSL is named to another host by a target that states its
// kernel, so the kernel's dump applies to the host that target names, and
// names its kernel as the host itself does, where the host's kernel is
// Microsoft's; the same host named without its kernel, and one named with a
// custom kernel or WSL 1's, are hosts it does not apply to.
func TestKernelDumpAppliesToAWSLHostsTarget(t *testing.T) {
	d := dump(t, "osv-linux")
	named := wslHost
	named.Architecture = "amd64"
	target := named.Target()
	for value, want := range map[string]bool{
		target:                     true,
		"linux/ubuntu/22.04/amd64": false,
		"linux/ubuntu/22.04/amd64/6.12.9-mykernel":       false,
		"linux/ubuntu/22.04/amd64/4.4.0-19041-Microsoft": false,
	} {
		host, err := osfingerprint.ParseTarget(value)
		if err != nil {
			t.Fatalf("%s: %v", value, err)
		}
		if got := d.AppliesTo(host); got != want {
			t.Errorf("%s: applies %v, want %v", value, got, want)
		}
		got, _ := d.Systems(host)
		units, _ := d.Systems(&named)
		if want && !slices.EqualFunc(got, units, softwarelist.SoftwareEntry.Equal) {
			t.Errorf("%s: names the units %+v, want %+v", value, got, units)
		}
	}
	if !strings.HasSuffix(target, "/"+wslHost.KernelVersion) {
		t.Errorf("the target %q does not state the kernel", target)
	}
}

// The kernel's records are kept from its dump without those that state git
// commits and no version, and matched by the kernel's upstream version in
// kernel.org's order: one fixed in the next release of its series and one
// fixed in a later series alone are fixed upstream at the version that holds
// the fix, with no product named, one fixed in a release the kernel is past
// is not found, and the data's note says how they are matched and how a fix
// reaches the host.
func TestKernelRecordsMatchByUpstreamVersion(t *testing.T) {
	d, r := dump(t, "osv-linux"), recording(t, "osv-linux")
	kept, err := keep(t, d, recorded(t, r.file, r.sum), &wslHost)
	if err != nil {
		t.Fatal(err)
	}
	if ids := keptIDs(t, kept); slices.ContainsFunc(ids, func(id string) bool { return strings.HasPrefix(id, "GSD-") }) || slices.Contains(ids, "CVE-2022-48843") {
		t.Errorf("kept a record with no version, or a withdrawn one: %q", ids)
	}
	judged, _ := d.Systems(&wslHost)
	m, err := vulnmatch.New(softwarelist.ManagerDpkg, vulnrecord.FixClears, nil, judged, wslHost.KernelVersion)
	if err != nil {
		t.Fatal(err)
	}
	facts, err := d.Records(bytes.NewReader(kept), &wslHost, m.From(d.ID(), d.Manager(), d.Combining()))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"matched by the upstream version", "not build options", "wsl --update installs once Microsoft ships"} {
		if !strings.Contains(facts.Note, want) {
			t.Errorf("the note lacks %q: %s", want, facts.Note)
		}
	}
	v := m.Result()
	if len(v.Systems) != 1 || v.Systems[0].Name != "Kernel" || v.Systems[0].Installed != "6.18.58" || !v.Systems[0].Running || v.Systems[0].Order != softwarelist.ManagerLinuxKernel || v.Systems[0].NotJudged != "" {
		t.Fatalf("the kernel is the unit %+v", v.Systems)
	}
	if len(v.Packages) != 1 || !v.Packages[0].System {
		t.Fatalf("matched %+v, not matched %+v", v.Packages, v.NotMatched)
	}
	found := map[string]vulnmatch.Vulnerability{}
	for _, f := range v.Packages[0].Vulnerabilities {
		found[f.ID] = f
	}
	for id, fixed := range map[string]string{"CVE-2026-31775": "6.18.59", "CVE-2026-100007": "7.3.4"} {
		if f, ok := found[id]; !ok || f.Status != vulnmatch.StatusFixUpstream || f.Fixed != fixed || f.FixText() != "fixed in "+fixed {
			t.Errorf("%s: %+v, want it fixed upstream in %s with no product named", id, f, fixed)
		}
	}
	if f, ok := found["CVE-2025-40219"]; ok {
		t.Errorf("a vulnerability fixed in 6.18.16 is found in 6.18.58: %+v", f)
	}
	if v.Counts.FixUpstream != len(found) || v.Counts.FixAvailable != 0 || len(v.NotMatched) != 0 {
		t.Errorf("counts %+v for %d found, not matched %+v", v.Counts, len(found), v.NotMatched)
	}
}

// A record's advisory is the first it lists at an HTTPS address: the
// kernel's record of CVE-2024-27393 lists Xen's, at an http address, before
// the CVE List's, and is kept with the CVE List's.
func TestAdvisoryIsTheFirstAtAnHTTPSAddress(t *testing.T) {
	d, r := dump(t, "osv-linux"), recording(t, "osv-linux")
	kept, err := keep(t, d, recorded(t, r.file, r.sum), &wslHost)
	if err != nil {
		t.Fatal(err)
	}
	advisories := map[string]string{}
	if _, err := d.Records(bytes.NewReader(kept), &wslHost, func(rec vulnrecord.Record) error {
		advisories[rec.ID] = rec.Advisory
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if got := advisories["CVE-2024-27393"]; got != "https://github.com/CVEProject/cvelistV5/tree/main/cves/2024/27xxx/CVE-2024-27393.json" {
		t.Errorf("the advisory of a record that lists one at an http address first is %q", got)
	}
}

// A record is kept with what it states of itself: its title, or its details
// where it has none, each run of white space one space, and cut where it is
// longer than a dataset keeps, saying so; a record that states neither keeps
// no description, and one whose text holds a character a terminal would act
// on is kept without it, which the data's note counts, where it refuses
// nothing. What is kept is given to matching as it was kept, and data kept
// with a description is sound.
func TestKeepDescription(t *testing.T) {
	alpine := &osfingerprint.OSInfo{OS: "linux", Platform: "alpine", PlatformVersion: "3.20.10"}
	words := strings.Repeat("word ", dataset.MaxProse/5)
	stating := func(summary, details string) func(map[string]any) {
		return func(r map[string]any) { r["summary"], r["details"] = summary, details }
	}
	d := dump(t, "osv-alpine")
	for name, c := range map[string]struct {
		edit func(map[string]any)
		want vulnrecord.Text
		kept string
		note string
	}{
		"a title":                {stating("Important: openssl security update", "The details\nof it"), vulnrecord.Text{Text: "Important: openssl security update"}, `"description":{"text":"Important: openssl security update"}`, ""},
		"details alone":          {stating("", "A heap\n overflow  in it. "), vulnrecord.Text{Text: "A heap\n overflow in it."}, `"description":{"text":"A heap\n overflow in it."}`, ""},
		"a title of white space": {stating(" \n", "A heap overflow"), vulnrecord.Text{Text: "A heap overflow"}, `"description":{"text":"A heap overflow"}`, ""},
		"details too long":       {stating("", words+"overflowing"), vulnrecord.Text{Text: strings.TrimSuffix(words, " "), Cut: true}, ` word","cut":true}`, ""},
		"neither":                {nil, vulnrecord.Text{}, "", ""},
		"a title with an escape": {stating("openssl\x1b[2J update", "A heap overflow"), vulnrecord.Text{}, `"undescribed":1`, "1 record is kept without text its source states of it"},
	} {
		kept, err := keep(t, d, zipped(t, entry("x.json", rec("A-1", c.edit))), alpine)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		var got []vulnrecord.Record
		facts, err := d.Records(bytes.NewReader(kept), alpine, func(r vulnrecord.Record) error {
			got = append(got, r)
			return nil
		})
		if err != nil || len(got) != 1 || got[0].Description != c.want {
			t.Errorf("%s: read back %+v, %v; want the description %+v", name, got, err, c.want)
		}
		if strings.Contains(facts.Note, "without") != (c.note != "") || !strings.Contains(facts.Note, c.note) {
			t.Errorf("%s: the note is %q, want it to say %q", name, facts.Note, c.note)
		}
		gz, err := gzip.NewReader(bytes.NewReader(kept))
		if err != nil {
			t.Fatal(err)
		}
		text, err := io.ReadAll(gz)
		if err != nil {
			t.Fatal(err)
		}
		if c.want.Text == "" && bytes.Contains(text, []byte("description")) || !bytes.Contains(text, []byte(c.kept)) {
			t.Errorf("%s: kept as\n%s\nwant it to hold %q, and no description where there is none", name, text, c.kept)
		}
	}
}
