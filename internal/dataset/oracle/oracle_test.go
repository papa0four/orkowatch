// internal/dataset/oracle/oracle_test.go

package oracle

import (
	"bytes"
	"compress/bzip2"
	"fmt"
	"io"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/papa0four/orkowatch/internal/dataset"
	"github.com/papa0four/orkowatch/internal/dataset/datasettest"
	"github.com/papa0four/orkowatch/internal/osfingerprint"
	"github.com/papa0four/orkowatch/internal/softwarelist"
	"github.com/papa0four/orkowatch/internal/vulnmatch"
	"github.com/papa0four/orkowatch/internal/vulnrecord"
)

const (
	// madeUp is a made-up document in the form of Oracle's definitions of
	// Oracle Linux 9, and served the same document compressed with bzip2,
	// as Oracle serves one.
	madeUp = "testdata/made-up-ol9.xml"
	served = "testdata/made-up-ol9.xml.bz2"

	high   = "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"
	medium = "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H"
)

// ol9 is an Oracle Linux 9 host on x86_64, and ol9arm one on aarch64.
var (
	ol9    = &osfingerprint.OSInfo{OS: "linux", Platform: "oracle", PlatformVersion: "9.7", Architecture: "amd64"}
	ol9arm = &osfingerprint.OSInfo{OS: "linux", Platform: "oracle", PlatformVersion: "9.7", Architecture: "arm64"}
)

// read is the file at path.
func read(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// keptOf is what Keep keeps for host of fetched, a file as Oracle serves it.
func keptOf(fetched []byte, host *osfingerprint.OSInfo) ([]byte, error) {
	var kept bytes.Buffer
	err := OVAL{}.Keep(datasettest.Fetched(fetched, OVAL{}.Origin(host).Places()[0]), host, &kept)
	return kept.Bytes(), err
}

// keptFrom is what is kept for host of document, definitions as a file
// expands to them.
func keptFrom(document string, host *osfingerprint.OSInfo) ([]byte, error) {
	of, err := targetOf(host)
	if err != nil {
		return nil, err
	}
	var kept bytes.Buffer
	err = keepOf(strings.NewReader(document), of, &kept)
	return kept.Bytes(), err
}

// given reads kept for host and returns what each record gave, one line a
// record: its advisory, its vulnerability, its rating, when it was
// published, and its scores, then each package with its range, its module,
// and what its release holds.
func given(t *testing.T, kept []byte, host *osfingerprint.OSInfo) ([]string, dataset.Facts, error) {
	t.Helper()
	var got []string
	facts, err := OVAL{}.Records(bytes.NewReader(kept), host, func(r vulnrecord.Record) error {
		line := fmt.Sprintf("%s %v %q %s %s %v |", r.ID, r.Vulnerabilities, r.Rating, r.Published, r.Advisory, r.Scores)
		for _, a := range r.Affected {
			if len(a.Ranges) != 1 || len(a.Ranges[0]) != 2 || a.Ranges[0][0].Kind != vulnrecord.From || a.Ranges[0][1].Kind != vulnrecord.Before || a.Ecosystem == "" {
				t.Errorf("%s affects %s by %+v of %q, want one range from a version to before a fix, of a release", r.ID, a.Package, a.Ranges, a.Ecosystem)
				continue
			}
			line += fmt.Sprintf(" %s %s..%s [%s] [%s]", a.Package, a.Ranges[0][0].Version, a.Ranges[0][1].Version, a.Module, a.ReleaseHolds)
		}
		got = append(got, line)
		return nil
	})
	return got, facts, err
}

// The file committed as Oracle serves one is the made-up document, so the
// tests that edit the document and those that read the file read the same
// definitions.
func TestServedIsTheDocument(t *testing.T) {
	expanded, err := io.ReadAll(bzip2.NewReader(bytes.NewReader(read(t, served))))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(expanded, read(t, madeUp)) {
		t.Errorf("%s does not expand to %s", served, madeUp)
	}
}

// Keep keeps, of the file Oracle serves, the advisories that fix a package
// for the host's release and architecture, and Records gives each once for
// each CVE it names, with that CVE's scores, or once by its own identifier:
// a fix of another release or architecture is left out, and an advisory
// with none for the host with it; a fix states the module stream, the text
// of the release, and the series of versions its criteria test, and begins
// at the lowest epoch of its repository's line where no other line of the
// package takes that line's epochs, as the KVM utilities' do; a zero
// epoch is not written; a severity of N/A is none; and a score that is no
// vector is left out and counted.
func TestKeepReadsAdvisories(t *testing.T) {
	const page = "https://linux.oracle.com/errata/"
	v3 := func(vector string) string { return "{CVSS_V3 " + vector + "}" }
	openssl := " openssl 0..1:3.5.1-7.el9_7 [] [] openssl-libs 0..1:3.5.1-7.el9_7 [] []"
	node := " nodejs 0..1:20.20.2-1.module+el9.7.0+90700+aaaa1111 [nodejs:20] [] npm 0..1:10.8.2-1.20.20.2.1.module+el9.7.0+90700+aaaa1111 [nodejs:20] []" +
		" nodejs 0..1:22.21.1-1.module+el9.7.0+90701+bbbb2222 [nodejs:22] []"
	uek := " kernel-uek 5.15.0..5.15.0-327.226.5.el9uek [] [] kernel-uek-core 5.15.0..5.15.0-327.226.5.el9uek [] []"
	for _, tt := range []struct {
		host    *osfingerprint.OSInfo
		version string
		newest  string
		want    []string
	}{
		{ol9, "Oracle Linux 9 x86_64", "2026-12-17", []string{
			`ELSA-2026-1001 [CVE-2026-1111] "Important" 2026-12-10T00:00:00Z ` + page + `ELSA-2026-1001.html [` + v3(high) + `] |` + openssl,
			`ELSA-2026-1001 [CVE-2026-1112] "Important" 2026-12-10T00:00:00Z ` + page + `ELSA-2026-1001.html [` + v3(medium) + `] |` + openssl,
			`ELSA-2026-1002 [CVE-2026-2221] "Moderate" 2026-12-11T00:00:00Z ` + page + `ELSA-2026-1002.html [{CVSS_V2 AV:N/AC:M/Au:N/C:P/I:P/A:P}] |` + node,
			`ELSA-2026-1002 [CVE-2026-2222] "Moderate" 2026-12-11T00:00:00Z ` + page + `ELSA-2026-1002.html [] |` + node,
			`ELSA-2026-1002 [CVE-2026-2223] "Moderate" 2026-12-11T00:00:00Z ` + page + `ELSA-2026-1002.html [` + v3(medium) + ` {CVSS_V2 AV:N/AC:L/Au:N/C:N/I:N/A:P}] |` + node,
			`ELSA-2026-1003 [CVE-2026-1111] "Important" 2026-12-12T00:00:00Z ` + page + `ELSA-2026-1003.html [` + v3(high) + `] |` +
				" openssl 0..2:3.5.1-7.ksplice1.el9_7 [] [ksplice] libgcrypt 0..10:1.10.0-11.el9_fips [] [fips]",
			`ELSA-2026-1004 [CVE-2026-4441] "Important" 2026-12-13T00:00:00Z ` + page + `ELSA-2026-1004.html [` + v3(high) + `] |` + uek,
			`ELSA-2026-1005 [CVE-2026-4441] "Important" 2026-12-14T00:00:00Z ` + page + `ELSA-2026-1005.html [` + v3(high) + `] |` +
				" kernel-uek 6.12.0..6.12.0-110.5.1.el9uek [] []",
			`ELBA-2026-1006 [] "" 2026-12-09T00:00:00Z ` + page + `ELBA-2026-1006.html [] | oci-utils 0..0.14.0-9.el9 [] [] cri-o 1.26..1.26.4-2.el9 [] []`,
			`ELSA-2026-1009 [CVE-2026-9991] "Important" 2026-12-16T00:00:00Z ` + page + `ELSA-2026-1009.html [` + v3(high) + `] | qemu-guest-agent 30:~..30:7.2.0-15.el9 [] []`,
			`ELSA-2026-1010 [CVE-2026-9992] "Important" 2026-12-17T00:00:00Z ` + page + `ELSA-2026-1010.html [` + v3(high) + `] | qemu-guest-agent 30:~..31:7.2.0-44.el9 [] []`,
			`ELSA-2026-1011 [CVE-2026-9992] "Important" 2026-12-17T00:00:00Z ` + page + `ELSA-2026-1011.html [` + v3(high) + `] | qemu-guest-agent 17:~..17:10.1.0-17.el9_8.9 [] []`,
		}},
		{ol9arm, "Oracle Linux 9 aarch64", "2026-12-15", []string{
			`ELSA-2026-1001 [CVE-2026-1111] "Important" 2026-12-10T00:00:00Z ` + page + `ELSA-2026-1001.html [` + v3(high) + `] |` + openssl,
			`ELSA-2026-1001 [CVE-2026-1112] "Important" 2026-12-10T00:00:00Z ` + page + `ELSA-2026-1001.html [` + v3(medium) + `] |` + openssl,
			`ELSA-2026-1004 [CVE-2026-4441] "Important" 2026-12-13T00:00:00Z ` + page + `ELSA-2026-1004.html [` + v3(high) + `] |` + uek,
			`ELSA-2026-1005 [CVE-2026-4441] "Important" 2026-12-14T00:00:00Z ` + page + `ELSA-2026-1005.html [` + v3(high) + `] |` +
				" kernel-uek 6.12.0..6.12.0-110.5.1.el9uek [] []",
			`ELSA-2026-1007-0 [CVE-2026-7771] "Low" 2026-12-15T00:00:00Z ` + page + `ELSA-2026-1007-0.html [` + v3(medium) + `] | grub2-efi-aa64 0..1:2.06-104.0.1.el9_7 [] []`,
		}},
	} {
		kept, err := keptOf(read(t, served), tt.host)
		if err != nil {
			t.Fatalf("%s: %v", tt.version, err)
		}
		got, facts, err := given(t, kept, tt.host)
		if err != nil {
			t.Fatalf("%s: %v", tt.version, err)
		}
		if !slices.Equal(got, tt.want) {
			t.Errorf("%s gave\n%s\nwant\n%s", tt.version, strings.Join(got, "\n"), strings.Join(tt.want, "\n"))
		}
		newest, err := time.Parse(issuedLayout, tt.newest)
		if err != nil {
			t.Fatal(err)
		}
		want := dataset.Facts{Date: time.Date(2026, 12, 17, 16, 43, 19, 0, time.UTC), NewestPublished: newest, Version: tt.version,
			Note: untracked + "; 1 score is left out, which is no vector of CVSS as Oracle writes one"}
		if facts != want {
			t.Errorf("%s: the facts are %+v, want %+v", tt.version, facts, want)
		}
		if checked, err := (OVAL{}).Check(bytes.NewReader(kept), tt.host); err != nil || checked != facts {
			t.Errorf("%s: Check gave %+v, %v, want what Records gave", tt.version, checked, err)
		}
	}
}

// A match of an Oracle Linux host judges each package as Oracle's criteria
// state it: a module build by the advisory of its own stream, a build
// Ksplice updates by the advisory of such builds and no other, a kernel by
// the advisory of its own series, a build of the release's own repositories
// or of the KVM utilities by the advisories of its own line, and a package an
// advisory names by no CVE under the advisory's identifier. A package of a
// stream, a build, or a series no advisory is of has nothing said of it.
func TestMatchJudgesAsTheCriteriaState(t *testing.T) {
	kept, err := keptOf(read(t, served), ol9)
	if err != nil {
		t.Fatal(err)
	}
	rpm := func(name, version, module string) softwarelist.SoftwareEntry {
		return softwarelist.SoftwareEntry{Name: name, Version: version, Manager: softwarelist.ManagerRPM, Module: module}
	}
	var got []string
	for _, pkg := range matched(t, kept, []softwarelist.SoftwareEntry{
		rpm("openssl", "1:3.5.1-4.el9_7", ""),
		rpm("openssl-libs", "1:3.5.1-7.el9_7", ""),
		rpm("libgcrypt", "1.10.0-11.el9", ""),
		rpm("nodejs", "1:20.19.0-1.module+el9.6.0+90600+cccc3333", "nodejs:20"),
		rpm("npm", "1:10.8.2-1.20.19.0.1.module+el9.6.0+90600+cccc3333", "nodejs:20"),
		rpm("kernel-uek", "5.15.0-300.1.el9uek", ""),
		rpm("kernel-uek-core", "5.4.17-2136.1.el9uek", ""),
		rpm("cri-o", "1.26.1-1.el9", ""),
		rpm("oci-utils", "0.14.0-9.el9", ""),
	}) {
		for _, found := range pkg.Vulnerabilities {
			got = append(got, fmt.Sprintf("%s %s: %s %s at %s by %v", pkg.Package, pkg.Installed, found.ID, found.Status, found.Fixed, found.Records))
		}
	}
	slices.Sort(got)
	want := []string{
		"cri-o 1.26.1-1.el9: ELBA-2026-1006 fix available at 1.26.4-2.el9 by [ELBA-2026-1006]",
		"kernel-uek 5.15.0-300.1.el9uek: CVE-2026-4441 fix available at 5.15.0-327.226.5.el9uek by [ELSA-2026-1004]",
		"nodejs 1:20.19.0-1.module+el9.6.0+90600+cccc3333: CVE-2026-2221 fix available at 1:20.20.2-1.module+el9.7.0+90700+aaaa1111 by [ELSA-2026-1002]",
		"nodejs 1:20.19.0-1.module+el9.6.0+90600+cccc3333: CVE-2026-2222 fix available at 1:20.20.2-1.module+el9.7.0+90700+aaaa1111 by [ELSA-2026-1002]",
		"nodejs 1:20.19.0-1.module+el9.6.0+90600+cccc3333: CVE-2026-2223 fix available at 1:20.20.2-1.module+el9.7.0+90700+aaaa1111 by [ELSA-2026-1002]",
		"npm 1:10.8.2-1.20.19.0.1.module+el9.6.0+90600+cccc3333: CVE-2026-2221 fix available at 1:10.8.2-1.20.20.2.1.module+el9.7.0+90700+aaaa1111 by [ELSA-2026-1002]",
		"npm 1:10.8.2-1.20.19.0.1.module+el9.6.0+90600+cccc3333: CVE-2026-2222 fix available at 1:10.8.2-1.20.20.2.1.module+el9.7.0+90700+aaaa1111 by [ELSA-2026-1002]",
		"npm 1:10.8.2-1.20.19.0.1.module+el9.6.0+90600+cccc3333: CVE-2026-2223 fix available at 1:10.8.2-1.20.20.2.1.module+el9.7.0+90700+aaaa1111 by [ELSA-2026-1002]",
		"openssl 1:3.5.1-4.el9_7: CVE-2026-1111 fix available at 1:3.5.1-7.el9_7 by [ELSA-2026-1001]",
		"openssl 1:3.5.1-4.el9_7: CVE-2026-1112 fix available at 1:3.5.1-7.el9_7 by [ELSA-2026-1001]",
	}
	if !slices.Equal(got, want) {
		t.Errorf("the match found\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	for _, tt := range []struct {
		name    string
		entry   softwarelist.SoftwareEntry
		matched string
	}{
		{"a build Ksplice updates", rpm("openssl", "2:3.5.1-4.ksplice1.el9_7", ""), "2:3.5.1-7.ksplice1.el9_7"},
		{"a build of another stream", rpm("nodejs", "1:22.19.0-1.module+el9.6.0+90600+dddd4444", "nodejs:22"), "1:22.21.1-1.module+el9.7.0+90701+bbbb2222"},
		{"a build of no stream", rpm("nodejs", "1:16.20.2-8.el9", ""), ""},
		{"a build of a stream no advisory is of", rpm("nodejs", "1:18.20.8-1.module+el9.6.0+90600+eeee5555", "nodejs:18"), ""},
		{"a kernel of the later series", rpm("kernel-uek", "6.12.0-100.1.el9uek", ""), "6.12.0-110.5.1.el9uek"},
		{"a container runtime of an earlier series", rpm("cri-o", "1.25.9-1.el9", ""), ""},
		{"the release's own build of a package the KVM utilities also publish", rpm("qemu-guest-agent", "17:10.1.0-17.el9_8.3", ""), "17:10.1.0-17.el9_8.9"},
		{"a build of the KVM utilities", rpm("qemu-guest-agent", "30:7.2.0-10.el9", ""), "30:7.2.0-15.el9 31:7.2.0-44.el9"},
		{"a build of the KVM utilities' later epoch", rpm("qemu-guest-agent", "31:7.2.0-40.el9", ""), "31:7.2.0-44.el9"},
	} {
		var fixed []string
		for _, pkg := range matched(t, kept, []softwarelist.SoftwareEntry{tt.entry}) {
			for _, found := range pkg.Vulnerabilities {
				if !slices.Contains(fixed, found.Fixed) {
					fixed = append(fixed, found.Fixed)
				}
			}
		}
		if got := strings.Join(fixed, " "); got != tt.matched {
			t.Errorf("%s, %s %s, is fixed at %q, want %q", tt.name, tt.entry.Name, tt.entry.Version, got, tt.matched)
		}
	}
}

// matched is what a match of the Oracle Linux 9 x86_64 host, its packages
// installed, finds against what was kept.
func matched(t *testing.T, kept []byte, installed []softwarelist.SoftwareEntry) []vulnmatch.PackageMatches {
	t.Helper()
	m, err := vulnmatch.New(OVAL{}.Manager(), OVAL{}.Combining(), installed, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := (OVAL{}).Records(bytes.NewReader(kept), ol9, m.Add); err != nil {
		t.Fatal(err)
	}
	return m.Result().Packages
}

// replaced is document with the first old replaced by text, failing the
// test when document does not hold old, so an edit that no longer finds its
// place is not taken for a refusal.
func replaced(t *testing.T, document, old, text string) string {
	t.Helper()
	if !strings.Contains(document, old) {
		t.Fatalf("the document does not hold %q", old)
	}
	return strings.Replace(document, old, text, 1)
}

// Keep refuses a document that is not Oracle's definitions, and one whose
// criteria state anything owatch does not read, since a condition not read
// would give a fix to a host it is not for: nothing is kept from it.
func TestKeepRefusesWhatItDoesNotRead(t *testing.T) {
	document := string(read(t, madeUp))
	firstFix := regexp.MustCompile(`<criteria operator="AND">\n(<criterion [^\n]* comment="openssl is earlier than 1:1\.1\.1k-15\.el8_10"/>)`)
	secondFix := regexp.MustCompile(`</criteria>\n<criteria operator="AND">\n(<criterion [^\n]* comment="openssl-libs is earlier than 1:3\.5\.1-7\.el9_7"/>)`)
	for _, tt := range []struct {
		name string
		old  string
		text string
		want string
	}{
		{"another document", `<oval_definitions xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5"`, `<oval_definitions xmlns="http://example.org/other"`, "not Oracle's OVAL definitions"},
		{"a part it does not hold", "<tests>", "<variables></variables>\n<tests>", "variables, which is no part of"},
		{"text between elements", "<definitions>", "<definitions>\nstray", "hold text between their elements"},
		{"an element that is no definition", "<definitions>", "<definitions>\n<note/>", "note is not a definition"},
		{"a definition of another class", `class="patch"`, `class="vulnerability"`, `of the class "vulnerability"`},
		{"a definition that names no advisory", `source="elsa" ref_id="ELSA-2026-1001"`, `source="rhsa" ref_id="RHSA-2026:1"`, "not an advisory's identifier"},
		{"a definition that names two", `<reference source="CVE" ref_id="CVE-2026-1111"`, `<reference source="elsa" ref_id="ELSA-2026-9999"/>` + "\n" + `<reference source="CVE" ref_id="CVE-2026-1111"`, "names the advisories"},
		{"an advisory defined twice", `ref_id="ELSA-2026-1003"`, `ref_id="ELSA-2026-1001"`, "ELSA-2026-1001 is defined twice"},
		{"a definition with no criteria", `</metadata>` + "\n" + `<criteria operator="OR">`, `</metadata>` + "\n" + `<other operator="OR">`, "cannot be read"},
		{"criteria joined another way", `<criteria operator="OR">`, `<criteria operator="XOR">`, `joined by "XOR"`},
		{"criteria that negate", `<criteria operator="OR">`, `<criteria operator="OR" negate="true">`, "negate a group"},
		{"a test negated", `<criterion test_ref="oval:com.oracle.elsa:tst:2026100001"`, `<criterion negate="true" test_ref="oval:com.oracle.elsa:tst:2026100001"`, "negate a test"},
		{"criteria that extend a definition", `<criteria operator="OR">`, `<criteria operator="OR">` + "\n" + `<extend_definition definition_ref="oval:com.oracle.elsa:def:1"/>`, "extend another definition"},
		{"a test the file does not define", `<criterion test_ref="oval:com.oracle.elsa:tst:2026100001"`, `<criterion test_ref="oval:com.oracle.elsa:tst:1"`, "tst:1 is not defined with one state"},
		{"a test with no state", `<state state_ref="oval:com.oracle.elsa:ste:2026100002" />`, ``, "is not defined with one state"},
		{"a test of a state the file does not hold", `<state state_ref="oval:com.oracle.elsa:ste:2026100002" />`, `<state state_ref="oval:com.oracle.elsa:ste:1" />`, "names an object or a state the file does not hold"},
		{"a test named twice", `<rpminfo_test id="oval:com.oracle.elsa:tst:2026100004"`, `<rpminfo_test id="oval:com.oracle.elsa:tst:2026100001"`, "is named twice"},
		{"a test of another kind", "<tests>", "<tests>\n" + `<file_test id="oval:com.oracle.elsa:tst:1"/>`, "file_test is a test owatch does not read"},
		{"an object of another kind", "<objects>", "<objects>\n" + `<file_object id="oval:com.oracle.elsa:obj:1"/>`, "file_object is an object owatch does not read"},
		{"a state of another kind", "<states>", "<states>\n" + `<file_state id="oval:com.oracle.elsa:ste:1"/>`, "file_state is a state owatch does not read"},
		{"a state that tests more", `<evr datatype="evr_string" operation="less than">1:1.1.1k-15.el8_10</evr>`, `<evr datatype="evr_string" operation="less than">1:1.1.1k-15.el8_10</evr><epoch operation="equals">1</epoch>`, "tests openssl by a state owatch does not read"},
		{"a version tested another way", `<evr datatype="evr_string" operation="less than">1:1.1.1k-15.el8_10</evr>`, `<evr datatype="evr_string" operation="greater than">1:1.1.1k-15.el8_10</evr>`, "which states no fix"},
		{"a fix with no epoch", `<evr datatype="evr_string" operation="less than">1:1.1.1k-15.el8_10</evr>`, `<evr datatype="evr_string" operation="less than">1.1.1k-15.el8_10</evr>`, "which states no fix"},
		{"a series that is none", `<version operation="pattern match">6.12.0</version>`, `<version operation="pattern match">6\.(12|13)</version>`, "names no series of versions"},
		{"a series the fix is not of", `<version operation="pattern match">6.12.0</version>`, `<version operation="pattern match">5.4.17</version>`, `by "5.4.17", a series its fix at 6.12.0-110.5.1.el9uek is not of`},
		{"a release that is no major release", `<version operation="pattern match">^9</version>`, `<version operation="pattern match">^9\.[0-3]</version>`, "names no major release"},
		{"an architecture that is a pattern", `<arch operation="pattern match">x86_64</arch>`, `<arch operation="pattern match">x86_64|i686</arch>`, "by a state owatch does not read"},
		{"a release's text that is a pattern", `<release operation="pattern match">ksplice</release>`, `<release operation="pattern match">ksplice[12]</release>`, "by a state owatch does not read"},
		{"a signing key tested another way", `<signature_keyid operation="equals">`, `<signature_keyid operation="not equal">`, "by a state owatch does not read"},
		{"a file that is no module's", `/etc/dnf/modules.d/nodejs.module`, `/etc/yum.conf`, "not that a module stream is enabled"},
		{"a module's file tested for two streams", `\nstream\s*=\s*20\b[\w\W]*\nstate`, `\nstream\s*=\s*21\b[\w\W]*\nstate`, "not of one stream enabled"},
		{"a release stated within another", `<arch operation="pattern match">x86_64</arch>`, `<version operation="pattern match">^9</version>`, "state the release 9 within 8"},
		{"a test that is no fix among several that may hold", firstFix.FindString(document), firstFix.ReplaceAllString(firstFix.FindString(document), `<criteria operator="OR">`+"\n$1"), "is one of several that may hold, and is no fix"},
		{"two packages tested as one", secondFix.FindString(document), secondFix.FindStringSubmatch(document)[1], "test openssl and openssl-libs as one package"},
		{"a package tested and not fixed", firstFix.FindStringSubmatch(document)[1] + "\n", "", "test openssl and state no fix of it"},
		{"groups beside a package's tests", firstFix.FindString(document), `<criteria operator="AND">` + "\n" + `<criteria operator="OR">` + "\n</criteria>\n" + firstFix.FindStringSubmatch(document)[1], "hold groups beside the tests of a package"},
		{"a CVE that is none", `>CVE-2026-1111</cve>`, `>CVE-1</cve>`, `"CVE-1" is not a CVE identifier`},
		{"a day that is none", `<issued date="2026-12-10"/>`, `<issued date="10 December 2026"/>`, "is not a day it was issued"},
		{"a time generated that is none", `<oval:timestamp>2026-12-17T16:43:19</oval:timestamp>`, `<oval:timestamp>yesterday</oval:timestamp>`, "which is no time"},
		{"an element after the document's end", "</oval_definitions>", "</oval_definitions>\n<more/>", "an element after its end"},
		{"a document cut short", document[len(document)/2:], "", "end before their last element"},
		{"an architecture among several that may hold", `<criteria operator="AND">` + "\n" + `<criterion test_ref="oval:com.oracle.elsa:tst:2026100004"`, `<criteria operator="OR">` + "\n" + `<criterion test_ref="oval:com.oracle.elsa:tst:2026100004"`, "is one of several that may hold, and is no fix"},
		{"two fixes of one package", firstFix.FindStringSubmatch(document)[1], firstFix.FindStringSubmatch(document)[1] + "\n" + firstFix.FindStringSubmatch(document)[1], "state two fixes of openssl as one"},
		{"a test with two states", `<state state_ref="oval:com.oracle.elsa:ste:2026100002" />`, `<state state_ref="oval:com.oracle.elsa:ste:2026100002" />` + "\n" + `<state state_ref="oval:com.oracle.elsa:ste:2026100002" />`, "is not defined with one state"},
	} {
		kept, err := keptFrom(replaced(t, document, tt.old, tt.text), ol9)
		if err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s: %v, want a refusal that says %q", tt.name, err, tt.want)
		}
		if err != nil && strings.ContainsFunc(err.Error(), func(r rune) bool { return r == '\n' }) {
			t.Errorf("%s: the refusal is more than one line: %q", tt.name, err)
		}
		if err == nil {
			if _, _, err := given(t, kept, ol9); err != nil {
				t.Errorf("%s: what was kept is refused: %v", tt.name, err)
			}
		}
	}
	if kept, err := keptFrom(document, ol9); err != nil || len(kept) == 0 {
		t.Errorf("the document unchanged: %v, want it kept", err)
	}
	seven := &osfingerprint.OSInfo{OS: "linux", Platform: "oracle", PlatformVersion: "7.9", Architecture: "amd64"}
	if _, err := keptFrom(document, seven); err == nil || !strings.Contains(err.Error(), "hold no advisory for Oracle Linux 7 x86_64") {
		t.Errorf("a host of a release the file has no advisory for: %v, want a refusal", err)
	}
}

// Keep refuses a file that is not a bzip2 file, one cut short, and one
// damaged, which the document's end is not read from.
func TestKeepRefusesADamagedFile(t *testing.T) {
	file := read(t, served)
	damaged := slices.Clone(file)
	damaged[len(damaged)/2] ^= 0xff
	for name, fetched := range map[string][]byte{
		"the document not compressed": read(t, madeUp),
		"a file cut short":            file[:len(file)/2],
		"a file cut at its last byte": file[:len(file)-1],
		"a damaged file":              damaged,
		"an empty file":               nil,
	} {
		if kept, err := keptOf(fetched, ol9); err == nil {
			t.Errorf("%s was kept as %d bytes, want a refusal", name, len(kept))
		}
	}
	if _, err := keptOf(file, &osfingerprint.OSInfo{OS: "linux", Platform: "rocky", PlatformVersion: "9.7", Architecture: "amd64"}); err == nil {
		t.Error("a file was kept for a host that is not Oracle Linux")
	}
}

// keptLines is what is kept, written as Keep writes it, of head and lines.
func keptLines(t *testing.T, head any, lines ...any) []byte {
	t.Helper()
	var b bytes.Buffer
	if err := dataset.WriteKept(&b, head, lines); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// Records refuses what was kept unless it is as Keep writes it for the
// host: kept for another release or architecture, in another form, with an
// advisory Keep would not write, or without the counts of its lines.
func TestRecordsRefusesWhatKeepWouldNotWrite(t *testing.T) {
	head := header{Format: keptFormat, Release: 9, Arch: "x86_64", Generated: "2026-12-17T16:43:19"}
	sound := func() advisory {
		return advisory{ID: "ELSA-2026-1001", Issued: "2026-12-10", Severity: "IMPORTANT",
			CVEs:  []scored{{ID: "CVE-2026-1111", Scores: []vulnrecord.Score{{Type: vulnrecord.ScoreCVSS3, Score: high}}}},
			Fixes: []fix{{Package: "kernel-uek", Fixed: "5.15.0-327.226.5.el9uek", From: "5.15.0"}, {Package: "nodejs", Fixed: "1:20.20.2-1.module+el9", Module: "nodejs:20"}, {Package: "openssl", Fixed: "2:3.5.1-7.ksplice1.el9_7", FromEpoch: "1", ReleaseHolds: "ksplice"}}}
	}
	one := closing{End: counts{Records: 1}}
	if _, _, err := given(t, keptLines(t, head, sound(), one), ol9); err != nil {
		t.Fatalf("a sound copy is refused: %v", err)
	}
	with := func(edit func(*advisory)) []byte {
		a := sound()
		edit(&a)
		return keptLines(t, head, a, one)
	}
	headed := func(edit func(*header)) []byte {
		h := head
		edit(&h)
		return keptLines(t, h, sound(), one)
	}
	whole := keptLines(t, head, sound(), one)
	for _, tt := range []struct {
		name string
		kept []byte
		host *osfingerprint.OSInfo
		want string
	}{
		{"another form", headed(func(h *header) { h.Format = 1 }), ol9, "is in form 1"},
		{"another release", headed(func(h *header) { h.Release = 8 }), ol9, "kept for Oracle Linux 8 x86_64, not Oracle Linux 9 x86_64"},
		{"another architecture", whole, ol9arm, "kept for Oracle Linux 9 x86_64, not Oracle Linux 9 aarch64"},
		{"an architecture Oracle names none by", headed(func(h *header) { h.Arch = "sparc64" }), ol9, "which name no host"},
		{"no release", headed(func(h *header) { h.Release = 0 }), ol9, "which name no host"},
		{"no time generated", headed(func(h *header) { h.Generated = "2026-12-17" }), ol9, "is not when a file was generated"},
		{"a header with a member Keep does not write", keptLines(t, map[string]any{"format": 1, "release": 9, "arch": "x86_64", "generated": "2026-12-17T16:43:19", "note": "x"}, sound(), one), ol9, `unknown field "note"`},
		{"an identifier that is no advisory's", with(func(a *advisory) { a.ID = "RHSA-2026:1" }), ol9, "its identifier is not an advisory's"},
		{"a day that is none", with(func(a *advisory) { a.Issued = "2026-12-10T00:00:00Z" }), ol9, "is not a day it was issued"},
		{"no fix", with(func(a *advisory) { a.Fixes = []fix{} }), ol9, "it fixes no package"},
		{"a severity a terminal would act on", with(func(a *advisory) { a.Severity = "LOW\x1b[2J" }), ol9, "its severity holds a control character"},
		{"a CVE that is none", with(func(a *advisory) { a.CVEs[0].ID = "CVE-1" }), ol9, `"CVE-1" is not a CVE identifier`},
		{"a CVE named twice", with(func(a *advisory) { a.CVEs = append(a.CVEs, scored{ID: "CVE-2026-1111"}) }), ol9, "it names CVE-2026-1111 twice"},
		{"a vector typed as another version", with(func(a *advisory) { a.CVEs[0].Scores[0].Type = vulnrecord.ScoreCVSS2 }), ol9, "is not of the type CVSS_V2 it is kept as"},
		{"a package with no name", with(func(a *advisory) { a.Fixes[0].Package = "" }), ol9, "a package's name is empty"},
		{"a package's name with a space", with(func(a *advisory) { a.Fixes[0].Package = "kernel uek" }), ol9, `"kernel uek" is not a package's name`},
		{"a fix with a zero epoch", with(func(a *advisory) { a.Fixes[0].Fixed = "0:5.15.0-327.226.5.el9uek" }), ol9, "which is not a version with its release"},
		{"a fix with no release", with(func(a *advisory) { a.Fixes[0].Fixed = "5.15.0" }), ol9, "which is not a version with its release"},
		{"a range its fix does not open with", with(func(a *advisory) { a.Fixes[0].From = "5.4.17" }), ol9, `affected from "5.4.17", which its fix at 5.15.0-327.226.5.el9uek does not open with`},
		{"a range that begins at no version", with(func(a *advisory) { a.Fixes[0].From = "5.15.0-327" }), ol9, "does not open with"},
		{"a range its fix holds but does not open with", with(func(a *advisory) { a.Fixes[0].From = "15.0" }), ol9, "does not open with"},
		{"a line that begins past its fix", with(func(a *advisory) { a.Fixes[2].FromEpoch = "3" }), ol9, `affected from the epoch "3", which is not one at or below`},
		{"a line that begins at no epoch", with(func(a *advisory) { a.Fixes[2].FromEpoch = "0" }), ol9, `affected from the epoch "0"`},
		{"a line that begins at no number", with(func(a *advisory) { a.Fixes[2].FromEpoch = "2:" }), ol9, `affected from the epoch "2:"`},
		{"a line of a fix of no epoch", with(func(a *advisory) { a.Fixes[0].FromEpoch = "1" }), ol9, `affected from the epoch "1"`},
		{"a module with no stream", with(func(a *advisory) { a.Fixes[1].Module = "nodejs" }), ol9, "which is not a module and its stream"},
		{"text no release holds", with(func(a *advisory) { a.Fixes[2].ReleaseHolds = "ksplice.*" }), ol9, "which is not text a release holds"},
		{"a fix kept twice", with(func(a *advisory) { a.Fixes = append(a.Fixes, a.Fixes[0]) }), ol9, "its fix of kernel-uek at 5.15.0-327.226.5.el9uek is kept twice"},
		{"an advisory kept twice", keptLines(t, head, sound(), sound(), closing{End: counts{Records: 2}}), ol9, "advisory ELSA-2026-1001 is kept twice"},
		{"an advisory with a member Keep does not write", keptLines(t, head, map[string]any{"id": "ELSA-2026-1001", "issued": "2026-12-10", "fixes": []fix{{Package: "a", Fixed: "1-1"}}, "title": "x"}, one), ol9, `unknown field "title"`},
		{"a line of two kinds", keptLines(t, head, map[string]any{"id": "ELSA-2026-1001", "end": counts{Records: 1}}), ol9, "it is more than one kind of line"},
		{"counts of other lines", keptLines(t, head, sound(), closing{End: counts{Records: 2}}), ol9, "are of 2 advisories, where their lines are 1"},
		{"counts of no advisory", keptLines(t, head, closing{End: counts{}}), ol9, "are of no advisory"},
		{"counts of fewer than no score", keptLines(t, head, sound(), closing{End: counts{Records: 1, LeftScores: -1}}), ol9, "are of -1 scores left out"},
		{"no counts", keptLines(t, head, sound()), ol9, "ends without the counts that close it"},
		{"an advisory after the counts", keptLines(t, head, sound(), one, with2()), ol9, "text follows the counts"},
		{"no header", keptLines(t, sound(), one), ol9, "not Oracle's advisories kept"},
		{"a copy cut short", whole[:len(whole)-9], ol9, "unexpected EOF"},
		{"a copy with more after it", append(slices.Clone(whole), whole...), ol9, "data follows Oracle's advisories kept"},
		{"a copy that is not compressed", []byte(`{"format":2}`), ol9, "not Oracle's advisories kept"},
		{"a host that is not Oracle Linux", whole, &osfingerprint.OSInfo{OS: "linux", Platform: "rocky", PlatformVersion: "9.7", Architecture: "amd64"}, "is for Oracle Linux hosts"},
	} {
		got, _, err := given(t, tt.kept, tt.host)
		if err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s: %v with %d records given, want a refusal that says %q", tt.name, err, len(got), tt.want)
		}
		if err != nil && strings.ContainsFunc(err.Error(), func(r rune) bool { return r == '\n' || r == '\x1b' }) {
			t.Errorf("%s: the refusal is more than one line, or carries what a terminal would act on: %q", tt.name, err)
		}
	}
}

// A repository's line of a package begins at its lowest epoch only where it
// names a repository, the package has another line, no other line takes one
// of its epochs, and that epoch is above 0; advisories that share a
// repository are of one line.
func TestConfineBeginsALineAtItsOwnEpochs(t *testing.T) {
	of := func(id, pkg, fixed string, repositories ...string) advisory {
		return advisory{ID: id, Fixes: []fix{{Package: pkg, Fixed: fixed}}, repositories: repositories}
	}
	for _, tt := range []struct {
		name string
		held []advisory
		want []string
	}{
		{"a line of epochs no other takes", []advisory{
			of("A", "qemu", "17:10.1.0-1.el9", "appstream"), of("B", "qemu", "30:7.2.0-15.el9", "kvm_utils"), of("C", "qemu", "31:7.2.0-44.el9", "kvm_utils"),
		}, []string{"17", "30", "30"}},
		{"lines that share an epoch", []advisory{
			of("A", "libvirt", "1:10.0.0-1.el9", "appstream"), of("B", "libvirt", "30:9.0.0-1.el9", "kvm_utils"), of("C", "libvirt", "1:10.2.0-1.el9", "kvm_utils"),
		}, []string{"", "", ""}},
		{"a line of epoch 0", []advisory{
			of("A", "glibc", "2.34-100.el9", "baseos"), of("B", "glibc", "2:2.34-100.ksplice1.el9", "userspace_ksplice"),
		}, []string{"", "2"}},
		{"repositories one advisory joins", []advisory{
			of("A", "conmon", "2:2.1.10-1.el9", "appstream"), of("B", "conmon", "3:2.1.12-1.el9", "appstream", "olcne18"), of("C", "conmon", "3:2.1.13-1.el9", "olcne18"),
		}, []string{"", "", ""}},
		{"a fix whose advisory names no repository", []advisory{
			of("A", "podman", "2:4.9.4-1.el9", "appstream"), of("B", "podman", "6:5.4.0-1.el9"),
		}, []string{"2", ""}},
		{"a package of one line", []advisory{
			of("A", "openssl", "1:3.5.1-7.el9_7", "baseos"), of("B", "openssl", "1:3.5.1-9.el9_7", "baseos"),
		}, []string{"", ""}},
	} {
		confine(tt.held)
		var got []string
		for _, a := range tt.held {
			got = append(got, a.Fixes[0].FromEpoch)
		}
		if !slices.Equal(got, tt.want) {
			t.Errorf("%s: the lines begin at %q, want %q", tt.name, got, tt.want)
		}
	}
}

// A fix whose version states an epoch affects its package from the version
// its range begins at in that epoch, since a version of an epoch below it is
// below the whole range.
func TestRangeBeginsInTheFixsEpoch(t *testing.T) {
	a := advisory{ID: "ELSA-2026-1001", Issued: "2026-12-10", Fixes: []fix{{Package: "kernel-uek", Fixed: "1:5.15.0-327.el9uek", From: "5.15.0"}}}
	r := a.records("Oracle Linux 9 x86_64", time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC))
	if len(r) != 1 || r[0].Affected[0].Ranges[0][0].Version != "1:5.15.0" {
		t.Errorf("the records are %+v, want one affected from 1:5.15.0", r)
	}
}

// A file that expands past the most Keep reads is refused, with the bound.
func TestKeepRefusesAFileThatExpandsPastItsBound(t *testing.T) {
	var kept bytes.Buffer
	err := keepWithin(datasettest.Fetched(read(t, served), OVAL{}.Origin(ol9).Places()[0]), ol9, &kept, 1000)
	if err == nil || err.Error() != "Oracle's OVAL definitions expand past 1000 bytes" {
		t.Errorf("a file read within 1000 bytes: %v, want it refused as expanding past them", err)
	}
}

// A sound file that expands to one byte more than Keep reads is refused, and
// one that expands to what Keep reads is kept.
func TestKeepHoldsASoundFileToItsBound(t *testing.T) {
	fetched := datasettest.Fetched(read(t, served), OVAL{}.Origin(ol9).Places()[0])
	size, err := io.Copy(io.Discard, bzip2.NewReader(bytes.NewReader(read(t, served))))
	if err != nil {
		t.Fatal(err)
	}
	var kept bytes.Buffer
	if err := keepWithin(fetched, ol9, &kept, size); err != nil {
		t.Errorf("a file that expands to its bound: %v", err)
	}
	if err := keepWithin(fetched, ol9, &kept, size-1); err == nil || !strings.Contains(err.Error(), "expand past") {
		t.Errorf("a sound file one byte past its bound: %v, want it refused for that", err)
	}
}

// with2 is a second sound advisory.
func with2() advisory {
	return advisory{ID: "ELSA-2026-1002", Issued: "2026-12-11", Fixes: []fix{{Package: "curl", Fixed: "8.12.1-3.el9"}}}
}

// An error the reader of the records returns ends the read and is returned
// as it is.
func TestRecordsStopsWhenItsReaderDoes(t *testing.T) {
	kept, err := keptOf(read(t, served), ol9)
	if err != nil {
		t.Fatal(err)
	}
	stop := fmt.Errorf("enough")
	given := 0
	_, err = OVAL{}.Records(bytes.NewReader(kept), ol9, func(vulnrecord.Record) error {
		given++
		return stop
	})
	if err != stop || given != 1 { //nolint:errorlint // the reader's own error is returned as it is
		t.Errorf("the read gave %d records and %v, want it ended by the reader's error at the first", given, err)
	}
}

// The dataset applies to an Oracle Linux host of an architecture Oracle
// publishes advisories for, whatever its major release, and is fetched from
// the file of that release; it applies to no other host, and has no origin
// for one.
func TestAppliesToOracleLinux(t *testing.T) {
	for _, tt := range []struct {
		host    *osfingerprint.OSInfo
		release string
		url     string
	}{
		{ol9, "Oracle Linux 9 x86_64", "https://linux.oracle.com/security/oval/com.oracle.elsa-ol9.xml.bz2"},
		{ol9arm, "Oracle Linux 9 aarch64", "https://linux.oracle.com/security/oval/com.oracle.elsa-ol9.xml.bz2"},
		{&osfingerprint.OSInfo{OS: "linux", Platform: "oracle", PlatformVersion: "8.10", Architecture: "amd64"}, "Oracle Linux 8 x86_64", "https://linux.oracle.com/security/oval/com.oracle.elsa-ol8.xml.bz2"},
		{&osfingerprint.OSInfo{OS: "linux", Platform: "oracle", PlatformVersion: "11", Architecture: "arm64"}, "Oracle Linux 11 aarch64", "https://linux.oracle.com/security/oval/com.oracle.elsa-ol11.xml.bz2"},
		{&osfingerprint.OSInfo{OS: "linux", Platform: "oracle", PlatformVersion: "9.7", Architecture: "386"}, "", ""},
		{&osfingerprint.OSInfo{OS: "linux", Platform: "oracle", PlatformVersion: "9.7"}, "", ""},
		{&osfingerprint.OSInfo{OS: "linux", Platform: "oracle", PlatformVersion: "", Architecture: "amd64"}, "", ""},
		{&osfingerprint.OSInfo{OS: "linux", Platform: "oracle", PlatformVersion: "0.5", Architecture: "amd64"}, "", ""},
		{&osfingerprint.OSInfo{OS: "linux", Platform: "oracle", PlatformVersion: "nine", Architecture: "amd64"}, "", ""},
		{&osfingerprint.OSInfo{OS: "linux", Platform: "rocky", PlatformVersion: "9.7", Architecture: "amd64"}, "", ""},
		{&osfingerprint.OSInfo{OS: "windows", Platform: "oracle", PlatformVersion: "9.7", Architecture: "amd64"}, "", ""},
		{nil, "", ""},
	} {
		release, err := OVAL{}.Release(tt.host)
		origin := OVAL{}.Origin(tt.host)
		if applies := (OVAL{}).AppliesTo(tt.host); applies != (tt.release != "") || release != tt.release || (err == nil) != applies || origin.URL != tt.url {
			t.Errorf("%+v: applies %v, release %q, %v, fetched from %q; want %q from %q", tt.host, applies, release, err, origin.URL, tt.release, tt.url)
		}
		if origin.License != license || origin.Attribution != attribution {
			t.Errorf("%+v: the origin states %q and %q", tt.host, origin.License, origin.Attribution)
		}
		if tt.url != "" {
			if _, err := origin.Hosts(); err != nil {
				t.Errorf("%+v: the origin is refused: %v", tt.host, err)
			}
		}
	}
	if (OVAL{}).Manager() != softwarelist.ManagerRPM || (OVAL{}).Combining() != vulnrecord.AnyRange {
		t.Error("the advisories are not of rpm's packages combined by any range")
	}
}
