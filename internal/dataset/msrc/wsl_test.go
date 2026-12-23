// internal/dataset/msrc/wsl_test.go

package msrc

import (
	"bytes"
	"maps"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/papa0four/orkowatch/internal/dataset"
	"github.com/papa0four/orkowatch/internal/dataset/datasettest"
	"github.com/papa0four/orkowatch/internal/osfingerprint"
	"github.com/papa0four/orkowatch/internal/softwarelist"
	"github.com/papa0four/orkowatch/internal/vulnmatch"
	"github.com/papa0four/orkowatch/internal/vulnrecord"
)

// The rows below are written for the tests in the form the Security Update
// Guide answers a query of affected products; none is a copy of Microsoft's
// data.

const (
	wslReleases   = "https://github.com/microsoft/WSL/releases/tag/"
	kernelNotes   = "https://docs.microsoft.com/en-us/windows/wsl/kernel-release-notes"
	kernelSource  = "https://github.com/microsoft/WSL2-Linux-Kernel"
	microsoftWSL2 = "-microsoft-standard-WSL2"
)

// wslHostAt is a Linux host under WSL whose package is at version, running
// Microsoft's kernel at release, or a custom one when release is empty.
func wslHostAt(version, release string) *osfingerprint.OSInfo {
	host := &osfingerprint.OSInfo{OS: "linux", Platform: "ubuntu", PlatformVersion: "22.04", KernelVersion: "6.12.9-mykernel",
		WSL: &osfingerprint.WSL{Kernel: osfingerprint.WSLKernelCustom, Package: version}}
	if release != "" {
		host.KernelVersion = release + microsoftWSL2
		host.WSL.Kernel, host.WSL.Release = osfingerprint.WSLKernelMicrosoft, release
	}
	return host
}

// wslRow is a row of the Windows Subsystem for Linux as the guide gives it,
// fixed by articles.
func wslRow(id, cve string, articles ...article) row {
	return row{ID: id, CVE: cve, Initial: "2026-10-13T07:00:00Z", Released: "2026-10-14T07:00:00Z",
		Product: "Windows Subsystem for Linux (WSL2)", ProductID: 12069, Base: "5.0.0.0", Severity: "Important", Impact: "Elevation of Privilege",
		Vector: vector, Articles: articles}
}

// fixedAt is an article of the package's release notes that states version.
func fixedAt(version string) article {
	return article{Name: "Release Notes", URL: wslReleases + version, Download: "Security Update", DownloadURL: wslReleases + version, Build: version}
}

// wslRows are rows that name every shape the guide gives: a fix of the
// package, one whose article is no address, a fix of the kernel, a version
// of four numbers no address says is the kernel's, an identifier that is no
// CVE, and a vulnerability two rows name, of two products, rated apart.
func wslRows() []row {
	second := wslRow("00000000-0000-0000-0000-000000000007", "CVE-2026-0005", fixedAt("2.6.2"))
	second.Product, second.ProductID, second.Severity, second.Released = "Windows Subsystem for Linux GUI", 20594, "Critical", "2026-11-10T08:00:00Z"
	return []row{
		wslRow("00000000-0000-0000-0000-000000000001", "CVE-2026-0001", fixedAt("2.7.10")),
		wslRow("00000000-0000-0000-0000-000000000002", "CVE-2026-0002",
			article{Name: "Release Notes", URL: "https://Release 3.0.1 � microsoft/WSL", DownloadURL: "https://learn.microsoft.com/en-us/windows/wsl/install", Build: "3.0.1"}),
		wslRow("00000000-0000-0000-0000-000000000003", "CVE-2026-0003",
			article{Name: "Release Notes", URL: kernelNotes, DownloadURL: kernelSource, Build: "5.15.62.1"}),
		wslRow("00000000-0000-0000-0000-000000000004", "CVE-2026-0004",
			article{Name: "Release Notes", URL: wslReleases + "2.7.10", DownloadURL: wslReleases + "2.7.10", Build: "2.7.10.0"}),
		wslRow("00000000-0000-0000-0000-000000000005", "Not-a-CVE", fixedAt("2.7.10")),
		wslRow("00000000-0000-0000-0000-000000000006", "CVE-2026-0005", fixedAt("2.5.10")),
		second,
	}
}

// keepWSL is what Keep keeps of fetched for host.
func keepWSL(fetched []byte, host *osfingerprint.OSInfo) ([]byte, error) {
	var kept bytes.Buffer
	err := WSL{}.Keep(datasettest.Fetched(fetched, WSL{}.Origin(host).Places()[0]), host, &kept)
	return kept.Bytes(), err
}

// wslKeptRows is wslRows as Keep keeps them.
func wslKeptRows(t *testing.T) []byte {
	t.Helper()
	rows := wslRows()
	kept, err := keepWSL(pagesOf(t, len(rows), rows), wslHostAt("3.0.5.0", ""))
	if err != nil {
		t.Fatal(err)
	}
	return kept
}

// wslMatchedAt is what a match of host finds of kept: each vulnerability by
// the unit it is of and its identifier, and the units as the match states
// them.
func wslMatchedAt(t *testing.T, kept []byte, host *osfingerprint.OSInfo) (map[string]found, []vulnmatch.System) {
	t.Helper()
	judged, unjudged := WSL{}.Systems(host)
	m, err := vulnmatch.New(softwarelist.ManagerWSL, WSL{}.Combining(), nil, judged, host.KernelVersion)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := (WSL{}).Records(asRead(kept), host, m.Add); err != nil {
		t.Fatal(err)
	}
	v := m.Result()
	got := map[string]found{}
	for _, p := range v.Packages {
		if !p.System {
			t.Errorf("matched a package, %+v", p)
		}
		for _, vuln := range p.Vulnerabilities {
			got[p.Package+" "+p.Installed+" "+vuln.ID] = found{vuln.Status, vuln.Fixed, strings.Join(vuln.Records, ",")}
		}
	}
	return got, append(v.Systems, unjudged...)
}

// The guide's rows of WSL are a dataset of every Linux host under WSL,
// whichever kernel it runs, and of no other host.
func TestWSLStatesItself(t *testing.T) {
	d := WSL{}
	under := wslHostAt("3.0.5.0", "6.18.58.1")
	for name, tt := range map[string]struct {
		host *osfingerprint.OSInfo
		want bool
	}{
		"Microsoft's kernel": {under, true},
		"a custom kernel":    {wslHostAt("3.0.5.0", ""), true},
		"WSL 1":              {&osfingerprint.OSInfo{OS: "linux", Platform: "alpine", WSL: &osfingerprint.WSL{Kernel: osfingerprint.WSLKernelNone}}, true},
		"not under WSL":      {&osfingerprint.OSInfo{OS: "linux", Platform: "ubuntu", PlatformVersion: "22.04"}, false},
		"Windows":            {&osfingerprint.OSInfo{OS: "windows", WSL: &osfingerprint.WSL{Kernel: osfingerprint.WSLKernelMicrosoft}}, false},
		"no host":            {nil, false},
	} {
		if got := d.AppliesTo(tt.host); got != tt.want {
			t.Errorf("%s: applies %v, want %v", name, got, tt.want)
		}
		release, err := d.Release(tt.host)
		if (err == nil) != tt.want || (tt.want && release != "Windows Subsystem for Linux") || (!tt.want && !strings.Contains(err.Error(), "msrc-wsl is for Linux hosts under WSL")) {
			t.Errorf("%s: release %q, %v", name, release, err)
		}
		if units, unjudged := d.Systems(tt.host); !tt.want && (units != nil || unjudged != nil) {
			t.Errorf("%s: names the units %+v, %+v", name, units, unjudged)
		}
	}
	if d.ID() != "msrc-wsl" || d.Manager() != softwarelist.ManagerWSL || d.Combining() != vulnrecord.FixClears ||
		d.Gives() != "matching of the WSL package and Microsoft's WSL 2 kernel" || d.MaxBytes() <= 0 || d.FetchMaxBytes() < d.MaxBytes() {
		t.Errorf("the dataset states %q, %q, %v, %q, %d, %d", d.ID(), d.Manager(), d.Combining(), d.Gives(), d.MaxBytes(), d.FetchMaxBytes())
	}
}

// The rows are fetched from the guide by the products' name, in pages its
// count names, with the guide's terms, alike for every host.
func TestWSLOrigin(t *testing.T) {
	d := WSL{}
	origin := d.Origin(wslHostAt("3.0.5.0", "6.18.58.1"))
	at, err := url.Parse(origin.URL)
	if err != nil || at.Host != "api.msrc.microsoft.com" || at.Path != "/sug/v2.0/en-US/affectedProduct" {
		t.Fatalf("the origin is %q, %v", origin.URL, err)
	}
	if q := at.Query(); q.Get("$filter") != "contains(product,'Subsystem for Linux')" || q.Get("$top") != "1" || q.Get("$count") != "true" {
		t.Errorf("the origin asks %s", at.RawQuery)
	}
	if origin.Pages == nil || origin.Pages.List == nil || origin.Pages.Lead != nil || len(origin.Elsewhere) != 1 || origin.MaxBytes != d.FetchMaxBytes() ||
		origin.License != (Guide{}).Origin(client).License || origin.Attribution != "Microsoft Security Update Guide, https://msrc.microsoft.com/update-guide" {
		t.Errorf("the origin is %+v", origin)
	}
	if other := d.Origin(wslHostAt("2.7.8", "")); other.URL != origin.URL {
		t.Errorf("another host's origin is %q", other.URL)
	}
}

// The units are the WSL package at the version the host states, or that
// unit not judged with why where it states none, and Microsoft's kernel at
// Microsoft's release of it, named as the running kernel; a custom kernel
// and WSL 1 are no unit of the rows.
func TestWSLSystems(t *testing.T) {
	pkg := func(version string) softwarelist.SoftwareEntry {
		return softwarelist.SoftwareEntry{Name: "Windows Subsystem for Linux", Version: version, Manager: softwarelist.ManagerWSL}
	}
	kernel := softwarelist.SoftwareEntry{Name: "WSL 2 kernel", Version: "6.18.58.1", Manager: softwarelist.ManagerWSL, Kernel: "6.18.58.1-microsoft-standard-WSL2"}
	notRead := wslHostAt("", "6.18.58.1")
	notRead.WSL.PackageNotRead = "this WSL has no wslinfo, which WSL 2.0.4 added"
	one := &osfingerprint.OSInfo{OS: "linux", Platform: "alpine", KernelVersion: "4.4.0-19041-Microsoft", WSL: &osfingerprint.WSL{Kernel: osfingerprint.WSLKernelNone, Package: "2.7.8.0"}}
	for name, tt := range map[string]struct {
		host     *osfingerprint.OSInfo
		units    []softwarelist.SoftwareEntry
		unjudged []vulnmatch.System
	}{
		"Microsoft's kernel": {wslHostAt("3.0.5.0", "6.18.58.1"), []softwarelist.SoftwareEntry{pkg("3.0.5.0"), kernel}, nil},
		"a custom kernel":    {wslHostAt("3.0.5.0", ""), []softwarelist.SoftwareEntry{pkg("3.0.5.0")}, nil},
		"WSL 1":              {one, []softwarelist.SoftwareEntry{pkg("2.7.8.0")}, nil},
		"version not read": {notRead, []softwarelist.SoftwareEntry{kernel},
			[]vulnmatch.System{{Name: "Windows Subsystem for Linux", NotJudged: "its version was not read: this WSL has no wslinfo, which WSL 2.0.4 added"}}},
		"named by a target": {wslHostAt("", ""), nil,
			[]vulnmatch.System{{Name: "Windows Subsystem for Linux", NotJudged: "its version is not stated"}}},
	} {
		if units, unjudged := (WSL{}).Systems(tt.host); !slices.EqualFunc(units, tt.units, softwarelist.SoftwareEntry.Equal) || !slices.Equal(unjudged, tt.unjudged) {
			t.Errorf("%s: units %+v, not judged %+v; want %+v, %+v", name, units, unjudged, tt.units, tt.unjudged)
		}
	}
}

// The listing's count names the pages, a thousand rows each, in the order of
// the rows' identifiers, and a count of none or of more than the dataset
// takes is refused.
func TestWSLListingGivesThePages(t *testing.T) {
	origin := WSL{}.Origin(wslHostAt("3.0.5.0", ""))
	at, err := url.Parse(origin.URL)
	if err != nil {
		t.Fatal(err)
	}
	pages, err := origin.Pages.List(strings.NewReader(`{"@odata.count":1001,"value":[]}`), at)
	if err != nil || len(pages) != 2 {
		t.Fatalf("pages %q, %v", pages, err)
	}
	for i, p := range pages {
		u, err := url.Parse(p)
		if err != nil || u.Host != at.Host || u.Path != at.Path {
			t.Fatalf("page %q, %v", p, err)
		}
		if q := u.Query(); q.Get("$filter") != at.Query().Get("$filter") || q.Get("$top") != "1000" || q.Get("$skip") != []string{"0", "1000"}[i] ||
			q.Get("$orderby") != "id" || q.Get("$count") != "true" {
			t.Errorf("page %d is %s", i, p)
		}
	}
	if pages, err := origin.Pages.List(strings.NewReader(`{"@odata.count":4000,"value":[]}`), at); err != nil || len(pages) != origin.Pages.MaxPages {
		t.Errorf("the most rows gave %d pages, %v", len(pages), err)
	}
	if _, err := origin.Pages.List(strings.NewReader(`{"@odata.count":0,"value":[]}`), at); err == nil || !strings.Contains(err.Error(), "no rows of the Windows Subsystem for Linux") {
		t.Errorf("no rows gave %v", err)
	}
	if _, err := origin.Pages.List(strings.NewReader(`{"@odata.count":4001,"value":[]}`), at); err == nil {
		t.Error("more rows than the dataset takes were listed")
	}
}

// A fixed version is the package's when it is three numbers, the kernel's
// when it is four and an address names the kernel, and neither's otherwise.
func TestUnitOf(t *testing.T) {
	for name, tt := range map[string]struct {
		a    article
		unit string
	}{
		"three numbers":                        {fixedAt("2.7.10"), "package"},
		"three numbers, a kernel's address":    {article{URL: kernelNotes, Build: "2.7.10"}, "package"},
		"four, the kernel's notes":             {article{URL: kernelNotes, Build: "5.15.62.1"}, "kernel"},
		"four, the kernel's source":            {article{URL: "https://Release �", DownloadURL: kernelSource, Build: "5.15.62.1"}, "kernel"},
		"four, no kernel's address":            {article{URL: wslReleases + "2.7.10", Build: "2.7.10.0"}, ""},
		"two numbers":                          {fixedAt("2.7"), ""},
		"one number":                           {fixedAt("3"), ""},
		"five numbers":                         {article{URL: kernelNotes, Build: "5.15.62.1.1"}, ""},
		"no version":                           {fixedAt(""), ""},
		"a pre-release":                        {fixedAt("2.7.10-rc1"), ""},
		"a Windows build, the kernel's source": {article{DownloadURL: kernelSource, Build: "10.0.26300"}, "package"},
	} {
		if unit, ok := unitOf(tt.a); unit != tt.unit || ok != (tt.unit != "") {
			t.Errorf("%s: unit %q, %v; want %q", name, unit, ok, tt.unit)
		}
	}
}

// What is kept is each vulnerability once, with the fixes of every row that
// names it, the unit each is of, and its article where that is an address;
// a row that is no CVE and a version of neither unit are left out and
// counted, and the note says so with how the fixes are read.
func TestWSLKeepsTheRows(t *testing.T) {
	kept := wslKeptRows(t)
	var records []vulnrecord.Record
	host := wslHostAt("3.0.5.0", "")
	facts, err := WSL{}.Records(asRead(kept), host, func(r vulnrecord.Record) error {
		records = append(records, r)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	type given struct{ id, unit, fixed, advisory, rating string }
	var got []given
	for _, r := range records {
		a := r.Affected[0]
		if len(r.Affected) != 1 || len(a.Ranges) != 1 || !slices.Equal(r.Vulnerabilities, []string{r.ID}) || a.Ecosystem != "Windows Subsystem for Linux" ||
			a.Terms != vulnrecord.Carried || r.Claim != vulnrecord.Affects || a.Ranges[0][0] != (vulnrecord.Bound{Kind: vulnrecord.From, Version: vulnrecord.First}) ||
			a.Ranges[0][1].Kind != vulnrecord.Before || !reflect.DeepEqual(r.Scores, []vulnrecord.Score{{Type: "CVSS_V3", Score: vector}}) {
			t.Errorf("the record is %+v", r)
		}
		got = append(got, given{r.ID, a.Package, a.Ranges[0][1].Version, r.Advisory, r.Rating})
	}
	want := []given{
		{"CVE-2026-0001", "Windows Subsystem for Linux", "2.7.10", wslReleases + "2.7.10", "Important"},
		{"CVE-2026-0002", "Windows Subsystem for Linux", "3.0.1", "", "Important"},
		{"CVE-2026-0003", "WSL 2 kernel", "5.15.62.1", kernelNotes, "Important"},
		{"CVE-2026-0005", "Windows Subsystem for Linux", "2.5.10", wslReleases + "2.5.10", "Important"},
		{"CVE-2026-0005", "Windows Subsystem for Linux", "2.6.2", wslReleases + "2.6.2", "Critical"},
	}
	if !slices.Equal(got, want) {
		t.Errorf("the records are %+v, want %+v", got, want)
	}
	if facts.Version != "Windows Subsystem for Linux" || facts.Date.Format("2006-01-02") != "2026-11-10" || facts.NewestPublished.Format("2006-01-02") != "2026-10-13" {
		t.Errorf("the facts are %+v", facts)
	}
	for _, part := range []string{"each fixed in a version of the WSL package or a release of Microsoft's WSL 2 kernel, which wsl --update installs",
		"one fixed version is stated for each, so a pre-release of a later series published before the fix may read as fixed and not hold it",
		"; 1 left out, their identifiers neither a CVE nor an advisory", "; 1 fixed versions left out, naming neither the package nor the kernel",
		"; 1 not matched, no fixed version kept for them"} {
		if !strings.Contains(facts.Note, part) {
			t.Errorf("the note %q does not say %q", facts.Note, part)
		}
	}
	if checked, err := (WSL{}).Check(asRead(kept), host); err != nil || checked != facts {
		t.Errorf("Check gave %+v, %v", checked, err)
	}
	clean := wslRows()[:1]
	plain, err := keepWSL(pagesOf(t, 1, clean), host)
	if err != nil {
		t.Fatal(err)
	}
	if facts, err := (WSL{}).Check(asRead(plain), host); err != nil || strings.Contains(facts.Note, "left out") || strings.Contains(facts.Note, "not matched") {
		t.Errorf("rows with nothing left out are noted %q, %v", facts.Note, err)
	}
}

// A version below a fix has the vulnerability, with the fix as one
// available, and one at or above it does not: the package by its own
// version, in three numbers or four, and Microsoft's kernel by its release.
// A vulnerability fixed in two versions is cleared by either. A custom
// kernel is no unit, and a package whose version was not read is not judged.
func TestWSLMatchesByVersion(t *testing.T) {
	kept := wslKeptRows(t)
	const pkg, kernel = "Windows Subsystem for Linux ", "WSL 2 kernel "
	for name, tt := range map[string]struct {
		host *osfingerprint.OSInfo
		want map[string]found
	}{
		"below every fix": {wslHostAt("2.5.9", "5.15.57.1"), map[string]found{
			pkg + "2.5.9 CVE-2026-0001":        {vulnmatch.StatusFixAvailable, "2.7.10", "CVE-2026-0001"},
			pkg + "2.5.9 CVE-2026-0002":        {vulnmatch.StatusFixAvailable, "3.0.1", "CVE-2026-0002"},
			pkg + "2.5.9 CVE-2026-0005":        {vulnmatch.StatusFixAvailable, "2.5.10", "CVE-2026-0005"},
			kernel + "5.15.57.1 CVE-2026-0003": {vulnmatch.StatusFixAvailable, "5.15.62.1", "CVE-2026-0003"},
		}},
		"at one fix of two": {wslHostAt("2.5.10.0", "5.15.62.1"), map[string]found{
			pkg + "2.5.10.0 CVE-2026-0001": {vulnmatch.StatusFixAvailable, "2.7.10", "CVE-2026-0001"},
			pkg + "2.5.10.0 CVE-2026-0002": {vulnmatch.StatusFixAvailable, "3.0.1", "CVE-2026-0002"},
		}},
		"between the series": {wslHostAt("2.7.10", ""), map[string]found{
			pkg + "2.7.10 CVE-2026-0002": {vulnmatch.StatusFixAvailable, "3.0.1", "CVE-2026-0002"},
		}},
		"above every fix": {wslHostAt("3.0.5.0", "6.18.58.1"), map[string]found{}},
	} {
		if got, _ := wslMatchedAt(t, kept, tt.host); !reflect.DeepEqual(got, tt.want) {
			t.Errorf("%s: matched %+v, want %+v", name, got, tt.want)
		}
	}
	_, units := wslMatchedAt(t, kept, wslHostAt("3.0.5.0", "6.18.58.1"))
	want := []vulnmatch.System{{Name: "WSL 2 kernel", Installed: "6.18.58.1", Kernel: "6.18.58.1-microsoft-standard-WSL2", Running: true},
		{Name: "Windows Subsystem for Linux", Installed: "3.0.5.0"}}
	if !reflect.DeepEqual(units, want) {
		t.Errorf("the units are %+v, want %+v", units, want)
	}
	notRead := wslHostAt("", "5.15.57.1")
	notRead.WSL.PackageNotRead = "this WSL has no wslinfo, which WSL 2.0.4 added"
	got, units := wslMatchedAt(t, kept, notRead)
	if len(got) != 1 || got[kernel+"5.15.57.1 CVE-2026-0003"].fixed != "5.15.62.1" || len(units) != 2 ||
		units[1] != (vulnmatch.System{Name: "Windows Subsystem for Linux", NotJudged: "its version was not read: this WSL has no wslinfo, which WSL 2.0.4 added"}) {
		t.Errorf("with the package's version not read: matched %+v, units %+v", got, units)
	}
}

// Keep refuses a host the dataset is not for, data from anywhere but the
// guide, pages whose rows changed while they were fetched, rows that leave
// no vulnerability, a vulnerability two rows state differently, and a row
// whose dates are none.
func TestWSLKeepRefuses(t *testing.T) {
	host := wslHostAt("3.0.5.0", "")
	rows := wslRows()
	fetched := pagesOf(t, len(rows), rows)
	if _, err := keepWSL(fetched, &osfingerprint.OSInfo{OS: "linux", Platform: "ubuntu"}); err == nil || !strings.Contains(err.Error(), "msrc-wsl is for Linux hosts under WSL") {
		t.Errorf("a host not under WSL kept: %v", err)
	}
	var kept bytes.Buffer
	if err := (WSL{}).Keep(datasettest.Fetched(fetched, dataset.Place{URL: documentsListing}), host, &kept); err == nil || !strings.Contains(err.Error(), "which is neither the guide nor NVD") {
		t.Errorf("data from the monthly documents kept: %v", err)
	}
	twice := wslRow("00000000-0000-0000-0000-000000000009", "CVE-2026-0001", fixedAt("2.7.10"))
	twice.Initial = "2026-09-08T07:00:00Z"
	undated := wslRow("00000000-0000-0000-0000-000000000009", "CVE-2026-0009", fixedAt("2.7.10"))
	undated.Released = "yesterday"
	rescored := wslRow("00000000-0000-0000-0000-000000000009", "CVE-2026-0001", fixedAt("2.7.10"))
	rescored.Vector = vector4
	for name, tt := range map[string]struct {
		fetched []byte
		says    string
	}{
		"a row short of the count":    {pagesOf(t, len(rows)+1, rows), "rows of the"},
		"a row on two pages":          {pagesOf(t, len(rows)+1, rows, rows[:1]), "is on two pages"},
		"two counts":                  {append(pagesOf(t, 2, rows[:1]), pagesOf(t, 3, rows[1:2])...), "do not state one count"},
		"no vulnerability":            {pagesOf(t, 1, rows[4:5]), "no vulnerability named by a CVE or an advisory"},
		"two publish times":           {pagesOf(t, len(rows)+1, append(rows, twice)), "CVE-2026-0001 is named twice with two of its publish time"},
		"two vectors":                 {pagesOf(t, len(rows)+1, append(rows, rescored)), "CVE-2026-0001 is named twice with differing vectors"},
		"a date that is none":         {pagesOf(t, 1, []row{undated}), "CVE-2026-0009: its modified time"},
		"not the guide's answer":      {[]byte("<html>"), "not the guide's answer"},
		"nothing fetched":             {nil, "no page of the guide was read"},
		"a count with no rows at all": {pagesOf(t, 0, nil), "rows of the"},
	} {
		if _, err := keepWSL(tt.fetched, host); err == nil || !strings.Contains(err.Error(), tt.says) {
			t.Errorf("%s: kept, %v; want a refusal saying %q", name, err, tt.says)
		}
	}
}

// Records refuses what Keep would not have kept: another release, a count of
// none, a field Keep does not write, a unit that is neither, a version that
// is none, an article that is no address, a vulnerability named twice, fewer
// vulnerabilities than the header counts, and text after them; and a host
// the dataset is not for.
func TestWSLRecordsRefuse(t *testing.T) {
	host := wslHostAt("3.0.5.0", "")
	const head = `{"format":4,"release":"Windows Subsystem for Linux","records":1,"left_ids":0,"left_fixes":0}`
	const dates = `"published":"2026-10-13T07:00:00Z","modified":"2026-10-14T07:00:00Z"`
	one := `{"id":"CVE-2026-0001",` + dates + `,"fixes":[{"unit":"package","version":"2.7.10","url":"https://github.com/microsoft/WSL/releases/tag/2.7.10"}]}`
	if _, err := (WSL{}).Check(asRead(gzipped(t, head, one)), host); err != nil {
		t.Fatalf("what Keep keeps is refused: %v", err)
	}
	fix := func(f string) string { return `{"id":"CVE-2026-0001",` + dates + `,"fixes":[` + f + `]}` }
	for name, tt := range map[string]struct {
		lines []string
		says  string
	}{
		"another release":         {[]string{`{"format":4,"release":"10.0.26300 x64 client","records":1,"left_ids":0,"left_fixes":0}`, one}, "was kept for"},
		"a count of none":         {[]string{`{"format":4,"release":"Windows Subsystem for Linux","records":0,"left_ids":0,"left_fixes":0}`}, "counts no vulnerability"},
		"the Windows header":      {[]string{`{"format":4,"release":"Windows Subsystem for Linux","product":"x","records":1,"left_ids":0,"left_builds":0}`, one}, "not the guide's data kept"},
		"a field not written":     {[]string{head, fix(`{"unit":"package","version":"2.7.10","kb":"5070000"}`)}, "cannot be read"},
		"a unit that is neither":  {[]string{head, fix(`{"unit":"windows","version":"2.7.10"}`)}, "neither the package nor the kernel"},
		"no version":              {[]string{head, fix(`{"unit":"package","version":""}`)}, "its fixed version"},
		"a pre-release":           {[]string{head, fix(`{"unit":"package","version":"2.7.10-rc1"}`)}, "its fixed version"},
		"an http article":         {[]string{head, fix(`{"unit":"package","version":"2.7.10","url":"http://github.com/microsoft/WSL"}`)}, "is no address"},
		"an article with no host": {[]string{head, fix(`{"unit":"package","version":"2.7.10","url":"https:///releases"}`)}, "is no address"},
		"not a CVE":               {[]string{head, `{"id":"GHSA-0000",` + dates + `}`}, "neither a CVE nor an advisory"},
		"named twice":             {[]string{`{"format":4,"release":"Windows Subsystem for Linux","records":2,"left_ids":0,"left_fixes":0}`, one, one}, "CVE-2026-0001 is named twice"},
		"fewer than counted":      {[]string{`{"format":4,"release":"Windows Subsystem for Linux","records":2,"left_ids":0,"left_fixes":0}`, one}, "vulnerability 2 of 2 cannot be read"},
		"text after them":         {[]string{head, one, one}, "text follows the vulnerabilities"},
	} {
		if _, err := (WSL{}).Check(asRead(gzipped(t, tt.lines...)), host); err == nil || !strings.Contains(err.Error(), tt.says) {
			t.Errorf("%s: checked, %v; want a refusal saying %q", name, err, tt.says)
		}
	}
	if _, err := (WSL{}).Check(asRead([]byte("not gzip")), host); err == nil {
		t.Error("data that is not gzip was checked")
	}
	if _, err := (WSL{}).Check(asRead(gzipped(t, head, one)), &osfingerprint.OSInfo{OS: "linux", Platform: "ubuntu"}); err == nil || !strings.Contains(err.Error(), "msrc-wsl is for Linux hosts under WSL") {
		t.Errorf("a host not under WSL checked: %v", err)
	}
}

// A vulnerability of WSL is described by the title the guide gives it, read
// at its page in the guide, on each of its fixes' records; one whose title
// cannot be kept is counted in the note.
func TestWSLIsDescribedByTheGuidesTitles(t *testing.T) {
	rows := wslRows()
	host := wslHostAt("3.0.5.0", "")
	var kept bytes.Buffer
	fetched := fetchedOf(t, WSL{}.Origin(host).Places()[0], pagesOf(t, len(rows), rows), titlesOf(t,
		titled{CVE: "CVE-2026-0001", Title: "Windows Subsystem for Linux  Elevation of Privilege Vulnerability"}, titled{CVE: "CVE-2026-0003", Title: "A kernel\u009b2J"}, titled{CVE: "CVE-2026-0005", Title: "Rated apart"}))
	if err := (WSL{}).Keep(fetched, host, &kept); err != nil {
		t.Fatal(err)
	}
	got := map[string]vulnrecord.Text{}
	facts, err := WSL{}.Records(asRead(kept.Bytes()), host, func(r vulnrecord.Record) error {
		got[r.ID+" "+r.Affected[0].Ranges[0][1].Version] = r.Description
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	const page = "https://msrc.microsoft.com/update-guide/vulnerability/"
	want := map[string]vulnrecord.Text{
		"CVE-2026-0001 2.7.10":    {Text: "Windows Subsystem for Linux Elevation of Privilege Vulnerability", Address: page + "CVE-2026-0001"},
		"CVE-2026-0002 3.0.1":     {},
		"CVE-2026-0003 5.15.62.1": {},
		"CVE-2026-0005 2.5.10":    {Text: "Rated apart", Address: page + "CVE-2026-0005"},
		"CVE-2026-0005 2.6.2":     {Text: "Rated apart", Address: page + "CVE-2026-0005"},
	}
	if !maps.Equal(got, want) {
		t.Errorf("the descriptions are %+v, want %+v", got, want)
	}
	if !strings.HasSuffix(facts.Note, "; "+dataset.Undescribed(1).Note()) {
		t.Errorf("the note is %q", facts.Note)
	}
}

// What was kept is refused when it is of another form, or when a description
// of it is read anywhere but its vulnerability's page in the guide or at
// NVD, or is not text as Keep keeps it.
func TestWSLRecordsRefuseDescriptions(t *testing.T) {
	host := wslHostAt("3.0.5.0", "")
	const head = `{"format":4,"release":"Windows Subsystem for Linux","records":1,"left_ids":0,"left_fixes":0}`
	vuln := func(description string) string {
		return `{"id":"CVE-2026-0001","published":"2026-10-13T07:00:00Z","modified":"2026-10-14T07:00:00Z","description":` + description + `}`
	}
	for _, page := range []string{"https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-0001", "https://nvd.nist.gov/vuln/detail/CVE-2026-0001"} {
		if _, err := (WSL{}).Check(asRead(gzipped(t, head, vuln(`{"text":"A title","address":"`+page+`"}`))), host); err != nil {
			t.Errorf("a description read at %s is refused: %v", page, err)
		}
	}
	for name, tt := range map[string]struct{ head, description, says string }{
		"no format":           {strings.Replace(head, `"format":4,`, "", 1), `{"text":"A title","address":"https://nvd.nist.gov/vuln/detail/CVE-2026-0001"}`, "kept guide data of format 0, where this version of owatch reads 4"},
		"undescribed below 0": {strings.Replace(head, `"left_fixes":0`, `"left_fixes":0,"undescribed":-1`, 1), `{"text":"A title","address":"https://nvd.nist.gov/vuln/detail/CVE-2026-0001"}`, "states a count that cannot be"},
		"another's page":      {head, `{"text":"A title","address":"https://nvd.nist.gov/vuln/detail/CVE-2026-0002"}`, "which is not its page"},
		"another site":        {head, `{"text":"A title","address":"https://example.com/CVE-2026-0001"}`, "which is not its page"},
		"no page":             {head, `{"text":"A title"}`, "which is not its page"},
		"a control character": {head, `{"text":"A\u001b[2J title","address":"https://nvd.nist.gov/vuln/detail/CVE-2026-0001"}`, "its description holds a control character"},
	} {
		if _, err := (WSL{}).Check(asRead(gzipped(t, tt.head, vuln(tt.description))), host); err == nil || !strings.Contains(err.Error(), tt.says) {
			t.Errorf("%s: checked, %v; want a refusal saying %q", name, err, tt.says)
		}
	}
}

// A vulnerability named by two rows takes the severity only one of them
// states as its own, whichever row comes first, so every fix of it is rated;
// a row that rates it differently rates its own fixes, and one that states
// no severity leaves a fix's own as it is.
func TestWSLRowsMergeTheirSeverity(t *testing.T) {
	row := func(severity, version string) wslKept {
		return wslKept{ID: "CVE-2026-0001", Published: "2026-11-27T00:00:00Z", Modified: "2026-11-27T00:00:00Z", Severity: severity,
			Fixes: []wslFix{{Unit: unitPackage, Version: version}}}
	}
	for name, tt := range map[string]struct {
		first, second wslKept
		want          []string
	}{
		"the first states none":        {row("", "2.5.7"), row("Important", "2.6.1"), []string{"Important", "Important"}},
		"the second states none":       {row("Important", "2.5.7"), row("", "2.6.1"), []string{"Important", "Important"}},
		"they differ":                  {row("Important", "2.5.7"), row("Critical", "2.6.1"), []string{"Important", "Critical"}},
		"none after a fix rated apart": {wslKept{ID: "CVE-2026-0001", Published: "2026-11-27T00:00:00Z", Modified: "2026-11-27T00:00:00Z", Severity: "Important", Fixes: []wslFix{{Unit: unitPackage, Version: "2.5.7", Severity: "Critical"}}}, row("", "2.5.7"), []string{"Critical", "Important"}},
	} {
		k := tt.first
		if err := k.merge(tt.second); err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		var got []string
		for _, r := range k.records() {
			got = append(got, r.Rating)
		}
		if !slices.Equal(got, tt.want) {
			t.Errorf("%s: the fixes are rated %q, want %q", name, got, tt.want)
		}
	}
}
