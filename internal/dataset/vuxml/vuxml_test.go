// internal/dataset/vuxml/vuxml_test.go

package vuxml

import (
	"bytes"
	"compress/bzip2"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/papa0four/orkowatch/internal/dataset"
	"github.com/papa0four/orkowatch/internal/osfingerprint"
	"github.com/papa0four/orkowatch/internal/softwarelist"
	"github.com/papa0four/orkowatch/internal/vulnmatch"
	"github.com/papa0four/orkowatch/internal/vulnrecord"
)

// excerpt is a recorded excerpt of vuln.xml.bz2 as vuxml.freebsd.org served
// it on 2026-11-26: its declaration, DOCTYPE, and copyright notice as the
// document gives them, its 30 newest entries, and entries of each shape a
// range takes, a cancelled entry, and entries naming no CVE or an old CAN-
// name, the entries that name CVE-2023-26112 for py39-configobj, the one
// that names ja-openoffice in two places, and two whose ranges are
// contradictory, 44 in all, compressed with bzip2.
const (
	excerpt    = "testdata/vuln-2026-11-26-excerpt.xml.bz2"
	excerptSum = "26e85f3744dcdd6f173aa83fb9876d6fdb7d60b81cda2c63fcb94cb2ded2afe4"
)

var freebsd = &osfingerprint.OSInfo{OS: "freebsd", Platform: "freebsd", PlatformVersion: "15.1-RELEASE"}

// recorded is the excerpt, refused when it is not the file recorded.
func recorded(t *testing.T) []byte {
	t.Helper()
	data, err := os.ReadFile(excerpt)
	if err != nil {
		t.Fatal(err)
	}
	if got := sha256.Sum256(data); hex.EncodeToString(got[:]) != excerptSum {
		t.Fatalf("%s hashes to %x, not what was recorded", excerpt, got)
	}
	return data
}

// records reads data as the document for FreeBSD and gives its entries by
// their identifiers.
func records(t *testing.T, data []byte) (map[string]vulnrecord.Record, error) {
	t.Helper()
	got := map[string]vulnrecord.Record{}
	_, err := Document{}.Records(bytes.NewReader(data), freebsd, func(r vulnrecord.Record) error {
		got[r.ID] = r
		return nil
	})
	return got, err
}

// The document names itself, applies to FreeBSD hosts alone, and is fetched
// from vuxml.freebsd.org as bzip2, under its license; a FreeBSD match of it
// carries one release whatever the host's.
func TestDocumentStatesItself(t *testing.T) {
	d := Document{}
	if d.ID() != "vuxml" || d.Manager() != softwarelist.ManagerPkg || d.MaxBytes() != 8<<20 {
		t.Errorf("id %q, manager %q, max %d", d.ID(), d.Manager(), d.MaxBytes())
	}
	if o := d.Origin(nil); o.URL != "https://vuxml.freebsd.org/freebsd/vuln.xml.bz2" || o.License != "BSD 2-clause" || o.Attribution == "" {
		t.Errorf("origin %+v", o)
	}
	for host, want := range map[*osfingerprint.OSInfo]bool{
		freebsd: true,
		{OS: "freebsd", Platform: "freebsd", PlatformVersion: "14.3-RELEASE"}: true,
		{OS: "linux", Platform: "ubuntu", PlatformVersion: "26.04"}:           false,
		nil: false,
	} {
		if got := d.AppliesTo(host); got != want {
			t.Errorf("applies to %+v: %v", host, got)
		}
	}
	if got, err := d.Release(freebsd); err != nil || got != "FreeBSD ports" {
		t.Errorf("release %q, %v", got, err)
	}
	if _, err := d.Release(&osfingerprint.OSInfo{OS: "linux"}); err == nil {
		t.Error("a Linux host was given a release")
	}
}

// Each entry of the excerpt is given as matching reads it: its CVEs, its
// topic as its description, the page pkg audit names for it, and each name
// of each package with its ranges, a range with no lower bound from the
// first version and a bare * the first version, as pkg reads it. A
// cancelled entry is not given, a CAN- name is left out, a name a package
// gives twice is given once, a package whose only range holds no version,
// as before a bare * does, is left out, and the document's date is its
// newest.
func TestRecordsOfTheExcerpt(t *testing.T) {
	data := recorded(t)
	facts, err := Document{}.Check(bytes.NewReader(data), freebsd)
	if err != nil || facts.Version != "FreeBSD ports" || facts.Note != "" || !facts.Date.Equal(time.Date(2026, 11, 26, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("facts %+v, %v", facts, err)
	}
	got, err := records(t, data)
	if err != nil || len(got) != 43 {
		t.Fatalf("%d records, %v", len(got), err)
	}
	from := func(v string) vulnrecord.Bound { return vulnrecord.Bound{Kind: vulnrecord.From, Version: v} }
	before := func(v string) vulnrecord.Bound { return vulnrecord.Bound{Kind: vulnrecord.Before, Version: v} }
	after := func(v string) vulnrecord.Bound { return vulnrecord.Bound{Kind: vulnrecord.After, Version: v} }
	exactly := func(v string) vulnrecord.Bound { return vulnrecord.Bound{Kind: vulnrecord.Exactly, Version: v} }
	ranges := func(r vulnrecord.Record, name string) [][]vulnrecord.Bound {
		for _, a := range r.Affected {
			if a.Package == name {
				return a.Ranges
			}
		}
		return nil
	}

	psgi := got["a22c60b3-e987-11f1-97dc-40b034429ecf"]
	if !slices.Equal(psgi.Vulnerabilities, []string{"CVE-2026-120637", "CVE-2026-120638", "CVE-2026-120639", "CVE-2026-120647"}) ||
		psgi.Advisory != "https://vuxml.FreeBSD.org/freebsd/a22c60b3-e987-11f1-97dc-40b034429ecf.html" ||
		psgi.Description != (vulnrecord.Text{Text: "p5-CGI-PSGI -- multiple vulnerabilities\n\nCGI-PSGI project reports:\nMultiple vulnerabilities:\n" +
			"- Never read the process's @ARGV as request parameters (CVE-2026-120637 on CGI.pm < 5.02, and envs with no REQUEST_METHOD)\n" +
			"- header and redirect values are no longer HTML unescaped, which allowed header injection via (CVE-2026-120639) and open redirects via /&#47evil.example/ (CVE-2026-120638)\n" +
			"- quotes and backslashes in the -attachment filename are escaped (CVE-2026-120647)"}) || psgi.Described != nil ||
		!reflect.DeepEqual(ranges(psgi, "p5-CGI-PSGI"), [][]vulnrecord.Bound{{from("0"), before("0.16")}}) ||
		psgi.Affected[0].Ecosystem != "FreeBSD ports" {
		t.Errorf("an upper bound alone: %+v", psgi)
	}
	for name, c := range map[string]struct {
		vid, pkg string
		want     [][]vulnrecord.Bound
	}{
		"exactly": {"b51a4121-9607-11f0-becf-00a098b42aeb", "pcre2", [][]vulnrecord.Bound{{exactly("10.45")}}},
		"before a bare *, which holds no version": {"ec49f6b5-ee39-11e8-b2f4-74d435b63d51", "php70-imap", nil},
		"from a bare *":           {"d8382a69-4728-11e8-ba83-0011d823eebd", "polarssl13", [][]vulnrecord.Bound{{from("0")}}},
		"after a wildcard series": {"1e7f0c11-673a-11e5-98c8-60a44c524f57", "otrs", [][]vulnrecord.Bound{{after("3.2.*"), before("3.2.18")}, {after("3.3.*"), before("3.3.15")}, {after("4.0.*"), before("4.0.13")}}},
		"from the first version":  {"8cfb6f42-d2b0-11da-a672-000e0c2e438a", "p5-DBI-137", [][]vulnrecord.Bound{{from("0")}}},
	} {
		if r := ranges(got[c.vid], c.pkg); !reflect.DeepEqual(r, c.want) {
			t.Errorf("%s: %s has %+v, want %+v", name, c.pkg, r, c.want)
		}
	}
	if cves := got["8cfb6f42-d2b0-11da-a672-000e0c2e438a"].Vulnerabilities; len(cves) != 0 {
		t.Errorf("a CAN- name was given as a CVE: %q", cves)
	}
	if _, ok := got["187ab98e-2953-4495-b379-4060bd4b75ee"]; ok {
		t.Error("a cancelled entry was given")
	}
	var roundcube []string
	for _, a := range got["b8fc42ea-e738-11f1-b58b-8447094a420f"].Affected {
		roundcube = append(roundcube, a.Package)
	}
	if !slices.Equal(roundcube, []string{"roundcube-php82", "roundcube-php83", "roundcube-php84", "roundcube-php85"}) {
		t.Errorf("a name given twice: %q", roundcube)
	}
}

// Matched as pkg's packages are, the excerpt's entries say of each version
// what pkg audit 2.6.2 said of it in a FreeBSD 15.1 guest on 2026-11-26, for
// the same document: p5-CGI-PSGI 0.15 is affected and 0.16, its fix, is
// not; php70-imap, whose range is before a bare *, is not; and polarssl13,
// whose range is from a bare *, is; py39-configobj 5.0.8, which an older
// entry covers up to 5.0.6_1 and a later one up to 5.0.8, is; and
// ja-openoffice 6.0.a638 and 2.0.20050406, which one entry names in two
// places, the first of which they are past, are.
func TestMatchesAsPkgAuditDid(t *testing.T) {
	got, err := records(t, recorded(t))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name, version string
		affected      bool
	}{
		{"p5-CGI-PSGI", "0.15", true},
		{"p5-CGI-PSGI", "0.16", false},
		{"php70-imap", "7.0.0", false},
		{"polarssl13", "1.3.0", true},
		{"py39-configobj", "5.0.8", true},
		{"ja-openoffice", "6.0.a638", true},
		{"ja-openoffice", "2.0.20050406", true},
	} {
		m, err := vulnmatch.New(softwarelist.ManagerPkg, Document{}.Combining(), []softwarelist.SoftwareEntry{{Name: c.name, Version: c.version, Manager: softwarelist.ManagerPkg, Source: "x/" + c.name}}, nil, "")
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range got {
			if err := m.Add(r); err != nil {
				t.Fatal(err)
			}
		}
		if affected := len(m.Result().Packages) > 0; affected != c.affected {
			t.Errorf("%s %s affected %v, pkg audit said %v", c.name, c.version, affected, c.affected)
		}
	}
}

// document is a VuXML document of the entries given.
func document(entries ...string) string {
	return `<?xml version="1.0" encoding="utf-8"?>` + "\n" + `<vuxml xmlns="http://www.vuxml.org/apps/vuxml-1">` + strings.Join(entries, "\n") + "</vuxml>\n"
}

// vuln is an entry of the identifier given, holding body.
func vuln(vid, body string) string {
	return `<vuln vid="` + vid + `"><topic>t</topic>` + body + `<dates><discovery>2026-01-01</discovery><entry>2026-01-02</entry></dates></vuln>`
}

// sound is the body of an entry with one package and one range.
const sound = `<affects><package><name>curl</name><range><lt>8.0</lt></range></package></affects><references><cvename>CVE-2026-1</cvename></references>`

const vid = "a22c60b3-e987-11f1-97dc-40b034429ecf"

// A document that is not VuXML in the form vuxml.freebsd.org publishes is
// refused, with the reason, and no entry of it may be used: one that is not
// bzip2, one cut short, one of another root, one that refers to an entity,
// one that expands past its limit, one with no entry, and an entry with an
// identifier that is not a UUID, a bound that is not one, no package, or no
// date it was entered.
func TestRefuses(t *testing.T) {
	data := recorded(t)
	if _, err := (Document{}).Check(strings.NewReader(document(vuln(vid, sound))), freebsd); err == nil {
		t.Error("a document that is not bzip2 was taken")
	}
	if _, err := (Document{}).Check(bytes.NewReader(data[:len(data)/2]), freebsd); err == nil {
		t.Error("a document cut short was taken")
	}
	if _, err := (Document{}).Check(bytes.NewReader(data), &osfingerprint.OSInfo{OS: "linux"}); err == nil {
		t.Error("the document was read for a Linux host")
	}
	if _, err := read(bzip2.NewReader(bytes.NewReader(data)), 1000, nil); err == nil || err.Error() != "the document expands past 1000 bytes" {
		t.Errorf("past its limit: %v", err)
	}
	whole := document(vuln(vid, sound))
	if _, err := read(strings.NewReader(whole), int64(len(whole)), nil); err != nil {
		t.Errorf("a document that ends at its limit: %v", err)
	}
	if _, err := read(strings.NewReader(whole), int64(len(whole))-1, nil); err == nil || !strings.Contains(err.Error(), "the document expands past") {
		t.Errorf("a sound document one byte past its limit: %v, want it refused for that", err)
	}
	if facts, err := read(strings.NewReader(document(vuln(vid, sound))), maxExpanded, nil); err != nil || facts.Version != "FreeBSD ports" ||
		!facts.Date.Equal(time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)) {
		t.Errorf("a sound document gave %+v, %v", facts, err)
	}
	for name, c := range map[string]struct {
		doc, want string
	}{
		"another root":         {`<html><body/></html>`, "not VuXML: the document is html"},
		"an entity":            {document("&vuln-2026;"), "the document ends before its last entry"},
		"no entry":             {document(), "the document holds no entry"},
		"text between entries": {document("words", vuln(vid, sound)), "the document holds text between its entries"},
		"an element after":     {document(vuln(vid, sound)) + "<vuxml/>", "the document holds an element after its end"},
		"another element":      {document(`<html/>`), "html is not an entry of VuXML"},
		"an identifier":        {document(vuln("42", sound)), "entry 42: its identifier is not a UUID"},
		"a bound":              {document(vuln(vid, `<affects><package><name>curl</name><range><ne>8.0</ne></range></package></affects>`)), `"ne" is not a bound of a range`},
		"an empty range":       {document(vuln(vid, `<affects><package><name>curl</name><range></range></package></affects>`)), "a range has no bound"},
		"no range":             {document(vuln(vid, `<affects><package><name>curl</name></package></affects>`)), "curl has no range of versions"},
		"no package":           {document(vuln(vid, `<references><cvename>CVE-2026-1</cvename></references>`)), "it names no package"},
		"a name of no version": {document(vuln(vid, `<affects><package><name>cu&#9;rl</name><range><ge>2.0</ge><lt>1.0</lt></range></package></affects>`)), "a package's name"},
		"only of no version":   {document(vuln(vid, holdingNone)), "the document holds no entry"},
		"no date entered": {document(`<vuln vid="` + vid + `">` + sound + `<dates><discovery>2026-01-01</discovery></dates></vuln>`),
			"it gives no date it was entered"},
		"a date": {document(`<vuln vid="` + vid + `">` + sound + `<dates><entry>yesterday</entry></dates></vuln>`), `"yesterday" is not a date`},
	} {
		if _, err := read(strings.NewReader(c.doc), maxExpanded, nil); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
	}
}

// An entry whose every range holds no version affects nothing: it is not
// given, does not date the data, and is not counted as kept without a
// description.
func TestAnEntryOfNoVersionIsNotGiven(t *testing.T) {
	const other = "b33d71c4-e987-11f1-97dc-40b034429ecf"
	late := `<vuln vid="` + other + `"><topic>a&#155;b</topic>` + holdingNone + `<dates><entry>2026-03-04</entry></dates></vuln>`
	var given []string
	facts, err := read(strings.NewReader(document(vuln(vid, sound), late)), maxExpanded, func(r vulnrecord.Record) error {
		given = append(given, r.ID)
		return nil
	})
	if err != nil || !slices.Equal(given, []string{vid}) || !facts.Date.Equal(time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)) || facts.Note != "" {
		t.Errorf("gave %v, %+v, %v; want the one entry that holds a version, dated by it, with no note", given, facts, err)
	}
}

// holdingNone is the body of an entry whose one range holds no version.
const holdingNone = `<affects><package><name>curl</name><range><ge>2.0</ge><lt>1.0</lt></range></package></affects>`

// An error each returns ends the read with that error.
func TestRecordsEndAtAnError(t *testing.T) {
	stop := errors.New("enough")
	given := 0
	_, err := Document{}.Records(bytes.NewReader(recorded(t)), freebsd, func(vulnrecord.Record) error {
		given++
		return stop
	})
	if !errors.Is(err, stop) || given != 1 {
		t.Errorf("%v after %d records", err, given)
	}
	if _, err := read(io.MultiReader(strings.NewReader(document(vuln(vid, sound)))), maxExpanded, func(vulnrecord.Record) error { return stop }); !errors.Is(err, stop) {
		t.Errorf("a plain document: %v", err)
	}
}

// A range whose lower bound is above its upper bound in pkg's order holds no
// version, as pkg audit judges VuXML, which reads a range as both its bounds
// holding: cinder's entry f767d615 has a range from 16.0.0 before 15.1.0, and
// firefox's 0a9e2b72 one from 3.6.*,1 before 3.6.26, whose missing epoch puts
// it below 3.6,1. pkg audit 2.6.2 named neither entry's CVEs for cinder
// 21.1.0 and firefox 3.6,1 in a FreeBSD 15.1 guest on 2026-11-26; their other
// ranges still hold what they cover.
func TestContradictoryRangesHoldNothing(t *testing.T) {
	got, err := records(t, recorded(t))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name, version, cve string
		affected           bool
	}{
		{"py311-cinder", "21.1.0", "CVE-2020-10755", false},
		{"py311-cinder", "14.0.0", "CVE-2020-10755", true},
		{"firefox", "3.6,1", "CVE-2012-0442", false},
		{"firefox", "5.0,1", "CVE-2012-0442", true},
	} {
		m, err := vulnmatch.New(softwarelist.ManagerPkg, Document{}.Combining(), []softwarelist.SoftwareEntry{{Name: c.name, Version: c.version, Manager: softwarelist.ManagerPkg}}, nil, "")
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range got {
			if err := m.Add(r); err != nil {
				t.Fatal(err)
			}
		}
		affected := false
		for _, p := range m.Result().Packages {
			for _, v := range p.Vulnerabilities {
				affected = affected || v.ID == c.cve
			}
		}
		if affected != c.affected {
			t.Errorf("%s %s has %s: %v, pkg audit said %v", c.name, c.version, c.cve, affected, c.affected)
		}
	}
}

// baseHost is a FreeBSD host whose base system states b.
func baseHost(b osfingerprint.FreeBSDBase) *osfingerprint.OSInfo {
	return &osfingerprint.OSInfo{OS: "freebsd", Platform: "freebsd", PlatformVersion: "15.1-release", KernelVersion: "15.1-release", FreeBSD: &b}
}

// The document's units of the base system are those pkg's base audit reads: the userland and
// the kernel at their release and patch level, the running kernel and,
// where it differs, the installed one, each kernel named by its release. A
// version naming no release and patch level, a jail's kernel, and a base
// system not read are not judged, with why; a host that is not FreeBSD has
// no unit.
func TestSystems(t *testing.T) {
	unit := func(name, version, kernel string) softwarelist.SoftwareEntry {
		return softwarelist.SoftwareEntry{Name: name, Version: version, Manager: softwarelist.ManagerPkg, Kernel: kernel}
	}
	for name, tt := range map[string]struct {
		base     osfingerprint.FreeBSDBase
		units    []softwarelist.SoftwareEntry
		unjudged []vulnmatch.System
	}{
		"unpatched": {osfingerprint.FreeBSDBase{Userland: "15.1-RELEASE", KernelRunning: "15.1-RELEASE", KernelInstalled: "15.1-RELEASE"},
			[]softwarelist.SoftwareEntry{unit("FreeBSD", "15.1", ""), unit("FreeBSD-kernel", "15.1", "15.1-RELEASE")}, nil},
		"patched, not rebooted": {osfingerprint.FreeBSDBase{Userland: "15.1-RELEASE-p8", KernelRunning: "15.1-RELEASE", KernelInstalled: "15.1-RELEASE-p8"},
			[]softwarelist.SoftwareEntry{unit("FreeBSD", "15.1_8", ""), unit("FreeBSD-kernel", "15.1", "15.1-RELEASE"), unit("FreeBSD-kernel", "15.1_8", "15.1-RELEASE-p8")}, nil},
		"a jail": {osfingerprint.FreeBSDBase{Userland: "14.5-RELEASE-p5", KernelRunning: "15.1-RELEASE-p8", Jailed: true},
			[]softwarelist.SoftwareEntry{unit("FreeBSD", "14.5_5", "")},
			[]vulnmatch.System{{Name: "FreeBSD-kernel", Installed: "15.1-RELEASE-p8", NotJudged: "a jail does not see the host's kernel"}}},
		"a stable branch": {osfingerprint.FreeBSDBase{Userland: "15.1-STABLE", KernelRunning: "15.1-STABLE", KernelInstalled: "15.1-STABLE"},
			nil, []vulnmatch.System{
				{Name: "FreeBSD", Installed: "15.1-STABLE", NotJudged: "VuXML names the base system by release and patch level, which 15.1-STABLE does not state"},
				{Name: "FreeBSD-kernel", Installed: "15.1-STABLE", Kernel: "15.1-STABLE", Running: true, NotJudged: "VuXML names the base system by release and patch level, which 15.1-STABLE does not state"}}},
		"not read": {osfingerprint.FreeBSDBase{NotRead: "freebsd-version -k: exit status 1"},
			nil, []vulnmatch.System{{Name: "FreeBSD", NotJudged: "its versions were not read: freebsd-version -k: exit status 1"}}},
	} {
		host := baseHost(tt.base)
		units, unjudged := Document{}.Systems(host)
		if !reflect.DeepEqual(units, tt.units) || !reflect.DeepEqual(unjudged, tt.unjudged) {
			t.Errorf("%s: units %+v, not judged %+v", name, units, unjudged)
		}
	}
	if units, unjudged := (Document{}).Systems(freebsd); units != nil || unjudged != nil {
		t.Errorf("a host whose base system was not read is %+v, %+v", units, unjudged)
	}
}

// The base system is matched as pkg's base audit read it on FreeBSD 15.1: by
// release and patch level, an entry of another release reaching none, so the
// unpatched host has the userland's entry and the kernel's two; and patched
// to p8 without a reboot, the userland and the installed kernel none, while
// the kernel still running has both of its own, which a restart into the
// installed one clears.
func TestBaseSystemMatchesAsPkgBaseAuditDid(t *testing.T) {
	entry := func(vid, name, ge, lt, cve string) string {
		return vuln(vid, `<affects><package><name>`+name+`</name><range><ge>`+ge+`</ge><lt>`+lt+`</lt></range></package></affects>`+
			`<references><cvename>`+cve+`</cvename><freebsdsa>SA-26:01.test</freebsdsa></references>`)
	}
	doc := document(
		entry("a4e4a74c-0000-4000-8000-000000000001", "FreeBSD-kernel", "15.1", "15.1_1", "CVE-2026-0001"),
		entry("a4e4a74c-0000-4000-8000-000000000002", "FreeBSD-kernel", "15.1", "15.1_7", "CVE-2026-0002"),
		entry("a4e4a74c-0000-4000-8000-000000000003", "FreeBSD", "15.1", "15.1_3", "CVE-2026-0003"),
		entry("a4e4a74c-0000-4000-8000-000000000004", "FreeBSD-kernel", "14.5", "14.5_4", "CVE-2026-0004"))
	matched := func(b osfingerprint.FreeBSDBase) vulnmatch.View {
		host := baseHost(b)
		judged, _ := Document{}.Systems(host)
		m, err := vulnmatch.New(softwarelist.ManagerPkg, Document{}.Combining(), nil, judged, host.RunningKernel())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := read(strings.NewReader(doc), maxExpanded, m.Add); err != nil {
			t.Fatal(err)
		}
		return m.Result()
	}
	found := func(v vulnmatch.View) map[string][]string {
		got := map[string][]string{}
		for _, p := range v.Packages {
			for _, vu := range p.Vulnerabilities {
				got[p.Package+" "+p.Installed] = append(got[p.Package+" "+p.Installed], vu.ID)
			}
		}
		for k := range got {
			slices.Sort(got[k])
		}
		return got
	}
	unpatched := matched(osfingerprint.FreeBSDBase{Userland: "15.1-RELEASE", KernelRunning: "15.1-RELEASE", KernelInstalled: "15.1-RELEASE"})
	if got, want := found(unpatched), map[string][]string{"FreeBSD 15.1": {"CVE-2026-0003"}, "FreeBSD-kernel 15.1": {"CVE-2026-0001", "CVE-2026-0002"}}; !reflect.DeepEqual(got, want) {
		t.Errorf("unpatched found %v, want %v", got, want)
	}
	patched := matched(osfingerprint.FreeBSDBase{Userland: "15.1-RELEASE-p8", KernelRunning: "15.1-RELEASE", KernelInstalled: "15.1-RELEASE-p8"})
	if got, want := found(patched), map[string][]string{"FreeBSD-kernel 15.1": {"CVE-2026-0001", "CVE-2026-0002"}}; !reflect.DeepEqual(got, want) {
		t.Errorf("patched and not rebooted found %v, want %v", got, want)
	}
	states := map[string]string{}
	for _, s := range patched.Systems {
		states[s.Label()] = s.KernelState()
		if s.Running && (s.Newer == nil || s.Newer.Installed != "15.1_8" || len(s.Newer.Fixed) != 2) {
			t.Errorf("the running kernel's newer kernel is %+v", s.Newer)
		}
	}
	if want := map[string]string{"FreeBSD 15.1_8": "", "FreeBSD-kernel 15.1": "running", "FreeBSD-kernel 15.1_8": "installed, not running"}; !reflect.DeepEqual(states, want) {
		t.Errorf("the units are %v, want %v", states, want)
	}
}

// An entry refers to each FreeBSD security advisory it names, once, with the
// page FreeBSD publishes it at, and to one named in an older form with no
// page; an entry naming none refers to none; and an advisory with no name,
// which is no text, refuses the document.
func TestEntriesReferToTheirAdvisories(t *testing.T) {
	entry := func(vid, refs string) string {
		return vuln(vid, `<affects><package><name>FreeBSD-kernel</name><range><lt>15.1_1</lt></range></package></affects><references><cvename>CVE-2026-1</cvename>`+refs+`</references>`)
	}
	doc := document(
		entry("a4e4a74c-0000-4000-8000-000000000001", `<freebsdsa>SA-26:77.netlink</freebsdsa>`),
		entry("a4e4a74c-0000-4000-8000-000000000002", `<freebsdsa>SA-26:01.one</freebsdsa><freebsdsa>SA-26:02.two</freebsdsa><freebsdsa>SA-26:01.one</freebsdsa>`),
		entry("a4e4a74c-0000-4000-8000-000000000003", `<freebsdsa>SA-16:07</freebsdsa>`),
		entry("a4e4a74c-0000-4000-8000-000000000004", ``))
	got := map[string][]vulnrecord.Reference{}
	if _, err := read(strings.NewReader(doc), maxExpanded, func(r vulnrecord.Record) error {
		got[r.ID] = r.References
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	page := func(sa string) vulnrecord.Reference {
		return vulnrecord.Reference{ID: sa, Address: "https://www.freebsd.org/security/advisories/FreeBSD-" + sa + ".asc"}
	}
	want := map[string][]vulnrecord.Reference{
		"a4e4a74c-0000-4000-8000-000000000001": {page("SA-26:77.netlink")},
		"a4e4a74c-0000-4000-8000-000000000002": {page("SA-26:01.one"), page("SA-26:02.two")},
		"a4e4a74c-0000-4000-8000-000000000003": {{ID: "SA-16:07"}},
		"a4e4a74c-0000-4000-8000-000000000004": nil,
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("entries refer to %+v, want %+v", got, want)
	}
	bad := document(entry(vid, "<freebsdsa></freebsdsa>"))
	if _, err := read(strings.NewReader(bad), maxExpanded, nil); err == nil || !strings.Contains(err.Error(), "its security advisory is empty") {
		t.Errorf("an advisory with no name gave %v", err)
	}
}

// An entry is described by its topic, each run of white space one space,
// and, a line apart, the text of its description's body, its markup read as
// prose, alone where the entry has no topic; a description longer than a
// kept text may be is cut at a word. A body holding a character a terminal
// would act on costs its entry that body and not its topic, a topic holding
// one costs the entry its description, never the document its entries, and
// the data's note counts each such entry once; a cancelled entry,
// which is not given, is not counted, nor is an entry with neither, which
// states none. Every entry of the excerpt is described, whole, by more than
// its topic, with no address of its own.
func TestEntriesAreDescribed(t *testing.T) {
	recs, err := records(t, recorded(t))
	if err != nil {
		t.Fatal(err)
	}
	for vid, r := range recs {
		if !strings.Contains(r.Description.Text, "\n\n") || r.Description.Cut || r.Description.Address != "" {
			t.Errorf("%s is described %+v", vid, r.Description)
		}
	}
	entry := func(vid, topic string) string {
		return `<vuln vid="` + vid + `">` + topic + sound + `<dates><entry>2026-01-02</entry></dates></vuln>`
	}
	word := "word "
	long := strings.Repeat(word, dataset.MaxProse/len(word)+2)
	doc := document(
		entry("a4e4a74c-0000-4000-8000-000000000001", "<topic>curl --\n\t  heap overflow </topic>"),
		entry("a4e4a74c-0000-4000-8000-000000000002", "<topic>"+long+"</topic>"),
		entry("a4e4a74c-0000-4000-8000-000000000003", "<topic>curl -- \u009b2J</topic>"),
		entry("a4e4a74c-0000-4000-8000-000000000004", ""),
		entry("a4e4a74c-0000-4000-8000-000000000006", "<topic>curl -- heap overflow</topic><description><body xmlns=\"http://www.w3.org/1999/xhtml\">\n\t<p>The curl project\n\t  reports:</p>\n"+
			"\t<blockquote cite=\"https://curl.se/docs/\"><p>A crafted &lt;URL&gt; overflows the heap.</p><ul><li>See <a href=\"https://curl.se/docs/CVE-2026-1234.html\">the advisory</a></li></ul></blockquote></body></description>"),
		entry("a4e4a74c-0000-4000-8000-000000000007", "<description><body xmlns=\"http://www.w3.org/1999/xhtml\"><p>A heap overflow.</p></body></description>"),
		entry("a4e4a74c-0000-4000-8000-000000000008", "<topic>curl -- heap overflow</topic><description><body xmlns=\"http://www.w3.org/1999/xhtml\"><p>A heap \u009b2J overflow.</p></body></description>"),
		`<vuln vid="a4e4a74c-0000-4000-8000-000000000005"><topic>curl -- \u009b2J</topic><cancelled/></vuln>`)
	got := map[string]vulnrecord.Text{}
	facts, err := read(strings.NewReader(doc), maxExpanded, func(r vulnrecord.Record) error {
		got[r.ID] = r.Description
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]vulnrecord.Text{
		"a4e4a74c-0000-4000-8000-000000000001": {Text: "curl --\n      heap overflow"},
		"a4e4a74c-0000-4000-8000-000000000002": {Text: strings.TrimSuffix(strings.Repeat(word, (dataset.MaxProse+1)/len(word)), " "), Cut: true},
		"a4e4a74c-0000-4000-8000-000000000003": {},
		"a4e4a74c-0000-4000-8000-000000000004": {},
		"a4e4a74c-0000-4000-8000-000000000006": {Text: "curl -- heap overflow\n\nThe curl project reports:\nA crafted <URL> overflows the heap.\n- See the advisory (https://curl.se/docs/CVE-2026-1234.html)"},
		"a4e4a74c-0000-4000-8000-000000000007": {Text: "A heap overflow."},
		"a4e4a74c-0000-4000-8000-000000000008": {Text: "curl -- heap overflow"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("entries are described %+v, want %+v", got, want)
	}
	if facts.Note != dataset.Undescribed(2).Note() {
		t.Errorf("the note is %q", facts.Note)
	}
}
