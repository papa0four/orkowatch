// internal/dataset/elts/elts_test.go

package elts

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strconv"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/papa0four/orkowatch/internal/dataset"
	"github.com/papa0four/orkowatch/internal/dataset/datasettest"
	"github.com/papa0four/orkowatch/internal/osfingerprint"
	"github.com/papa0four/orkowatch/internal/softwarelist"
	"github.com/papa0four/orkowatch/internal/vulnmatch"
	"github.com/papa0four/orkowatch/internal/vulnrecord"
)

// trackerData is an excerpt of the tracker's data as fetched on 2026-12-04:
// each entry as the tracker gives it for bullseye, with bookworm's beside some
// of them, an issue that never affected bullseye, one fixed in Debian's
// archive, one fixed in its security suite at a version newer than its
// archive holds, one fixed only in Freexian's, a package Debian's archive
// does not hold, open issues marked unimportant and end-of-life, an issue the
// tracker has not decided, and one with no CVE.
const trackerData = `{
"389-ds-base": {
  "CVE-2012-0833": {"releases": {"bullseye": {"status": "resolved", "repositories": {"bullseye": "1.4.4.11-2+deb11u1", "bullseye-lts": "1.4.4.11-2+deb11u1"}, "fixed_version": "0", "urgency": "unimportant"}}, "scope": "local"},
  "CVE-2021-3652": {"releases": {"bullseye": {"status": "resolved", "repositories": {"bullseye": "1.4.4.11-2+deb11u1", "bullseye-lts": "1.4.4.11-2+deb11u1"}, "fixed_version": "1.4.4.11-2+deb11u1", "urgency": "not yet assigned"}}}},
"adplug": {"CVE-2026-110875": {"releases": {"bullseye": {"status": "undetermined", "repositories": {"bullseye": "2.3.3+dfsg-2"}, "urgency": "not yet assigned"}}}},
"apache2": {"CVE-2026-106023": {"description": "Apache HTTP Server:\n a  flaw in mod_proxy ", "releases": {
  "bookworm": {"status": "resolved", "repositories": {"bookworm": "2.4.68-1~deb12u1", "bookworm-security": "2.4.71-1~deb12u1"}, "fixed_version": "2.4.71-1~deb12u1", "urgency": "not yet assigned"},
  "bullseye": {"status": "resolved", "repositories": {"bullseye": "2.4.71-1~deb11u1", "bullseye-lts": "2.4.71-1~deb11u1"}, "fixed_version": "2.4.71-1~deb11u1", "urgency": "not yet assigned"}}}},
"dbus": {
  "CVE-2023-34969": {"releases": {
    "bookworm": {"status": "resolved", "repositories": {"bookworm": "1.14.10-1~deb12u1"}, "fixed_version": "1.14.8-1~deb12u1", "urgency": "not yet assigned"},
    "bullseye": {"status": "resolved", "repositories": {"bullseye": "1.12.28-0+deb11u1", "bullseye-lts": "1.12.24-0+deb11u1"}, "fixed_version": "1.12.28-0+deb11u1", "urgency": "not yet assigned"}}},
  "CVE-2026-128885": {"releases": {"bullseye": {"status": "open", "repositories": {"bullseye": "1.12.28-0+deb11u1", "bullseye-lts": "1.12.24-0+deb11u1"}, "urgency": "unimportant"}}},
  "TEMP-1153844-83400A": {"releases": {"bullseye": {"status": "open", "repositories": {"bullseye": "1.12.28-0+deb11u1", "bullseye-lts": "1.12.24-0+deb11u1"}, "urgency": "not yet assigned", "nodsa": "Minor issue, DoS", "nodsa_reason": "postponed"}}}},
"linux": {"CVE-2019-15794": {"releases": {"bullseye": {"status": "open", "repositories": {"bullseye": "5.10.275-1", "bullseye-lts": "5.10.275-1"}, "urgency": "end-of-life"}}}},
"linux-6.1": {"CVE-2022-45888": {"releases": {"bullseye": {"status": "resolved", "repositories": {"bullseye": "6.1.192-3~deb11u1", "bullseye-lts": "6.1.192-3~deb11u1"}, "fixed_version": "6.1.119-1~deb11u1", "urgency": "not yet assigned"}}}}
}
`

// mainIndex and securityIndex are stanzas of Debian's bullseye source
// indexes and its security suite's, with the versions they held on
// 2026-12-04.
const (
	mainIndex = "Package: 389-ds-base\nBinary: 389-ds\nVersion: 1.4.4.11-2\n\n" +
		"Package: adplug\nVersion: 2.3.3+dfsg-2\n\n" +
		"Package: apache2\nVersion: 2.4.62-1~deb11u1\n\n" +
		"Package: dbus\nVersion: 1.12.28-0+deb11u1\n\n" +
		"Package: linux\nVersion: 5.10.218-1\n\nPackage: linux\nVersion: 5.10.223-1\n"
	securityIndex = "Package: 389-ds-base\nVersion: 1.4.4.11-2+deb11u1\n\n" +
		"Package: apache2\nVersion: 2.4.67-1~deb11u3\n\n" +
		"Package: dbus\nVersion: 1.12.24-0+deb11u1\n\n" +
		"Package: linux\nVersion: 5.10.262-1\n"
)

// bullseye is a Debian 11 host.
var bullseye = &osfingerprint.OSInfo{OS: "linux", Platform: "debian", PlatformVersion: "11.11"}

// gzipped is text compressed with gzip, as one member.
func gzipped(t *testing.T, text string) []byte {
	t.Helper()
	var b bytes.Buffer
	gz := gzip.NewWriter(&b)
	if _, err := gz.Write([]byte(text)); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// fetchedOf is what a fetch writes: the tracker's data, then each index,
// compressed, one after another.
func fetchedOf(t *testing.T, tracker string, indexes ...string) []byte {
	t.Helper()
	out := []byte(tracker)
	for _, index := range indexes {
		out = append(out, gzipped(t, index)...)
	}
	return out
}

// kept is what Keep keeps of fetched for host.
func kept(t *testing.T, fetched []byte, host *osfingerprint.OSInfo) ([]byte, error) {
	t.Helper()
	var out bytes.Buffer
	err := Tracker{}.Keep(datasettest.Fetched(fetched, Tracker{}.Origin(host).Places()[0]), host, &out)
	return out.Bytes(), err
}

// recordsOf is the records what was kept gives for host, by identifier and
// package, and the facts of the data.
func recordsOf(t *testing.T, data []byte, host *osfingerprint.OSInfo) (map[string]vulnrecord.Record, Facts) {
	t.Helper()
	got := map[string]vulnrecord.Record{}
	facts, err := Tracker{}.Records(bytes.NewReader(data), host, func(r vulnrecord.Record) error {
		got[r.ID+" "+r.Affected[0].Package] = r
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return got, Facts{facts.Version, facts.Note, facts.Date.IsZero(), facts.NewestPublished.IsZero()}
}

// Facts is what a test reads of the data's facts.
type Facts struct {
	Version, Note    string
	Undated, NoNewer bool
}

// wantRecord is what a test wants of a kept issue's record: the product its
// fix is published for, its fixed version or none, the terms of the fix,
// whether it is a product the host may not have, and the tracker's word on
// it.
type wantRecord struct {
	ecosystem string
	fixed     string
	terms     vulnrecord.Terms
	byProduct bool
	marked    string
}

// check reports where r, the record of key, is not what w wants: every record
// opens its range at the first version, gives its fix as the version before
// which it is affected, names the tracker as the source of its word, and
// gives the tracker's page of its issue.
func (w wantRecord) check(t *testing.T, key string, r vulnrecord.Record) {
	t.Helper()
	a := r.Affected[0]
	fixed := ""
	if bounds := a.Ranges[0]; len(bounds) == 2 && bounds[1].Kind == vulnrecord.Before {
		fixed = bounds[1].Version
	}
	markedBy := ""
	if w.marked != "" {
		markedBy = "Freexian's ELTS security tracker"
	}
	if a.Ecosystem != w.ecosystem || fixed != w.fixed || a.Terms != w.terms || a.ByProduct != w.byProduct ||
		a.Marked != w.marked || a.MarkedBy != markedBy || a.Ranges[0][0] != (vulnrecord.Bound{Kind: vulnrecord.From, Version: vulnrecord.First}) {
		t.Errorf("%s gave %+v", key, a)
	}
	if r.Advisory != "https://deb.freexian.com/extended-lts/tracker/"+r.ID {
		t.Errorf("%s gives the page %s", key, r.Advisory)
	}
}

// Each issue of the host's release is kept but one that never affected it:
// a fix Debian's archive or security suite holds is the release's own, one
// above every version they hold, or of a package they do not hold, is
// published for Debian Extended LTS by Freexian and needs a subscription; an
// open issue is unfixed, with the tracker's word on it named as the
// tracker's; an issue it has not decided is unfixed and marked so; an issue
// with no CVE is named by the tracker's name and matched by it; every record
// gives the tracker's page of its issue. The data states no date, and its
// note says whose it is, what a fix only Freexian gives needs, Freexian's
// words on the release's kernel, and what the tracker marked.
func TestKeepAndRecords(t *testing.T) {
	data, err := kept(t, fetchedOf(t, trackerData, mainIndex, securityIndex), bullseye)
	if err != nil {
		t.Fatal(err)
	}
	got, facts := recordsOf(t, data, bullseye)
	if len(got) != 8 {
		t.Fatalf("kept %d records, want 8: %v", len(got), slices.Sorted(maps.Keys(got)))
	}
	if _, ok := got["CVE-2012-0833 389-ds-base"]; ok {
		t.Error("an issue that never affected the release was kept")
	}
	own := "Debian 11 (bullseye)"
	for key, want := range map[string]wantRecord{
		"CVE-2023-34969 dbus":       {own, "1.12.28-0+deb11u1", vulnrecord.Carried, false, ""},
		"CVE-2021-3652 389-ds-base": {own, "1.4.4.11-2+deb11u1", vulnrecord.Carried, false, ""},
		"CVE-2026-106023 apache2":   {product, "2.4.71-1~deb11u1", vulnrecord.Subscription, true, ""},
		"CVE-2022-45888 linux-6.1":  {product, "6.1.119-1~deb11u1", vulnrecord.Subscription, true, ""},
		"CVE-2026-128885 dbus":      {own, "", vulnrecord.Carried, false, "unimportant"},
		"CVE-2019-15794 linux":      {own, "", vulnrecord.Carried, false, "end-of-life"},
		"CVE-2026-110875 adplug":    {own, "", vulnrecord.Carried, false, "undetermined"},
		"TEMP-1153844-83400A dbus":  {own, "", vulnrecord.Carried, false, ""},
	} {
		r, ok := got[key]
		if !ok {
			t.Errorf("%s was not kept", key)
			continue
		}
		want.check(t, key, r)
	}
	if r := got["TEMP-1153844-83400A dbus"]; len(r.Vulnerabilities) != 0 {
		t.Errorf("an issue with no CVE names %v", r.Vulnerabilities)
	}
	if r := got["CVE-2023-34969 dbus"]; !slices.Equal(r.Vulnerabilities, []string{"CVE-2023-34969"}) || r.Description != (vulnrecord.Text{}) {
		t.Errorf("an issue named by its CVE, of which the tracker states nothing, names %v and is described %+v", r.Vulnerabilities, r.Description)
	}
	if r := got["CVE-2026-106023 apache2"]; r.Description != (vulnrecord.Text{Text: "Apache HTTP Server:\n a flaw in mod_proxy"}) || strings.Contains(facts.Note, "without") {
		t.Errorf("an issue the tracker describes is described %+v, and the note is %s", r.Description, facts.Note)
	}
	if facts.Version != own || !facts.Undated || !facts.NoNewer {
		t.Errorf("facts %+v", facts)
	}
	for _, want := range []string{
		`"the subset of packages used by the customers of this service"`,
		"needs a subscription to Debian Extended LTS by Freexian",
		`"are no longer maintained during the Extended LTS phase"`,
		"marked by Freexian's ELTS security tracker, https://deb.freexian.com/extended-lts/tracker/: end-of-life; undetermined; unimportant",
	} {
		if !strings.Contains(facts.Note, want) {
			t.Errorf("the note lacks %q: %s", want, facts.Note)
		}
	}
}

// An issue is kept with what the tracker states of it, once for each package
// it is an issue of: a description longer than a dataset keeps is kept cut
// and said to be; one that holds a character a terminal would act on is not
// kept, and each issue left without one is counted in the header and the
// note; an issue that never affected the release is not counted.
func TestKeepsDescriptions(t *testing.T) {
	long := strings.Repeat("word ", dataset.MaxProse/5+2)
	of := func(description, status string) string {
		return `{"description": ` + strconv.Quote(description) + `, "releases": {"bullseye": {"status": "open", "urgency": "` + status + `"}}}`
	}
	tracker := `{"dbus": {"CVE-2026-1001": ` + of(long, "low") + `, "CVE-2026-1002": ` + of("a\u009b2J flaw", "low") + `},` +
		`"apache2": {"CVE-2026-1002": ` + of("a\u009b2J flaw", "low") + `, "CVE-2026-1003": {"description": "never\u009b", "releases": {"bullseye": {"status": "resolved", "fixed_version": "0", "urgency": "low"}}}}}`
	data, err := kept(t, fetchedOf(t, tracker, mainIndex), bullseye)
	if err != nil {
		t.Fatal(err)
	}
	gz, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	text, err := io.ReadAll(gz)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(text), `{"format":3,"release":"Debian 11 (bullseye)","issues":3,"undescribed":2}`+"\n") || strings.Contains(string(text), "2J") {
		t.Errorf("kept as\n%s", text)
	}
	got, facts := recordsOf(t, data, bullseye)
	want := map[string]vulnrecord.Text{
		"CVE-2026-1001 dbus":    {Text: strings.TrimSuffix(strings.Repeat("word ", (dataset.MaxProse+1)/5), " "), Cut: true},
		"CVE-2026-1002 dbus":    {},
		"CVE-2026-1002 apache2": {},
	}
	if len(got) != len(want) {
		t.Fatalf("kept %v", slices.Sorted(maps.Keys(got)))
	}
	for key, text := range want {
		if got[key].Description != text {
			t.Errorf("%s is described %+v, want %+v", key, got[key].Description, text)
		}
	}
	if !strings.HasSuffix(facts.Note, "; 2 records are kept without text their source states of them, each of which holds a character a terminal would act on") {
		t.Errorf("the note is %s", facts.Note)
	}
}

// A host whose package repositories name Freexian's archive for its release
// carries the fixes only that archive gives, still published for Debian
// Extended LTS by Freexian, and the note says so; one that names the archive
// for another release does not.
func TestFreexiansArchiveCarriesItsFixes(t *testing.T) {
	data, err := kept(t, fetchedOf(t, trackerData, mainIndex, securityIndex), bullseye)
	if err != nil {
		t.Fatal(err)
	}
	for suite, carried := range map[string]bool{"bullseye": true, "buster": false} {
		host := *bullseye
		host.Repositories = &osfingerprint.Repositories{Listed: []softwarelist.Repository{
			{URI: "http://deb.debian.org/debian", Suite: "bullseye", Components: []string{"main"}},
			{URI: "https://deb.freexian.com/extended-lts", Suite: suite, Components: []string{"contrib", "main", "non-free"}},
		}}
		got, facts := recordsOf(t, data, &host)
		a := got["CVE-2026-106023 apache2"].Affected[0]
		if (a.Terms == vulnrecord.Carried) != carried || !a.ByProduct || a.Ecosystem != product {
			t.Errorf("with Freexian's archive for %s, apache2's fix is %+v", suite, a)
		}
		if strings.Contains(facts.Note, "so they carry it") != carried {
			t.Errorf("with Freexian's archive for %s, the note is %s", suite, facts.Note)
		}
	}
}

// Matched beside nothing else, an installed package at the version Debian's
// archive fixes is not affected, one below a fix only Freexian's archive
// gives needs a subscription to Debian Extended LTS by Freexian, and an
// issue with no CVE is matched by the tracker's name for it.
func TestMatched(t *testing.T) {
	data, err := kept(t, fetchedOf(t, trackerData, mainIndex, securityIndex), bullseye)
	if err != nil {
		t.Fatal(err)
	}
	entries := []softwarelist.SoftwareEntry{
		{Name: "dbus", Version: "1.12.28-0+deb11u1", Manager: softwarelist.ManagerDpkg, Source: "dbus"},
		{Name: "apache2-bin", Version: "2.4.67-1~deb11u3", Manager: softwarelist.ManagerDpkg, Source: "apache2"},
	}
	m, err := vulnmatch.New(softwarelist.ManagerDpkg, Tracker{}.Combining(), entries, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := (Tracker{}).Records(bytes.NewReader(data), bullseye, m.Add); err != nil {
		t.Fatal(err)
	}
	result := m.Result()
	statuses := map[string]string{}
	for _, pkg := range result.Packages {
		for _, v := range pkg.Vulnerabilities {
			statuses[v.ID+" "+pkg.Package] = v.Status
			if v.ID == "CVE-2026-106023" && v.FixText() != "fixed in 2.4.71-1~deb11u1 for Debian Extended LTS by Freexian (a subscription)" {
				t.Errorf("apache2's fix reads %q", v.FixText())
			}
		}
	}
	var text strings.Builder
	if err := vulnmatch.WriteText(&text, result); err != nil || !strings.Contains(text.String(), "\n  apache2 2.4.67-1~deb11u3: 1, a subscription to Debian Extended LTS by Freexian\n") {
		t.Errorf("the report wrote %q, %v", text.String(), err)
	}
	want := map[string]string{
		"CVE-2026-106023 apache2":  vulnmatch.StatusFixSubscription,
		"CVE-2026-128885 dbus":     vulnmatch.StatusUnfixed,
		"TEMP-1153844-83400A dbus": vulnmatch.StatusUnfixed,
	}
	for key, status := range want {
		if statuses[key] != status {
			t.Errorf("%s is %q, want %q", key, statuses[key], status)
		}
	}
	if _, ok := statuses["CVE-2023-34969 dbus"]; ok {
		t.Error("dbus at the version Debian's archive fixes was found affected")
	}
}

// The dataset applies to Debian 9, 10, and 11 alone, naming each release by
// its version and codename, and fetches the tracker and then Debian's last
// source indexes of the release and its security suite from Debian's archive
// of releases past their support; a host it does not apply to has no origin.
func TestApplies(t *testing.T) {
	for version, want := range map[string]string{"9.13": "Debian 9 (stretch)", "10.13": "Debian 10 (buster)", "11.11": "Debian 11 (bullseye)", "12.13": "", "13.2": ""} {
		host := &osfingerprint.OSInfo{OS: "linux", Platform: "debian", PlatformVersion: version}
		name, err := Tracker{}.Release(host)
		if Tracker.AppliesTo(Tracker{}, host) != (want != "") || name != want || (want == "") != (err != nil) {
			t.Errorf("Debian %s: applies %v, release %q, %v", version, Tracker{}.AppliesTo(host), name, err)
		}
	}
	for _, host := range []*osfingerprint.OSInfo{nil, {OS: "linux", Platform: "ubuntu", PlatformVersion: "11.04"}, {OS: "windows", Platform: "debian", PlatformVersion: "11"}} {
		if (Tracker{}).AppliesTo(host) {
			t.Errorf("%+v is covered", host)
		}
	}
	o := Tracker{}.Origin(bullseye)
	wantFiles := []string{
		"https://archive.debian.org/debian/dists/bullseye/main/source/Sources.gz",
		"https://archive.debian.org/debian/dists/bullseye/contrib/source/Sources.gz",
		"https://archive.debian.org/debian/dists/bullseye/non-free/source/Sources.gz",
		"https://archive.debian.org/debian-security/dists/bullseye-security/main/source/Sources.gz",
		"https://archive.debian.org/debian-security/dists/bullseye-security/contrib/source/Sources.gz",
		"https://archive.debian.org/debian-security/dists/bullseye-security/non-free/source/Sources.gz",
	}
	if o.URL != "https://deb.freexian.com/extended-lts/tracker/data/json" || !slices.Equal(o.Files, wantFiles) || o.License == "" || o.Attribution == "" {
		t.Errorf("bullseye's origin %+v", o)
	}
	if _, err := o.Hosts(); err != nil {
		t.Errorf("bullseye's origin is refused: %v", err)
	}
	stretch := Tracker{}.Origin(&osfingerprint.OSInfo{OS: "linux", Platform: "debian", PlatformVersion: "9.13"})
	if stretch.Files[0] != "https://archive.debian.org/debian/dists/stretch/main/source/Sources.gz" ||
		stretch.Files[3] != "https://archive.debian.org/debian-security/dists/stretch/updates/main/source/Sources.gz" {
		t.Errorf("stretch's indexes %q", stretch.Files)
	}
	if none := (Tracker{}).Origin(&osfingerprint.OSInfo{OS: "linux", Platform: "debian", PlatformVersion: "12.13"}); none.URL != "" || none.Files != nil {
		t.Errorf("a release not covered has the origin %+v", none)
	}
}

// What was fetched is refused, and nothing kept, unless it is the tracker's
// data in its form with Debian's indexes after it.
func TestKeepRefuses(t *testing.T) {
	for name, tt := range map[string]struct {
		fetched []byte
		want    string
	}{
		"not JSON":             {fetchedOf(t, "[]", mainIndex), "not the tracker's data"},
		"an unknown status":    {fetchedOf(t, `{"dbus": {"CVE-2026-1": {"releases": {"bullseye": {"status": "fixed", "urgency": "low"}}}}}`, mainIndex), `its status "fixed"`},
		"resolved, no fix":     {fetchedOf(t, `{"dbus": {"CVE-2026-1": {"releases": {"bullseye": {"status": "resolved", "urgency": "low"}}}}}`, mainIndex), "resolved with no fixed version"},
		"not an issue's name":  {fetchedOf(t, `{"dbus": {"DSA-1-1": {"releases": {"bullseye": {"status": "open", "urgency": "low"}}}}}`, mainIndex), "not the tracker's name of an issue"},
		"no issue of bullseye": {fetchedOf(t, `{"dbus": {"CVE-2026-1": {"releases": {"bookworm": {"status": "open", "urgency": "low"}}}}}`, mainIndex), "holds no issue of Debian 11 (bullseye)"},
		"no index after it":    {fetchedOf(t, trackerData), "none follows the tracker's data"},
		"an index of nothing":  {fetchedOf(t, trackerData, "Origin: Debian\n"), "they hold no source package"},
		"not an index":         {append([]byte(trackerData), "not gzip"...), "the indexes of Debian's archive"},
	} {
		if _, err := kept(t, tt.fetched, bullseye); err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s gave %v, want %q", name, err, tt.want)
		}
	}
	if _, err := kept(t, fetchedOf(t, trackerData, mainIndex), &osfingerprint.OSInfo{OS: "linux", Platform: "debian", PlatformVersion: "12.13"}); err == nil {
		t.Error("data kept for a release the tracker does not cover was not refused")
	}
}

// What was kept is refused unless it is in the form Keep writes, for the
// host's release, with the issues its header counts.
func TestCheckRefuses(t *testing.T) {
	line := func(v any) string {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return string(b) + "\n"
	}
	head := line(header{Format: keptFormat, Release: "Debian 11 (bullseye)", Issues: 1})
	issue := line(entry{Package: "dbus", Issue: "CVE-2026-128885", Marked: "unimportant"})
	if facts, err := (Tracker{}).Check(bytes.NewReader(gzipped(t, head+issue)), bullseye); err != nil || strings.Contains(facts.Note, "kernel") {
		t.Fatalf("sound kept data of no kernel's issue gave %+v, %v", facts, err)
	}
	for name, tt := range map[string]struct {
		data, want string
	}{
		"another format":               {line(header{Format: 1, Release: "Debian 11 (bullseye)", Issues: 1}) + issue, "of format 1, where this version of owatch reads 3"},
		"a description with a tab":     {head + line(entry{Package: "dbus", Issue: "CVE-2026-128885", Description: vulnrecord.Text{Text: "a\tflaw"}}), "its description holds a control character"},
		"a description cut to nothing": {head + line(entry{Package: "dbus", Issue: "CVE-2026-128885", Description: vulnrecord.Text{Cut: true}}), "said to be cut and holds no text"},
		"a description read elsewhere": {head + line(entry{Package: "dbus", Issue: "CVE-2026-128885", Description: vulnrecord.Text{Text: "a flaw", Address: "https://issues.example/1"}}), "its description is said to be read somewhere but its record's page"},
		"another release":              {line(header{Format: keptFormat, Release: "Debian 10 (buster)", Issues: 1}) + issue, "kept for Debian 10 (buster), not Debian 11 (bullseye)"},
		"none counted":                 {line(header{Format: keptFormat, Release: "Debian 11 (bullseye)"}), "count none"},
		"fewer than none undescribed":  {line(header{Format: keptFormat, Release: "Debian 11 (bullseye)", Issues: 1, Undescribed: -1}) + issue, "state a count that cannot be"},
		"more undescribed than issues": {line(header{Format: keptFormat, Release: "Debian 11 (bullseye)", Issues: 1, Undescribed: 2}) + issue, "state a count that cannot be"},
		"fewer than counted":           {line(header{Format: keptFormat, Release: "Debian 11 (bullseye)", Issues: 2}) + issue, "issue 2 of 2 cannot be read"},
		"more than counted":            {head + issue + issue, "text follows"},
		"an issue kept twice":          {line(header{Format: keptFormat, Release: "Debian 11 (bullseye)", Issues: 2}) + issue + issue, "CVE-2026-128885 of dbus: it does not follow the issue before it, where each is kept once, in order of package and issue"},
		"issues out of order":          {line(header{Format: keptFormat, Release: "Debian 11 (bullseye)", Issues: 2}) + issue + line(entry{Package: "apache2", Issue: "CVE-2026-128885"}), "CVE-2026-128885 of apache2: it does not follow the issue before it"},
		"another word":                 {head + line(entry{Package: "dbus", Issue: "CVE-2026-128885", Marked: "low"}), `marked "low"`},
		"Freexian's, no fix":           {head + line(entry{Package: "dbus", Issue: "CVE-2026-128885", Freexian: true}), "Freexian's alone with no fix"},
		"an unknown field":             {head + `{"package":"dbus","issue":"CVE-2026-128885","urgency":"low"}` + "\n", "cannot be read"},
	} {
		if _, err := (Tracker{}).Check(bytes.NewReader(gzipped(t, tt.data)), bullseye); err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s gave %v, want %q", name, err, tt.want)
		}
	}
}

// A stanza of a source index ends at its blank line: one that states a
// version and names no package gives the package before it nothing.
func TestAStanzaWithNoPackageGivesItsVersionToNone(t *testing.T) {
	var index bytes.Buffer
	gz := gzip.NewWriter(&index)
	if _, err := gz.Write([]byte("Package: dbus\nVersion: 1.12.24-0+deb11u1\n\nVersion: 9.9-9\n\nPackage: apache2\nVersion: 2.4.62-1~deb11u1\n")); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	newest, err := readIndexes(&index)
	want := map[string]string{"dbus": "1.12.24-0+deb11u1", "apache2": "2.4.62-1~deb11u1"}
	if err != nil || !maps.Equal(newest, want) {
		t.Errorf("the index gave %v, %v; want %v", newest, err, want)
	}
}

// Source indexes that expand past what they may are refused, where they end
// within it are read: a longer index is not read short as one that ended.
func TestIndexesAreHeldToTheirBound(t *testing.T) {
	const text = "Package: dbus\nVersion: 1.12.24-0+deb11u1\n\nPackage: apache2\nVersion: 2.4.62-1~deb11u1\n"
	indexes := func() *bytes.Buffer {
		var index bytes.Buffer
		gz := gzip.NewWriter(&index)
		if _, err := gz.Write([]byte(text)); err != nil {
			t.Fatal(err)
		}
		if err := gz.Close(); err != nil {
			t.Fatal(err)
		}
		return &index
	}
	if newest, err := readIndexesWithin(indexes(), int64(len(text))); err != nil || len(newest) != 2 {
		t.Errorf("indexes that end at their bound gave %v, %v", newest, err)
	}
	failed := errors.New("the read failed")
	if _, err := readIndexes(iotest.ErrReader(failed)); !errors.Is(err, failed) {
		t.Errorf("indexes whose read fails gave %v, want the failure itself", err)
	}
	if _, err := readIndexes(strings.NewReader(" \n")); err == nil || err.Error() != "none follows the tracker's data" {
		t.Errorf("no indexes gave %v, want that none follows", err)
	}
	for _, limit := range []int64{int64(len(text)) - 1, 50, 1} {
		if newest, err := readIndexesWithin(indexes(), limit); err == nil || !strings.Contains(err.Error(), fmt.Sprintf("they expand past %d bytes", limit)) {
			t.Errorf("indexes read within %d bytes gave %v, %v; want them refused as expanding past it", limit, newest, err)
		}
	}
}

// A package with more than one issue the tracker's data misstates is
// refused for the same one on every run: the first by its name.
func TestAPackageOfTwoFaultsIsRefusedForTheFirst(t *testing.T) {
	const odd = `{"releases":{"bullseye":{"status":"odd"}}}`
	data := `{"dbus":{"CVE-2026-5":` + odd + `,"CVE-2026-3":` + odd + `,"CVE-2026-1":` + odd + `,"CVE-2026-4":` + odd + `,"CVE-2026-2":` + odd + `}}`
	for range 100 {
		var left dataset.Undescribed
		_, err := readTracker(json.NewDecoder(strings.NewReader(data)), "bullseye", &left)
		if err == nil || !strings.HasPrefix(err.Error(), "CVE-2026-1 of dbus") {
			t.Fatalf("gave %v, want it refused for CVE-2026-1", err)
		}
	}
}
