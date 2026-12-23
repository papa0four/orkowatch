// internal/dataset/nvd/records_test.go

package nvd

import (
	"bytes"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/papa0four/orkowatch/internal/osfingerprint"
	"github.com/papa0four/orkowatch/internal/softwarelist"
	"github.com/papa0four/orkowatch/internal/vulnrecord"
)

// written is ranges as a test states them: each range its bounds joined by
// commas, each bound its kind and version.
func written(ranges [][]vulnrecord.Bound) []string {
	var out []string
	for _, bounds := range ranges {
		var parts []string
		for _, b := range bounds {
			parts = append(parts, string(b.Kind)+" "+b.Version)
		}
		out = append(out, strings.Join(parts, ", "))
	}
	return out
}

// The dataset is a source of the applications' manager whose ranges each
// hold, of one release on the hosts it applies to, and names no unit of a
// system.
func TestApplicationsIsASource(t *testing.T) {
	d := Applications{}
	if d.Manager() != softwarelist.ManagerApplication || d.Combining() != vulnrecord.AnyRange {
		t.Errorf("manager %q, combining %v", d.Manager(), d.Combining())
	}
	for _, host := range []*osfingerprint.OSInfo{windows, mac} {
		if release, err := d.Release(host); err != nil || release != "applications" {
			t.Errorf("%s: release %q, %v", host.OS, release, err)
		}
	}
	if _, err := d.Release(linux); err == nil || err.Error() != applicationHosts {
		t.Errorf("a Linux host's release: %v", err)
	}
	if units, unjudged := d.Systems(windows); units != nil || unjudged != nil {
		t.Errorf("systems %v, %v", units, unjudged)
	}
}

// Records gives each kept CVE in order as the records of the host's system:
// its identifier, times, NVD's page of it, its vector as a score, and its
// description, with each vendor's product once and every range of it, and
// an application of another system's edition or of another target left out.
// The facts are Check's, and the reader's own error comes back.
func TestApplicationsRecords(t *testing.T) {
	var kept bytes.Buffer
	if err := (Applications{}).Keep(sound(t), windows, &kept); err != nil {
		t.Fatal(err)
	}
	read := func(host *osfingerprint.OSInfo) (records []vulnrecord.Record) {
		t.Helper()
		facts, err := Applications{}.Records(bytes.NewReader(kept.Bytes()), host, func(r vulnrecord.Record) error {
			records = append(records, r)
			return nil
		})
		checked, checkErr := Applications{}.Check(bytes.NewReader(kept.Bytes()), host)
		if err != nil || checkErr != nil || !reflect.DeepEqual(facts, checked) {
			t.Fatalf("%s: read as %+v, %v; checked as %+v, %v", host.OS, facts, err, checked, checkErr)
		}
		return records
	}
	of := func(r vulnrecord.Record) string {
		var products []string
		for _, a := range r.Affected {
			products = append(products, fmt.Sprintf("%s/%s@%s %q", a.Vendor, a.Package, a.Ecosystem, written(a.Ranges)))
		}
		return fmt.Sprintf("%s claim %d: %s", r.ID, r.Claim, strings.Join(products, "; "))
	}
	want := []string{
		`CVE-1999-0001 claim 0: mozilla/bugzilla@applications ["exactly 2.14" "from 2.16, before 2.16.2"]; mozilla/firefox@applications ["after 1.0, up to 1.5"]`,
		`CVE-2003-0004 claim 0: Acme/Rocket@applications ["from 1.0, before 1.5" "from 2.0, up to 2.3"]`,
		`CVE-2003-0006 claim 0: vendor\:co/plug\:in@applications ["exactly 2.0"]`,
		`CVE-2003-0010 claim 0: acme/kite@applications ["from 0, before 3.1"]`,
		`CVE-2004-0008 claim 0: acme/glider@applications ["exactly 3.0"]`,
	}
	for _, host := range []*osfingerprint.OSInfo{windows, mac} {
		records := read(host)
		var got []string
		for _, r := range records {
			got = append(got, of(r))
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s: records\n%s\nwant\n%s", host.OS, strings.Join(got, "\n"), strings.Join(want, "\n"))
		}
		first := records[0]
		if first.Published != "2002-01-02T03:04:05Z" || first.Modified != "2026-11-12T02:00:01Z" || first.Advisory != Detail("CVE-1999-0001") ||
			!reflect.DeepEqual(first.Scores, []vulnrecord.Score{{Type: "CVSS_V3", Score: "CVSS:3.1/AV:N"},
				{Type: "CVSS_V4", Score: "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"}, {Type: "CVSS_V2", Score: "AV:N/AC:L/Au:N/C:P/I:P/A:P"}}) ||
			first.Description != (vulnrecord.Text{Text: "A flaw.", Address: Detail("CVE-1999-0001")}) || first.Vulnerabilities != nil {
			t.Errorf("%s: the first record is %+v", host.OS, first)
		}
		if records[1].Scores != nil {
			t.Errorf("%s: a CVE with no vector has scores %v", host.OS, records[1].Scores)
		}
	}
	stop := errors.New("stop")
	given := 0
	if _, err := (Applications{}).Records(bytes.NewReader(kept.Bytes()), windows, func(vulnrecord.Record) error { given++; return stop }); !errors.Is(err, stop) || given != 1 {
		t.Errorf("the reader's error came back as %v after %d records", err, given)
	}
	if _, err := (Applications{}).Records(bytes.NewReader(kept.Bytes()), linux, func(vulnrecord.Record) error { return nil }); err == nil {
		t.Error("a Linux host read the records")
	}
}

// A CVE names a product it affects versions of in one record and a product
// it names at no version in another of the same identifier that claims only
// that, a product in both where it states both, each differing range once,
// and gives no record where every application is of another system.
func TestKeptRecords(t *testing.T) {
	scores := []vulnrecord.Score{{Type: vulnrecord.ScoreCVSS2, Score: "AV:N/AC:L/Au:N/C:P/I:P/A:P"}, {Type: vulnrecord.ScoreCVSS4, Score: "CVSS:4.0/AV:N"}}
	k := kept{ID: "CVE-2020-0001", Scores: scores, Applications: []application{
		{Vendor: "acme", Product: "kite", Versions: []span{{Version: "1.0"}, {Version: "-"}, {}}},
		{Vendor: "acme", Product: "kite", SWEdition: "pro", Versions: []span{{Version: "1.0"}, {Version: "2.0"}}},
		{Vendor: "acme", Product: "sled", Versions: []span{{Version: "-"}}},
		{Vendor: "other", Product: "kite", Target: "android", Versions: []span{{Version: "3.0"}}},
		{Vendor: "other", Product: "kite", Versions: []span{{Version: "9.0"}}},
	}}
	records := k.records(osfingerprint.OSWindows)
	if len(records) != 2 || records[0].ID != k.ID || records[1].ID != k.ID || records[0].Claim != vulnrecord.Affects || records[1].Claim != vulnrecord.NoVersion ||
		!slices.Equal(records[0].Scores, scores) || !slices.Equal(records[1].Scores, scores) || records[0].Advisory != Detail(k.ID) || records[1].Advisory != Detail(k.ID) {
		t.Fatalf("records %+v", records)
	}
	if a := records[0].Affected; len(a) != 2 || a[0].Vendor != "acme" || a[0].Package != "kite" || !reflect.DeepEqual(written(a[0].Ranges), []string{"exactly 1.0", "exactly 2.0"}) ||
		a[1].Vendor != "other" || a[1].Package != "kite" || !reflect.DeepEqual(written(a[1].Ranges), []string{"exactly 9.0"}) {
		t.Errorf("affected %+v", a)
	}
	if a := records[1].Affected; len(a) != 2 || a[0].Package != "kite" || a[1].Package != "sled" || a[1].Vendor != "acme" || a[1].Ecosystem != "applications" ||
		!reflect.DeepEqual(written(a[0].Ranges), []string{"from 0"}) || !reflect.DeepEqual(written(a[1].Ranges), []string{"from 0"}) {
		t.Errorf("named at no version %+v", a)
	}
	stated := kept{ID: "CVE-2020-0002", Stated: []statement{
		{Vendor: "Acme", Product: "Rocket", Versions: []stated{{Version: "1.0", Status: "affected"}, {Version: "n/a", Status: "affected"}}},
		{Vendor: "Acme", Product: "Finch"},
	}}
	records = stated.records(osfingerprint.OSDarwin)
	if len(records) != 2 || len(records[0].Affected) != 1 || records[0].Affected[0].Package != "Rocket" || !reflect.DeepEqual(written(records[0].Affected[0].Ranges), []string{"exactly 1.0"}) ||
		len(records[1].Affected) != 2 || records[1].Affected[0].Package != "Rocket" || records[1].Affected[1].Package != "Finch" {
		t.Errorf("stated records %+v", records)
	}
	elsewhere := kept{ID: "CVE-2020-0003", Applications: []application{{Vendor: "acme", Product: "kite", Target: "wordpress", Versions: []span{{Version: "1.0"}}}}}
	if records := elsewhere.records(osfingerprint.OSWindows); records != nil {
		t.Errorf("a CVE of another target gave %+v", records)
	}
}

// An application is one a host may have where its name states no target, no
// target at all, or the host's own system, by any name of it, and no edition
// for another system; an edition that names no system says nothing of one.
func TestApplicationOn(t *testing.T) {
	for _, tt := range []struct {
		a            application
		windows, mac bool
	}{
		{application{}, true, true},
		{application{Target: "-"}, true, true},
		{application{Target: "windows"}, true, false},
		{application{Target: "macos"}, false, true},
		{application{Target: "mac_os_x"}, false, true},
		{application{Target: "mac"}, false, true},
		{application{Target: "wordpress"}, false, false},
		{application{Target: "android"}, false, false},
		{application{Target: "linux"}, false, false},
		{application{Edition: "windows"}, true, false},
		{application{Edition: "win32"}, true, false},
		{application{Edition: "mac"}, false, true},
		{application{Edition: "macintosh"}, false, true},
		{application{Edition: "linux"}, false, false},
		{application{Edition: "solaris"}, false, false},
		{application{Edition: "unix"}, false, false},
		{application{Edition: "aix"}, false, false},
		{application{Edition: "hp-ux"}, false, false},
		{application{Edition: "hp_ux"}, false, false},
		{application{Edition: "android"}, false, false},
		{application{SWEdition: "iphone_os"}, false, false},
		{application{Edition: "enterprise"}, true, true},
		{application{Edition: "-"}, true, true},
		{application{SWEdition: "mac_os_x"}, false, true},
		{application{SWEdition: "windows_nt"}, true, false},
		{application{SWEdition: "lts"}, true, true},
		{application{Target: "windows", Edition: "mac"}, false, false},
		{application{Target: "windows", SWEdition: "iphone_os"}, false, false},
	} {
		if got := tt.a.on(osfingerprint.OSWindows); got != tt.windows {
			t.Errorf("%+v on Windows: %t", tt.a, got)
		}
		if got := tt.a.on(osfingerprint.OSDarwin); got != tt.mac {
			t.Errorf("%+v on macOS: %t", tt.a, got)
		}
	}
}

// A span is its bounds, entered at the first version where it states no
// lower one, or the version it names, with an update after it; one that
// names no version and no bound states none.
func TestSpanBounds(t *testing.T) {
	for _, tt := range []struct {
		s    span
		want string
	}{
		{span{Version: "2.14"}, "exactly 2.14"},
		{span{Version: "2.14", Update: "rc1"}, "exactly 2.14 rc1"},
		{span{Version: "2.14", Update: "-"}, "exactly 2.14"},
		{span{From: "1.0", Before: "1.5"}, "from 1.0, before 1.5"},
		{span{After: "1.0", To: "1.5"}, "after 1.0, up to 1.5"},
		{span{Before: "1.5"}, "from 0, before 1.5"},
		{span{To: "1.5"}, "from 0, up to 1.5"},
		{span{From: "1.0"}, "from 1.0"},
		{span{After: "1.0"}, "after 1.0"},
		{span{Version: "-", Before: "1.5"}, "from 0, before 1.5"},
		{span{Version: "8.6.x"}, "from 8.6, limit 8.7"},
		{span{Version: "4.X", Update: "-"}, "from 4, limit 5"},
		{span{Version: "8.6.x", Update: "sp1"}, "exactly 8.6.x sp1"},
		{span{Version: "VG2.x"}, "exactly VG2.x"},
		{span{From: "4.7.x", To: "5.x"}, "from 4.7, limit 6"},
		{span{After: "4.7.x", Before: "5.2"}, "from 4.8, before 5.2"},
		{span{From: "5.0", Before: "5.*"}, "from 5.0, limit 6"},
		{span{From: "4.7", Before: "5.x"}, "from 4.7, before 5.x"},
		{span{Before: "5.x"}, "from 0, before 5.x"},
		{span{After: "5.0", Before: "5.x"}, "after 5.0, before 5.x"},
		{span{}, ""},
		{span{Version: "-"}, ""},
		{span{Update: "sp1"}, ""},
	} {
		bounds, ok := tt.s.bounds()
		if got := strings.Join(written([][]vulnrecord.Bound{bounds}), ""); got != tt.want || ok != (tt.want != "") {
			t.Errorf("%+v: %q, %t; want %q", tt.s, got, ok, tt.want)
		}
	}
}

// A statement's ranges are its affected entries, each from its version to
// its bound, a comparison written in a version read as the bounds it is, and
// a wildcard as every version of the part it is in, which ends a range
// without fixing it. Where the default is affected, or the source states
// unaffected versions alone, the range is every version outside them, each
// unaffected version a fix. Commits are not read. A statement that states no
// version, every version, or nothing that says what follows an unaffected
// version names its product at no version.
func TestStatementRanges(t *testing.T) {
	affected := func(version, before, atMost string) stated {
		return stated{Version: version, Status: "affected", Before: before, AtMost: atMost}
	}
	unaffected := func(version, before, atMost string) stated {
		return stated{Version: version, Status: "unaffected", Before: before, AtMost: atMost}
	}
	for name, tt := range map[string]struct {
		s           statement
		want        []string
		unversioned bool
	}{
		"a version and a fix":  {statement{Versions: []stated{affected("1.0", "1.5", "")}}, []string{"from 1.0, before 1.5"}, false},
		"a version and a last": {statement{Versions: []stated{affected("2.0", "", "2.3")}}, []string{"from 2.0, up to 2.3"}, false},
		"from the first":       {statement{Versions: []stated{affected("0", "1.5", "")}}, []string{"from 0, before 1.5"}, false},
		"from no version":      {statement{Versions: []stated{affected("n/a", "", "3.1.4"), affected("-", "2.4", ""), affected(" Unspecified ", "9", "")}}, []string{"from 0, up to 3.1.4", "from 0, before 2.4", "from 0, before 9"}, false},
		"with no end":          {statement{Versions: []stated{affected("17", "*", ""), affected("18", "", "*")}}, []string{"from 17", "from 18"}, false},
		"one version":          {statement{Versions: []stated{affected("2.50.1", "", ""), affected("2.2 rc2", "", "")}}, []string{"exactly 2.50.1", "exactly 2.2 rc2"}, false},
		"a wildcard that ends": {statement{Versions: []stated{affected("4.0", "4.*", ""), affected("0", "", "6.8.x"), affected("1", "", "153.1.X")}}, []string{"from 4.0, limit 5", "from 0, limit 6.9", "from 1, limit 153.2"}, false},
		"a wildcard that may end before its part": {statement{Versions: []stated{affected("12.2.x", "12.5.x", ""), affected("0", "5.4.x", ""), affected("10.4", "10.5.*", ""), affected("2025.x", "2025.1.x", ""), affected("12.5.x", "12.5.x", ""), affected("12.5", "12.5.x", ""), affected("12.50", "12.5.x", ""), affected("12.5.1", "12.5.x", ""), affected("12.2.x", "", "12.5.x")}},
			[]string{"from 12.2, before 12.5.x", "from 0, before 5.4.x", "from 10.4, before 10.5.*", "from 2025, before 2025.1.x", "from 12.5, limit 12.6", "from 12.5, limit 12.6", "from 12.50, before 12.5.x", "from 12.5.1, limit 12.6", "from 12.2, limit 12.6"}, false},
		"a wildcard that opens":  {statement{Versions: []stated{affected("3.3.x", "3.3.2", "")}}, []string{"from 3.3, before 3.3.2"}, false},
		"a wildcard alone":       {statement{Versions: []stated{affected("4.5.x", "", "")}}, []string{"from 4.5, limit 4.6"}, false},
		"no wildcard of numbers": {statement{Versions: []stated{affected("VG2.x", "", ""), affected("1", "", "a.*"), affected("1", "", "1..*"), affected("1", "", "18446744073709551615.*"), affected("1", "", "99999999999999999999.*"), affected("1", "", ".*"), affected("1", "", "1..2.*"), affected("1", "", "a.1.*")}}, []string{"exactly VG2.x", "from 1, up to a.*", "from 1, up to 1..*", "from 1, up to 18446744073709551615.*", "from 1, up to 99999999999999999999.*", "from 1, up to .*", "from 1, up to 1..2.*", "from 1, up to a.1.*"}, false},
		"below":                  {statement{Versions: []stated{affected("< 2.43.7", "", ""), affected("<=4.0.3", "", "")}}, []string{"from 0, before 2.43.7", "from 0, up to 4.0.3"}, false},
		"between":                {statement{Versions: []stated{affected(">= 2.44.0-rc0, < 2.44.4", "", ""), affected("> 1.0 , <= 1.2.0", "", "")}}, []string{"from 2.44.0-rc0, before 2.44.4", "after 1.0, up to 1.2.0"}, false},
		"equal and above":        {statement{Versions: []stated{affected("= 1.0.0", "", ""), affected(">=5", "", "")}}, []string{"exactly 1.0.0", "from 5"}, false},
		"no comparison":          {statement{Versions: []stated{affected("< 1.0 and above", "", ""), affected("<", "", ""), affected(">= 1, 2", "", ""), affected("< =1", "", "")}}, []string{"exactly < 1.0 and above", "exactly <", "exactly >= 1, 2", "exactly < =1"}, false},
		"a sentence that ends below": {statement{Versions: []stated{affected("All driver versions prior to 610.57.04", "", ""), affected("prior to Kite Atlas 13.0.", "", ""), affected("Versions before v2.1", "", ""),
			affected("below 3", "", ""), affected("all releases earlier than 4.5", "", ""), affected("older than 6", "", ""), affected("less than 7.0", "", "")}},
			[]string{"from 0, before 610.57.04", "from 0, before 13.0", "from 0, before v2.1", "from 0, before 3", "from 0, before 4.5", "from 0, before 6", "from 0, before 7.0"}, false},
		"a sentence that ends at": {statement{Versions: []stated{affected("42.00 and prior", "", ""), affected("versions 10.97.3 and prior", "", ""), affected("1.50.5 or earlier", "", ""), affected("V2.0.03P and earlier versions", "", ""),
			affected("3.1 and below", "", ""), affected("3.2 or older", "", ""), affected("3.3 and lower version", "", ""), affected("version 3.4 and prior", "", ""), affected("All versions up to and including 11.0.2.337", "", ""), affected("through 6.5.7", "", "")}},
			[]string{"from 0, up to 42.00", "from 0, up to 10.97.3", "from 0, up to 1.50.5", "from 0, up to V2.0.03P", "from 0, up to 3.1", "from 0, up to 3.2", "from 0, up to 3.3", "from 0, up to 3.4", "from 0, up to 11.0.2.337", "from 0, up to 6.5.7"}, false},
		"a sentence that opens at": {statement{Versions: []stated{affected("6.4.1 or later", "", ""), affected("1.060 and later", "", ""), affected("2 and newer", "", ""), affected("3 or above", "", ""), affected("release 4 or higher", "", "")}},
			[]string{"from 6.4.1", "from 1.060", "from 2", "from 3", "from 4"}, false},
		"a fix or later": {statement{Versions: []stated{affected("0", "5.1.0.0-2798105 or later", ""), affected("1.0", "", "2.0 and later"), affected("1.0", "3.0 and prior", "")}}, []string{"from 0, before 5.1.0.0-2798105", "from 1.0, up to 2.0", "from 1.0, before 3.0 and prior"}, false},
		"no sentence of versions": {statement{Versions: []stated{affected("Build date before 250807", "", ""), affected("Service Pack 3 and earlier", "", ""), affected("prior to 12.9 Update 1", "", ""), affected("4.5.10 (FW27)", "", ""),
			affected("10.2 and maybe", "", ""), affected("10.2 with later", "", ""), affected("kite 10.3 and prior", "", ""), affected("about 10.4", "", ""), affected("prior 10.5", "", ""), affected("10.6 and", "", ""), affected("Kite and prior", "", "")}},
			[]string{"exactly Build date before 250807", "exactly Service Pack 3 and earlier", "exactly prior to 12.9 Update 1", "exactly 4.5.10 (FW27)",
				"exactly 10.2 and maybe", "exactly 10.2 with later", "exactly kite 10.3 and prior", "exactly about 10.4", "exactly prior 10.5", "exactly 10.6 and", "exactly Kite and prior"}, false},
		"a default that is not read":             {statement{Default: "affected", Versions: []stated{affected("1.0", "1.5", "")}}, []string{"from 1.0, before 1.5"}, false},
		"unaffected beside affected":             {statement{Default: "unaffected", Versions: []stated{affected("0", "", "26.3"), unaffected("26.4", "", "")}}, []string{"from 0, up to 26.3"}, false},
		"unaffected beside affected, no default": {statement{Versions: []stated{affected("4.13.0", "4.101.0", ""), unaffected("4.101.0", "*", "")}}, []string{"from 4.13.0, before 4.101.0"}, false},
		"unaffected alone":                       {statement{Versions: []stated{unaffected("115.44", "", "115.*"), unaffected("153.5", "", "153.*"), unaffected("158", "", "*")}}, []string{"from 0, before 115.44, from 116, before 153.5, from 154, before 158"}, false},
		"unaffected alone, unknown":              {statement{Default: "unknown", Versions: []stated{unaffected("4.101.0", "*", "")}}, []string{"from 0, before 4.101.0"}, false},
		"affected but":                           {statement{Default: "affected", Versions: []stated{affected("4.0", "", ""), unaffected("0", "4.0", ""), unaffected("5.10.173", "", "5.10.*"), unaffected("6.2", "", "*")}}, []string{"from 4.0, before 5.10.173, from 5.11, before 6.2"}, false},
		"unaffected to a version":                {statement{Default: "affected", Versions: []stated{unaffected("2.1.1340", "", "2.1.1387"), unaffected("3.0", "3.5", "")}}, []string{"from 0, before 2.1.1340, after 2.1.1387, before 3.0, from 3.5"}, false},
		"commits":                                {statement{Default: "unaffected", Versions: []stated{{Version: "1da177e", Status: "affected", Before: "8f3c2a1", Type: "git"}, {Version: "0f1e2d3", Status: "affected", Type: "original_commit_for_fix"}, affected("6.1", "6.1.5", "")}}, []string{"from 6.1, before 6.1.5"}, false},
		"commits alone":                          {statement{Default: "unaffected", Versions: []stated{{Version: "1da177e", Status: "affected", Before: "8f3c2a1", Type: "git"}}}, nil, true},
		"nothing":                                {statement{Default: "affected"}, nil, true},
		"no version": {statement{Versions: []stated{affected("n/a", "", ""), affected("All versions", "", ""), affected("0", "", ""), affected("*", "", ""), affected("", "", ""), affected("-", "", ""),
			affected("all", "", ""), affected("unspecified", "", ""), affected("various", "", ""), affected("see references", "", "")}}, nil, true},
		"no version beside one":          {statement{Versions: []stated{affected("unknown", "", ""), affected("1.0", "", "")}}, []string{"exactly 1.0"}, true},
		"every version":                  {statement{Versions: []stated{affected("0", "*", ""), affected("1.0", "", "")}}, nil, true},
		"every version up to":            {statement{Versions: []stated{affected("0", "", "*")}}, nil, true},
		"unaffected at one version":      {statement{Default: "affected", Versions: []stated{unaffected("6.0.0", "", ""), unaffected("7.0", "", "*")}}, nil, true},
		"unaffected at every version":    {statement{Versions: []stated{unaffected("0", "*", "")}}, nil, true},
		"unaffected, default unaffected": {statement{Default: "unaffected", Versions: []stated{unaffected("3.0", "", "*")}}, nil, true},
		"another status":                 {statement{Default: "unknown", Versions: []stated{{Version: "0", Status: "unknown", Before: "0.74"}}}, nil, true},
	} {
		ranges, unversioned := tt.s.ranges()
		if got := written(ranges); !reflect.DeepEqual(got, tt.want) || unversioned != tt.unversioned {
			t.Errorf("%s: %q, at no version %t; want %q, %t", name, got, unversioned, tt.want, tt.unversioned)
		}
	}
}

// Records given no function reads what was kept as Check does, as every
// source matching reads takes none.
func TestApplicationsRecordsTakeNoFunction(t *testing.T) {
	var kept bytes.Buffer
	if err := (Applications{}).Keep(sound(t), windows, &kept); err != nil {
		t.Fatal(err)
	}
	checked, checkErr := Applications{}.Check(bytes.NewReader(kept.Bytes()), windows)
	facts, err := Applications{}.Records(bytes.NewReader(kept.Bytes()), windows, nil)
	if err != nil || checkErr != nil || !reflect.DeepEqual(facts, checked) {
		t.Errorf("read as %+v, %v; checked as %+v, %v", facts, err, checked, checkErr)
	}
}
