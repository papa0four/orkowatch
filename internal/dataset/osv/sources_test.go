// internal/dataset/osv/sources_test.go

package osv

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/papa0four/orkowatch/internal/osfingerprint"
	"github.com/papa0four/orkowatch/internal/softwarelist"
	"github.com/papa0four/orkowatch/internal/vulnmatch"
	"github.com/papa0four/orkowatch/internal/vulnrecord"
)

// jammy is an Ubuntu 22.04 host.
func jammy() *osfingerprint.OSInfo {
	return &osfingerprint.OSInfo{OS: "linux", Platform: "ubuntu", PlatformVersion: "22.04"}
}

// built is a record of Ubuntu 22.04 in OSV's form that names source, fixed at
// fixed or with no fix when that is empty, and lists binaries, each a name
// and its version.
func builtRecord(id, source, fixed string, binaries ...[2]string) [2][]byte {
	events := []map[string]string{{"introduced": "0"}}
	if fixed != "" {
		events = append(events, map[string]string{"fixed": fixed})
	}
	listed := []map[string]string{}
	for _, b := range binaries {
		listed = append(listed, map[string]string{"binary_name": b[0], "binary_version": b[1]})
	}
	return builtEntry(id, map[string]any{
		"package":            map[string]string{"name": source, "ecosystem": "Ubuntu:22.04:LTS"},
		"ranges":             []map[string]any{{"type": "ECOSYSTEM", "events": events}},
		"ecosystem_specific": map[string]any{"binaries": listed},
	})
}

// builtEntry is a record of one affected package and of the CVE its
// identifier ends with, as a dump's entry.
func builtEntry(id string, affected map[string]any) [2][]byte {
	data, err := json.Marshal(map[string]any{"id": id, "modified": "2026-12-01T10:00:00Z", "upstream": []string{id[strings.Index(id, "CVE-"):]},
		"affected": []map[string]any{affected}})
	if err != nil {
		panic(err)
	}
	return entry(id+".json", data)
}

// keptLines are the lines of kept data, as written.
func keptLines(t *testing.T, kept []byte) []string {
	t.Helper()
	gz, err := gzip.NewReader(bytes.NewReader(kept))
	if err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(gz)
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
}

const (
	officeFix = "1:7.3.7-0ubuntu0.22.04.4"
	fontsFix  = "2:102.12+LibO7.3.7-0ubuntu0.22.04.4"
)

// What is kept of an Ubuntu release lists each source's binaries once, in
// order and ahead of its records, those of an entry with no fix among them,
// marks those a record gives a version of its own, and holds on an entry the
// binaries whose version is not its fix and no other. The records a host's
// match is given are those of the source, as before.
func TestKeepsEachSourcesBinaries(t *testing.T) {
	d := dump(t, "osv-ubuntu")
	kept, err := keep(t, d, zipped(t,
		builtRecord("UBUNTU-CVE-2026-1003", "openssl", "3.0.2-2", [2]string{"openssl", "3.0.2-2"}, [2]string{"libssl3", "3.0.2-2"}),
		builtRecord("UBUNTU-CVE-2026-1001", "libreoffice", officeFix, [2]string{"libreoffice-calc", officeFix}, [2]string{"fonts-opensymbol", fontsFix}),
		builtRecord("UBUNTU-CVE-2026-1002", "libreoffice", "", [2]string{"libreoffice-writer", "1:7.3.2-0ubuntu1"}, [2]string{"libreoffice-calc", "1:7.3.2-0ubuntu1"}),
	), jammy())
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		`{"format":6,"release":"Ubuntu:22.04"}`,
		`{"source":"libreoffice","binaries":["fonts-opensymbol","libreoffice-calc","libreoffice-writer"],"versioned":["fonts-opensymbol"]}`,
		`{"source":"openssl","binaries":["libssl3","openssl"]}`,
		`{"id":"UBUNTU-CVE-2026-1003","cves":["CVE-2026-1003"],"modified":"2026-12-01T10:00:00Z","affected":[{"package":"openssl","ecosystem":"Ubuntu:22.04:LTS","ranges":[[{"introduced":"0"},{"fixed":"3.0.2-2"}]]}]}`,
		`{"id":"UBUNTU-CVE-2026-1001","cves":["CVE-2026-1001"],"modified":"2026-12-01T10:00:00Z","affected":[{"package":"libreoffice","ecosystem":"Ubuntu:22.04:LTS","ranges":[[{"introduced":"0"},{"fixed":"` + officeFix + `"}]],"binaries":{"fonts-opensymbol":"` + fontsFix + `"}}]}`,
		`{"id":"UBUNTU-CVE-2026-1002","cves":["CVE-2026-1002"],"modified":"2026-12-01T10:00:00Z","affected":[{"package":"libreoffice","ecosystem":"Ubuntu:22.04:LTS","ranges":[[{"introduced":"0"}]]}]}`,
		`{"records":3,"sources":2,"modified":"2026-12-01T10:00:00Z"}`,
	}
	if got := keptLines(t, kept); !slices.Equal(got, want) {
		t.Errorf("kept\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	var named, given []string
	if _, err := d.Records(bytes.NewReader(kept), jammy(), func(r vulnrecord.Record) error {
		given = append(given, r.ID)
		for _, a := range r.Affected {
			named = append(named, a.Package+" "+string(a.Ranges[0][len(a.Ranges[0])-1].Kind)+" "+a.Ranges[0][len(a.Ranges[0])-1].Version)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if want := []string{"openssl before 3.0.2-2", "libreoffice before " + officeFix, "libreoffice from 0"}; !slices.Equal(named, want) {
		t.Errorf("a match is given %q, want the sources at their own fixes, %q", named, want)
	}
	if want := []string{"UBUNTU-CVE-2026-1003", "UBUNTU-CVE-2026-1001", "UBUNTU-CVE-2026-1002"}; !slices.Equal(given, want) {
		t.Errorf("a match is given %q, want the records alone, %q", given, want)
	}
}

// The binaries of a record that is left out are not listed, since no kept
// record is of them, and a release whose records are not kept by source
// with their binaries lists none.
func TestListsOnlyWhatKeptRecordsList(t *testing.T) {
	kept, err := keep(t, dump(t, "osv-ubuntu"), zipped(t,
		builtRecord("UBUNTU-CVE-2026-1003", "openssl", "3.0.2-2", [2]string{"openssl", "3.0.2-2"}),
		builtRecord("../UBUNTU-CVE-2026-1004", "openssl", "3.0.2-2", [2]string{"libssl-doc", "3.0.2-3"}),
		builtRecord("../UBUNTU-CVE-2026-1005", "nginx", "1.18.0-6", [2]string{"nginx-core", "1.18.0-6"}),
	), jammy())
	if err != nil {
		t.Fatal(err)
	}
	if got, want := keptLines(t, kept)[1], `{"source":"openssl","binaries":["openssl"]}`; got != want {
		t.Errorf("the lists open %s, want %s", got, want)
	}
	if n := len(keptLines(t, kept)); n != 4 {
		t.Errorf("kept %d lines, want a header, one list, one record, and a trailer", n)
	}
	alpine := &osfingerprint.OSInfo{OS: "linux", Platform: "alpine", PlatformVersion: "3.20.10"}
	kept, err = keep(t, dump(t, "osv-alpine"), zipped(t, entry("a.json", rec("A-1", func(r map[string]any) {
		r["affected"].([]map[string]any)[0]["ecosystem_specific"] = map[string]any{"binaries": []map[string]string{{"binary_name": "libssl3", "binary_version": "3.3.2-r1"}}}
	}))), alpine)
	if err != nil {
		t.Fatal(err)
	}
	if lines := keptLines(t, kept); len(lines) != 3 || strings.Contains(lines[1], "binaries") || strings.Contains(lines[2], "sources") {
		t.Errorf("Alpine's records are kept as %q, want no binaries of a source", lines)
	}
}

// A record of the release whose binaries cannot be kept refuses the dump,
// naming it: a listing with no name or no version, a binary at two versions,
// and listings beside ranges that state no one fix.
func TestKeepRefusesListings(t *testing.T) {
	twice := builtEntry("UBUNTU-CVE-2026-1001", map[string]any{
		"package": map[string]string{"name": "openssl", "ecosystem": "Ubuntu:22.04:LTS"},
		"ranges": []map[string]any{{"type": "ECOSYSTEM", "events": []map[string]string{{"introduced": "0"}, {"fixed": "3.0.2-2"}}},
			{"type": "ECOSYSTEM", "events": []map[string]string{{"introduced": "3.1"}, {"fixed": "3.1.2-1"}}}},
		"ecosystem_specific": map[string]any{"binaries": []map[string]string{{"binary_name": "libssl3", "binary_version": "3.0.2-2"}}},
	})
	unnamed := builtEntry("UBUNTU-CVE-2026-1001", map[string]any{
		"package":            map[string]string{"name": "openssl", "ecosystem": "Ubuntu:22.04:LTS"},
		"ranges":             []map[string]any{{"type": "ECOSYSTEM", "events": []map[string]string{{"introduced": "0"}}}},
		"ecosystem_specific": map[string]any{"binaries": []map[string]string{{"libssl3": "3.0.2-2"}}},
	})
	numbered := builtEntry("UBUNTU-CVE-2026-1001", map[string]any{
		"package":            map[string]string{"name": "openssl", "ecosystem": "Ubuntu:22.04:LTS"},
		"ranges":             []map[string]any{{"type": "ECOSYSTEM", "events": []map[string]string{{"introduced": "0"}}}},
		"ecosystem_specific": map[string]any{"binaries": []map[string]any{{"binary_name": "libssl3", "binary_version": 3}}},
	})
	for name, tt := range map[string]struct {
		record [2][]byte
		reason string
	}{
		"no name":                       {unnamed, "a binary package's name is empty"},
		"no version":                    {builtRecord("UBUNTU-CVE-2026-1001", "openssl", "3.0.2-2", [2]string{"libssl3", ""}), "a binary package's version is empty"},
		"a version not text":            {numbered, "not listed by name and version"},
		"two versions":                  {builtRecord("UBUNTU-CVE-2026-1001", "openssl", "3.0.2-2", [2]string{"libssl3", "3.0.2-2"}, [2]string{"libssl3", "3.0.2-3"}), "libssl3 is listed at two versions"},
		"two versions, neither the fix": {builtRecord("UBUNTU-CVE-2026-1001", "openssl", "3.0.2-2", [2]string{"libssl3", "3.0.2-4"}, [2]string{"libssl3", "3.0.2-3"}), "libssl3 is listed at two versions"},
		"two versions, the fix second":  {builtRecord("UBUNTU-CVE-2026-1001", "openssl", "3.0.2-2", [2]string{"libssl3", "3.0.2-3"}, [2]string{"libssl3", "3.0.2-2"}), "libssl3 is listed at two versions"},
		"a name not text":               {builtRecord("UBUNTU-CVE-2026-1001", "openssl", "3.0.2-2", [2]string{"lib\assl3", "3.0.2-2"}), "a binary package's name holds a control character"},
		"ranges with no one fix":        {twice, "ranges that are not one from its introduction"},
	} {
		_, err := keep(t, dump(t, "osv-ubuntu"), zipped(t, tt.record), jammy())
		if err == nil || !strings.Contains(err.Error(), tt.reason) || !strings.Contains(err.Error(), "record UBUNTU-CVE-2026-1001: openssl: ") {
			t.Errorf("%s: gave %v, want the record refused: %s", name, err, tt.reason)
		}
	}
	same, err := keep(t, dump(t, "osv-ubuntu"), zipped(t,
		builtRecord("UBUNTU-CVE-2026-1001", "openssl", "3.0.2-2", [2]string{"libssl3", "3.0.2-2"}, [2]string{"libssl3", "3.0.2-2"})), jammy())
	if err != nil || keptLines(t, same)[1] != `{"source":"openssl","binaries":["libssl3"]}` {
		t.Errorf("a binary listed twice at one version gave %v, %q", err, keptLines(t, same))
	}
}

// Lines are held up to their limit and refused a byte past it, when they are
// written out if not before, and are written in the order they were held.
func TestHeldLinesAreWithinTheirLimit(t *testing.T) {
	lines := []any{map[string]string{"id": "A-1"}, map[string]string{"id": "B-2"}}
	held := func(limit int64) (string, error) {
		h := holdLines(limit)
		for _, line := range lines {
			if err := h.add(line); err != nil {
				return "", err
			}
		}
		var out []string
		err := h.writeTo(func(line any) error {
			out = append(out, string(line.(json.RawMessage)))
			return nil
		})
		return strings.Join(out, " "), err
	}
	sized := holdLines(1 << 20)
	for _, line := range lines {
		if err := sized.add(line); err != nil {
			t.Fatal(err)
		}
	}
	if err := sized.gz.Close(); err != nil {
		t.Fatal(err)
	}
	size := int64(sized.held.Len())
	if out, err := held(size); err != nil || out != `{"id":"A-1"} {"id":"B-2"}` {
		t.Errorf("lines of %d bytes held within %d gave %q, %v", size, size, out, err)
	}
	if _, err := held(size - 1); err == nil || !strings.Contains(err.Error(), "more than the") {
		t.Errorf("lines of %d bytes held within %d gave %v", size, size-1, err)
	}
}

// Records to keep are held within what may be kept of the release, and
// refused past it.
func TestKeepHoldsRecordsWithinTheKeptBound(t *testing.T) {
	d := dump(t, "osv-ubuntu")
	dumped := zipped(t, builtRecord("UBUNTU-CVE-2026-1003", "openssl", "3.0.2-2", [2]string{"openssl", "3.0.2-2"}))
	whole, err := keep(t, d, dumped, jammy())
	if err != nil {
		t.Fatal(err)
	}
	d.keptMax = int64(len(whole))
	if _, err := keep(t, d, dumped, jammy()); err != nil {
		t.Errorf("records within the bound gave %v", err)
	}
	d.keptMax = 16
	if _, err := keep(t, d, dumped, jammy()); err == nil || !strings.Contains(err.Error(), "more than the 16 bytes they may") {
		t.Errorf("records past the bound gave %v", err)
	}
}

// Kept records are refused unless their lists are as Keep writes them: ahead
// of the records, of sources in order and once each, of binaries in order
// and once each, with marks among them that are exactly the binaries a
// record gives a version of its own, counted by the trailer; and a version
// of a binary is refused where it is the fix's, beside no fix, or of a
// release kept with none.
func TestCheckRefusesLists(t *testing.T) {
	const (
		head   = `{"format":6,"release":"Ubuntu:22.04"}`
		office = `{"source":"libreoffice","binaries":["fonts-opensymbol","libreoffice-calc"],"versioned":["fonts-opensymbol"]}`
		ssl    = `{"source":"openssl","binaries":["libssl3","openssl"]}`
		fixed  = `{"id":"UBUNTU-CVE-2026-1001","cves":["CVE-2026-1001"],"modified":"2026-12-01T10:00:00Z","affected":[{"package":"libreoffice","ecosystem":"Ubuntu:22.04:LTS","ranges":[[{"introduced":"0"},{"fixed":"` + officeFix + `"}]],"binaries":{"fonts-opensymbol":"` + fontsFix + `"}}]}`
		plain  = `{"id":"UBUNTU-CVE-2026-1003","cves":["CVE-2026-1001"],"modified":"2026-12-01T10:00:00Z","affected":[{"package":"openssl","ecosystem":"Ubuntu:22.04:LTS","ranges":[[{"introduced":"0"},{"fixed":"3.0.2-2"}]]}]}`
		tail   = `{"records":2,"sources":2,"modified":"2026-12-01T10:00:00Z"}`
	)
	d := dump(t, "osv-ubuntu")
	if _, err := d.Check(bytes.NewReader(keptData(t, head, office, ssl, fixed, plain, tail)), jammy()); err != nil {
		t.Fatalf("records as Keep writes them are refused: %v", err)
	}
	one := `{"records":1,"sources":1,"modified":"2026-12-01T10:00:00Z"}`
	edited := func(line, old, new string) string {
		if !strings.Contains(line, old) {
			t.Fatalf("%s does not hold %s", line, old)
		}
		return strings.Replace(line, old, new, 1)
	}
	for name, tt := range map[string]struct {
		lines  []string
		reason string
	}{
		"a list after a record":     {[]string{head, office, fixed, ssl, plain, tail}, "listed among the records"},
		"a list that is a record":   {[]string{head, office, edited(ssl, `{"source"`, `{"id":"A-1","source"`), fixed, plain, tail}, "listed among the records"},
		"sources out of order":      {[]string{head, ssl, office, fixed, plain, tail}, "not listed once, in the order of the sources"},
		"a source twice":            {[]string{head, office, office, fixed, plain, tail}, "not listed once, in the order of the sources"},
		"no binary":                 {[]string{head, office, `{"source":"openssl"}`, fixed, plain, tail}, "openssl is listed with no binary"},
		"binaries out of order":     {[]string{head, office, edited(ssl, `["libssl3","openssl"]`, `["openssl","libssl3"]`), fixed, plain, tail}, "not named once each, in order"},
		"a binary twice":            {[]string{head, office, edited(ssl, `["libssl3","openssl"]`, `["libssl3","libssl3"]`), fixed, plain, tail}, "not named once each, in order"},
		"marks out of order":        {[]string{head, edited(office, `"versioned":["fonts-opensymbol"]`, `"versioned":["libreoffice-calc","fonts-opensymbol"]`), ssl, fixed, plain, tail}, "not named once each, in order"},
		"a binary that is not text": {[]string{head, office, edited(ssl, `"libssl3"`, `"lib\u0007ssl3"`), fixed, plain, tail}, "a binary package's name holds a control character"},
		"a source that is not text": {[]string{head, office, edited(ssl, `"openssl"`, `"open\u0007ssl"`), fixed, plain, tail}, "a source package's name holds a control character"},
		"a mark of no binary":       {[]string{head, edited(office, `"versioned":["fonts-opensymbol"]`, `"versioned":["fonts-other"]`), ssl, fixed, plain, tail}, "fonts-other is marked as having versions of its own and is not among the binaries of libreoffice"},
		"a version not marked":      {[]string{head, edited(office, `,"versioned":["fonts-opensymbol"]`, ``), ssl, fixed, plain, tail}, "a record gives fonts-opensymbol, of libreoffice, a version of its own, which the source's list does not mark"},
		"a version of no list":      {[]string{head, ssl, fixed, plain, one}, "a record gives fonts-opensymbol, of libreoffice, a version of its own, which the source's list does not mark"},
		"a mark no record gives":    {[]string{head, edited(office, `"versioned":["fonts-opensymbol"]`, `"versioned":["fonts-opensymbol","libreoffice-calc"]`), ssl, fixed, plain, tail}, "the list of libreoffice marks binaries"},
		"a mark and no version":     {[]string{head, office, ssl, plain, `{"records":1,"sources":2,"modified":"2026-12-01T10:00:00Z"}`}, "the list of libreoffice marks binaries"},
		"sources miscounted":        {[]string{head, office, ssl, fixed, plain, edited(tail, `"sources":2`, `"sources":1`)}, "counts the binaries of 1 sources where those of 2 came before it"},
		"sources not counted":       {[]string{head, office, ssl, fixed, plain, edited(tail, `"sources":2,`, ``)}, "counts the binaries of 0 sources where those of 2 came before it"},
		"a version that is the fix": {[]string{head, office, ssl, edited(fixed, fontsFix, officeFix), plain, tail}, "fonts-opensymbol, of libreoffice, is kept at the fix's own version"},
		"a version beside no fix":   {[]string{head, office, ssl, edited(fixed, `,{"fixed":"`+officeFix+`"}`, ``), plain, tail}, "where its ranges state no one fix"},
		"a version beside two ranges": {[]string{head, office, ssl, edited(fixed, `]],"binaries"`, `],[{"introduced":"1:8"}]],"binaries"`), plain, tail},
			"where its ranges state no one fix"},
		"a version that is empty": {[]string{head, office, ssl, edited(fixed, fontsFix, ``), plain, tail}, "a binary package's version is empty"},
		"a binary with no name":   {[]string{head, office, ssl, edited(fixed, `{"fonts-opensymbol":`, `{"":`), plain, tail}, "a binary package's name is empty"},
	} {
		if _, err := d.Check(bytes.NewReader(keptData(t, tt.lines...)), jammy()); err == nil || !strings.Contains(err.Error(), tt.reason) {
			t.Errorf("%s: gave %v, want it refused: %s", name, err, tt.reason)
		}
	}

	alpine := &osfingerprint.OSInfo{OS: "linux", Platform: "alpine", PlatformVersion: "3.20.10"}
	const (
		alpineHead = `{"format":6,"release":"Alpine:v3.20"}`
		alpineLine = `{"id":"A-1","cves":["CVE-2026-1234"],"modified":"2026-11-23T10:00:00Z","affected":[{"package":"openssl","ecosystem":"Alpine:v3.20","ranges":[[{"introduced":"0"},{"fixed":"3.3.2-r0"}]]}]}`
	)
	for name, tt := range map[string]struct {
		lines  []string
		reason string
	}{
		"a list":    {[]string{alpineHead, ssl, alpineLine, one}, "the binaries of openssl are listed, which the records of Alpine:v3.20 are not kept with"},
		"a version": {[]string{alpineHead, edited(alpineLine, `]]}]}`, `]],"binaries":{"libssl3":"3.3.2-r1"}}]}`), `{"records":1,"modified":"2026-11-23T10:00:00Z"}`}, "kept with versions of its binaries, which the records of Alpine:v3.20 are not kept with"},
	} {
		if _, err := dump(t, "osv-alpine").Check(bytes.NewReader(keptData(t, tt.lines...)), alpine); err == nil || !strings.Contains(err.Error(), tt.reason) {
			t.Errorf("Alpine, %s: gave %v, want it refused: %s", name, err, tt.reason)
		}
	}
}

// A fix can be stood for by a binary's own version only in ranges that are
// one range of an introduction, alone or followed by its fix.
func TestFixOf(t *testing.T) {
	intro, fix := Event{"introduced": "0"}, Event{"fixed": "1.2-3"}
	for name, tt := range map[string]struct {
		ranges [][]Event
		fixed  string
		plain  bool
	}{
		"no range":                     {nil, "", false},
		"a range of no event":          {[][]Event{{}}, "", false},
		"an introduction":              {[][]Event{{intro}}, "", true},
		"an introduction and its fix":  {[][]Event{{intro, fix}}, "1.2-3", true},
		"two ranges":                   {[][]Event{{intro, fix}, {intro}}, "", false},
		"a fix alone":                  {[][]Event{{fix}}, "", false},
		"two fixes":                    {[][]Event{{fix, fix}}, "", false},
		"a last affected version":      {[][]Event{{intro, {"last_affected": "1.2-2"}}}, "", false},
		"three events":                 {[][]Event{{intro, fix, {"fixed": "1.4-1"}}}, "", false},
		"an introduction of two kinds": {[][]Event{{{"introduced": "0", "fixed": "1.2-3"}}}, "", false},
		"a fix of two kinds":           {[][]Event{{intro, {"fixed": "1.2-3", "limit": "2"}}}, "", false},
	} {
		if fixed, plain := fixOf(tt.ranges); fixed != tt.fixed || plain != tt.plain {
			t.Errorf("%s: gave %q, %t, want %q, %t", name, fixed, plain, tt.fixed, tt.plain)
		}
	}
}

// officeDump is a dump of Ubuntu 22.04 whose records name libreoffice,
// fixed with fonts-opensymbol at a version of its own, fixed again in an
// entry that does not list it, and unfixed; openssl and openssl1.0, which
// both build libssl1.0.0; and swish-e, fixed in the release's Ubuntu Pro
// stream.
func officeDump(t *testing.T) []byte {
	t.Helper()
	const pro = "Available with Ubuntu Pro: https://ubuntu.com/pro"
	esm := builtEntry("UBUNTU-CVE-2026-1007", map[string]any{
		"package":            map[string]string{"name": "swish-e", "ecosystem": "Ubuntu:Pro:22.04:LTS"},
		"ranges":             []map[string]any{{"type": "ECOSYSTEM", "events": []map[string]string{{"introduced": "0"}, {"fixed": "2.4.7-7~esm1"}}}},
		"ecosystem_specific": map[string]any{"availability": pro, "binaries": []map[string]string{{"binary_name": "swish-e", "binary_version": "2.4.7-7~esm1"}}},
	})
	return zipped(t,
		builtRecord("UBUNTU-CVE-2026-1001", "libreoffice", officeFix, [2]string{"libreoffice-calc", officeFix}, [2]string{"fonts-opensymbol", fontsFix}),
		builtRecord("UBUNTU-CVE-2026-1002", "libreoffice", "", [2]string{"libreoffice-calc", "1:7.3.2-0ubuntu1"}),
		builtRecord("UBUNTU-CVE-2026-1003", "libreoffice", "1:7.3.5-0ubuntu1", [2]string{"libreoffice-calc", "1:7.3.5-0ubuntu1"}),
		builtRecord("UBUNTU-CVE-2026-1004", "openssl", "3.0.2-2", [2]string{"openssl", "3.0.2-2"}, [2]string{"libssl1.0.0", "3.0.2-2"}),
		builtRecord("UBUNTU-CVE-2026-1005", "openssl1.0", "1.0.2n-1ubuntu5", [2]string{"libssl1.0.0", "1.0.2n-1ubuntu5"}),
		builtRecord("UBUNTU-CVE-2026-1006", "nginx", "1.18.0-6", [2]string{"nginx-core", "1.18.0-6"}),
		esm)
}

// byBinary is what a match of entries, each a binary package's name and
// version with no source, finds in kept, by package and installed version:
// each vulnerability's record with its status, and its fix where it has one,
// in order. It reports
// the records given and how many packages no record names.
func byBinary(t *testing.T, kept []byte, entries ...[2]string) (found map[string][]string, given []string, notCovered int) {
	t.Helper()
	d := dump(t, "osv-ubuntu")
	var installed []softwarelist.SoftwareEntry
	var names []string
	for _, e := range entries {
		installed = append(installed, softwarelist.SoftwareEntry{Name: e[0], Version: e[1], Manager: softwarelist.ManagerDpkg})
		names = append(names, e[0])
	}
	m, err := vulnmatch.New(softwarelist.ManagerDpkg, d.Combining(), installed, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.BinaryRecords(bytes.NewReader(kept), jammy(), names, func(r vulnrecord.Record) error {
		if len(r.Affected) == 0 {
			t.Errorf("%s is given and names no binary wanted", r.ID)
		}
		for _, a := range r.Affected {
			given = append(given, r.ID+" "+a.Package)
		}
		return m.Add(r)
	}); err != nil {
		t.Fatal(err)
	}
	v := m.Result()
	found = map[string][]string{}
	for _, pkg := range v.Packages {
		for _, f := range pkg.Vulnerabilities {
			text := strings.Join(f.Records, ",") + ": " + f.Status
			if f.Fixed != "" {
				text += ", " + f.FixText()
			}
			found[pkg.Package+" "+pkg.Installed] = append(found[pkg.Package+" "+pkg.Installed], text)
		}
		slices.Sort(found[pkg.Package+" "+pkg.Installed])
	}
	return found, given, v.NotCovered
}

// A package named by its binary name alone is judged by the records of the
// source that builds it: as its source is where its version is its
// source's, by its own version at the fix where the record gives one, and
// as one no record names where no list holds it.
func TestBinaryRecordsJudgeABinaryByItsSource(t *testing.T) {
	kept, err := keep(t, dump(t, "osv-ubuntu"), officeDump(t), jammy())
	if err != nil {
		t.Fatal(err)
	}
	const (
		unfixed  = "UBUNTU-CVE-2026-1002: unfixed"
		calcOld  = "UBUNTU-CVE-2026-1003: fix available, fixed in 1:7.3.5-0ubuntu1"
		calcNew  = "UBUNTU-CVE-2026-1001: fix available, fixed in " + officeFix
		fontsNew = "UBUNTU-CVE-2026-1001: fix available, fixed in " + fontsFix
	)
	found, given, notCovered := byBinary(t, kept,
		[2]string{"libreoffice-calc", "1:7.3.4-0ubuntu1"},
		[2]string{"libreoffice-calc", officeFix},
		[2]string{"fonts-opensymbol", "2:102.11+LibO7.3.4-0ubuntu1"},
		[2]string{"fonts-opensymbol", fontsFix},
		[2]string{"libfoo1", "1.0-1"})
	want := map[string][]string{
		"libreoffice-calc 1:7.3.4-0ubuntu1":            {calcNew, unfixed, calcOld},
		"libreoffice-calc " + officeFix:                {unfixed},
		"fonts-opensymbol 2:102.11+LibO7.3.4-0ubuntu1": {fontsNew, unfixed, "UBUNTU-CVE-2026-1003: no affected version stated"},
		"fonts-opensymbol " + fontsFix:                 {unfixed, "UBUNTU-CVE-2026-1003: no affected version stated"},
	}
	for unit, w := range want {
		slices.Sort(w)
		if !slices.Equal(found[unit], w) {
			t.Errorf("%s: found %q, want %q", unit, found[unit], w)
		}
	}
	if len(found) != len(want) || notCovered != 1 {
		t.Errorf("found %d units with %d packages no record names, want %d and libfoo1 alone: %v", len(found), notCovered, len(want), slices.Sorted(maps.Keys(found)))
	}
	wantGiven := []string{
		"UBUNTU-CVE-2026-1001 fonts-opensymbol", "UBUNTU-CVE-2026-1001 libreoffice-calc",
		"UBUNTU-CVE-2026-1002 fonts-opensymbol", "UBUNTU-CVE-2026-1002 libreoffice-calc",
		"UBUNTU-CVE-2026-1003 libreoffice-calc", "UBUNTU-CVE-2026-1003 fonts-opensymbol",
	}
	if !slices.Equal(given, wantGiven) {
		t.Errorf("given %q, want %q: each record of libreoffice once for each binary, and no other source's", given, wantGiven)
	}
}

// A binary two sources build is judged by the records of each, a fix only
// Ubuntu Pro gives is given as Pro's with what Canonical states it needs, a
// name wanted twice is given once, and a dataset whose records are not kept
// with their sources' binaries cannot be read by binary.
func TestBinaryRecordsOfEachSource(t *testing.T) {
	kept, err := keep(t, dump(t, "osv-ubuntu"), officeDump(t), jammy())
	if err != nil {
		t.Fatal(err)
	}
	found, given, _ := byBinary(t, kept, [2]string{"libssl1.0.0", "1.0.2n-1ubuntu4"}, [2]string{"swish-e", "2.4.7-6"}, [2]string{"swish-e", "2.4.7-6"})
	want := map[string][]string{
		"libssl1.0.0 1.0.2n-1ubuntu4": {"UBUNTU-CVE-2026-1004: fix available, fixed in 3.0.2-2", "UBUNTU-CVE-2026-1005: fix available, fixed in 1.0.2n-1ubuntu5"},
		"swish-e 2.4.7-6":             {"UBUNTU-CVE-2026-1007: fix needs a subscription, fixed in 2.4.7-7~esm1 for Ubuntu:Pro:22.04:LTS (Available with Ubuntu Pro: https://ubuntu.com/pro)"},
	}
	if !maps.EqualFunc(found, want, slices.Equal[[]string]) {
		t.Errorf("found %q, want %q", found, want)
	}
	if want := []string{"UBUNTU-CVE-2026-1004 libssl1.0.0", "UBUNTU-CVE-2026-1005 libssl1.0.0", "UBUNTU-CVE-2026-1007 swish-e"}; !slices.Equal(given, want) {
		t.Errorf("given %q, want %q", given, want)
	}

	debian := &osfingerprint.OSInfo{OS: "linux", Platform: "debian", PlatformVersion: "12"}
	_, err = dump(t, "osv-debian").BinaryRecords(bytes.NewReader(kept), debian, []string{"openssl"}, func(vulnrecord.Record) error { return nil })
	if err == nil || !strings.Contains(err.Error(), "osv-debian's records are not kept with the binaries of each source package") {
		t.Errorf("Debian's records read by binary gave %v", err)
	}
	failed := fmt.Errorf("stop")
	if _, err := dump(t, "osv-ubuntu").BinaryRecords(bytes.NewReader(kept), jammy(), []string{"swish-e"}, func(vulnrecord.Record) error { return failed }); err != failed {
		t.Errorf("an error of each gave %v, want it to end the read", err)
	}
	if _, err := dump(t, "osv-ubuntu").BinaryRecords(bytes.NewReader(kept[:len(kept)-4]), jammy(), []string{"swish-e"}, func(vulnrecord.Record) error { return nil }); err == nil {
		t.Error("kept records cut short are read by binary with no error")
	}
}

// A binary a record states no version of is cleared by a fix another record
// of the same vulnerability gives it, once that fix is installed, and is
// fixed at it below it.
func TestBinaryWithNoVersionStatedIsClearedByAFix(t *testing.T) {
	kept, err := keep(t, dump(t, "osv-ubuntu"), zipped(t,
		builtRecord("UBUNTU-CVE-2026-1003", "libreoffice", "1:7.3.5-0ubuntu1", [2]string{"libreoffice-calc", "1:7.3.5-0ubuntu1"}),
		builtRecord("USN-7001-1-CVE-2026-1003", "libreoffice", officeFix, [2]string{"fonts-opensymbol", fontsFix}),
	), jammy())
	if err != nil {
		t.Fatal(err)
	}
	found, _, notCovered := byBinary(t, kept, [2]string{"fonts-opensymbol", "2:102.11+LibO7.3.4-0ubuntu1"}, [2]string{"fonts-opensymbol", fontsFix})
	want := map[string][]string{
		"fonts-opensymbol 2:102.11+LibO7.3.4-0ubuntu1": {"UBUNTU-CVE-2026-1003,USN-7001-1-CVE-2026-1003: fix available, fixed in " + fontsFix},
	}
	if !maps.EqualFunc(found, want, slices.Equal[[]string]) || notCovered != 0 {
		t.Errorf("found %q with %d packages no record names, want %q and the binary at its fix clear", found, notCovered, want)
	}
}
