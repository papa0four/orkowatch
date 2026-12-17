// internal/dataset/osv/snaps_test.go

package osv

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/papa0four/orkowatch/internal/dataset"
	"github.com/papa0four/orkowatch/internal/dataset/datasettest"
	"github.com/papa0four/orkowatch/internal/osfingerprint"
	"github.com/papa0four/orkowatch/internal/softwarelist"
	"github.com/papa0four/orkowatch/internal/vulnrecord"
)

// snapHost is a Linux host of platform at version whose snaps list packages
// of releases, each a distribution and a release, "ubuntu 22.04".
func snapHost(platform, version string, releases ...string) *osfingerprint.OSInfo {
	host := &osfingerprint.OSInfo{OS: osfingerprint.OSLinux, Platform: platform, PlatformVersion: version, Snaps: &osfingerprint.SnapReleases{}}
	for _, r := range releases {
		distribution, release, _ := strings.Cut(r, " ")
		host.Snaps.Listed = append(host.Snaps.Listed, softwarelist.Release{Distribution: distribution, Release: release})
	}
	return host
}

// ubuntuRelease is the Ubuntu release of version as a snap names it.
func ubuntuRelease(version string) softwarelist.Release {
	return softwarelist.Release{Distribution: "ubuntu", Release: version}
}

// snapsDump is a dump with records of Ubuntu 20.04, 22.04, and 24.04, and
// Ubuntu Pro's of 22.04.
func snapsDump(t *testing.T) []byte {
	t.Helper()
	return zipped(t,
		osvRecord("UBUNTU-CVE-2026-2001", "CVE-2026-2001", "zlib", "Ubuntu:20.04:LTS", "1.2.11-2", "No subscription required"),
		osvRecord("UBUNTU-CVE-2026-2002", "CVE-2026-2002", "openssl", "Ubuntu:22.04:LTS", "3.0.2-2", "No subscription required"),
		osvRecord("UBUNTU-CVE-2026-2003", "CVE-2026-2003", "swish-e", "Ubuntu:Pro:22.04:LTS", "2.4.7-7~esm1", "Available with Ubuntu Pro: https://ubuntu.com/pro"),
		osvRecord("UBUNTU-CVE-2026-2004", "CVE-2026-2004", "curl", "Ubuntu:24.04:LTS", "8.5.0-3", "No subscription required"))
}

// keepSnaps keeps from dumped for host's snaps and returns what was kept.
func keepSnaps(t *testing.T, dumped []byte, host *osfingerprint.OSInfo) ([]byte, error) {
	t.Helper()
	var out bytes.Buffer
	err := Snaps{}.Keep(datasettest.Fetched(dumped, Snaps{}.Origin(host).Places()[0]), host, &out)
	return out.Bytes(), err
}

// snapsTestBlock is a block as a test writes one: what it is said to be
// about, and its lines, each a JSON value.
type snapsTestBlock struct {
	about snapsAbout
	lines []string
}

// snapsKept is kept data that opens with lead, holds blocks, and states
// head of the whole, each a JSON value, written as given.
func snapsKept(t *testing.T, lead, head string, blocks ...snapsTestBlock) []byte {
	t.Helper()
	var out bytes.Buffer
	w, err := dataset.BeginBlocks(&out, json.RawMessage(lead))
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range blocks {
		for _, l := range b.lines {
			if err := w.Add(json.RawMessage(l)); err != nil {
				t.Fatal(err)
			}
		}
		if err := w.Close(b.about); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.End(json.RawMessage(head)); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

// snapsWritten is kept as it was written: each block as what it is about and
// then its lines, a line each, and what is stated of the whole.
func snapsWritten(t *testing.T, kept []byte) (blocks []string, head string) {
	t.Helper()
	whole, err := dataset.WalkBlocks(bytes.NewReader(kept), snapsBlockExpanded, func([]byte) error { return nil },
		func(about snapsAbout, lines [][]byte) (string, error) {
			said, err := json.Marshal(about)
			return string(said) + "\n" + string(bytes.Join(lines, []byte("\n"))), err
		}, func(block string) error {
			blocks = append(blocks, block)
			return nil
		})
	if err != nil {
		t.Fatal(err)
	}
	return blocks, string(whole)
}

// carried asks the records in data, read as a store gives them, for wanted.
func carried(t *testing.T, data io.ReaderAt, size int64, host *osfingerprint.OSInfo, wanted map[softwarelist.Release][]string, each func(softwarelist.Release, vulnrecord.Record) error) (dataset.Facts, []softwarelist.Release, error) {
	t.Helper()
	at, err := dataset.BlocksIndexAt(data, size)
	if err != nil {
		t.Fatal(err)
	}
	index := make([]byte, size-at)
	if _, err := data.ReadAt(index, at); err != nil {
		t.Fatal(err)
	}
	return Snaps{}.CarriedRecords(data, at, index, host, wanted, each)
}

// reads is data that notes where it is read from, by any goroutine.
type reads struct {
	data  []byte
	noted sync.Mutex
	at    []int64
}

func (r *reads) ReadAt(p []byte, off int64) (int, error) {
	r.noted.Lock()
	r.at = append(r.at, off)
	r.noted.Unlock()
	return bytes.NewReader(r.data).ReadAt(p, off)
}

// blockMembers is where the member of each block of kept begins, in order.
func blockMembers(t *testing.T, kept []byte) []int64 {
	t.Helper()
	var members []int64
	for at := int64(0); ; {
		size := int64(binary.BigEndian.Uint64(kept[at+1 : at+9]))
		switch kept[at] {
		case 'i':
			return members
		case 'b':
			members = append(members, at+9)
		}
		at += 9 + size
	}
}

// The records are for a Linux host whose snaps list packages of an Ubuntu
// release, its own among them, on a host of any distribution. A release of
// another distribution, one not named as Ubuntu numbers its releases, and
// snaps that could not be read give none, as does a host that is not Linux.
func TestSnapsApplyTo(t *testing.T) {
	unread := snapHost("ubuntu", "24.04")
	unread.Snaps.NotRead = "the snaps could not be read"
	windows := snapHost("ubuntu", "24.04", "ubuntu 22.04")
	windows.OS = osfingerprint.OSWindows
	for name, tt := range map[string]struct {
		host *osfingerprint.OSInfo
		want []string
	}{
		"its own and others on Ubuntu":   {snapHost("ubuntu", "24.04", "ubuntu 22.04", "ubuntu 24.04", "ubuntu 20.04", "ubuntu 22.04"), []string{"20.04", "22.04", "24.04"}},
		"its own release alone":          {snapHost("ubuntu", "24.04", "ubuntu 24.04"), []string{"24.04"}},
		"an Ubuntu release on Fedora":    {snapHost("fedora", "44", "ubuntu 24.04"), []string{"24.04"}},
		"a release numbered as Fedora's": {snapHost("fedora", "24.04", "ubuntu 24.04"), []string{"24.04"}},
		"another distribution's":         {snapHost("ubuntu", "24.04", "debian 12", "fedora 22.04"), nil},
		"no Ubuntu number":               {snapHost("ubuntu", "24.04", "ubuntu core22", "ubuntu 22.04.1", "ubuntu "), nil},
		"snaps not read":                 {unread, nil},
		"no snaps stated":                {&osfingerprint.OSInfo{OS: osfingerprint.OSLinux, Platform: "ubuntu", PlatformVersion: "24.04"}, nil},
		"not Linux":                      {windows, nil},
		"no host":                        {nil, nil},
	} {
		if got := snapVersions(tt.host); !slices.Equal(got, tt.want) {
			t.Errorf("%s: releases %q, want %q", name, got, tt.want)
		}
		if got := (Snaps{}).AppliesTo(tt.host); got != (tt.want != nil) {
			t.Errorf("%s: applies %t", name, got)
		}
	}
	for name, tt := range map[string]struct {
		host *osfingerprint.OSInfo
		of   softwarelist.Release
		want bool
	}{
		"an Ubuntu host's own release": {snapHost("ubuntu", "24.04"), ubuntuRelease("24.04"), true},
		"another release on Ubuntu":    {snapHost("ubuntu", "24.04"), ubuntuRelease("22.04"), true},
		"an Ubuntu release on Fedora":  {snapHost("fedora", "44"), ubuntuRelease("24.04"), true},
		"another distribution's":       {snapHost("ubuntu", "24.04"), softwarelist.Release{Distribution: "debian", Release: "12"}, false},
		"no Ubuntu number":             {snapHost("fedora", "44"), ubuntuRelease("core22"), false},
		"not Linux":                    {windows, ubuntuRelease("22.04"), false},
	} {
		if got := (Snaps{}).Carries(tt.host, tt.of); got != tt.want {
			t.Errorf("%s: judged %t", name, got)
		}
	}
}

// The lines a test of what is kept of snapsDump holds.
const (
	focalList   = `{"source":"zlib","binaries":["zlib"]}`
	focalRecord = `{"id":"UBUNTU-CVE-2026-2001","cves":["CVE-2026-2001"],"published":"2026-11-01T10:00:00Z","modified":"2026-12-01T10:00:00Z","affected":[{"package":"zlib","ecosystem":"Ubuntu:20.04:LTS","ranges":[[{"introduced":"0"},{"fixed":"1.2.11-2"}]]}]}`
	jammyLists  = `{"source":"openssl","binaries":["openssl"]}` + "\n" + `{"source":"swish-e","binaries":["swish-e"]}`
	jammyOwn    = `{"id":"UBUNTU-CVE-2026-2002","cves":["CVE-2026-2002"],"published":"2026-11-01T10:00:00Z","modified":"2026-12-01T10:00:00Z","affected":[{"package":"openssl","ecosystem":"Ubuntu:22.04:LTS","ranges":[[{"introduced":"0"},{"fixed":"3.0.2-2"}]]}]}`
	jammyPro    = `{"id":"UBUNTU-CVE-2026-2003","cves":["CVE-2026-2003"],"published":"2026-11-01T10:00:00Z","modified":"2026-12-01T10:00:00Z","affected":[{"package":"swish-e","ecosystem":"Ubuntu:Pro:22.04:LTS","ranges":[[{"introduced":"0"},{"fixed":"2.4.7-7~esm1"}]],"availability":"Available with Ubuntu Pro: https://ubuntu.com/pro"}]}`
	nobleList   = `{"source":"curl","binaries":["curl"]}`
	nobleRecord = `{"id":"UBUNTU-CVE-2026-2004","cves":["CVE-2026-2004"],"published":"2026-11-01T10:00:00Z","modified":"2026-12-01T10:00:00Z","affected":[{"package":"curl","ecosystem":"Ubuntu:24.04:LTS","ranges":[[{"introduced":"0"},{"fixed":"8.5.0-3"}]]}]}`
	focalCount  = `{"release":"20.04","records":1,"sources":1,"modified":"2026-12-01T10:00:00Z","published":"2026-11-01T10:00:00Z"}`
	jammyCount  = `{"release":"22.04","records":2,"sources":2,"modified":"2026-12-01T10:00:00Z","published":"2026-11-01T10:00:00Z","streamed":true}`
	nobleCount  = `{"release":"24.04","records":1,"sources":1,"modified":"2026-12-01T10:00:00Z","published":"2026-11-01T10:00:00Z"}`
)

// One reading of Ubuntu's dump keeps each release a host's snaps list
// packages of, the host's own among them, in blocks: a release's sources
// with their binaries, then its records with the sources they name, and
// what is stated of each release at the end. A release of another
// distribution is not kept, and a release the dump holds no record of is
// stated as without any and does not cost the others theirs. The data is
// checked as the releases it holds, dated by the newest, with each release's
// note under its name, and a read of some of it states the same.
func TestSnapsKeep(t *testing.T) {
	host := snapHost("ubuntu", "24.04", "ubuntu 22.04", "ubuntu 18.04", "ubuntu 24.04", "debian 12", "ubuntu 20.04")
	kept, err := keepSnaps(t, snapsDump(t), host)
	if err != nil {
		t.Fatal(err)
	}
	blocks, head := snapsWritten(t, kept)
	want := []string{
		`{"release":"20.04","lists":true}` + "\n" + focalList,
		`{"release":"20.04","sources":["zlib"]}` + "\n" + focalRecord,
		`{"release":"22.04","lists":true}` + "\n" + jammyLists,
		`{"release":"22.04","sources":["openssl","swish-e"]}` + "\n" + jammyOwn + "\n" + jammyPro,
		`{"release":"24.04","lists":true}` + "\n" + nobleList,
		`{"release":"24.04","sources":["curl"]}` + "\n" + nobleRecord,
	}
	if !slices.Equal(blocks, want) {
		t.Errorf("kept the blocks\n%s\nwant\n%s", strings.Join(blocks, "\n\n"), strings.Join(want, "\n\n"))
	}
	if want := `{"releases":[` + focalCount + `,` + jammyCount + `,` + nobleCount + `],"without":["18.04"]}`; head != want {
		t.Errorf("stated of the whole\n%s\nwant\n%s", head, want)
	}

	facts, err := Snaps{}.Check(bytes.NewReader(kept), host)
	if err != nil {
		t.Fatal(err)
	}
	if facts.Version != "Ubuntu:20.04, Ubuntu:22.04, Ubuntu:24.04" || facts.Date.Format("2006-01-02") != "2026-12-01" || facts.NewestPublished.Format("2006-01-02") != "2026-11-01" {
		t.Errorf("checked as %+v, want the three releases, dated by their newest change and newest record", facts)
	}
	for _, part := range []string{"Ubuntu's records hold none of Ubuntu 18.04", "Ubuntu:22.04: " + ubuntuStreamed} {
		if !strings.Contains(facts.Note, part) {
			t.Errorf("the note is %q, want %q in it", facts.Note, part)
		}
	}
	if strings.Contains(facts.Note, "data refresh") || strings.Contains(facts.Note, "Ubuntu:20.04: ") {
		t.Errorf("the note is %q, where every release the snaps name was asked of the dump and 20.04 keeps no stream", facts.Note)
	}
	read, _, err := carried(t, bytes.NewReader(kept), int64(len(kept)), host, nil, nil)
	if err != nil || read != facts {
		t.Errorf("a read of some of the data states %+v, %v, where a check of the whole states %+v", read, err, facts)
	}
}

// More records than Keep expands at once are written in passes, by their
// sources across the passes as within one, none left out or written twice,
// and the whole checks.
func TestSnapsKeepWritesInPasses(t *testing.T) {
	const records, pass = 11, 4
	entries := make([][2][]byte, records)
	for i := range entries {
		source := fmt.Sprintf("src%05d", records-1-i)
		entries[i] = builtRecord(fmt.Sprintf("UBUNTU-CVE-2026-%05d", i), source, "1.0-2", [2]string{"bin-" + source, "1.0-2"})
	}
	host := snapHost("fedora", "44", "ubuntu 22.04")
	var out bytes.Buffer
	if err := keepForSnaps(datasettest.Fetched(zipped(t, entries...), Snaps{}.Origin(host).Places()[0]), host, &out, pass); err != nil {
		t.Fatal(err)
	}
	kept := out.Bytes()
	if _, err := (Snaps{}).Check(bytes.NewReader(kept), host); err != nil {
		t.Fatalf("a check of what was kept gave %v", err)
	}
	blocks, _ := snapsWritten(t, kept)
	var written []string
	for _, block := range blocks {
		lines := strings.Split(block, "\n")
		if strings.Contains(lines[0], `"lists":true`) {
			continue
		}
		for _, line := range lines[1:] {
			var r Record
			if err := json.Unmarshal([]byte(line), &r); err != nil {
				t.Fatal(err)
			}
			written = append(written, r.Affected[0].Package)
		}
	}
	if len(written) != records || !slices.IsSorted(written) || len(slices.Compact(slices.Clone(written))) != records {
		t.Errorf("%d records are written, in order %t, want each of %d once by its source", len(written), slices.IsSorted(written), records)
	}
}

// Records are kept beside one another by the first of the sources each
// names, whatever the dump's order, each block naming every source its
// records name, and are given in the order of their identifiers, a record
// of two sources once for each binary wanted.
func TestSnapsKeepBySourceAndGiveByIdentifier(t *testing.T) {
	both, err := json.Marshal(map[string]any{"id": "UBUNTU-CVE-2026-1001", "modified": "2026-12-01T10:00:00Z", "upstream": []string{"CVE-2026-1001"},
		"affected": []map[string]any{
			{"package": map[string]string{"name": "nginx", "ecosystem": "Ubuntu:22.04:LTS"},
				"ranges":             []map[string]any{{"type": "ECOSYSTEM", "events": []map[string]string{{"introduced": "0"}, {"fixed": "1.18.0-7"}}}},
				"ecosystem_specific": map[string]any{"binaries": []map[string]string{{"binary_name": "nginx-core", "binary_version": "1.18.0-7"}}}},
			{"package": map[string]string{"name": "bash", "ecosystem": "Ubuntu:22.04:LTS"},
				"ranges":             []map[string]any{{"type": "ECOSYSTEM", "events": []map[string]string{{"introduced": "0"}, {"fixed": "5.1-7"}}}},
				"ecosystem_specific": map[string]any{"binaries": []map[string]string{{"binary_name": "bash", "binary_version": "5.1-7"}}}},
		}})
	if err != nil {
		t.Fatal(err)
	}
	host := snapHost("fedora", "44", "ubuntu 22.04")
	kept, err := keepSnaps(t, zipped(t,
		builtRecord("UBUNTU-CVE-2026-1003", "nginx", "1.18.0-6", [2]string{"nginx-core", "1.18.0-6"}),
		entry("UBUNTU-CVE-2026-1001.json", both),
		builtRecord("UBUNTU-CVE-2026-1002", "apache2", "2.4.52-2", [2]string{"apache2-bin", "2.4.52-2"}),
	), host)
	if err != nil {
		t.Fatal(err)
	}
	blocks, _ := snapsWritten(t, kept)
	if len(blocks) != 2 || !strings.HasPrefix(blocks[1], `{"release":"22.04","sources":["apache2","bash","nginx"]}`+"\n") {
		t.Fatalf("kept the blocks\n%s\nwant the lists and one block of records that names the three sources", strings.Join(blocks, "\n\n"))
	}
	var written []string
	for _, line := range strings.Split(blocks[1], "\n")[1:] {
		var r Record
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			t.Fatal(err)
		}
		written = append(written, r.ID)
	}
	if want := []string{"UBUNTU-CVE-2026-1002", "UBUNTU-CVE-2026-1001", "UBUNTU-CVE-2026-1003"}; !slices.Equal(written, want) {
		t.Errorf("the records are written as %q, want them by the first source each names, %q", written, want)
	}

	var given []string
	wanted := map[softwarelist.Release][]string{ubuntuRelease("22.04"): {"nginx-core", "bash", "apache2-bin", "bash"}}
	if _, _, err := carried(t, bytes.NewReader(kept), int64(len(kept)), host, wanted, func(_ softwarelist.Release, r vulnrecord.Record) error {
		for _, a := range r.Affected {
			given = append(given, r.ID+" "+a.Package)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	want := []string{"UBUNTU-CVE-2026-1001 nginx-core", "UBUNTU-CVE-2026-1001 bash", "UBUNTU-CVE-2026-1002 apache2-bin", "UBUNTU-CVE-2026-1003 nginx-core"}
	if !slices.Equal(given, want) {
		t.Errorf("given %q, want %q", given, want)
	}
}

// Records kept for other snaps than the host's now has are not refused: a
// release the data holds that no snap lists any more is read with the rest,
// and one a snap lists that the data was never asked for is noted with how
// to fetch it. A host the records are not for is refused.
func TestSnapsCheckAfterTheSnapsChange(t *testing.T) {
	kept, err := keepSnaps(t, snapsDump(t), snapHost("ubuntu", "26.04", "ubuntu 20.04", "ubuntu 22.04"))
	if err != nil {
		t.Fatal(err)
	}
	facts, err := Snaps{}.Check(bytes.NewReader(kept), snapHost("ubuntu", "26.04", "ubuntu 22.04", "ubuntu 24.04"))
	if err != nil {
		t.Fatal(err)
	}
	if want := "the records of Ubuntu 24.04, which a snap of this host lists packages of, are not held; fetch them with owatch data refresh"; !strings.Contains(facts.Note, want) {
		t.Errorf("the note is %q, want %q in it", facts.Note, want)
	}
	if facts.Version != "Ubuntu:20.04, Ubuntu:22.04" {
		t.Errorf("checked as %q", facts.Version)
	}
	none := snapHost("ubuntu", "22.04", "debian 12")
	if _, err := (Snaps{}).Check(bytes.NewReader(kept), none); err == nil || !strings.Contains(err.Error(), "osv-ubuntu-snaps is for") {
		t.Errorf("a check for a host with no snap of an Ubuntu release gave %v", err)
	}
	if _, _, err := carried(t, bytes.NewReader(kept), int64(len(kept)), none, nil, nil); err == nil || !strings.Contains(err.Error(), "osv-ubuntu-snaps is for") {
		t.Errorf("a read for a host with no snap of an Ubuntu release gave %v", err)
	}
}

// Keep refuses a host the records are not for, a dump with no record of any
// release the snaps list, naming those it holds, and a dump that cannot be
// read.
func TestSnapsKeepRefuses(t *testing.T) {
	for name, tt := range map[string]struct {
		dumped []byte
		host   *osfingerprint.OSInfo
		want   string
	}{
		"not for the host":    {snapsDump(t), snapHost("ubuntu", "24.04", "debian 12"), "osv-ubuntu-snaps is for"},
		"no record of any":    {snapsDump(t), snapHost("ubuntu", "24.04", "ubuntu 16.04", "ubuntu 18.04"), "the dump holds no record of Ubuntu 16.04, 18.04; it holds Ubuntu:20.04:LTS, Ubuntu:22.04:LTS, Ubuntu:24.04:LTS, Ubuntu:Pro:22.04:LTS"},
		"not a zip":           {[]byte("not a zip"), snapHost("ubuntu", "24.04", "ubuntu 22.04"), "zip"},
		"a record of no form": {zipped(t, entry("UBUNTU-CVE-2026-2002.json", []byte(`{"id":`))), snapHost("ubuntu", "24.04", "ubuntu 22.04"), "the dump holds an entry that is not an OSV record"},
		"a release's bad one": {zipped(t, entry("UBUNTU-CVE-2026-2002.json", rec("UBUNTU-CVE-2026-2002", func(r map[string]any) {
			r["affected"].([]map[string]any)[0]["package"] = map[string]string{"name": "openssl", "ecosystem": "Ubuntu:22.04:LTS"}
			r["modified"] = "yesterday"
		}))), snapHost("ubuntu", "24.04", "ubuntu 20.04", "ubuntu 22.04"), "UBUNTU-CVE-2026-2002"},
	} {
		kept, err := keepSnaps(t, tt.dumped, tt.host)
		if err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s: gave %v, want %q", name, err, tt.want)
		}
		if len(kept) != 0 {
			t.Errorf("%s: %d bytes were written of a dump that was refused", name, len(kept))
		}
	}
}

// A line that takes a block past what its lines may hold refuses the dump,
// so no block is kept that a read would refuse.
func TestSnapsKeepRefusesALineNoBlockHolds(t *testing.T) {
	var out bytes.Buffer
	w, err := dataset.BeginBlocks(&out, snapsLead{Format: snapsFormat})
	if err != nil {
		t.Fatal(err)
	}
	into := snapsFilling{out: w, about: snapsAbout{Release: "22.04", Lists: true}}
	if err := into.add(sourceList{Source: "linux", Binaries: []string{strings.Repeat("b", int(snapsBlockLines))}}, nil); err == nil || !strings.Contains(err.Error(), "takes a block past the 8388608 bytes its lines may hold") {
		t.Errorf("a line longer than a block's lines may be gave %v", err)
	}
}

// Check refuses kept data Keep does not write: data in the form before, a
// lead of another form, what is stated of the whole with no release, with a
// release twice, out of order, both ways, or not as Ubuntu numbers its
// releases, or that does not count what is kept; a block that is of no
// release, holds a line of another kind than it says, or does not name the
// sources of its records; and a release whose lines are not those of
// Ubuntu's own kept records. A read of some of it refuses what it reads.
func TestSnapsCheckRefuses(t *testing.T) {
	const lead = `{"format":2}`
	block := func(release string, sources []string, lines ...string) snapsTestBlock {
		return snapsTestBlock{about: snapsAbout{Release: release, Lists: sources == nil, Sources: sources}, lines: lines}
	}
	lists := strings.Split(jammyLists, "\n")
	focal := []snapsTestBlock{block("20.04", nil, focalList), block("20.04", []string{"zlib"}, focalRecord)}
	jammy := []snapsTestBlock{block("22.04", nil, lists...), block("22.04", []string{"openssl", "swish-e"}, jammyOwn, jammyPro)}
	all := slices.Concat(focal, jammy)
	head := func(counts ...string) string { return `{"releases":[` + strings.Join(counts, ",") + `]}` }
	both := head(focalCount, jammyCount)
	edited := func(text, old, new string) string {
		if !strings.Contains(text, old) {
			t.Fatalf("%s does not hold %s", text, old)
		}
		return strings.Replace(text, old, new, 1)
	}
	host := snapHost("ubuntu", "24.04", "ubuntu 20.04", "ubuntu 22.04")
	wanted := map[softwarelist.Release][]string{ubuntuRelease("20.04"): {"zlib"}, ubuntuRelease("22.04"): {"openssl", "swish-e"}}
	read := func(kept []byte) error {
		_, _, err := carried(t, bytes.NewReader(kept), int64(len(kept)), host, wanted, func(softwarelist.Release, vulnrecord.Record) error { return nil })
		return err
	}

	sound := snapsKept(t, lead, both, all...)
	if _, err := (Snaps{}).Check(bytes.NewReader(sound), host); err != nil {
		t.Fatalf("data as Keep writes it is refused: %v", err)
	}
	if err := read(sound); err != nil {
		t.Fatalf("data as Keep writes it is not read: %v", err)
	}

	for name, tt := range map[string]struct {
		kept []byte
		want string
		// read says a read of some of the data refuses it in the same
		// words, where it is refused by what such a read reads.
		read bool
	}{
		"the form before":           {keptData(t, `{"format":1,"releases":["20.04"]}`), "the data does not open as data kept in blocks", false},
		"another form":              {snapsKept(t, `{"format":1}`, both, all...), "kept in form 1, where this version of owatch reads 2", true},
		"a lead of another kind":    {snapsKept(t, `{"format":2,"releases":["20.04"]}`, both, all...), `not kept OSV records: json: unknown field "releases"`, true},
		"no release":                {snapsKept(t, lead, `{"releases":[],"without":["18.04"]}`, all...), "no release is stated as kept", true},
		"a release twice":           {snapsKept(t, lead, head(focalCount, focalCount), all...), "not stated once each, in order", true},
		"out of order":              {snapsKept(t, lead, head(jammyCount, focalCount), slices.Concat(jammy, focal)...), "not stated once each, in order", true},
		"without out of order":      {snapsKept(t, lead, edited(both, `]}`, `],"without":["18.04","16.04"]}`), all...), "not stated once each, in order", true},
		"kept and without":          {snapsKept(t, lead, edited(both, `]}`, `],"without":["20.04"]}`), all...), "the release 20.04 is stated both as kept and as without a record", true},
		"no release of Ubuntu's":    {snapsKept(t, lead, head(focalCount, edited(jammyCount, "22.04", "jammy")), all...), "jammy is stated, which is no release of Ubuntu's", true},
		"no record counted":         {snapsKept(t, lead, head(edited(focalCount, `"records":1`, `"records":0`), jammyCount), all...), "Ubuntu 20.04: its records are not counted as records kept are", true},
		"no time of a change":       {snapsKept(t, lead, head(edited(focalCount, `"modified":"2026-12-01T10:00:00Z"`, `"modified":"yesterday"`), jammyCount), all...), "Ubuntu 20.04: its records are not counted as records kept are", true},
		"no time of a publication":  {snapsKept(t, lead, head(edited(focalCount, `"published":"2026-11-01T10:00:00Z"`, `"published":"yesterday"`), jammyCount), all...), `Ubuntu 20.04: the newest time a record was published, "yesterday", is not an RFC 3339 time`, true},
		"a count of another kind":   {snapsKept(t, lead, edited(both, `{"releases"`, `{"records":3,"releases"`), all...), `what is stated of the releases kept cannot be read: json: unknown field "records"`, true},
		"a release not counted":     {snapsKept(t, lead, head(focalCount), all...), "the records of 2 releases are kept, where those of 1 are counted", false},
		"a release counted alone":   {snapsKept(t, lead, both, focal...), "the records of 1 releases are kept, where those of 2 are counted", false},
		"a release in two runs":     {snapsKept(t, lead, both, slices.Concat(focal, jammy, focal)...), "the records of 3 releases are kept, where those of 2 are counted", false},
		"another release's records": {snapsKept(t, lead, head(focalCount, edited(jammyCount, "22.04", "24.04")), all...), "the records of Ubuntu 22.04 are kept where those of Ubuntu 24.04 are counted", false},
		"records miscounted":        {snapsKept(t, lead, head(edited(focalCount, `"records":1`, `"records":2`), jammyCount), all...), "Ubuntu:20.04: 2 records are counted where 1 are kept", false},
		"sources miscounted":        {snapsKept(t, lead, head(focalCount, edited(jammyCount, `"sources":2`, `"sources":3`)), all...), "the binaries of 3 sources are counted where those of 2 are kept", true},
		"a newer change":            {snapsKept(t, lead, head(edited(focalCount, `"modified":"2026-12-01`, `"modified":"2026-12-02`), jammyCount), all...), "Ubuntu:20.04: the newest change is given as 2026-12-02T10:00:00Z where the records give 2026-12-01T10:00:00Z", false},
		"a newer publication":       {snapsKept(t, lead, head(edited(focalCount, `"published":"2026-11-01`, `"published":"2026-11-02`), jammyCount), all...), "Ubuntu:20.04: what is stated of the records' streams and of the newest published is not what they give", false},
		"no publication stated":     {snapsKept(t, lead, head(edited(focalCount, `,"published":"2026-11-01T10:00:00Z"`, ``), jammyCount), all...), "Ubuntu:20.04: what is stated of the records' streams and of the newest published is not what they give", false},
		"a stream not stated":       {snapsKept(t, lead, head(focalCount, edited(jammyCount, `,"streamed":true`, ``)), all...), "Ubuntu:22.04: what is stated of the records' streams and of the newest published is not what they give", false},
		"a stream none holds":       {snapsKept(t, lead, head(edited(focalCount, `}`, `,"streamed":true}`), jammyCount), all...), "Ubuntu:20.04: what is stated of the records' streams and of the newest published is not what they give", false},
		"a block of no release":     {snapsKept(t, lead, both, slices.Concat(focal, []snapsTestBlock{block("jammy", nil, lists...)}, jammy[1:])...), "block 3: a block is of jammy, which is no release of Ubuntu's", false},
		"a count in a block":        {snapsKept(t, lead, both, focal[0], block("20.04", []string{"zlib"}, focalRecord, `{"records":1,"modified":"2026-12-01T10:00:00Z"}`), jammy[0], jammy[1]), "block 2: Ubuntu:20.04: a block holds a count, which is stated of the whole", true},
		"a record among the lists":  {snapsKept(t, lead, both, block("20.04", nil, focalList, focalRecord), focal[1], jammy[0], jammy[1]), "block 1: Ubuntu:20.04: a block said to list the binaries of sources holds a line that lists none", true},
		"a list that is a record":   {snapsKept(t, lead, both, block("20.04", nil, edited(focalList, `{"source"`, `{"id":"A-1","source"`)), focal[1], jammy[0], jammy[1]), "block 1: Ubuntu:20.04: a block said to list the binaries of sources holds a line that lists none", true},
		"a list among the records":  {snapsKept(t, lead, both, focal[0], block("20.04", []string{"zlib"}, focalRecord, focalList), jammy[0], jammy[1]), "block 2: Ubuntu:20.04: the binaries of zlib are listed among the records, not ahead of them", true},
		"lists after the records":   {snapsKept(t, lead, both, focal[1], focal[0], jammy[0], jammy[1]), "block 2: Ubuntu:20.04: the binaries of zlib are listed among the records, not ahead of them", false},
		"sources out of order":      {snapsKept(t, lead, both, focal[0], focal[1], block("22.04", nil, lists[1], lists[0]), jammy[1]), "block 3: Ubuntu:22.04: the binaries of openssl are not listed once, in the order of the sources", true},
		"a source not named":        {snapsKept(t, lead, both, focal[0], focal[1], jammy[0], block("22.04", []string{"openssl"}, jammyOwn, jammyPro)), "block 4: Ubuntu:22.04: the records of a block do not name the sources it is said to hold", true},
		"a source no record names":  {snapsKept(t, lead, both, focal[0], block("20.04", []string{"openssl", "zlib"}, focalRecord), jammy[0], jammy[1]), "block 2: Ubuntu:20.04: the records of a block do not name the sources it is said to hold", true},
		"sources of a list":         {snapsKept(t, lead, both, snapsTestBlock{about: snapsAbout{Release: "20.04", Lists: true, Sources: []string{"zlib"}}, lines: []string{focalList}}, focal[1], jammy[0], jammy[1]), "block 1: Ubuntu:20.04: the records of a block do not name the sources it is said to hold", true},
		"another release's record":  {snapsKept(t, lead, both, focal[0], block("20.04", []string{"openssl"}, jammyOwn), jammy[0], jammy[1]), "block 2: Ubuntu:20.04: record UBUNTU-CVE-2026-2002: openssl is in Ubuntu:22.04:LTS, not Ubuntu:20.04", false},
		"a record of no form":       {snapsKept(t, lead, both, focal[0], block("20.04", []string{"zlib"}, edited(focalRecord, `"CVE-2026-2001"`, `"CVE-26-1"`)), jammy[0], jammy[1]), "block 2: Ubuntu:20.04: record UBUNTU-CVE-2026-2001: ", true},
		"a line that is none":       {snapsKept(t, lead, both, focal[0], block("20.04", []string{"zlib"}, `"a record"`), jammy[0], jammy[1]), "block 2: Ubuntu:20.04: a line cannot be read: ", true},
		"a mark no record gives":    {snapsKept(t, lead, both, block("20.04", nil, edited(focalList, `}`, `,"versioned":["zlib"]}`)), focal[1], jammy[0], jammy[1]), "Ubuntu:20.04: the list of zlib marks binaries as having versions of their own that no record gives one", false},
		"lists and no record":       {snapsKept(t, lead, both, focal[0], jammy[0], jammy[1]), "Ubuntu:20.04: 1 records are counted where 0 are kept", false},
	} {
		if _, err := (Snaps{}).Check(bytes.NewReader(tt.kept), host); err == nil || !strings.Contains(err.Error(), tt.want) || strings.Contains(err.Error(), "\n") {
			t.Errorf("%s: a check gave %v, want %q", name, err, tt.want)
		}
		if !tt.read {
			continue
		}
		if err := read(tt.kept); err == nil || !strings.Contains(err.Error(), tt.want) || strings.Contains(err.Error(), "\n") {
			t.Errorf("%s: a read gave %v, want %q", name, err, tt.want)
		}
	}
}

// The records are kept from the file Ubuntu's own are, under its license,
// within the limit on a fetch of it, and may hold several releases.
func TestSnapsOrigin(t *testing.T) {
	host := snapHost("ubuntu", "24.04", "ubuntu 22.04")
	own := dump(t, "osv-ubuntu")
	if got, want := (Snaps{}).Origin(host), own.Origin(host); got.URL != want.URL || got.License != want.License || got.Attribution != want.Attribution || got.Index != nil || got.Pages != nil {
		t.Errorf("fetched from %+v, want what osv-ubuntu is, %+v", got, want)
	}
	if (Snaps{}).FetchMaxBytes() != own.FetchMaxBytes() || (Snaps{}).MaxBytes() <= own.MaxBytes() {
		t.Errorf("may fetch %d and hold %d, where osv-ubuntu may %d and %d", Snaps{}.FetchMaxBytes(), Snaps{}.MaxBytes(), own.FetchMaxBytes(), own.MaxBytes())
	}
}

// The records are given release by release, each of the binaries wanted of
// that release alone, with the releases the data holds, and an error of the
// consumer ends the read with that error.
func TestCarriedRecords(t *testing.T) {
	host := snapHost("fedora", "44", "ubuntu 20.04", "ubuntu 22.04")
	kept, err := keepSnaps(t, snapsDump(t), host)
	if err != nil {
		t.Fatal(err)
	}
	var given []string
	wanted := map[softwarelist.Release][]string{ubuntuRelease("20.04"): {"openssl", "zlib"}, ubuntuRelease("22.04"): {"swish-e"}, ubuntuRelease("24.04"): {"curl"}}
	facts, held, err := carried(t, bytes.NewReader(kept), int64(len(kept)), host, wanted, func(of softwarelist.Release, r vulnrecord.Record) error {
		for _, a := range r.Affected {
			given = append(given, of.String()+" "+r.ID+" "+a.Package)
		}
		return nil
	})
	if err != nil || !slices.Equal(held, []softwarelist.Release{ubuntuRelease("20.04"), ubuntuRelease("22.04")}) || facts.Version != "Ubuntu:20.04, Ubuntu:22.04" {
		t.Fatalf("the data holds %v as %q, %v", held, facts.Version, err)
	}
	if want := []string{"ubuntu 20.04 UBUNTU-CVE-2026-2001 zlib", "ubuntu 22.04 UBUNTU-CVE-2026-2003 swish-e"}; !slices.Equal(given, want) {
		t.Errorf("given %q, want %q", given, want)
	}
	stop := errors.New("enough")
	if _, _, err := carried(t, bytes.NewReader(kept), int64(len(kept)), host, wanted, func(softwarelist.Release, vulnrecord.Record) error { return stop }); !errors.Is(err, stop) {
		t.Errorf("a consumer's error gave %v", err)
	}
}

// manySources is a record of each of 200 sources of Ubuntu 22.04, source i
// building the one binary bin and i, in three digits, with identifiers that
// fall as the sources rise and text enough to fill several blocks.
func manySources(t *testing.T) [][2][]byte {
	t.Helper()
	const sources = 200
	entries := make([][2][]byte, sources)
	for i := range entries {
		data, err := json.Marshal(map[string]any{"id": fmt.Sprintf("UBUNTU-CVE-2026-%04d", 5000-i), "modified": "2026-12-01T10:00:00Z",
			"upstream": []string{fmt.Sprintf("CVE-2026-%04d", 5000-i)}, "details": strings.Repeat("words of a record ", 160),
			"affected": []map[string]any{{
				"package":            map[string]string{"name": fmt.Sprintf("src%03d", i), "ecosystem": "Ubuntu:22.04:LTS"},
				"ranges":             []map[string]any{{"type": "ECOSYSTEM", "events": []map[string]string{{"introduced": "0"}, {"fixed": "1.0-2"}}}},
				"ecosystem_specific": map[string]any{"binaries": []map[string]string{{"binary_name": fmt.Sprintf("bin%03d", i), "binary_version": "1.0-2"}}},
			}}})
		if err != nil {
			t.Fatal(err)
		}
		entries[i] = entry(fmt.Sprintf("%d.json", i), data)
	}
	return entries
}

// A read expands the lists of each release asked of and the blocks whose
// records name a source that builds a binary wanted, and no other: a block
// it does not read may be changed and a check alone refuses the data, and a
// block it reads is held to the index.
func TestCarriedRecordsReadTheBlocksThatNameASource(t *testing.T) {
	host := snapHost("fedora", "44", "ubuntu 20.04", "ubuntu 22.04")
	kept, err := keepSnaps(t, zipped(t, append(manySources(t),
		osvRecord("UBUNTU-CVE-2026-2001", "CVE-2026-2001", "zlib", "Ubuntu:20.04:LTS", "1.2.11-2", "No subscription required"))...), host)
	if err != nil {
		t.Fatal(err)
	}
	members := blockMembers(t, kept)
	if len(members) < 8 {
		t.Fatalf("kept %d blocks, want the lists of two releases and several blocks of the records of 22.04", len(members))
	}

	ask := func(kept []byte) ([]string, []int64, error) {
		data := &reads{data: kept}
		var given []string
		wanted := map[softwarelist.Release][]string{ubuntuRelease("22.04"): {"bin010", "bin150"}}
		_, _, err := carried(t, data, int64(len(kept)), host, wanted, func(_ softwarelist.Release, r vulnrecord.Record) error {
			given = append(given, r.ID+" "+r.Affected[0].Package)
			return nil
		})
		return given, data.at, err
	}
	given, at, err := ask(kept)
	if want := []string{"UBUNTU-CVE-2026-4850 bin150", "UBUNTU-CVE-2026-4990 bin010"}; err != nil || !slices.Equal(given, want) {
		t.Fatalf("given %q, %v, want %q", given, err, want)
	}
	if len(at) != 7 {
		t.Errorf("the data was read %d times, at %v, want how it opens, the place of its index, the index, the lead, the lists of 22.04, and two blocks of records", len(at), at)
	}
	var read []int64
	for _, member := range members {
		if slices.Contains(at, member) {
			read = append(read, member)
		}
	}
	if len(read) != 3 || read[0] != members[2] {
		t.Fatalf("of the blocks at %v those at %v were read, want the lists of 22.04, the third block, and two of its records", members, read)
	}

	last := members[len(members)-1]
	for name, tt := range map[string]struct {
		at   int64
		read string
	}{
		"a block not read":         {last + 12, ""},
		"the lists of a release":   {read[0] + 12, "block 3: it does not match the checksum the index states"},
		"a block of records read":  {read[2] + 12, "it does not match the checksum the index states"},
		"another release's blocks": {members[0] + 12, ""},
	} {
		changed := slices.Clone(kept)
		changed[tt.at] ^= 0xff
		if _, err := (Snaps{}).Check(bytes.NewReader(changed), host); err == nil {
			t.Errorf("%s changed: a check of the whole passes it", name)
		}
		switch _, _, err := ask(changed); {
		case tt.read == "" && err != nil:
			t.Errorf("%s changed: a read that does not expand it gave %v", name, err)
		case tt.read != "" && (err == nil || !strings.Contains(err.Error(), tt.read)):
			t.Errorf("%s changed: a read gave %v, want %q", name, err, tt.read)
		}
	}
}
