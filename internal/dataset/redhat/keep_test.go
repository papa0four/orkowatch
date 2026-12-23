// internal/dataset/redhat/keep_test.go

package redhat

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/klauspost/compress/zstd"

	"github.com/papa0four/orkowatch/internal/dataset"
)

// newest is the archive the tests keep from.
const newest = "csaf_vex_2026-12-13.tar.zst"

// entry is an entry of an archive: its name, its type, and what it holds.
type entry struct {
	name string
	kind byte
	body string
}

// file is a VEX file of an archive, named as Red Hat names one.
func file(name, body string) entry { return entry{name: name, kind: tar.TypeReg, body: body} }

// archived is entries as an archive of VEX files, a tar compressed with
// zstd, with claimed as the size its last entry states where claimed is
// set, so the entry states more than it holds.
func archived(t *testing.T, claimed int64, entries ...entry) []byte {
	t.Helper()
	var b bytes.Buffer
	z, err := zstd.NewWriter(&b)
	if err != nil {
		t.Fatal(err)
	}
	w := tar.NewWriter(z)
	for i, e := range entries {
		size := int64(len(e.body))
		if e.kind != tar.TypeReg {
			size = 0
		}
		if claimed > 0 && i == len(entries)-1 {
			size = claimed
		}
		if err := w.WriteHeader(&tar.Header{Name: e.name, Typeflag: e.kind, Size: size, Mode: 0o600, Linkname: e.body[:min(len(e.body), 8)]}); err != nil {
			t.Fatal(err)
		}
		if e.kind == tar.TypeReg {
			if _, err := io.WriteString(w, e.body); err != nil {
				t.Fatal(err)
			}
		}
	}
	if claimed == 0 {
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// sumOf is the SHA-256 checksum of data as Red Hat writes one.
func sumOf(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// fetchedAs is what a refresh fetched, read from a file as a refresh's is:
// the file that states sum for the archive named name, and then archive
// where it is not nil, over the copy held.
func fetchedAs(t *testing.T, name, sum string, archive []byte, held dataset.Held) dataset.Fetched {
	t.Helper()
	stated := sum + "  " + name + "\n"
	path := filepath.Join(t.TempDir(), "fetched")
	if err := os.WriteFile(path, append([]byte(stated), archive...), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(path) // #nosec G304 -- a file the test wrote
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := f.Close(); err != nil {
			t.Error(err)
		}
	})
	parts := []dataset.Part{{URL: archives + name + sumSuffix, Size: int64(len(stated))}}
	if archive != nil {
		parts = append(parts, dataset.Part{URL: archives + name, Offset: int64(len(stated)), Size: int64(len(archive))})
	}
	return dataset.Fetched{Data: f, Size: int64(len(stated) + len(archive)), From: dataset.Place{URL: latest}, Parts: parts, Held: held}
}

// holding is a copy held whose data is data.
func holding(data []byte) dataset.Held {
	return func(consume func(io.Reader) error) error { return consume(bytes.NewReader(data)) }
}

// linesOf is the lines of kept, which is compressed with gzip.
func linesOf(t *testing.T, kept []byte) []string {
	t.Helper()
	gz, err := gzip.NewReader(bytes.NewReader(kept))
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	for in := bufio.NewScanner(gz); in.Scan(); {
		lines = append(lines, in.Text())
	}
	return lines
}

// sound is an archive of four files that state a mitigation, one of them
// of no release of Red Hat Enterprise Linux and one in a text that cannot
// be kept, and one that states none, among entries that are no VEX file.
func sound(t *testing.T) []byte {
	t.Helper()
	return archived(t, 0,
		entry{name: "2026/", kind: tar.TypeDir},
		file("2026/cve-2026-1234.json", vex("CVE-2026-1234", remedy("workaround", "Unload the module:\n\n    rmmod tipc", "AppStream-9.4.0.Z.EUS:kernel-0:5.14", "red_hat_enterprise_linux_8"))),
		file("2026/README.txt", "not a VEX file"),
		entry{name: "2026/link.json", kind: tar.TypeSymlink, body: "/etc/passwd"},
		file("2026/cve-2026-1235.json", vex("CVE-2026-1235", remedy("workaround", "Restrict the route.", "openshift:kernel"))),
		file("2026/cve-2026-1236.json", vex("CVE-2026-1236", remedy("workaround", none+" do not meet the criteria.", "red_hat_enterprise_linux_9"))),
		file("2026/cve-2026-1237.json", vex("CVE-2026-1237", remedy("vendor_fix", "Update.", "red_hat_enterprise_linux_9"))),
		file("2026/cve-2026-1238.json", vex("CVE-2026-1238", remedy("workaround", none+" do not meet the criteria. Disable Bluetooth.", "BaseOS-10.1"))),
		file("2026/cve-2026-1239.json", vex("CVE-2026-1239", remedy("workaround", "Press \x1b[2J now.", "red_hat_enterprise_linux_9"))))
}

// An archive whose bytes are those its checksum is of is kept as each CVE
// a file states a mitigation of for a release of Red Hat Enterprise Linux,
// in the order of the files, under the archive's name and checksum, with
// the counts of the files read and the statements left out; entries that
// are no VEX file are passed over; and what is kept is as Check reads it,
// dated by the archive's day.
func TestKeepAnArchive(t *testing.T) {
	archive := sound(t)
	sum := sumOf(archive)
	var kept bytes.Buffer
	if err := (Statements{}).Keep(fetchedAs(t, newest, sum, archive, nil), nil, &kept); err != nil {
		t.Fatal(err)
	}
	want := []string{
		`{"format":1,"archive":"csaf_vex_2026-12-13.tar.zst","sha256":"` + sum + `"}`,
		`{"id":"CVE-2026-1234","statements":[{"text":"Unload the module:\n\n    rmmod tipc","releases":[8,9]}]}`,
		`{"id":"CVE-2026-1238","statements":[{"text":"Disable Bluetooth.","releases":[10]}]}`,
		`{"end":{"records":2,"files":6,"no_mitigation":1,"other_products":1,"left_texts":1}}`,
	}
	if got := linesOf(t, kept.Bytes()); !slices.Equal(got, want) {
		t.Errorf("kept\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	facts, err := Statements{}.Check(bytes.NewReader(kept.Bytes()), nil)
	note := "what Red Hat states of a mitigation for 2 CVEs, each for the releases of Red Hat Enterprise Linux it names, of the 6 VEX files of the archive; " +
		"1 statements left out, each stating only that Red Hat gives no mitigation; 1 statements left out, each of other products and of no release of Red Hat Enterprise Linux; " +
		"1 statements left out, each holding a character a terminal would act on"
	if err != nil || facts.Version != "csaf_vex_2026-12-13" || facts.Date.Format(dayLayout) != "2026-12-13" || facts.Note != note {
		t.Errorf("what is kept is checked as %+v, %v", facts, err)
	}
}

// A refresh that fetched no archive keeps the copy held as it is, where it
// is of the archive the checksum names, and is refused where it is not or
// none is held; and the archive is named to be fetched only over a copy
// that is not of it.
func TestKeepTheCopyHeld(t *testing.T) {
	archive := sound(t)
	sum := sumOf(archive)
	var kept bytes.Buffer
	if err := (Statements{}).Keep(fetchedAs(t, newest, sum, archive, nil), nil, &kept); err != nil {
		t.Fatal(err)
	}
	var again bytes.Buffer
	if err := (Statements{}).Keep(fetchedAs(t, newest, sum, nil, holding(kept.Bytes())), nil, &again); err != nil || !bytes.Equal(again.Bytes(), kept.Bytes()) {
		t.Errorf("over a copy of the archive, keeping gave %v and %d bytes, want the copy's %d", err, again.Len(), kept.Len())
	}
	other := strings.Repeat("0", len(sum))
	for name, tt := range map[string]struct {
		archive, sum string
		held         dataset.Held
		fetch        bool
	}{
		"no copy":                     {newest, sum, nil, true},
		"a copy of it":                {newest, sum, holding(kept.Bytes()), false},
		"a copy of an earlier one":    {"csaf_vex_2026-12-14.tar.zst", sum, holding(kept.Bytes()), true},
		"a copy of other bytes named": {newest, other, holding(kept.Bytes()), true},
		"a copy that is not read":     {newest, sum, holding([]byte("not gzip")), true},
	} {
		further, err := listArchive(strings.NewReader(tt.sum+"  "+tt.archive+"\n"), tt.held, nil)
		if want := map[bool][]string{true: {archives + tt.archive}}[tt.fetch]; err != nil || !slices.Equal(further.Pages, want) || further.Size != 0 {
			t.Errorf("%s: the archive named to fetch is %q, %v, want %q", name, further.Pages, err, want)
		}
		if !tt.fetch {
			continue
		}
		err = (Statements{}).Keep(fetchedAs(t, tt.archive, tt.sum, nil, tt.held), nil, io.Discard)
		if err == nil || !strings.Contains(err.Error(), "the files fetched are not the archive "+tt.archive+" and its checksum") {
			t.Errorf("%s: keeping with no archive fetched gave %v", name, err)
		}
	}
}

// What was fetched is refused where it is not Red Hat's newest archive
// with its checksum, where the archive's bytes are not those the checksum
// is of, and where the archive is not one of VEX files as Red Hat writes
// them, each before anything is kept.
func TestKeepRefuses(t *testing.T) {
	archive := sound(t)
	sum := sumOf(archive)
	one := vex("CVE-2026-1234", remedy("workaround", "Unload it.", "red_hat_enterprise_linux_9"))
	of := func(entries ...entry) dataset.Fetched {
		a := archived(t, 0, entries...)
		return fetchedAs(t, newest, sumOf(a), a, nil)
	}
	elsewhere := fetchedAs(t, newest, sum, archive, nil)
	elsewhere.From.URL = "https://example.com/archive_latest.txt"
	misplaced := fetchedAs(t, newest, sum, archive, nil)
	misplaced.Parts[1].URL = archives + "csaf_vex_2026-12-12.tar.zst"
	unnamed := fetchedAs(t, newest, sum, archive, nil)
	unnamed.Parts[0].URL = archives + "csaf_vex_2026-12-12.tar.zst" + sumSuffix
	twice := fetchedAs(t, newest, sum, archive, nil)
	twice.Parts = append(twice.Parts, twice.Parts[1])
	huge := archived(t, maxFile+1, file("2026/cve-2026-1234.json", one))
	notZstd := []byte("not zstd")
	for name, tt := range map[string]struct {
		fetched dataset.Fetched
		what    string
	}{
		"another place":             {elsewhere, "which is not where Red Hat names its newest archive"},
		"nothing fetched":           {dataset.Fetched{From: dataset.Place{URL: latest}}, "nothing was fetched from where Red Hat names its newest archive"},
		"no checksum":               {fetchedAs(t, newest, "sum", archive, nil), "it is not a SHA-256 checksum and the name of an archive"},
		"an upper-case checksum":    {fetchedAs(t, newest, strings.ToUpper(sum), archive, nil), "it is not a SHA-256 checksum and the name of an archive"},
		"no archive's name":         {fetchedAs(t, "../"+newest, sum, archive, nil), "it is not a SHA-256 checksum and the name of an archive"},
		"a checksum of another":     {unnamed, "is of " + newest},
		"another archive":           {misplaced, "the files fetched are not the archive " + newest + " and its checksum"},
		"two archives":              {twice, "the files fetched are not the archive " + newest + " and its checksum"},
		"other bytes":               {fetchedAs(t, newest, strings.Repeat("0", len(sum)), archive, nil), "has the SHA-256 checksum " + sum + ", where Red Hat states 000"},
		"one byte changed":          {fetchedAs(t, newest, sum, append(slices.Clone(archive[:len(archive)-1]), archive[len(archive)-1]^1), nil), "where Red Hat states " + sum},
		"not zstd":                  {fetchedAs(t, newest, sumOf(notZstd), notZstd, nil), "the archive " + newest},
		"a file that is no JSON":    {of(file("2026/cve-2026-1234.json", `{"document":`)), "2026/cve-2026-1234.json: "},
		"a CVE in two files":        {of(file("a/cve-2026-1234.json", one), file("b/cve-2026-1234.json", one)), "b/cve-2026-1234.json: CVE-2026-1234 is named by more than one file"},
		"a statement of no CVE":     {of(file("2026/x.json", strings.ReplaceAll(one, "CVE-2026-1234", "GHSA-1"))), `2026/x.json: it states a mitigation of "GHSA-1", which is not a CVE identifier`},
		"a name that would act":     {of(file("2026/\x1b[2J.json", `[]`)), "2026/?[2J.json: "},
		"no statement kept":         {of(file("2026/cve-2026-1237.json", vex("CVE-2026-1237"))), "states no mitigation of any CVE"},
		"no file":                   {of(file("README.txt", "none")), "states no mitigation of any CVE"},
		"a file larger than it may": {fetchedAs(t, newest, sumOf(huge), huge, nil), "where a VEX file may hold"},
	} {
		var kept bytes.Buffer
		if err := (Statements{}).Keep(tt.fetched, nil, &kept); err == nil || !strings.Contains(err.Error(), tt.what) {
			t.Errorf("%s gave %v, want it refused: %s", name, err, tt.what)
		}
	}
}

// An archive is kept within the bounds it is read under and refused past
// each: the bytes it expands to, reached in a VEX file or in an entry that
// is none, the files it holds, and the bytes one of them holds.
func TestKeepArchiveWithinBounds(t *testing.T) {
	archive := sound(t)
	head := header{Format: keptFormat, Archive: newest, SHA256: sumOf(archive)}
	within := bounds{expanded: 1 << 20, files: 6, file: 1 << 16}
	if err := keepArchive(bytes.NewReader(archive), head, io.Discard, within); err != nil {
		t.Fatalf("an archive within its bounds gave %v", err)
	}
	padded := archived(t, 0, file("README.txt", strings.Repeat("none ", 1<<10)), file("2026/cve-2026-1234.json", vex("CVE-2026-1234", remedy("workaround", "Unload the module.", "red_hat_enterprise_linux_9"))))
	for name, tt := range map[string]struct {
		archive []byte
		most    bounds
		what    string
	}{
		"more bytes expanded in a file":   {archive, bounds{expanded: 1 << 10, files: within.files, file: within.file}, "the archive " + newest + " expands past 1024 bytes"},
		"more bytes expanded outside one": {padded, bounds{expanded: 1 << 10, files: within.files, file: within.file}, "the archive " + newest + " expands past 1024 bytes"},
		"more files":                      {archive, bounds{expanded: within.expanded, files: 5, file: within.file}, "the archive " + newest + " holds more than 5 files"},
		"a larger file":                   {archive, bounds{expanded: within.expanded, files: within.files, file: 1 << 10}, "where a VEX file may hold 1024"},
	} {
		if err := keepArchive(bytes.NewReader(tt.archive), head, io.Discard, tt.most); err == nil || !strings.Contains(err.Error(), tt.what) {
			t.Errorf("%s gave %v, want it refused: %s", name, err, tt.what)
		}
	}
}

// The origin's listing names the checksum of the archive it names, and one
// that names anything but an archive of Red Hat's, in Red Hat's directory,
// is refused; the origin is the file that names the newest archive, read
// ahead, with Red Hat's terms.
func TestOrigin(t *testing.T) {
	for listing, want := range map[string]string{
		newest:                          archives + newest + sumSuffix,
		newest + "\n":                   archives + newest + sumSuffix,
		" " + newest + "\r\n":           archives + newest + sumSuffix,
		"":                              "",
		"csaf_vex_latest.tar.zst":       "",
		"../" + newest:                  "",
		"https://example.com/" + newest: "",
		newest + "?x=1":                 "",
		newest + "\n" + newest:          "",
		"csaf_vex_2026-12-13.tar.gz":    "",
	} {
		pages, err := listChecksum(strings.NewReader(listing), nil)
		if want == "" && (err == nil || !strings.Contains(err.Error(), "which is not an archive of Red Hat's VEX files")) || want != "" && (err != nil || !slices.Equal(pages, []string{want})) {
			t.Errorf("%q names %q, %v, want %q", listing, pages, err, want)
		}
	}
	long := newest + strings.Repeat(" ", maxListing)
	if _, err := listChecksum(strings.NewReader(long), nil); err == nil || !strings.Contains(err.Error(), "it holds more than the 4096 bytes it may") {
		t.Errorf("a file longer than it may be gave %v, want it refused for its length", err)
	}
	sum := strings.Repeat("a", 64) + "  " + long
	if _, err := readChecksum(strings.NewReader(sum)); err == nil || !strings.Contains(err.Error(), "it holds more than the 4096 bytes it may") {
		t.Errorf("a checksum file longer than it may be gave %v, want it refused for its length", err)
	}
	o := Statements{}.Origin(nil)
	hosts, err := o.Hosts()
	if err != nil || !slices.Equal(hosts, []string{"security.access.redhat.com"}) || o.URL != latest || o.Pages == nil || o.Pages.MaxPages != 1 ||
		o.Pages.Then == nil || !o.Pages.Then.Ahead || o.Pages.Then.PerPage != 1 || !strings.Contains(o.License, "CC BY 4.0") || !strings.Contains(o.Attribution, "Red Hat Inc.") {
		t.Errorf("the origin is %+v, of the hosts %q, %v", o, hosts, err)
	}
	if (Statements{}).FetchMaxBytes() <= (Statements{}).MaxBytes() {
		t.Error("the archive may hold no more than what is kept of it")
	}
}
