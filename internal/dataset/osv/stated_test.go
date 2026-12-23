// internal/dataset/osv/stated_test.go

package osv

import (
	"bytes"
	"reflect"
	"strings"
	"testing"

	"github.com/papa0four/orkowatch/internal/dataset"
	"github.com/papa0four/orkowatch/internal/osfingerprint"
	"github.com/papa0four/orkowatch/internal/vulnrecord"
)

// An advisory's details give each CVE the items that name it: an item runs
// from its mark to the next item or empty line, a paragraph is an item, an
// item naming several CVEs is each one's, one written twice is given once,
// one that holds the CVEs alone is none's, and a CVE whose name another
// begins is not that other.
func TestItemsNaming(t *testing.T) {
	for name, c := range map[string]struct {
		details string
		cves    []string
		want    map[string]string
	}{
		"an item to each": {
			"Security Fix(es):\n\n* kernel: use after free (CVE-2026-1)\n* kernel: out of bounds read (CVE-2026-2)\n\nFor more details, refer to the CVE page(s).",
			[]string{"CVE-2026-1", "CVE-2026-2", "CVE-2026-3"},
			map[string]string{"CVE-2026-1": "* kernel: use after free (CVE-2026-1)", "CVE-2026-2": "* kernel: out of bounds read (CVE-2026-2)"}},
		"an item that runs on": {
			"This update fixes the following issues:\n\n- CVE-2026-1: Fixed a race in the\n  scheduler (bsc#1)\n- CVE-2026-2: Fixed a leak",
			[]string{"CVE-2026-1", "CVE-2026-2"},
			map[string]string{"CVE-2026-1": "- CVE-2026-1: Fixed a race in the\n  scheduler (bsc#1)", "CVE-2026-2": "- CVE-2026-2: Fixed a leak"}},
		"an item set in": {
			"- Update to 1.2:\n    * CVE-2026-1: Fixed a race in the\n      scheduler\n    * Other fixes",
			[]string{"CVE-2026-1"},
			map[string]string{"CVE-2026-1": "* CVE-2026-1: Fixed a race in the\n  scheduler"}},
		"an item of several": {
			"* mysql: Optimizer flaw (CVE-2026-1, CVE-2026-2)",
			[]string{"CVE-2026-1", "CVE-2026-2"},
			map[string]string{"CVE-2026-1": "* mysql: Optimizer flaw (CVE-2026-1, CVE-2026-2)", "CVE-2026-2": "* mysql: Optimizer flaw (CVE-2026-1, CVE-2026-2)"}},
		"several items": {
			"* podman: resource exhaustion (CVE-2026-1)\n* buildah: resource exhaustion (CVE-2026-1)\n  * podman: resource exhaustion (CVE-2026-1)",
			[]string{"CVE-2026-1"},
			map[string]string{"CVE-2026-1": "* podman: resource exhaustion (CVE-2026-1)\n* buildah: resource exhaustion (CVE-2026-1)"}},
		"a paragraph": {
			"An update is out.\n\nA flaw in the parser, CVE-2026-1,\nlets a file crash it.\n\nRestart the service.",
			[]string{"CVE-2026-1"},
			map[string]string{"CVE-2026-1": "A flaw in the parser, CVE-2026-1,\nlets a file crash it."}},
		"a numbered item": {
			"1. CVE-2026-1: a race\n2) CVE-2026-2: a leak",
			[]string{"CVE-2026-1", "CVE-2026-2"},
			map[string]string{"CVE-2026-1": "1. CVE-2026-1: a race", "CVE-2026-2": "2) CVE-2026-2: a leak"}},
		"the CVEs alone": {
			"Security Fix(es):\n\n CVE-2026-1  CVE-2026-2,\n CVE-2026-3.",
			[]string{"CVE-2026-1", "CVE-2026-2"},
			map[string]string{}},
		"a longer CVE's name": {
			"* kernel: a race (CVE-2026-12345)",
			[]string{"CVE-2026-1234", "CVE-2026-12345"},
			map[string]string{"CVE-2026-12345": "* kernel: a race (CVE-2026-12345)"}},
		"lines ended as Windows ends them": {
			"- CVE-2026-1: a race\r\n  in it\r\n\r\n- other",
			[]string{"CVE-2026-1"},
			map[string]string{"CVE-2026-1": "- CVE-2026-1: a race\n  in it"}},
		"no details": {"", []string{"CVE-2026-1"}, map[string]string{}},
	} {
		if got := itemsNaming("", c.details, c.cves); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: gave\n%q\nwant\n%q", name, got, c.want)
		}
	}
}

// stating sets a record's title, details, CVEs, and the ecosystem of its
// one package.
func stating(eco, summary, details string, cves ...string) func(map[string]any) {
	return func(r map[string]any) {
		r["summary"], r["details"], r["upstream"] = summary, details, cves
		r["affected"].([]map[string]any)[0]["package"] = map[string]string{"name": "openssl", "ecosystem": eco}
	}
}

// kernelStating makes a record the Linux kernel's of CVE-2026-1234, titled
// "vt: fix a copy", with details.
func kernelStating(details string) func(map[string]any) {
	return func(r map[string]any) {
		stating("Linux", "vt: fix a copy", details)(r)
		r["affected"].([]map[string]any)[0]["package"] = map[string]string{"name": "Kernel", "ecosystem": "Linux"}
		withEvents(map[string]string{"introduced": "0"}, map[string]string{"fixed": "6.18.59"})(r)
		r["id"], r["upstream"] = "CVE-2026-1234", nil
	}
}

// A distribution whose details are kept has what they state of each CVE
// given beside the record's title as what the record states of that CVE: an
// advisory's by the items naming it, the kernel's from after the opening that
// repeats its title, and whole where they open another way. A CVE the details
// state nothing of has the title alone, as has every CVE of a distribution
// whose details are not kept; a record with no title is described by its
// details and has them once; and a text a terminal would act on is left out
// with its record counted once, the rest kept.
func TestKeepStated(t *testing.T) {
	alma := &osfingerprint.OSInfo{OS: "linux", Platform: "almalinux", PlatformVersion: "9.9"}
	jammy := &osfingerprint.OSInfo{OS: "linux", Platform: "ubuntu", PlatformVersion: "22.04"}
	const title, items = "Important: openssl security update", "Security Fix(es):\n\n* openssl: a heap\n  overflow (CVE-2026-1001)\n* openssl: a leak (CVE-2026-1002)"
	titled := vulnrecord.Text{Text: title}
	for name, c := range map[string]struct {
		d    Dump
		host *osfingerprint.OSInfo
		edit func(map[string]any)
		want map[string][]vulnrecord.Text
		note string
	}{
		"an advisory's items": {dump(t, "osv-almalinux"), alma, stating("AlmaLinux:9", title, items, "CVE-2026-1001", "CVE-2026-1002", "CVE-2026-1003"),
			map[string][]vulnrecord.Text{"CVE-2026-1001": {titled, {Text: "* openssl: a heap\n  overflow (CVE-2026-1001)"}}, "CVE-2026-1002": {titled, {Text: "* openssl: a leak (CVE-2026-1002)"}}}, ""},
		"the kernel's details":                                {dump(t, "osv-linux"), &wslHost, kernelStating(kernelOpening + "\n\nvt: fix a copy\n\nA copy overlaps.\n\nIt is clamped."), map[string][]vulnrecord.Text{"CVE-2026-1234": {{Text: "vt: fix a copy"}, {Text: "A copy overlaps.\n\nIt is clamped."}}}, ""},
		"the kernel's details that open with the title alone": {dump(t, "osv-linux"), &wslHost, kernelStating("vt: fix a copy\n\nA copy overlaps."), map[string][]vulnrecord.Text{"CVE-2026-1234": {{Text: "vt: fix a copy"}, {Text: "A copy overlaps."}}}, ""},
		"the kernel's details that open with another subject": {dump(t, "osv-linux"), &wslHost, kernelStating(kernelOpening + "\n\nvt: fix another copy\n\nA copy overlaps."), map[string][]vulnrecord.Text{"CVE-2026-1234": {{Text: "vt: fix a copy"}, {Text: kernelOpening + "\n\nvt: fix another copy\n\nA copy overlaps."}}}, ""},
		"the kernel's details whose title runs on":            {dump(t, "osv-linux"), &wslHost, kernelStating(kernelOpening + "\n\nvt: fix a copy\nA copy overlaps."), map[string][]vulnrecord.Text{"CVE-2026-1234": {{Text: "vt: fix a copy"}, {Text: kernelOpening + "\n\nvt: fix a copy\nA copy overlaps."}}}, ""},
		"the kernel's details with nothing after the title":   {dump(t, "osv-linux"), &wslHost, kernelStating(kernelOpening + "\n\nvt: fix a copy\n"), nil, ""},
		"details that say what the title does":                {dump(t, "osv-linux"), &wslHost, kernelStating(" vt: fix a copy\n"), nil, ""},
		"no title":                                            {dump(t, "osv-almalinux"), alma, stating("AlmaLinux:9", "", items, "CVE-2026-1001"), nil, ""},
		"details that are not kept":                           {dump(t, "osv-ubuntu"), jammy, stating("Ubuntu:22.04:LTS", title, items, "CVE-2026-1001"), nil, ""},
		"an item with an escape":                              {dump(t, "osv-almalinux"), alma, stating("AlmaLinux:9", title, "* a heap\x1b[2J overflow (CVE-2026-1001)\n* a leak (CVE-2026-1002)\n* a\x1b[2J race (CVE-2026-1003)", "CVE-2026-1001", "CVE-2026-1002", "CVE-2026-1003"), map[string][]vulnrecord.Text{"CVE-2026-1002": {titled, {Text: "* a leak (CVE-2026-1002)"}}}, "1 record is kept without text its source states of it"},
		"a title and an item escaped":                         {dump(t, "osv-almalinux"), alma, stating("AlmaLinux:9", "a\x1b[2J", "* a heap\x1b[2J overflow (CVE-2026-1001)", "CVE-2026-1001"), nil, "1 record is kept without text its source states of it"},
	} {
		id := "A-1"
		if c.d.ID() == "osv-linux" {
			id = "CVE-2026-1234"
		}
		kept, err := keep(t, c.d, zipped(t, entry("x.json", rec(id, c.edit))), c.host)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		var got []vulnrecord.Record
		facts, err := c.d.Records(bytes.NewReader(kept), c.host, func(r vulnrecord.Record) error {
			got = append(got, r)
			return nil
		})
		if err != nil || len(got) != 1 || !reflect.DeepEqual(got[0].Described, c.want) {
			t.Errorf("%s: read back %+v, %v; want it to state %+v", name, got, err, c.want)
		}
		if strings.Contains(facts.Note, "without") != (c.note != "") || !strings.Contains(facts.Note, c.note) {
			t.Errorf("%s: the note is %q, want it to say %q", name, facts.Note, c.note)
		}
	}
}

// Kept data that holds what a record's details state where its release's are
// not kept, of a CVE the record does not name, as no text, at an address of
// its own, or as text Keep would not have kept, is refused.
func TestKeptStatedRefuses(t *testing.T) {
	alma := &osfingerprint.OSInfo{OS: "linux", Platform: "almalinux", PlatformVersion: "9.9"}
	alpine := &osfingerprint.OSInfo{OS: "linux", Platform: "alpine", PlatformVersion: "3.20.10"}
	line := func(eco, stated string) string {
		return `{"id":"A-1","cves":["CVE-2026-1234"],"modified":"2026-11-23T10:00:00Z","stated":` + stated +
			`,"affected":[{"package":"openssl","ecosystem":"` + eco + `","ranges":[[{"introduced":"0"},{"fixed":"3.3.2-r0"}]]}]}`
	}
	const tail = `{"records":1,"modified":"2026-11-23T10:00:00Z"}`
	head := func(release string) string { return `{"format":7,"release":"` + release + `"}` }
	d := dump(t, "osv-almalinux")
	if _, err := d.Check(bytes.NewReader(keptData(t, head("AlmaLinux:9"), line("AlmaLinux:9", `{"CVE-2026-1234":{"text":"* a leak"}}`), tail)), alma); err != nil {
		t.Fatalf("sound kept data is refused: %v", err)
	}
	for name, c := range map[string]struct {
		stated, reason string
	}{
		"a CVE it does not name": {`{"CVE-2026-1":{"text":"* a leak"}}`, `its details are said to state "CVE-2026-1", which it does not name`},
		"no text":                {`{"CVE-2026-1234":{}}`, "holds no text"},
		"an address":             {`{"CVE-2026-1234":{"text":"* a leak","address":"https://example.com/"}}`, "what its details state of CVE-2026-1234 is said to be read somewhere but its record's page"},
		"who states it":          {`{"CVE-2026-1234":{"text":"* a leak","by":"Red Hat"}}`, `what its details state of CVE-2026-1234 is kept with who states it, "Red Hat", which no dataset keeps`},
		"a tab":                  {`{"CVE-2026-1234":{"text":"* a\tleak"}}`, "what its details state of CVE-2026-1234 holds a control character"},
		"too long":               {`{"CVE-2026-1234":{"text":"` + strings.Repeat("a", dataset.MaxProse+1) + `"}}`, "longer than 16384 bytes"},
		"not laid out":           {`{"CVE-2026-1234":{"text":"  * a leak "}}`, "not laid out as prose is kept"},
	} {
		if _, err := d.Check(bytes.NewReader(keptData(t, head("AlmaLinux:9"), line("AlmaLinux:9", c.stated), tail)), alma); err == nil || !strings.Contains(err.Error(), c.reason) {
			t.Errorf("%s: gave %v, want it refused naming %q", name, err, c.reason)
		}
	}
	if _, err := dump(t, "osv-alpine").Check(bytes.NewReader(keptData(t, head("Alpine:v3.20"), line("Alpine:v3.20", `{"CVE-2026-1234":{"text":"* a leak"}}`), tail)), alpine); err == nil ||
		!strings.Contains(err.Error(), "which the records of Alpine:v3.20 are not kept with") {
		t.Errorf("a release whose details are not kept gave %v", err)
	}
}

// The recorded excerpts keep what their details state: every kernel record
// its details beside its title, and the advisories of AlmaLinux, Rocky
// Linux, and SUSE the items that name a CVE, each naming it.
func TestRecordedExcerptsKeepStated(t *testing.T) {
	for _, id := range []string{"osv-linux", "osv-almalinux", "osv-rocky", "osv-suse", "osv-opensuse-leap"} {
		d, r := dump(t, id), recording(t, id)
		kept, err := keep(t, d, recorded(t, r.file, r.sum), &r.host)
		if err != nil {
			t.Fatal(err)
		}
		records, stating := 0, 0
		if _, err := d.Records(bytes.NewReader(kept), &r.host, func(rec vulnrecord.Record) error {
			records++
			if len(rec.Described) > 0 {
				stating++
			}
			if cve := misstated(rec, id != "osv-linux"); cve != "" {
				t.Errorf("%s: %s states %+v of %s", id, rec.ID, rec.Described[cve], cve)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if stating == 0 || (id == "osv-linux" && stating != records) {
			t.Errorf("%s: %d of %d records are kept with what their details state", id, stating, records)
		}
	}
}

// misstated is a CVE rec states anything of but its description and then a
// text, one that names the CVE where naming is set, or none.
func misstated(rec vulnrecord.Record, naming bool) string {
	for cve, texts := range rec.Described {
		if len(texts) != 2 || texts[0] != rec.Description || texts[1].Text == "" || (naming && !strings.Contains(texts[1].Text, cve)) {
			return cve
		}
	}
	return ""
}
