// internal/dataset/nvd/applications_test.go

package nvd

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/papa0four/orkowatch/internal/dataset"
	"github.com/papa0four/orkowatch/internal/osfingerprint"
)

// The feeds below are written for the tests in the form NVD's feeds have;
// none is a copy of NVD's data.

var (
	windows = &osfingerprint.OSInfo{OS: osfingerprint.OSWindows}
	mac     = &osfingerprint.OSInfo{OS: osfingerprint.OSDarwin}
	linux   = &osfingerprint.OSInfo{OS: osfingerprint.OSLinux}
)

const (
	// times opens a CVE's members after its identifier: when it was
	// published and last changed.
	times = `"published":"2002-01-02T03:04:05.678","lastModified":"2026-11-12T02:00:01.5",`

	// bugzilla is a CVE of two applications of one vendor: a version named
	// twice, a range, a product they run with, and an operating system, with a
	// statement of its source that is not read where NVD states
	// configurations.
	bugzilla = `{"cve":{"id":"CVE-1999-0001",` + times + `"vulnStatus":"Modified",` +
		`"descriptions":[{"lang":"es","value":"Un fallo."},{"lang":"en","value":"A  flaw."}],` +
		`"metrics":{"cvssMetricV2":[{"cvssData":{"vectorString":"AV:N/AC:L/Au:N/C:P/I:P/A:P"}}],"cvssMetricV31":[{"cvssData":{"vectorString":"CVSS:3.1/AV:N"}}],` +
		`"cvssMetricV40":[{"cvssData":{"vectorString":"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"}}]},` +
		`"affected":[{"affectedData":[{"vendor":"Mozilla","product":"Bugzilla","versions":[{"version":"2.14","status":"affected"}]}]}],` +
		`"configurations":[{"nodes":[{"cpeMatch":[` +
		`{"vulnerable":true,"criteria":"cpe:2.3:a:mozilla:bugzilla:2.14:*:*:*:*:*:*:*"},` +
		`{"vulnerable":false,"criteria":"cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*"},` +
		`{"vulnerable":true,"criteria":"cpe:2.3:o:microsoft:windows:*:*:*:*:*:*:*:*"}]}]},` +
		`{"nodes":[{"cpeMatch":[` +
		`{"vulnerable":true,"criteria":"cpe:2.3:a:mozilla:bugzilla:2.14:*:*:*:*:*:*:*"},` +
		`{"vulnerable":true,"criteria":"cpe:2.3:a:mozilla:firefox:*:*:*:*:*:*:*:*","versionStartExcluding":"1.0","versionEndIncluding":"1.5"},` +
		`{"vulnerable":true,"criteria":"cpe:2.3:a:mozilla:bugzilla:*:*:*:*:*:*:*:*","versionStartIncluding":"2.16","versionEndExcluding":"2.16.2"}]}]}]}}`

	// system is a CVE whose configurations name no application.
	system = `{"cve":{"id":"CVE-2002-0002",` + times +
		`"configurations":[{"nodes":[{"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:o:microsoft:windows:*:*:*:*:*:*:*:*"}]}]}]}}`

	// withdrawn is a rejected CVE.
	withdrawn = `{"cve":{"id":"CVE-2002-0003",` + times + `"vulnStatus":"Rejected",` +
		`"configurations":[{"nodes":[{"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:mozilla:bugzilla:2.14:*:*:*:*:*:*:*"}]}]}]}}`

	// rocket is a CVE with no configuration: a product its source states,
	// one with no vendor, and one whose name holds a control character.
	rocket = `{"cve":{"id":"CVE-2003-0004","published":"2003-01-02T03:04:05","lastModified":"2026-12-01T00:00:00",` +
		`"descriptions":[{"lang":"en","value":"Rockets."}],` +
		`"affected":[{"affectedData":[{"vendor":"Acme","product":"Rocket","defaultStatus":"unaffected","versions":[` +
		`{"version":"1.0","status":"affected","lessThan":"1.5","versionType":"semver"},{"version":"2.0","status":"affected","lessThanOrEqual":"2.3"}]},` +
		`{"product":"Sled"}]},{"affectedData":[{"vendor":"Acme","product":"Bad\u0007"}]}]}}`

	// nothing is a CVE with no configuration and no product that can be
	// kept.
	nothing = `{"cve":{"id":"CVE-2003-0005",` + times +
		`"affected":[{"affectedData":[{"vendor":"Acme","product":"Rocket","versions":[{"version":"1.\u001b0","status":"affected"}]}]}]}}`

	// plugin is a CVE of an application whose CPE name quotes colons and
	// names what it runs on, and of the same product running on anything,
	// in an edition, in a software edition, and in both, with a description
	// that cannot be kept.
	plugin = `{"cve":{"id":"CVE-2003-0006",` + times + `"descriptions":[{"lang":"en","value":"A \u001b flaw."}],` +
		`"configurations":[{"nodes":[{"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:vendor\\:co:plug\\:in:1.0:sp1:*:*:*:wordpress:*:*"},` +
		`{"vulnerable":true,"criteria":"cpe:2.3:a:vendor\\:co:plug\\:in:2.0:*:*:*:*:*:*:*"},` +
		`{"vulnerable":true,"criteria":"cpe:2.3:a:vendor\\:co:plug\\:in:2.0:*:mac:*:*:*:*:*"},` +
		`{"vulnerable":true,"criteria":"cpe:2.3:a:vendor\\:co:plug\\:in:2.0:*:*:*:pro:*:*:*"},` +
		`{"vulnerable":true,"criteria":"cpe:2.3:a:vendor\\:co:plug\\:in:2.0:*:mac:*:pro:*:*:*"}]}]}]}}`

	// The lines the CVEs above are kept as, and the counts that close them.
	keptBugzilla = `{"id":"CVE-1999-0001","published":"2002-01-02T03:04:05Z","modified":"2026-11-12T02:00:01Z",` +
		`"scores":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N"},{"type":"CVSS_V4","score":"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"},{"type":"CVSS_V2","score":"AV:N/AC:L/Au:N/C:P/I:P/A:P"}],` +
		`"description":{"text":"A flaw.","address":"https://nvd.nist.gov/vuln/detail/CVE-1999-0001"},` +
		`"applications":[{"vendor":"mozilla","product":"bugzilla","versions":[{"version":"2.14"},{"from":"2.16","before":"2.16.2"}]},` +
		`{"vendor":"mozilla","product":"firefox","versions":[{"after":"1.0","to":"1.5"}]}]}`
	keptRocket = `{"id":"CVE-2003-0004","published":"2003-01-02T03:04:05Z","modified":"2026-12-01T00:00:00Z",` +
		`"description":{"text":"Rockets.","address":"https://nvd.nist.gov/vuln/detail/CVE-2003-0004"},` +
		`"stated":[{"vendor":"Acme","product":"Rocket","default":"unaffected","versions":[` +
		`{"version":"1.0","status":"affected","before":"1.5","type":"semver"},{"version":"2.0","status":"affected","at_most":"2.3"}]}]}`
	keptPlugin = `{"id":"CVE-2003-0006","published":"2002-01-02T03:04:05Z","modified":"2026-11-12T02:00:01Z",` +
		`"applications":[{"vendor":"vendor\\:co","product":"plug\\:in","target":"wordpress","versions":[{"version":"1.0","update":"sp1"}]},` +
		`{"vendor":"vendor\\:co","product":"plug\\:in","versions":[{"version":"2.0"}]},` +
		`{"vendor":"vendor\\:co","product":"plug\\:in","edition":"mac","versions":[{"version":"2.0"}]},` +
		`{"vendor":"vendor\\:co","product":"plug\\:in","sw_edition":"pro","versions":[{"version":"2.0"}]},` +
		`{"vendor":"vendor\\:co","product":"plug\\:in","edition":"mac","sw_edition":"pro","versions":[{"version":"2.0"}]}]}`

	// kite and sled are CVEs of an application as their year's feed gives
	// them. Of the modified feed: kite changed since its year's feed was
	// written, bugzilla as it was before its year's feed was, sled since
	// rejected, a CVE no yearly feed holds yet, and one of those that is
	// rejected.
	kite = `{"cve":{"id":"CVE-2003-0010",` + times +
		`"configurations":[{"nodes":[{"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:acme:kite:3.0:*:*:*:*:*:*:*"}]}]}]}}`
	kiteChanged = `{"cve":{"id":"CVE-2003-0010","published":"2002-01-02T03:04:05.678","lastModified":"2026-12-09T03:00:00",` +
		`"descriptions":[{"lang":"en","value":"Kites."}],` +
		`"configurations":[{"nodes":[{"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:acme:kite:*:*:*:*:*:*:*:*","versionEndExcluding":"3.1"}]}]}]}}`
	bugzillaBefore = `{"cve":{"id":"CVE-1999-0001","published":"2002-01-02T03:04:05.678","lastModified":"2026-11-12T02:00:01.5",` +
		`"configurations":[{"nodes":[{"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:mozilla:bugzilla:9:*:*:*:*:*:*:*"}]}]}]}}`
	sled = `{"cve":{"id":"CVE-2003-0007",` + times +
		`"configurations":[{"nodes":[{"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:acme:sled:1.0:*:*:*:*:*:*:*"}]}]}]}}`
	sledRejected = `{"cve":{"id":"CVE-2003-0007","published":"2002-01-02T03:04:05.678","lastModified":"2026-12-09T00:00:00","vulnStatus":"Rejected"}}`
	fresh        = `{"cve":{"id":"CVE-2004-0008","published":"2026-12-09T01:00:00","lastModified":"2026-12-09T02:00:00",` +
		`"configurations":[{"nodes":[{"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:acme:glider:3.0:*:*:*:*:*:*:*"}]}]}]}}`
	freshRejected = `{"cve":{"id":"CVE-2004-0009","published":"2026-12-09T01:00:00","lastModified":"2026-12-09T02:00:00","vulnStatus":"Rejected"}}`

	keptKiteChanged = `{"id":"CVE-2003-0010","published":"2002-01-02T03:04:05Z","modified":"2026-12-09T03:00:00Z",` +
		`"description":{"text":"Kites.","address":"https://nvd.nist.gov/vuln/detail/CVE-2003-0010"},` +
		`"applications":[{"vendor":"acme","product":"kite","versions":[{"before":"3.1"}]}]}`
	keptFresh = `{"id":"CVE-2004-0008","published":"2026-12-09T01:00:00Z","modified":"2026-12-09T02:00:00Z",` +
		`"applications":[{"vendor":"acme","product":"glider","versions":[{"version":"3.0"}]}]}`
	keptEnd = `{"end":{"records":5,"by_source":1,"modified":2,"unnamed":1,"unstated":1,"left_stated":3,"undescribed":1}}`

	// The lines the CVEs above that are left out are written as.
	leftSystem  = `{"left":{"id":"CVE-2002-0002","modified":"2026-11-12T02:00:01Z","why":"unnamed"}}`
	leftNothing = `{"left":{"id":"CVE-2003-0005","modified":"2026-11-12T02:00:01Z","why":"unstated","left_stated":1}}`

	// stamped is when the modified feed of the tests was written, as its
	// META file states it, and yearStamped when the feed of that year was.
	stamped     = "2003-12-09T20:00:08-05:00"
	yearStamped = "2003-12-09T03:01:40-05:00"
)

// with is line, a kept CVE, with members after its own.
func with(line, members string) string { return strings.TrimSuffix(line, "}") + "," + members + "}" }

// metaFile is a META file as NVD writes one, of a feed written at written
// that expands to what has the SHA-256 sum.
func metaFile(written, sum string) string {
	return "lastModifiedDate:" + written + "\r\nsize:69518602\r\nzipSize:5348748\r\ngzSize:5348604\r\nsha256:" + sum + "\r\n"
}

// sumOf is the SHA-256 of text, as a META file writes one.
func sumOf(text string) string {
	sum := sha256.Sum256([]byte(text))
	return strings.ToUpper(hex.EncodeToString(sum[:]))
}

// feed is a feed NVD wrote at stamp that holds entries and counts them.
func feed(stamp string, entries ...string) string {
	return `{"resultsPerPage":` + strconv.Itoa(len(entries)) + `,"startIndex":0,"totalResults":` + strconv.Itoa(len(entries)) +
		`,"format":"NVD_CVE","version":"2.0","timestamp":"` + stamp + `","vulnerabilities":[` + strings.Join(entries, ",") + `]}`
}

// gzipped is text compressed as one gzip member.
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

// part is a part of a fetch: where it came from and what it held.
type part struct {
	from string
	data []byte
}

// fetched is parts as a fetch from the modified feed's META file writes
// them.
func fetched(parts ...part) dataset.Fetched {
	var all []byte
	var at []dataset.Part
	for _, p := range parts {
		at = append(at, dataset.Part{URL: p.from, Offset: int64(len(all)), Size: int64(len(p.data))})
		all = append(all, p.data...)
	}
	return dataset.Fetched{Data: bytes.NewReader(all), Size: int64(len(all)), From: dataset.Place{URL: modifiedMeta}, Parts: at}
}

// refreshOf is refreshAt for a modified feed written at stamped.
func refreshOf(sum string, yearWritten bool, feeds ...part) dataset.Fetched {
	return refreshAt(stamped, sum, yearWritten, feeds...)
}

// refreshAt is what a refresh fetches: the META file of a modified feed
// written at written that expands to what has the SHA-256 sum, the META file
// of that year's feed, or the first again where NVD has not written the
// year's, and then feeds.
func refreshAt(written, sum string, yearWritten bool, feeds ...part) dataset.Fetched {
	first := part{modifiedMeta, []byte(metaFile(written, sum))}
	second := first
	if yearWritten {
		second = part{yearMeta(2003), []byte(metaFile(yearStamped, strings.Repeat("0C", 32)))}
	}
	return fetched(append([]part{first, second}, feeds...)...)
}

// refresh is refreshOf with the SHA-256 of what the last of feeds, the
// modified feed, expands to.
func refresh(t *testing.T, yearWritten bool, feeds ...part) dataset.Fetched {
	t.Helper()
	return refreshOf(sumOf(expanded(t, feeds[len(feeds)-1].data)), yearWritten, feeds...)
}

// changes is the modified feed that holds entries.
func changes(t *testing.T, entries ...string) part {
	t.Helper()
	return part{modifiedFeed, gzipped(t, feed("2026-12-09T20:00:06.5774847", entries...))}
}

// sound is what a refresh fetches where the feeds of 2002 and 2003 hold the
// CVEs above, with the modified feed after them.
func sound(t *testing.T) dataset.Fetched {
	t.Helper()
	return refresh(t, true,
		part{yearFeed(2002), gzipped(t, feed("2026-12-08T03:00:06.1319957", bugzilla, system, withdrawn))},
		part{yearFeed(2003), gzipped(t, feed("2026-12-01T03:00:00.1234567", rocket, nothing, plugin, sled, kite))},
		changes(t, freshRejected, fresh, kiteChanged, bugzillaBefore, sledRejected))
}

// expanded is what was kept, expanded.
func expanded(t *testing.T, kept []byte) string {
	t.Helper()
	gz, err := gzip.NewReader(bytes.NewReader(kept))
	if err != nil {
		t.Fatal(err)
	}
	text, err := io.ReadAll(gz)
	if err != nil {
		t.Fatal(err)
	}
	return string(text)
}

// The dataset is of Windows and macOS hosts alone, fetched from the META
// file of NVD's modified feed, under NVD's terms. Its listing names that
// file and the META file of the year the feed was written in, whose second
// address is the first's; the feeds are named from the two: a yearly feed for
// each year from 2002 to that year, or to the one before where the second
// file is the first again, and then the modified feed. The year is the one
// of the offset NVD states, where another's differs. Any other number of
// META files, a feed written before the first yearly feed, and a file that
// is none are refused.
func TestApplicationsOrigin(t *testing.T) {
	d := Applications{}
	if d.ID() != "nvd-applications" || !dataset.ValidID(d.ID()) || !d.AppliesTo(windows) || !d.AppliesTo(mac) || d.AppliesTo(linux) || d.AppliesTo(nil) {
		t.Errorf("%s applies to Windows %t, macOS %t, Linux %t", d.ID(), d.AppliesTo(windows), d.AppliesTo(mac), d.AppliesTo(linux))
	}
	o := d.Origin(windows)
	if o.URL != "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-modified.meta" || o.License != License || o.Attribution != Attribution ||
		o.Pages == nil || o.Pages.MaxBytes != 4<<10 || o.Pages.MaxPages != 2 || o.Pages.Then == nil || o.Pages.Then.PerPage != 32 || !o.Pages.Then.Ahead ||
		d.MaxBytes() != maxKept || d.FetchMaxBytes() != maxFetched {
		t.Fatalf("the origin is %+v", o)
	}
	sum := strings.Repeat("AB", 32)
	pages, err := o.Pages.List(strings.NewReader(metaFile("2004-12-31T21:30:00-05:00", sum)), nil)
	if want := []string{o.URL, "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-2004.meta"}; err != nil || !slices.Equal(pages, want) {
		t.Errorf("listed %q, %v; want %q", pages, err, want)
	}
	if second, first := o.Pages.Otherwise(yearMeta(2004)), o.Pages.Otherwise(o.URL); second != o.URL || first != "" {
		t.Errorf("the second address of the year's META file is %q, and of the modified feed's %q", second, first)
	}
	if _, err := o.Pages.List(strings.NewReader("done"), nil); err == nil || !strings.Contains(err.Error(), "not a META file of NVD's") {
		t.Errorf("a listing that is no META file gave %v", err)
	}
	modified, year := metaFile("2004-12-31T21:30:00-05:00", sum), metaFile("2004-12-31T03:20:00-05:00", strings.Repeat("0C", 32))
	through2004 := []string{
		"https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-2002.json.gz",
		"https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-2003.json.gz",
		"https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-2004.json.gz",
		"https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-modified.json.gz",
	}
	for name, tt := range map[string]struct {
		metas string
		want  []string
	}{
		"the year's feed written": {modified + year, through2004},
		"the year's not written":  {modified + modified, slices.Concat(through2004[:2], through2004[3:])},
	} {
		if feeds, err := o.Pages.Then.List(strings.NewReader(tt.metas), nil, nil); err != nil || !slices.Equal(feeds.Pages, tt.want) {
			t.Errorf("%s: named %q, %v; want %q", name, feeds.Pages, err, tt.want)
		}
	}
	for name, tt := range map[string]struct{ metas, says string }{
		"one META file":            {modified, "1 META files were fetched, where a refresh reads 2"},
		"three META files":         {modified + year + year, "3 META files were fetched"},
		"no META file":             {"done", "not a META file of NVD's"},
		"written before any feed":  {metaFile("2001-12-31T23:00:00-05:00", sum) + year, "said to be of 2001, before its first, of 2002"},
		"the first year unwritten": {strings.Repeat(metaFile("2002-01-01T00:30:00-05:00", sum), 2), "said to be of 2001, before its first, of 2002"},
	} {
		if feeds, err := o.Pages.Then.List(strings.NewReader(tt.metas), nil, nil); err == nil || !strings.Contains(err.Error(), tt.says) {
			t.Errorf("%s: named %q, %v; want a refusal saying %q", name, feeds.Pages, err, tt.says)
		}
	}
}

// A feed gives each CVE it holds; one in another form, of another version,
// that does not hold the CVEs it counts, lists them twice, or is followed by
// text is refused, and an error of the reader's own is returned as it is.
func TestReadFeed(t *testing.T) {
	var ids []string
	err := readFeed(strings.NewReader(feed("2026-12-08T03:00:06.1319957", system, withdrawn)), func(c CVE) error {
		ids = append(ids, c.ID+" "+c.Status)
		return nil
	})
	if err != nil || !slices.Equal(ids, []string{"CVE-2002-0002 ", "CVE-2002-0003 Rejected"}) {
		t.Fatalf("read %q, %v", ids, err)
	}
	for name, tt := range map[string]struct{ feed, says string }{
		"an array":         {`[]`, "not a feed of NVD's"},
		"another form":     {`{"totalResults":0,"format":"CVE","version":"2.0","vulnerabilities":[]}`, `in form "CVE", version "2.0"`},
		"another version":  {`{"totalResults":0,"format":"NVD_CVE","version":"3.0","vulnerabilities":[]}`, `version "3.0"`},
		"fewer than count": {`{"totalResults":2,"format":"NVD_CVE","version":"2.0","vulnerabilities":[` + system + `]}`, "holds 1 CVEs, which is not the count it states"},
		"no count":         {`{"format":"NVD_CVE","version":"2.0","vulnerabilities":[]}`, "not the count it states"},
		"no CVEs listed":   {`{"totalResults":0,"format":"NVD_CVE","version":"2.0"}`, "not the count it states"},
		"listed twice":     {`{"totalResults":0,"format":"NVD_CVE","version":"2.0","vulnerabilities":[],"vulnerabilities":[]}`, "lists its CVEs twice"},
		"a CVE not one":    {`{"totalResults":1,"format":"NVD_CVE","version":"2.0","vulnerabilities":[7]}`, "CVE 1 of the feed cannot be read"},
		"text after":       {feed("2026-12-08T03:00:06") + `{}`, "text follows the feed"},
		"cut short":        {feed("2026-12-08T03:00:06", system)[:120], "not a feed of NVD's"},
	} {
		if err := readFeed(strings.NewReader(tt.feed), func(CVE) error { return nil }); err == nil || !strings.Contains(err.Error(), tt.says) {
			t.Errorf("%s: read, %v; want a refusal saying %q", name, err, tt.says)
		}
	}
	stop := io.ErrClosedPipe
	if err := readFeed(strings.NewReader(feed("2026-12-08T03:00:06", system)), func(CVE) error { return stop }); err != stop {
		t.Errorf("the reader's own error came back as %v", err)
	}
}

// A feed's META file is at the feed's address with its own ending. META
// files that follow one another are each read for when their feed was
// written, with its offset, and the SHA-256 of the feed expanded, in lower
// case, as NVD writes them: lines ended by a carriage return and a line feed,
// members that are not read among them. A line that states no member, a file
// that does not open with the time, a time with no offset, a SHA-256 that is
// none or stated twice, a file that states none, and no file at all are
// refused.
func TestReadMetas(t *testing.T) {
	if modifiedMeta != "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-modified.meta" || yearMeta(2026) != "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-2026.meta" {
		t.Errorf("the META files are at %s and %s", modifiedMeta, yearMeta(2026))
	}
	file := metaFile
	first, second := strings.Repeat("AB", 32), strings.Repeat("0c", 32)
	got, err := readMetas(strings.NewReader(file("2026-12-10T10:00:08-05:00", first) + file("2026-12-10T03:01:40-05:00", second)))
	if err != nil || len(got) != 2 {
		t.Fatalf("read %+v, %v", got, err)
	}
	eastern := time.FixedZone("", -5*60*60)
	for i, want := range []meta{
		{time.Date(2026, 12, 10, 10, 0, 8, 0, eastern), strings.Repeat("ab", 32), 5348604},
		{time.Date(2026, 12, 10, 3, 1, 40, 0, eastern), second, 5348604},
	} {
		_, offset := got[i].written.Zone()
		if !got[i].written.Equal(want.written) || offset != -5*60*60 || got[i].sha256 != want.sha256 || got[i].gzSize != want.gzSize {
			t.Errorf("file %d read as %+v, want %+v", i+1, got[i], want)
		}
	}
	if got, err := readMetas(strings.NewReader("lastModifiedDate:2026-12-10T15:00:08Z\nsha256:" + second)); err != nil || len(got) != 1 || got[0].sha256 != second || got[0].gzSize != 0 {
		t.Errorf("a file of line feeds with no last one read as %+v, %v", got, err)
	}
	for name, tt := range map[string]struct{ files, says string }{
		"nothing":              {"", "it holds nothing"},
		"a line with no colon": {file("2026-12-10T10:00:08-05:00", first) + "done\r\n", `the line "done" states no member`},
		"an empty line":        {"\r\n" + file("2026-12-10T10:00:08-05:00", first), `the line "" states no member`},
		"the time not first":   {"size:7\r\n" + file("2026-12-10T10:00:08-05:00", first), `it opens with "size", where lastModifiedDate is expected`},
		"a time with no zone":  {file("2026-12-10T10:00:08", first), `written at "2026-12-10T10:00:08", which is not a time with its offset`},
		"no time":              {file("yesterday", first), "which is not a time with its offset"},
		"a short SHA-256":      {file("2026-12-10T10:00:08-05:00", first[:62]), "which is none or a second one"},
		"a SHA-256 not one":    {file("2026-12-10T10:00:08-05:00", strings.Repeat("xy", 32)), "which is none or a second one"},
		"a SHA-256 and more":   {file("2026-12-10T10:00:08-05:00", first+"zz"), "which is none or a second one"},
		"a SHA-256 twice":      {file("2026-12-10T10:00:08-05:00", first) + "sha256:" + second + "\r\n", "which is none or a second one"},
		"a size not one":       {strings.Replace(file("2026-12-10T10:00:08-05:00", first), "gzSize:5348604", "gzSize:5 MB", 1), `fetched as "5 MB" bytes, which is no size or a second one`},
		"a size of nothing":    {strings.Replace(file("2026-12-10T10:00:08-05:00", first), "gzSize:5348604", "gzSize:0", 1), "which is no size or a second one"},
		"a size less than":     {strings.Replace(file("2026-12-10T10:00:08-05:00", first), "gzSize:5348604", "gzSize:-5", 1), "which is no size or a second one"},
		"a size past any":      {strings.Replace(file("2026-12-10T10:00:08-05:00", first), "gzSize:5348604", "gzSize:99999999999999999999", 1), "which is no size or a second one"},
		"a size twice":         {strings.Replace(file("2026-12-10T10:00:08-05:00", first), "gzSize:5348604", "gzSize:5348604\r\ngzSize:7", 1), "which is no size or a second one"},
		"no SHA-256":           {"lastModifiedDate:2026-12-10T10:00:08-05:00\r\nsize:7\r\n", "written at 2026-12-10T10:00:08-05:00 states no SHA-256"},
		"none in the first":    {"lastModifiedDate:2026-12-10T10:00:08-05:00\r\n" + file("2026-12-10T03:01:40-05:00", second), "written at 2026-12-10T10:00:08-05:00 states no SHA-256"},
		"files run together":   {strings.TrimSuffix(file("2026-12-10T10:00:08-05:00", first), "\r\n") + file("2026-12-10T03:01:40-05:00", second), "which is none or a second one"},
	} {
		if got, err := readMetas(strings.NewReader(tt.files)); err == nil || !strings.Contains(err.Error(), tt.says) {
			t.Errorf("%s: read %+v, %v; want a refusal saying %q", name, got, err, tt.says)
		}
	}
}

// Keep writes a header that states the modified feed its META file does,
// each CVE of an application a line, each CVE left out a line, and the counts
// that close them: an application NVD marks vulnerable, each edition and
// target of it apart, with each differing span of its versions once, and not
// a product it runs with, an operating system, or what the CVE's source
// states; a CVE with no configuration by the products its source states,
// less those that cannot be kept, which it counts; a CVE whose configurations
// name no application, and one with nothing that can be kept, as left out,
// with why; and not a rejected CVE. A CVE the modified feed gives as changed
// later is kept as that feed gives it, whole, and says so, and one it gives
// as changed no later as its year's feed does; one it gives as since rejected
// is not kept, and one no yearly feed holds is kept last. The header states
// that every feed was read with that modified feed, and why. What reads it back
// for a match is given the CVEs kept, and none left out. Check reads it back
// as NVD's data current to that modified feed, dated by its newest change, on
// Windows and on macOS.
func TestApplicationsKeepAndCheck(t *testing.T) {
	var out bytes.Buffer
	from := sound(t)
	if err := (Applications{}).Keep(from, windows, &out); err != nil {
		t.Fatal(err)
	}
	sum := strings.ToLower(sumOf(expanded(t, changes(t, freshRejected, fresh, kiteChanged, bugzillaBefore, sledRejected).data)))
	want := `{"format":5,"feed":{"written":"2003-12-09T20:00:08-05:00","sha256":"` + sum + `"},"whole":{"written":"2003-12-09T20:00:08-05:00","why":"none"}}` + "\n" +
		keptBugzilla + "\n" + leftSystem + "\n" + with(keptRocket, `"left_stated":2`) + "\n" + leftNothing + "\n" + with(keptPlugin, `"undescribed":true`) + "\n" +
		with(keptKiteChanged, `"as_modified":true`) + "\n" + with(keptFresh, `"as_modified":true`) + "\n" + keptEnd + "\n"
	if got := expanded(t, out.Bytes()); got != want {
		t.Fatalf("kept\n%s\nwant\n%s", got, want)
	}
	var read []string
	if _, err := (Applications{}).read(bytes.NewReader(out.Bytes()), windows, func(k kept) error {
		read = append(read, k.ID)
		return nil
	}); err != nil || !slices.Equal(read, []string{"CVE-1999-0001", "CVE-2003-0004", "CVE-2003-0006", "CVE-2003-0010", "CVE-2004-0008"}) {
		t.Errorf("the CVEs read are %q, %v", read, err)
	}
	for _, host := range []*osfingerprint.OSInfo{windows, mac} {
		facts, err := Applications{}.Check(bytes.NewReader(out.Bytes()), host)
		note := "NVD's CVEs of applications, 5 of them, 1 by what their own source states they affect, NVD stating no configuration of them; " +
			"kept from every yearly feed and the feed of modified CVEs, no copy being held; " +
			"2 as NVD's feed of modified CVEs gives them, changed or published since their year's feed was written; " +
			"1 left out, their configurations naming no application; 1 left out, with no configuration and no product their source states that can be kept; " +
			"3 products a source states left out, with no vendor or name or with text that cannot be kept; " +
			"1 record is kept without text its source states of it, which holds a character a terminal would act on"
		if err != nil || !facts.Date.Equal(time.Date(2026, 12, 9, 3, 0, 0, 0, time.UTC)) || !facts.NewestPublished.IsZero() ||
			facts.Version != "feed of modified CVEs written 2003-12-09T20:00:08-05:00" || facts.Note != note {
			t.Errorf("%s: checked as %+v, %v", host.OS, facts, err)
		}
	}
}

// Where NVD has not written the newest year's feed, its META file is the
// modified feed's again, the yearly feeds end the year before, and the CVEs
// no yearly feed holds are kept as the modified feed gives them.
func TestApplicationsKeepWhereTheNewestYearHasNoFeed(t *testing.T) {
	var kept bytes.Buffer
	modified := changes(t, rocket, fresh)
	err := Applications{}.Keep(refresh(t, false, part{yearFeed(2002), gzipped(t, feed("2026-12-08T03:00:06", bugzilla))}, modified), mac, &kept)
	if err != nil {
		t.Fatal(err)
	}
	head := `{"format":5,"feed":{"written":"2003-12-09T20:00:08-05:00","sha256":"` + strings.ToLower(sumOf(expanded(t, modified.data))) + `"},"whole":{"written":"2003-12-09T20:00:08-05:00","why":"none"}}`
	end := `{"end":{"records":3,"by_source":1,"modified":2,"unnamed":0,"unstated":0,"left_stated":2}}`
	want := head + "\n" + keptBugzilla + "\n" + with(keptRocket, `"as_modified":true,"left_stated":2`) + "\n" + with(keptFresh, `"as_modified":true`) + "\n" + end + "\n"
	if got := expanded(t, kept.Bytes()); got != want {
		t.Errorf("kept\n%s\nwant\n%s", got, want)
	}
}

// Keep refuses a host the dataset is not for, a download from anywhere but
// the modified feed's META file, parts that do not open with it and a second
// META file, a META file that is none, feeds that are not the yearly feeds
// the META files name, in order, and then the modified feed, a modified feed
// that does not expand to what its META file states, a CVE in two yearly
// feeds or twice in the modified feed, an identifier that is no CVE, a time
// that is none in either, a CPE name that is none or that holds text that
// cannot be kept, a feed that is cut short or not a feed, and feeds that hold
// no CVE of an application.
func TestApplicationsKeepRefuses(t *testing.T) {
	year := func(y int, entries ...string) part {
		return part{yearFeed(y), gzipped(t, feed("2026-12-08T03:00:06", entries...))}
	}
	match := func(id, criteria string) string {
		return `{"cve":{"id":"` + id + `",` + times + `"configurations":[{"nodes":[{"cpeMatch":[{"vulnerable":true,"criteria":"` + criteria + `"}]}]}]}}`
	}
	none := changes(t)
	// through2002 is a refresh where 2002's is the newest yearly feed.
	through2002 := func(feeds ...part) dataset.Fetched { return refresh(t, false, feeds...) }
	elsewhere := sound(t)
	elsewhere.From.URL = api
	unopened := sound(t)
	unopened.Parts = unopened.Parts[metaPages:]
	oneMeta := sound(t)
	oneMeta.Parts = oneMeta.Parts[:1]
	noMeta := fetched(part{modifiedMeta, []byte("done\r\n")}, part{yearMeta(2003), []byte(metaFile(yearStamped, sumOf("")))}, year(2002, bugzilla), none)
	cut := gzipped(t, feed("2026-12-08T03:00:06", bugzilla))
	for name, tt := range map[string]struct {
		fetched dataset.Fetched
		host    *osfingerprint.OSInfo
		says    string
	}{
		"a Linux host":               {sound(t), linux, "nvd-applications is for Windows and macOS hosts"},
		"from elsewhere":             {elsewhere, windows, "which is not NVD's feeds"},
		"no part":                    {fetched(), windows, "does not open with the META file of NVD's feed of modified CVEs"},
		"one META file":              {oneMeta, windows, "does not open with the META file of NVD's feed of modified CVEs"},
		"feeds with no META file":    {unopened, windows, "does not open with the META file of NVD's feed of modified CVEs"},
		"a META file that is none":   {noMeta, windows, "not a META file of NVD's"},
		"no feed":                    {refreshOf(sumOf(""), true), windows, "are not NVD's yearly feeds from 2002 to 2003 and then its feed of modified CVEs"},
		"no modified feed":           {refreshOf(sumOf(""), true, year(2002, bugzilla), year(2003, rocket)), windows, "are not NVD's yearly feeds from 2002 to 2003"},
		"the modified feed alone":    {refresh(t, true, none), windows, "are not NVD's yearly feeds from 2002 to 2003"},
		"a year out of place":        {refresh(t, true, year(2003, rocket), year(2002, bugzilla), none), windows, "are not NVD's yearly feeds from 2002 to 2003"},
		"a year not fetched":         {refresh(t, true, year(2002, bugzilla), none), windows, "are not NVD's yearly feeds from 2002 to 2003"},
		"a year NVD has not written": {refresh(t, false, year(2002, bugzilla), year(2003, rocket), none), windows, "are not NVD's yearly feeds from 2002 to 2002"},
		"the modified feed twice":    {refresh(t, false, year(2002, bugzilla), none, none), windows, "are not NVD's yearly feeds from 2002 to 2002"},
		"not the feed stated":        {refreshOf(sumOf("another feed"), false, year(2002, bugzilla), none), windows, "NVD's feed of modified CVEs is not the feed its META file states: its SHA-256 is " + strings.ToLower(sumOf(expanded(t, none.data))) + ", where the file states " + strings.ToLower(sumOf("another feed"))},
		"a CVE in two feeds":         {refresh(t, true, year(2002, bugzilla), year(2003, bugzilla), none), windows, "NVD's feed of 2003: CVE-1999-0001 is in two feeds"},
		"a CVE twice in one feed":    {through2002(year(2002, bugzilla, bugzilla), none), windows, "NVD's feed of 2002: CVE-1999-0001 is in two feeds"},
		"twice in the modified feed": {through2002(year(2002, bugzilla), changes(t, fresh, fresh)), windows, "NVD's feed of modified CVEs: CVE-2004-0008 is in the feed twice"},
		"not a CVE":                  {through2002(year(2002, match("CVE-1", "cpe:2.3:a:v:p:*:*:*:*:*:*:*:*")), none), windows, "CVE-1 is not a CVE"},
		"not a CVE, modified":        {through2002(year(2002, bugzilla), changes(t, match("CVE-1", "cpe:2.3:a:v:p:*:*:*:*:*:*:*:*"))), windows, "NVD's feed of modified CVEs: CVE-1 is not a CVE"},
		"no time":                    {through2002(year(2002, `{"cve":{"id":"CVE-2002-0001"}}`), none), windows, "CVE-2002-0001: its published time"},
		"no time, modified":          {through2002(year(2002, bugzilla), changes(t, `{"cve":{"id":"CVE-2002-0001"}}`)), windows, "NVD's feed of modified CVEs: CVE-2002-0001: its published time"},
		"no time where it changed":   {through2002(year(2002, `{"cve":{"id":"CVE-2003-0010"}}`), changes(t, kiteChanged)), windows, "NVD's feed of 2002: CVE-2003-0010: its published time"},
		"not a CPE name":             {through2002(year(2002, match("CVE-2002-0001", "cpe:2.3:a:v:p:*:*:*:*:*:*:*")), none), windows, "CVE-2002-0001: its criteria"},
		"an older CPE name":          {through2002(year(2002, match("CVE-2002-0001", "cpe:2.2:a:v:p:*:*:*:*:*:*:*:*")), none), windows, "is not a CPE 2.3 name"},
		"a vendor that is none":      {through2002(year(2002, match("CVE-2002-0001", "cpe:2.3:a::p:*:*:*:*:*:*:*:*")), none), windows, "CVE-2002-0001: its vendor is empty"},
		"a version a terminal reads": {through2002(year(2002, match("CVE-2002-0001", `cpe:2.3:a:v:p:1\u001b0:*:*:*:*:*:*:*`)), none), windows, "a version of it holds a control character"},
		"cut short":                  {through2002(part{yearFeed(2002), cut[:len(cut)-6]}, none), windows, "NVD's feed of 2002"},
		"not gzip":                   {through2002(part{yearFeed(2002), []byte(feed("2026-12-08T03:00:06", bugzilla))}, none), windows, "NVD's feed of 2002"},
		"followed by more":           {through2002(part{yearFeed(2002), append(slices.Clone(cut), 'x')}, none), windows, "data follows NVD's feed of 2002"},
		"modified followed by more":  {refreshOf(sumOf(feed("2026-12-08T03:00:06", bugzilla)), false, year(2002, bugzilla), part{modifiedFeed, append(slices.Clone(cut), 'x')}), windows, "data follows NVD's feed of modified CVEs"},
		"not a feed":                 {through2002(part{yearFeed(2002), gzipped(t, `{"vulnerabilities":7}`)}, none), windows, "NVD's feed of 2002: not a feed of NVD's"},
		"no application":             {through2002(year(2002, system, withdrawn), none), windows, "hold no CVE of an application"},
	} {
		if err := (Applications{}).Keep(tt.fetched, tt.host, io.Discard); err == nil || !strings.Contains(err.Error(), tt.says) {
			t.Errorf("%s: kept, %v; want a refusal saying %q", name, err, tt.says)
		}
	}
}

// Check refuses a host the dataset is not for, and kept data that is not
// compressed, of another form, with a member Keep does not write, that
// states no feed it is current to or one that is none, whose counts are not
// those of its lines in any one of them or count no CVE, that ends without
// its counts or has text after them, that names a CVE twice, kept or left
// out, with a line of more than one kind, with a CVE whose identifier,
// times, vector, description, what it affects, or what it adds to the counts
// is not as Keep keeps it, or with a CVE left out that is not as Keep writes
// one.
func TestApplicationsCheckRefuses(t *testing.T) {
	feed := `{"format":5,"feed":{"written":"2026-12-10T10:00:08-05:00","sha256":"` + strings.Repeat("ab", 32) + `"},"whole":`
	head := feed + `{"written":"2026-12-10T10:00:08-05:00","why":"older"}}`
	// since is the header of a copy kept current, and did what closes one.
	since := feed + `{"written":"2026-12-03T10:00:08-05:00"}}`
	did := func(members string) string {
		return `{"end":{"records":2,"by_source":0,"modified":1,"unnamed":0,"unstated":0,"left_stated":0},"refresh":{"over":"2026-12-09T10:00:08-05:00",` + members + `}}`
	}
	end := func(records, bySource int) string {
		return `{"end":{"records":` + strconv.Itoa(records) + `,"by_source":` + strconv.Itoa(bySource) + `,"modified":0,"unnamed":0,"unstated":0,"left_stated":0}}`
	}
	cve := func(members string) string {
		return `{"id":"CVE-2002-0001","published":"2002-01-02T03:04:05Z","modified":"2026-11-12T02:00:01Z",` + members + `}`
	}
	second := func(line string) string { return strings.Replace(line, "CVE-2002-0001", "CVE-2002-0002", 1) }
	left := func(members string) string {
		return `{"left":{"id":"CVE-2002-0003","modified":"2026-11-12T02:00:01Z",` + members + `}}`
	}
	app := `"applications":[{"vendor":"v","product":"p","versions":[{}]}]`
	said := `"stated":[{"vendor":"v","product":"p"}]`
	unnamed, unstated := left(`"why":"unnamed"`), strings.Replace(left(`"why":"unstated","left_stated":2`), "CVE-2002-0003", "CVE-2002-0004", 1)
	every := `{"end":{"records":2,"by_source":1,"modified":1,"unnamed":1,"unstated":1,"left_stated":5,"undescribed":1}}`
	sound := []string{head, cve(app + `,"as_modified":true,"undescribed":true`), unnamed, second(cve(said + `,"left_stated":3`)), unstated, every}
	if _, err := (Applications{}).Check(bytes.NewReader(gzipped(t, strings.Join(sound, "\n")+"\n")), windows); err != nil {
		t.Fatalf("sound data was refused: %v", err)
	}
	counted := `"given":5,"same":1,"replaced":1,"added":0,"removed":1,"not_kept":2,"untouched":1`
	keptSince := func(header, closing string) []string {
		return []string{header, cve(app + `,"as_modified":true`), second(cve(app)), closing}
	}
	if _, err := (Applications{}).Check(bytes.NewReader(gzipped(t, strings.Join(keptSince(since, did(counted)), "\n")+"\n")), windows); err != nil {
		t.Fatalf("sound data kept current was refused: %v", err)
	}
	recounted := func(old, new string) []string {
		return keptSince(since, did(strings.Replace(counted, old, new, 1)))
	}
	closed := func(old, new string) []string {
		return append(slices.Clone(sound[:len(sound)-1]), strings.Replace(every, old, new, 1))
	}
	lines := " where its lines are 2 CVEs, 1 by what their source states, 1 as the modified feed gives them, and 1 without a description, with 1 and 1 left out and 5 products left out"
	for name, tt := range map[string]struct {
		lines []string
		host  *osfingerprint.OSInfo
		says  string
	}{
		"a Linux host":               {[]string{head, cve(app), end(1, 0)}, linux, "nvd-applications is for Windows and macOS hosts"},
		"the form before":            {[]string{`{"format":4}`, cve(app), end(1, 0)}, windows, "kept in form 4, where this version of owatch reads 5"},
		"another form":               {[]string{strings.Replace(head, `"format":5`, `"format":6`, 1), cve(app), end(1, 0)}, windows, "kept in form 6, where this version of owatch reads 5"},
		"a header Keep never made":   {[]string{strings.Replace(head, `"format":5`, `"format":5,"from":"nvd"`, 1), cve(app), end(1, 0)}, windows, "not NVD's data kept"},
		"no feed stated":             {[]string{`{"format":5}`, cve(app), end(1, 0)}, windows, `not NVD's data kept: its feed is said to be written at ""`},
		"no whole fetch stated":      {[]string{feed + `{}}`, cve(app), end(1, 0)}, windows, `not NVD's data kept: its yearly feeds are said to be read at ""`},
		"read with no offset":        {[]string{feed + `{"written":"2026-12-10T10:00:08","why":"none"}}`, cve(app), end(1, 0)}, windows, "its yearly feeds are said to be read at \"2026-12-10T10:00:08\", which is not a time with its offset"},
		"read after its feed":        {[]string{feed + `{"written":"2026-12-10T10:00:09-05:00"}}`, cve(app), end(1, 0)}, windows, "its yearly feeds are said to be read at 2026-12-10T10:00:09-05:00, after the feed it is current to was written"},
		"read for no reason known":   {[]string{feed + `{"written":"2026-12-10T10:00:08-05:00","why":"whim"}}`, cve(app), end(1, 0)}, windows, `its yearly feeds are said to be read for "whim", which is no reason Keep gives`},
		"a reason and another feed":  {[]string{feed + `{"written":"2026-12-03T10:00:08-05:00","why":"none"}}`, cve(app), end(1, 0)}, windows, "it states why its yearly feeds were read, and is current to another feed than was read with them"},
		"a whole fetch that did":     {keptSince(head, did(counted)), windows, "the NVD data kept does not say one way how it was kept"},
		"kept current, not how":      {keptSince(since, strings.Replace(end(2, 0), `"modified":0`, `"modified":1`, 1)), windows, "the NVD data kept does not say one way how it was kept"},
		"what it did, not counts":    {[]string{since, cve(app), `{"refresh":{"over":"2026-12-09T10:00:08-05:00",` + counted + `}}`}, windows, "line 2 after the header cannot be read: it is more than one kind of line"},
		"over no copy":               {keptSince(since, strings.Replace(did(counted), `"over":"2026-12-09T10:00:08-05:00"`, `"over":""`, 1)), windows, `kept over a copy of the feed written at "", which is no time before its own feed's`},
		"over a later copy":          {keptSince(since, strings.Replace(did(counted), `"over":"2026-12-09T10:00:08-05:00"`, `"over":"2026-12-10T10:00:09-05:00"`, 1)), windows, "which is no time before its own feed's"},
		"more given than counted":    {recounted(`"given":5`, `"given":6`), windows, "counts 6 CVEs given, which are not the 1, 1, 0, 1, and 2 it counts of them"},
		"fewer than none the same":   {recounted(`"same":1,"replaced":1`, `"same":-1,"replaced":3`), windows, "counts 5 CVEs given, which are not the -1, 3, 0, 1, and 2"},
		"fewer than none left":       {recounted(`"untouched":1`, `"untouched":-1`), windows, "counts 5 CVEs given, which are not"},
		"more replaced than are":     {recounted(`"same":1,"replaced":1`, `"same":0,"replaced":2`), windows, "counts 2 CVEs replaced, 0 added, and 1 left as they were, more than it holds"},
		"more added than are":        {recounted(`"replaced":1,"added":0,"removed":1,"not_kept":2`, `"replaced":0,"added":2,"removed":1,"not_kept":1`), windows, "counts 0 CVEs replaced, 2 added, and 1 left as they were, more than it holds"},
		"more as modified than are":  {keptSince(since, did(`"given":5,"same":0,"replaced":2,"added":0,"removed":1,"not_kept":2,"untouched":0`)), windows, "counts 2 CVEs replaced, 0 added, and 0 left as they were, more than it holds"},
		"more left than are":         {recounted(`"untouched":1`, `"untouched":2`), windows, "counts 1 CVEs replaced, 0 added, and 2 left as they were, more than it holds"},
		"a feed with no offset":      {[]string{strings.Replace(head, "-05:00", "", 1), cve(app), end(1, 0)}, windows, "which is not a time with its offset"},
		"a feed's sum cut short":     {[]string{strings.Replace(head, "abab", "", 1), cve(app), end(1, 0)}, windows, "which is none in lower case"},
		"a feed's sum not one":       {[]string{strings.Replace(head, "abab", "xyxy", 1), cve(app), end(1, 0)}, windows, "which is none in lower case"},
		"a feed's sum upper case":    {[]string{strings.Replace(head, "abab", "ABAB", 1), cve(app), end(1, 0)}, windows, "which is none in lower case"},
		"a member Keep never made":   {[]string{head, cve(app + `,"cwe":"CWE-79"`), end(1, 0)}, windows, "line 1 after the header cannot be read"},
		"more CVEs than counted":     {closed(`"records":2`, `"records":3`), windows, "counts 3 CVEs, 1 by what their source states, 1 as the modified feed gives them, and 1 without a description, with 1 and 1 left out and 5 products left out," + lines},
		"more by source":             {closed(`"by_source":1`, `"by_source":2`), windows, "counts 2 CVEs, 2 by what their source states,"},
		"fewer modified":             {closed(`"modified":1`, `"modified":0`), windows, "0 as the modified feed gives them, and 1 without a description, with 1 and 1 left out and 5 products left out," + lines},
		"more unnamed":               {closed(`"unnamed":1`, `"unnamed":2`), windows, "with 2 and 1 left out and 5 products left out," + lines},
		"fewer unstated":             {closed(`"unstated":1`, `"unstated":0`), windows, "with 1 and 0 left out and 5 products left out," + lines},
		"fewer products left out":    {closed(`"left_stated":5`, `"left_stated":3`), windows, "left out and 3 products left out," + lines},
		"more products left out":     {closed(`"left_stated":5`, `"left_stated":7`), windows, "left out and 7 products left out," + lines},
		"fewer undescribed":          {closed(`,"undescribed":1`, ``), windows, "and 0 without a description, with 1 and 1 left out and 5 products left out," + lines},
		"no CVE":                     {[]string{head, end(0, 0)}, windows, "counts no CVE"},
		"no CVE but one left out":    {[]string{head, unnamed, strings.Replace(end(0, 0), `"unnamed":0`, `"unnamed":1`, 1)}, windows, "counts no CVE"},
		"no counts":                  {[]string{head, cve(app)}, windows, "ends without the counts that close it"},
		"text after the counts":      {[]string{head, cve(app), end(1, 0), cve(app)}, windows, "text follows the counts"},
		"two CVEs on a line":         {[]string{head, cve(app) + second(cve(app)), end(2, 0)}, windows, "line 1 after the header cannot be read: it holds more than one value"},
		"a line that is none":        {[]string{head, cve(app), "", end(1, 0)}, windows, "line 2 after the header cannot be read"},
		"none after one left out":    {[]string{head, unnamed, cve(app), "", end(1, 0)}, windows, "line 3 after the header cannot be read"},
		"a header and a CVE":         {[]string{head + cve(app), end(1, 0)}, windows, "not NVD's data kept: it holds more than one value"},
		"no line after the counts":   {[]string{head, cve(app), end(1, 0), "x"}, windows, "text follows the counts"},
		"the second CVE unsound":     {[]string{head, cve(app), strings.Replace(cve(app), "2002-01-02T03:04:05Z", "2002", 1), cve(app), end(3, 0)}, windows, "its published time"},
		"a CVE twice":                {[]string{head, cve(app), cve(app), end(2, 0)}, windows, "CVE-2002-0001 is named twice"},
		"a CVE left out twice":       {[]string{head, cve(app), unnamed, unnamed, end(1, 0)}, windows, "CVE-2002-0003 is named twice"},
		"kept and left out":          {[]string{head, cve(app), strings.Replace(unnamed, "CVE-2002-0003", "CVE-2002-0001", 1), end(1, 0)}, windows, "CVE-2002-0001 is named twice"},
		"kept and left in a line":    {[]string{head, strings.Replace(unnamed, `{"left"`, `{"id":"CVE-2002-0001","left"`, 1), end(1, 0)}, windows, "line 1 after the header cannot be read: it is more than one kind of line"},
		"kept and the counts":        {[]string{head, strings.Replace(end(1, 0), `{"end"`, `{"id":"CVE-2002-0001","end"`, 1)}, windows, "it is more than one kind of line"},
		"left out and the counts":    {[]string{head, cve(app), strings.Replace(end(1, 0), `{"end"`, `{"left":{"id":"CVE-2002-0003"},"end"`, 1)}, windows, "it is more than one kind of line"},
		"not a CVE":                  {[]string{head, strings.Replace(cve(app), "CVE-2002-0001", "GHSA-1", 1), end(1, 0)}, windows, "GHSA-1 is not a CVE"},
		"no published time":          {[]string{head, strings.Replace(cve(app), "2002-01-02T03:04:05Z", "2002", 1), end(1, 0)}, windows, "its published time"},
		"no modified time":           {[]string{head, strings.Replace(cve(app), "2026-11-12T02:00:01Z", "2026", 1), end(1, 0)}, windows, "its modified time"},
		"a vector too long":          {[]string{head, cve(app + `,"scores":[{"type":"CVSS_V2","score":"` + strings.Repeat("A", dataset.MaxText+1) + `"}]`), end(1, 0)}, windows, "its vector is longer"},
		"described elsewhere":        {[]string{head, cve(app + `,"description":{"text":"A flaw.","address":"https://example.com/CVE-2002-0001"}`), end(1, 0)}, windows, "which is not its page"},
		"described by nothing":       {[]string{head, cve(app + `,"description":{"text":"","cut":true}`), end(1, 0)}, windows, "its description is said to be cut"},
		"undescribed and described":  {[]string{head, cve(app + `,"description":{"text":"A flaw.","address":"https://nvd.nist.gov/vuln/detail/CVE-2002-0001"},"undescribed":true`), end(1, 0)}, windows, "CVE-2002-0001: it is said to be kept without its description and has one"},
		"products left of no source": {[]string{head, cve(app + `,"left_stated":2`), end(1, 0)}, windows, "CVE-2002-0001: it counts 2 products left out of what its source states"},
		"fewer products than none":   {[]string{head, cve(said + `,"left_stated":-1`), end(1, 1)}, windows, "it counts -1 products left out"},
		"affecting nothing":          {[]string{head, cve(`"scores":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N"}]`), end(1, 0)}, windows, "does not state what it affects one way"},
		"affecting both ways":        {[]string{head, cve(app + "," + said), end(1, 1)}, windows, "does not state what it affects one way"},
		"an application unnamed":     {[]string{head, cve(`"applications":[{"vendor":"v","product":"","versions":[{}]}]`), end(1, 0)}, windows, "its product is empty"},
		"no versions":                {[]string{head, cve(`"applications":[{"vendor":"v","product":"p","versions":[]}]`), end(1, 0)}, windows, "names no versions"},
		"on one of no systems":       {[]string{head, cve(`"applications":[{"vendor":"v","product":"p","runs_on":[[]],"versions":[{}]}]`), end(1, 0)}, windows, "runs on one of no systems"},
		"on a system unnamed":        {[]string{head, cve(`"applications":[{"vendor":"v","product":"p","runs_on":[[{"vendor":"v","product":""}]],"versions":[{}]}]`), end(1, 0)}, windows, "a system it runs on is empty"},
		"on a system of no vendor":   {[]string{head, cve(`"applications":[{"vendor":"v","product":"p","runs_on":[[{"vendor":"","product":"s"}]],"versions":[{}]}]`), end(1, 0)}, windows, "the vendor of a system it runs on is empty"},
		"a system a terminal acts":   {[]string{head, cve(`"applications":[{"vendor":"v","product":"p","runs_on":[[{"vendor":"v","product":"s","version":"1\u001b"}]],"versions":[{}]}]`), end(1, 0)}, windows, "the version of a system it runs on holds a control character"},
		"an edition too long":        {[]string{head, cve(`"applications":[{"vendor":"v","product":"p","edition":"` + strings.Repeat("A", dataset.MaxText+1) + `","versions":[{}]}]`), end(1, 0)}, windows, "its edition is longer"},
		"a software edition acts":    {[]string{head, cve(`"applications":[{"vendor":"v","product":"p","sw_edition":"a\u001bb","versions":[{}]}]`), end(1, 0)}, windows, "its software edition holds a control character"},
		"a target a terminal acts":   {[]string{head, cve(`"applications":[{"vendor":"v","product":"p","target":"a\u001bb","versions":[{}]}]`), end(1, 0)}, windows, "its target holds a control character"},
		"a bound a terminal acts":    {[]string{head, cve(`"applications":[{"vendor":"v","product":"p","versions":[{"before":"1\u001b"}]}]`), end(1, 0)}, windows, "a version of it holds a control character"},
		"a statement with no name":   {[]string{head, cve(`"stated":[{"vendor":"","product":"p"}]`), end(1, 1)}, windows, "its vendor is empty"},
		"a status a terminal acts":   {[]string{head, cve(`"stated":[{"vendor":"v","product":"p","versions":[{"status":"a\u001b"}]}]`), end(1, 1)}, windows, "a version of it holds a control character"},
		"a default too long":         {[]string{head, cve(`"stated":[{"vendor":"v","product":"p","default":"` + strings.Repeat("A", dataset.MaxText+1) + `"}]`), end(1, 1)}, windows, "its default status is longer"},
		"left out, not a CVE":        {[]string{head, cve(app), strings.Replace(unnamed, "CVE-2002-0003", "GHSA-3", 1), end(1, 0)}, windows, "GHSA-3 is not a CVE"},
		"left out, no time":          {[]string{head, cve(app), strings.Replace(unnamed, "2026-11-12T02:00:01Z", "2026", 1), end(1, 0)}, windows, `CVE-2002-0003: its modified time "2026" is not a time`},
		"left out for no reason":     {[]string{head, cve(app), left(`"why":""`), end(1, 0)}, windows, `CVE-2002-0003: it is left out as "", which is no reason Keep gives`},
		"left out for another":       {[]string{head, cve(app), left(`"why":"rejected"`), end(1, 0)}, windows, `it is left out as "rejected"`},
		"unnamed with products":      {[]string{head, cve(app), left(`"why":"unnamed","left_stated":1`), end(1, 0)}, windows, "CVE-2002-0003: it counts 1 products left out of what its source states"},
		"unstated with fewer":        {[]string{head, cve(app), left(`"why":"unstated","left_stated":-1`), end(1, 0)}, windows, "it counts -1 products left out"},
		"left out with more":         {[]string{head, cve(app), left(`"why":"unnamed","vector":"x"`), end(1, 0)}, windows, "line 2 after the header cannot be read"},
	} {
		data := gzipped(t, strings.Join(tt.lines, "\n")+"\n")
		if _, err := (Applications{}).Check(bytes.NewReader(data), tt.host); err == nil || !strings.Contains(err.Error(), tt.says) {
			t.Errorf("%s: checked, %v; want a refusal saying %q", name, err, tt.says)
		}
	}
	if _, err := (Applications{}).Check(strings.NewReader(head), windows); err == nil || !strings.Contains(err.Error(), "not NVD's data kept") {
		t.Errorf("data that is not compressed was checked, %v", err)
	}
	whole := gzipped(t, head+"\n"+cve(app)+"\n"+end(1, 0)+"\n")
	if _, err := (Applications{}).Check(bytes.NewReader(append(slices.Clone(whole), 'x')), windows); err == nil || !strings.Contains(err.Error(), "data follows the kept NVD data") {
		t.Errorf("data with a byte after it was checked, %v", err)
	}
}

const (
	// later is when the second modified feed of the tests was written, a
	// day after the first, and the CVEs below are what it gives otherwise
	// than the copy kept from sound holds them: bugzilla changed, system now
	// naming an application, rocket rejected, plugin naming none, and two
	// CVEs the copy does not hold, one of them rejected.
	later         = "2003-12-10T20:00:08-05:00"
	bugzillaLater = `{"cve":{"id":"CVE-1999-0001","published":"2002-01-02T03:04:05.678","lastModified":"2026-12-11T02:00:01.5",` +
		`"configurations":[{"nodes":[{"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:mozilla:bugzilla:9:*:*:*:*:*:*:*"}]}]}]}}`
	systemNamed = `{"cve":{"id":"CVE-2002-0002","published":"2002-01-02T03:04:05.678","lastModified":"2026-12-11T03:00:00",` +
		`"configurations":[{"nodes":[{"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:acme:tool:1.0:*:*:*:*:*:*:*"}]}]}]}}`
	rocketRejected = `{"cve":{"id":"CVE-2003-0004","published":"2003-01-02T03:04:05","lastModified":"2026-12-11T00:00:00","vulnStatus":"Rejected"}}`
	pluginUnnamed  = `{"cve":{"id":"CVE-2003-0006","published":"2002-01-02T03:04:05.678","lastModified":"2026-12-11T04:00:00",` +
		`"configurations":[{"nodes":[{"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:o:microsoft:windows:*:*:*:*:*:*:*:*"}]}]}]}}`
	newer = `{"cve":{"id":"CVE-2004-0011","published":"2026-12-11T01:00:00","lastModified":"2026-12-11T02:00:00",` +
		`"configurations":[{"nodes":[{"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:acme:balloon:2.0:*:*:*:*:*:*:*"}]}]}]}}`
	newerRejected = `{"cve":{"id":"CVE-2004-0012","published":"2026-12-11T01:00:00","lastModified":"2026-12-11T02:00:00","vulnStatus":"Rejected"}}`

	keptBugzillaLater = `{"id":"CVE-1999-0001","published":"2002-01-02T03:04:05Z","modified":"2026-12-11T02:00:01Z",` +
		`"applications":[{"vendor":"mozilla","product":"bugzilla","versions":[{"version":"9"}]}],"as_modified":true}`
	keptSystemNamed = `{"id":"CVE-2002-0002","published":"2002-01-02T03:04:05Z","modified":"2026-12-11T03:00:00Z",` +
		`"applications":[{"vendor":"acme","product":"tool","versions":[{"version":"1.0"}]}],"as_modified":true}`
	keptNewer = `{"id":"CVE-2004-0011","published":"2026-12-11T01:00:00Z","modified":"2026-12-11T02:00:00Z",` +
		`"applications":[{"vendor":"acme","product":"balloon","versions":[{"version":"2.0"}]}],"as_modified":true}`
	leftPlugin = `{"left":{"id":"CVE-2003-0006","modified":"2026-12-11T04:00:00Z","why":"unnamed"}}`
)

// heldAs is a copy held that reads as data.
func heldAs(data []byte) dataset.Held {
	return func(consume func(io.Reader) error) error { return consume(bytes.NewReader(data)) }
}

// keptFrom is what Keep keeps from fetched.
func keptFrom(t *testing.T, fetched dataset.Fetched) []byte {
	t.Helper()
	var out bytes.Buffer
	if err := (Applications{}).Keep(fetched, windows, &out); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

// over is fetched with held, the copy held as its refresh began.
func over(fetched dataset.Fetched, held []byte) dataset.Fetched {
	fetched.Held = heldAs(held)
	return fetched
}

// A refresh over a copy current to a modified feed written no more than
// seven days before fetches the modified feed alone, and what is kept is
// that copy with each CVE the feed gives otherwise in place of the one held:
// a kept one changed, one left out that now names an application, one kept
// that is now rejected or names none, each where the held one was, and a CVE
// the copy did not hold after them. A CVE the feed gives as it is held, and
// one it does not give, stays as it was. The header states the feed it is
// now current to and when every feed was read, the closing line what the
// refresh did, and the note both, in counts. Its CVEs and counts are those
// a fetch of every feed at the later state keeps.
func TestApplicationsKeptCurrent(t *testing.T) {
	held := keptFrom(t, sound(t))
	modified := changes(t, newerRejected, newer, kiteChanged, nothing, bugzillaLater, systemNamed, rocketRejected, pluginUnnamed)
	sum := sumOf(expanded(t, modified.data))
	ofYear := strings.Replace(metaFile(yearStamped, strings.Repeat("0C", 32)), "gzSize:5348604", "gzSize:19000000", 1)
	if feeds, err := listFeeds(strings.NewReader(metaFile(later, sum)+ofYear), heldAs(held), nil); err != nil || !slices.Equal(feeds.Pages, []string{modifiedFeed}) || feeds.Size != 5348604 {
		t.Fatalf("over the copy held the feeds are %q, of %d bytes, %v", feeds.Pages, feeds.Size, err)
	}
	unsized := strings.Replace(metaFile(later, sum), "gzSize:5348604\r\n", "", 1)
	if feeds, err := listFeeds(strings.NewReader(unsized+ofYear), heldAs(held), nil); err != nil || !slices.Equal(feeds.Pages, []string{modifiedFeed}) || feeds.Size != 0 {
		t.Fatalf("with no size stated the feeds are %q, of %d bytes, %v", feeds.Pages, feeds.Size, err)
	}
	current := keptFrom(t, over(refreshAt(later, sum, true, modified), held))
	head := `{"format":5,"feed":{"written":"` + later + `","sha256":"` + strings.ToLower(sum) + `"},"whole":{"written":"` + stamped + `"}}`
	end := `{"end":{"records":5,"by_source":0,"modified":5,"unnamed":1,"unstated":1,"left_stated":1},` +
		`"refresh":{"over":"` + stamped + `","given":8,"same":2,"replaced":1,"added":2,"removed":2,"not_kept":1,"untouched":1}}`
	want := head + "\n" + keptBugzillaLater + "\n" + keptSystemNamed + "\n" + leftNothing + "\n" + leftPlugin + "\n" +
		with(keptKiteChanged, `"as_modified":true`) + "\n" + with(keptFresh, `"as_modified":true`) + "\n" + keptNewer + "\n" + end + "\n"
	if got := expanded(t, current); got != want {
		t.Fatalf("kept\n%s\nwant\n%s", got, want)
	}
	facts, err := Applications{}.Check(bytes.NewReader(current), windows)
	note := "NVD's CVEs of applications, 5 of them; " +
		"kept current from the feed of modified CVEs over the copy of the feed written 2003-12-09T20:00:08-05:00: of the 8 CVEs it gives, " +
		"2 were already held as it gives them, 1 replaced one kept, 2 were added, 2 kept before are no longer, rejected or naming no application now, " +
		"and 1 are not kept, before or now; 1 other CVEs kept were left as they were; " +
		"5 as a feed of modified CVEs gave them since every yearly feed was read, with the feed written 2003-12-09T20:00:08-05:00; " +
		"1 left out, their configurations naming no application; 1 left out, with no configuration and no product their source states that can be kept; " +
		"1 products a source states left out, with no vendor or name or with text that cannot be kept"
	if err != nil || facts.Version != "feed of modified CVEs written "+later || facts.Note != note || !facts.Date.Equal(time.Date(2026, 12, 11, 3, 0, 0, 0, time.UTC)) {
		t.Errorf("checked as %+v, %v", facts, err)
	}

	// A refresh over that copy in turn, of a feed that gives a CVE left out
	// that has changed and is left out still, and one neither held nor kept:
	// the first is left out as the feed gives it, and what the refresh did
	// is counted over the feed the copy was current to.
	const latest = "2003-12-11T20:00:08-05:00"
	again := changes(t, newerRejected, strings.Replace(nothing, "2026-11-12T02:00:01.5", "2026-12-12T02:00:01", 1))
	againSum := sumOf(expanded(t, again.data))
	wantAgain := strings.Split(want, "\n")
	wantAgain[0] = `{"format":5,"feed":{"written":"` + latest + `","sha256":"` + strings.ToLower(againSum) + `"},"whole":{"written":"` + stamped + `"}}`
	wantAgain[3] = strings.Replace(leftNothing, "2026-11-12T02:00:01Z", "2026-12-12T02:00:01Z", 1)
	wantAgain[8] = `{"end":{"records":5,"by_source":0,"modified":5,"unnamed":1,"unstated":1,"left_stated":1},` +
		`"refresh":{"over":"` + later + `","given":2,"same":0,"replaced":0,"added":0,"removed":0,"not_kept":2,"untouched":5}}`
	if got := expanded(t, keptFrom(t, over(refreshAt(latest, againSum, true, again), current))); got != strings.Join(wantAgain, "\n") {
		t.Errorf("kept over the copy kept current\n%s\nwant\n%s", got, strings.Join(wantAgain, "\n"))
	}

	// A fetch of every feed at the later state: the yearly feeds as they
	// were, and a modified feed that gives every change since they were
	// written.
	every := changes(t, freshRejected, fresh, kiteChanged, sledRejected, newerRejected, newer, nothing, bugzillaLater, systemNamed, rocketRejected, pluginUnnamed)
	whole := refreshAt(later, sumOf(expanded(t, every.data)), true,
		part{yearFeed(2002), gzipped(t, feed("2026-12-08T03:00:06.1319957", bugzilla, system, withdrawn))},
		part{yearFeed(2003), gzipped(t, feed("2026-12-01T03:00:00.1234567", rocket, nothing, plugin, sled, kite))}, every)
	lines := func(kept []byte) (cves []string, counts string) {
		all := strings.Split(strings.TrimSuffix(expanded(t, kept), "\n"), "\n")
		cves = slices.Sorted(slices.Values(all[1 : len(all)-1]))
		counts, _, _ = strings.Cut(strings.TrimSuffix(all[len(all)-1], "}"), `,"refresh"`)
		return cves, strings.TrimSuffix(counts, "}")
	}
	gotCVEs, gotCounts := lines(current)
	wantCVEs, wantCounts := lines(keptFrom(t, whole))
	if !slices.Equal(gotCVEs, wantCVEs) || gotCounts != wantCounts {
		t.Errorf("kept current:\n%s\n%s\na fetch of every feed keeps:\n%s\n%s", strings.Join(gotCVEs, "\n"), gotCounts, strings.Join(wantCVEs, "\n"), wantCounts)
	}
}

// Where the modified feed's META file states the feed the copy held is
// current to, no feed is fetched and the copy is kept as it is, byte for
// byte.
func TestApplicationsKeptAsHeld(t *testing.T) {
	held := keptFrom(t, sound(t))
	sum := sumOf(expanded(t, changes(t, freshRejected, fresh, kiteChanged, bugzillaBefore, sledRejected).data))
	metas := metaFile(stamped, sum) + metaFile(yearStamped, strings.Repeat("0C", 32))
	if feeds, err := listFeeds(strings.NewReader(metas), heldAs(held), nil); err != nil || len(feeds.Pages) != 0 || feeds.Size != 0 {
		t.Fatalf("over a copy current to the feed the feeds are %q, of %d bytes, %v", feeds.Pages, feeds.Size, err)
	}
	if got := keptFrom(t, over(refreshOf(sum, true), held)); !bytes.Equal(got, held) {
		t.Errorf("kept %d bytes that are not the %d held", len(got), len(held))
	}
}

// The feeds a refresh fetches are chosen over the copy held: every feed
// where none is held, where the one held is of the form before, cannot be
// read, or could not be read whole, and where it is current to a feed
// written more than seven days before, each with why, which what is kept
// states in its header and its note; the modified feed alone to the second
// within seven days; and a modified feed written before the one the copy is
// current to is refused.
func TestApplicationsFeedsAreChosenOverTheCopyHeld(t *testing.T) {
	held := keptFrom(t, sound(t))
	none := changes(t)
	sum := sumOf(expanded(t, none.data))
	year := part{yearFeed(2002), gzipped(t, feed("2026-12-08T03:00:06", bugzilla))}
	years := []part{year, {yearFeed(2003), gzipped(t, feed("2026-12-08T03:00:06", rocket))}}
	damaged := func(consume func(io.Reader) error) error {
		return errors.Join(consume(bytes.NewReader(held)), errors.New("the checksum disagrees"))
	}
	for name, tt := range map[string]struct {
		written string
		held    dataset.Held
		whole   bool
		why     string
		says    string
	}{
		"no copy held":          {"2003-12-10T20:00:08-05:00", nil, true, "none", "no copy being held"},
		"the form before":       {"2003-12-10T20:00:08-05:00", heldAs(gzipped(t, `{"format":2}`+"\n")), true, "unread", "the copy held being in an earlier form or unreadable"},
		"a copy that is none":   {"2003-12-10T20:00:08-05:00", heldAs([]byte("done")), true, "unread", "the copy held being in an earlier form or unreadable"},
		"a copy not read whole": {"2003-12-10T20:00:08-05:00", damaged, true, "unread", "the copy held being in an earlier form or unreadable"},
		"seven days and more":   {"2003-12-16T20:00:09-05:00", heldAs(held), true, "older", "the copy held being of a feed written more than 7 days before"},
		"seven days":            {"2003-12-16T20:00:08-05:00", heldAs(held), false, "", ""},
		"the same second":       {stamped, heldAs(held), false, "", ""},
	} {
		metas := metaFile(tt.written, sum) + metaFile(yearStamped, strings.Repeat("0C", 32))
		feeds, err := listFeeds(strings.NewReader(metas), tt.held, nil)
		want := []string{modifiedFeed}
		if tt.whole {
			want = []string{yearFeed(2002), yearFeed(2003), modifiedFeed}
		}
		if err != nil || !slices.Equal(feeds.Pages, want) || (feeds.Size != 0) == tt.whole {
			t.Errorf("%s: the feeds are %q, of %d bytes, %v; want %q", name, feeds.Pages, feeds.Size, err, want)
		}
		if !tt.whole {
			continue
		}
		fetched := refreshAt(tt.written, sum, true, append(slices.Clone(years), none)...)
		fetched.Held = tt.held
		kept := keptFrom(t, fetched)
		head, _, _ := strings.Cut(expanded(t, kept), "\n")
		if want := `"whole":{"written":"` + tt.written + `","why":"` + tt.why + `"}}`; !strings.HasSuffix(head, want) {
			t.Errorf("%s: the header is %s, want it to end %s", name, head, want)
		}
		facts, err := Applications{}.Check(bytes.NewReader(kept), windows)
		if want := "; kept from every yearly feed and the feed of modified CVEs, " + tt.says; err != nil || !strings.Contains(facts.Note, want) {
			t.Errorf("%s: the note is %q, %v; want it to say %q", name, facts.Note, err, want)
		}
	}
	before := metaFile("2003-12-09T20:00:07-05:00", sum) + metaFile(yearStamped, strings.Repeat("0C", 32))
	if feeds, err := listFeeds(strings.NewReader(before), heldAs(held), nil); err == nil ||
		!strings.Contains(err.Error(), "written at 2003-12-09T20:00:07-05:00, before the one the copy held is current to, written at 2003-12-09T20:00:08-05:00") {
		t.Errorf("a feed written before the copy's gave %q, %v", feeds.Pages, err)
	}
}

// Keeping a copy current refuses feeds that are not those the copy held
// calls for, a modified feed that is not the one its META file states or
// that gives a CVE twice, a CVE of it that cannot be kept, a copy held that
// is not the one the feeds were chosen over, cannot be read through, or
// could not be read whole, and feeds that leave no CVE.
func TestApplicationsKeptCurrentRefuses(t *testing.T) {
	held := keptFrom(t, sound(t))
	year := part{yearFeed(2002), gzipped(t, feed("2026-12-08T03:00:06", bugzilla))}
	modified := changes(t, bugzillaLater)
	sum := sumOf(expanded(t, modified.data))
	first := sumOf(expanded(t, changes(t, freshRejected, fresh, kiteChanged, bugzillaBefore, sledRejected).data))
	cutShort := gzipped(t, strings.Join(strings.Split(expanded(t, held), "\n")[:3], "\n")+"\n")
	another := keptFrom(t, over(refreshAt(later, sum, true, modified), held))
	turns := 0
	changing := func(consume func(io.Reader) error) error {
		if turns++; turns > 1 {
			return consume(bytes.NewReader(another))
		}
		return consume(bytes.NewReader(held))
	}
	failing, reads := errors.New("the checksum disagrees"), 0
	damaged := func(consume func(io.Reader) error) error {
		if reads++; reads > 1 {
			return errors.Join(consume(bytes.NewReader(held)), failing)
		}
		return consume(bytes.NewReader(held))
	}
	all := changes(t, rocketRejected, pluginUnnamed, sledRejected,
		`{"cve":{"id":"CVE-2003-0010","published":"2002-01-02T03:04:05.678","lastModified":"2026-12-11T03:00:00","vulnStatus":"Rejected"}}`,
		`{"cve":{"id":"CVE-2004-0008","published":"2026-12-09T01:00:00","lastModified":"2026-12-11T02:00:00","vulnStatus":"Rejected"}}`,
		strings.Replace(bugzillaLater, `"lastModified"`, `"vulnStatus":"Rejected","lastModified"`, 1))
	current := func(m part) dataset.Fetched {
		return over(refreshAt(later, sumOf(expanded(t, m.data)), true, m), held)
	}
	withHeld := func(fetched dataset.Fetched, held dataset.Held) dataset.Fetched {
		fetched.Held = held
		return fetched
	}
	for name, tt := range map[string]struct {
		fetched dataset.Fetched
		says    string
	}{
		"every feed over a recent copy":  {over(refreshAt(later, sum, false, year, modified), held), "the feeds fetched are not NVD's feed of modified CVEs alone, which the copy held is kept current from"},
		"no feed over a recent copy":     {over(refreshAt(later, sum, true), held), "the feeds fetched are not NVD's feed of modified CVEs alone"},
		"a feed over a current copy":     {over(refreshOf(first, true, modified), held), "the feeds fetched are not none, where the copy held is current to NVD's feed of modified CVEs"},
		"the modified feed, none held":   {refreshAt(later, sum, true, modified), "the feeds fetched are not NVD's yearly feeds from 2002 to 2003 and then its feed of modified CVEs"},
		"not the feed stated":            {over(refreshAt(later, sumOf("another feed"), true, modified), held), "NVD's feed of modified CVEs is not the feed its META file states"},
		"a CVE twice":                    {current(changes(t, bugzillaLater, bugzillaLater)), "CVE-1999-0001 is in the feed twice"},
		"a CVE held that cannot be kept": {current(changes(t, strings.Replace(bugzillaLater, "cpe:2.3", "cpe:2.2", 1))), "CVE-1999-0001: its criteria"},
		"a new CVE that cannot be kept":  {current(changes(t, strings.Replace(newer, "cpe:2.3", "cpe:2.2", 1))), "CVE-2004-0011: its criteria"},
		"a copy held cut short":          {withHeld(refreshAt(later, sum, true, modified), heldAs(cutShort)), "the NVD data kept ends without the counts that close it"},
		"another copy than was chosen":   {withHeld(refreshAt(later, sum, true, modified), changing), "the copy held is not the one the feeds were chosen over"},
		"a copy not read whole":          {withHeld(refreshAt(later, sum, true, modified), damaged), "the checksum disagrees"},
		"no CVE left":                    {current(all), "hold no CVE of an application"},
	} {
		if err := (Applications{}).Keep(tt.fetched, windows, io.Discard); err == nil || !strings.Contains(err.Error(), tt.says) {
			t.Errorf("%s: kept, %v; want a refusal saying %q", name, err, tt.says)
		}
	}
}
