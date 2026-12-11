// internal/dataset/nvd/applications_test.go

package nvd

import (
	"bytes"
	"compress/gzip"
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
		`"metrics":{"cvssMetricV31":[{"cvssData":{"vectorString":"CVSS:3.1/AV:N"}}]},` +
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
	keptBugzilla = `{"id":"CVE-1999-0001","published":"2002-01-02T03:04:05Z","modified":"2026-11-12T02:00:01Z","vector":"CVSS:3.1/AV:N",` +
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
	keptEnd = `{"end":{"records":5,"by_source":1,"modified":2,"unnamed":1,"unstated":1,"left_stated":3,"undescribed":1,"written":"2026-12-09T20:00:06"}}`
)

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

// fetched is parts as a fetch from the modified feed's listing writes them.
func fetched(parts ...part) dataset.Fetched {
	var all []byte
	var at []dataset.Part
	for _, p := range parts {
		at = append(at, dataset.Part{URL: p.from, Offset: int64(len(all)), Size: int64(len(p.data))})
		all = append(all, p.data...)
	}
	return dataset.Fetched{Data: bytes.NewReader(all), Size: int64(len(all)), From: dataset.Place{URL: modifiedFeed}, Parts: at}
}

// changes is the modified feed, written at stamp, that holds entries.
func changes(t *testing.T, stamp string, entries ...string) part {
	t.Helper()
	return part{modifiedFeed, gzipped(t, feed(stamp, entries...))}
}

// sound is the feeds of 2002 and 2003 that hold the CVEs above, and the
// modified feed after them.
func sound(t *testing.T) dataset.Fetched {
	t.Helper()
	return fetched(
		part{yearFeed(2002), gzipped(t, feed("2026-12-08T03:00:06.1319957", bugzilla, system, withdrawn))},
		part{yearFeed(2003), gzipped(t, feed("2026-12-01T03:00:00.1234567", rocket, nothing, plugin, sled, kite))},
		changes(t, "2026-12-09T20:00:06.5774847", freshRejected, fresh, kiteChanged, bugzillaBefore, sledRejected))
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

// The dataset is of Windows and macOS hosts alone, fetched from NVD's
// modified feed, whose listing names a yearly feed for each year from 2002 to
// the year the newest of its CVEs was published in and then the modified
// feed itself, which is also the second address of the newest year's alone,
// under NVD's terms.
func TestApplicationsOrigin(t *testing.T) {
	d := Applications{}
	if d.ID() != "nvd-applications" || !dataset.ValidID(d.ID()) || !d.AppliesTo(windows) || !d.AppliesTo(mac) || d.AppliesTo(linux) || d.AppliesTo(nil) {
		t.Errorf("%s applies to Windows %t, macOS %t, Linux %t", d.ID(), d.AppliesTo(windows), d.AppliesTo(mac), d.AppliesTo(linux))
	}
	o := d.Origin(windows)
	if o.URL != "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-modified.json.gz" || o.License != License || o.Attribution != Attribution ||
		o.Pages == nil || o.Pages.MaxBytes != maxModified || o.Pages.MaxPages != maxFeeds || d.MaxBytes() != maxKept || d.FetchMaxBytes() != maxFetched {
		t.Fatalf("the origin is %+v", o)
	}
	old := `{"cve":{"id":"CVE-2003-0001","published":"2003-05-01T00:00:00","lastModified":"2026-12-01T00:00:00"}}`
	newest := `{"cve":{"id":"CVE-2005-0001","published":"2004-12-31T23:59:59.999","lastModified":"2026-12-01T00:00:00"}}`
	feeds, err := o.Pages.List(bytes.NewReader(gzipped(t, feed("2026-12-09T20:00:06", newest, old))), nil)
	want := []string{
		"https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-2002.json.gz",
		"https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-2003.json.gz",
		"https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-2004.json.gz",
		"https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-modified.json.gz",
	}
	if err != nil || !slices.Equal(feeds, want) {
		t.Errorf("listed %q, %v; want %q", feeds, err, want)
	}
	if newest, older := o.Pages.Otherwise(yearFeed(2004)), o.Pages.Otherwise(yearFeed(2003)); newest != o.URL || older != "" {
		t.Errorf("the second address of the newest year's feed is %q, and of an older %q", newest, older)
	}
	for name, tt := range map[string]struct {
		listing []byte
		says    string
	}{
		"not gzip":           {[]byte(feed("2026-12-09T20:00:06", old)), "not a feed of NVD's"},
		"no CVE":             {gzipped(t, feed("2026-12-09T20:00:06")), "holds no CVE published since"},
		"a CVE with no time": {gzipped(t, feed("2026-12-09T20:00:06", `{"cve":{"id":"CVE-2003-0001"}}`)), "CVE-2003-0001: its published time"},
		"cut short":          {gzipped(t, feed("2026-12-09T20:00:06", old))[:40], "not a feed of NVD's: unexpected EOF"},
		"followed by more":   {append(gzipped(t, feed("2026-12-09T20:00:06", old)), 'x'), "data follows NVD's feed of modified CVEs"},
	} {
		if _, err := o.Pages.List(bytes.NewReader(tt.listing), nil); err == nil || !strings.Contains(err.Error(), tt.says) {
			t.Errorf("%s: listed, %v; want a refusal saying %q", name, err, tt.says)
		}
	}
}

// A feed gives each CVE it holds and when it was written; one in another
// form, of another version, that does not hold the CVEs it counts, lists them
// twice, states no time, or is followed by text is refused, and an error of
// the reader's own is returned as it is.
func TestReadFeed(t *testing.T) {
	var ids []string
	written, err := readFeed(strings.NewReader(feed("2026-12-08T03:00:06.1319957", system, withdrawn)), func(c CVE) error {
		ids = append(ids, c.ID+" "+c.Status)
		return nil
	})
	if err != nil || !slices.Equal(ids, []string{"CVE-2002-0002 ", "CVE-2002-0003 Rejected"}) || !written.Equal(time.Date(2026, 12, 8, 3, 0, 6, 131995700, time.UTC)) {
		t.Fatalf("read %q, written %v, %v", ids, written, err)
	}
	for name, tt := range map[string]struct{ feed, says string }{
		"an array":         {`[]`, "not a feed of NVD's"},
		"another form":     {`{"totalResults":0,"format":"CVE","version":"2.0","timestamp":"2026-12-08T03:00:06","vulnerabilities":[]}`, `in form "CVE", version "2.0"`},
		"another version":  {`{"totalResults":0,"format":"NVD_CVE","version":"3.0","timestamp":"2026-12-08T03:00:06","vulnerabilities":[]}`, `version "3.0"`},
		"fewer than count": {`{"totalResults":2,"format":"NVD_CVE","version":"2.0","timestamp":"2026-12-08T03:00:06","vulnerabilities":[` + system + `]}`, "holds 1 CVEs, which is not the count it states"},
		"no count":         {`{"format":"NVD_CVE","version":"2.0","timestamp":"2026-12-08T03:00:06","vulnerabilities":[]}`, "not the count it states"},
		"no CVEs listed":   {`{"totalResults":0,"format":"NVD_CVE","version":"2.0","timestamp":"2026-12-08T03:00:06"}`, "not the count it states"},
		"listed twice":     {`{"totalResults":0,"format":"NVD_CVE","version":"2.0","vulnerabilities":[],"vulnerabilities":[]}`, "lists its CVEs twice"},
		"no time":          {`{"totalResults":0,"format":"NVD_CVE","version":"2.0","vulnerabilities":[]}`, "which is not a time"},
		"a CVE not one":    {`{"totalResults":1,"format":"NVD_CVE","version":"2.0","timestamp":"2026-12-08T03:00:06","vulnerabilities":[7]}`, "CVE 1 of the feed cannot be read"},
		"text after":       {feed("2026-12-08T03:00:06") + `{}`, "text follows the feed"},
		"cut short":        {feed("2026-12-08T03:00:06", system)[:120], "not a feed of NVD's"},
	} {
		if _, err := readFeed(strings.NewReader(tt.feed), func(CVE) error { return nil }); err == nil || !strings.Contains(err.Error(), tt.says) {
			t.Errorf("%s: read, %v; want a refusal saying %q", name, err, tt.says)
		}
	}
	stop := io.ErrClosedPipe
	if _, err := readFeed(strings.NewReader(feed("2026-12-08T03:00:06", system)), func(CVE) error { return stop }); err != stop {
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
	file := func(written, sum string) string {
		return "lastModifiedDate:" + written + "\r\nsize:69518602\r\nzipSize:5348748\r\ngzSize:5348604\r\nsha256:" + sum + "\r\n"
	}
	first, second := strings.Repeat("AB", 32), strings.Repeat("0c", 32)
	got, err := readMetas(strings.NewReader(file("2026-12-10T10:00:08-05:00", first) + file("2026-12-10T03:01:40-05:00", second)))
	if err != nil || len(got) != 2 {
		t.Fatalf("read %+v, %v", got, err)
	}
	eastern := time.FixedZone("", -5*60*60)
	for i, want := range []meta{
		{time.Date(2026, 12, 10, 10, 0, 8, 0, eastern), strings.Repeat("ab", 32)},
		{time.Date(2026, 12, 10, 3, 1, 40, 0, eastern), second},
	} {
		_, offset := got[i].written.Zone()
		if !got[i].written.Equal(want.written) || offset != -5*60*60 || got[i].sha256 != want.sha256 {
			t.Errorf("file %d read as %+v, want %+v", i+1, got[i], want)
		}
	}
	if got, err := readMetas(strings.NewReader("lastModifiedDate:2026-12-10T15:00:08Z\nsha256:" + second)); err != nil || len(got) != 1 || got[0].sha256 != second {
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
		"no SHA-256":           {"lastModifiedDate:2026-12-10T10:00:08-05:00\r\nsize:7\r\n", "written at 2026-12-10T10:00:08-05:00 states no SHA-256"},
		"none in the first":    {"lastModifiedDate:2026-12-10T10:00:08-05:00\r\n" + file("2026-12-10T03:01:40-05:00", second), "written at 2026-12-10T10:00:08-05:00 states no SHA-256"},
		"files run together":   {strings.TrimSuffix(file("2026-12-10T10:00:08-05:00", first), "\r\n") + file("2026-12-10T03:01:40-05:00", second), "which is none or a second one"},
	} {
		if got, err := readMetas(strings.NewReader(tt.files)); err == nil || !strings.Contains(err.Error(), tt.says) {
			t.Errorf("%s: read %+v, %v; want a refusal saying %q", name, got, err, tt.says)
		}
	}
}

// Keep writes a header, each CVE of an application a line, and the counts
// that close them: an application NVD marks vulnerable, each edition and
// target of it apart, with each differing span of its versions once, and not
// a product it runs with, an operating system, or what the CVE's source
// states; a CVE with no configuration by the products its source states,
// less those that cannot be kept; and not a rejected CVE, one whose
// configurations name no application, or one with nothing that can be kept.
// A CVE the modified feed gives as changed later is kept as that feed gives
// it, whole, and one it gives as changed no later as its year's feed does;
// one it gives as since rejected is not kept, and one no yearly feed holds is
// kept last. Check reads it back as NVD's data of the newest feed, dated by
// its newest change, on Windows and on macOS.
func TestApplicationsKeepAndCheck(t *testing.T) {
	var kept bytes.Buffer
	if err := (Applications{}).Keep(sound(t), windows, &kept); err != nil {
		t.Fatal(err)
	}
	want := `{"format":1}` + "\n" + keptBugzilla + "\n" + keptRocket + "\n" + keptPlugin + "\n" + keptKiteChanged + "\n" + keptFresh + "\n" + keptEnd + "\n"
	if got := expanded(t, kept.Bytes()); got != want {
		t.Fatalf("kept\n%s\nwant\n%s", got, want)
	}
	for _, host := range []*osfingerprint.OSInfo{windows, mac} {
		facts, err := Applications{}.Check(bytes.NewReader(kept.Bytes()), host)
		note := "NVD's CVEs of applications, 5 of them, 1 by what their own source states they affect, NVD stating no configuration of them; " +
			"2 as NVD's feed of modified CVEs gives them, changed or published since their year's feed was written; " +
			"1 left out, their configurations naming no application; 1 left out, with no configuration and no product their source states that can be kept; " +
			"3 products a source states left out, with no vendor or name or with text that cannot be kept; " +
			"1 record is kept without its description, which holds a character a terminal would act on"
		if err != nil || !facts.Date.Equal(time.Date(2026, 12, 9, 3, 0, 0, 0, time.UTC)) || !facts.NewestPublished.IsZero() ||
			facts.Version != "feeds written 2026-12-09T20:00:06" || facts.Note != note {
			t.Errorf("%s: checked as %+v, %v", host.OS, facts, err)
		}
	}
}

// Where NVD has not written the newest year's feed, the modified feed is
// fetched in its place, and its CVEs are kept once, as the modified feed
// after it gives them.
func TestApplicationsKeepWhereTheNewestYearHasNoFeed(t *testing.T) {
	var kept bytes.Buffer
	err := Applications{}.Keep(fetched(
		part{yearFeed(2002), gzipped(t, feed("2026-12-08T03:00:06", bugzilla))},
		changes(t, "2026-12-09T20:00:06", rocket, fresh),
		changes(t, "2026-12-09T20:00:06", rocket, fresh)), mac, &kept)
	if err != nil {
		t.Fatal(err)
	}
	end := `{"end":{"records":3,"by_source":1,"modified":2,"unnamed":0,"unstated":0,"left_stated":2,"written":"2026-12-09T20:00:06"}}`
	if got, want := expanded(t, kept.Bytes()), `{"format":1}`+"\n"+keptBugzilla+"\n"+keptRocket+"\n"+keptFresh+"\n"+end+"\n"; got != want {
		t.Errorf("kept\n%s\nwant\n%s", got, want)
	}
}

// Keep refuses a host the dataset is not for, a download from anywhere but
// the modified feed's listing, parts that do not end with the modified feed
// after a yearly feed, a part that is not its year's feed, the modified feed
// in the place of any year but the newest, a CVE in two yearly feeds or
// twice in the modified feed, an identifier that is no CVE, a time that is
// none in either, a CPE name that is none or that holds text that cannot be
// kept, a feed that is cut short or not a feed, and feeds that hold no CVE of
// an application.
func TestApplicationsKeepRefuses(t *testing.T) {
	year := func(y int, entries ...string) part {
		return part{yearFeed(y), gzipped(t, feed("2026-12-08T03:00:06", entries...))}
	}
	match := func(id, criteria string) string {
		return `{"cve":{"id":"` + id + `",` + times + `"configurations":[{"nodes":[{"cpeMatch":[{"vulnerable":true,"criteria":"` + criteria + `"}]}]}]}}`
	}
	none := changes(t, "2026-12-09T20:00:06")
	elsewhere := sound(t)
	elsewhere.From.URL = api
	cut := gzipped(t, feed("2026-12-08T03:00:06", bugzilla))
	for name, tt := range map[string]struct {
		fetched dataset.Fetched
		host    *osfingerprint.OSInfo
		says    string
	}{
		"a Linux host":               {sound(t), linux, "nvd-applications is for Windows and macOS hosts"},
		"from elsewhere":             {elsewhere, windows, "which is not NVD's feeds"},
		"no part":                    {fetched(), windows, "does not end with NVD's feed of modified CVEs after its yearly feeds"},
		"the modified feed alone":    {fetched(none), windows, "does not end with NVD's feed of modified CVEs after its yearly feeds"},
		"no modified feed":           {fetched(year(2002, bugzilla), year(2003, rocket)), windows, "does not end with NVD's feed of modified CVEs"},
		"a year out of place":        {fetched(year(2003, bugzilla), none), windows, "part 1 came from " + yearFeed(2003) + ", which is not NVD's feed of 2002"},
		"the modified feed too soon": {fetched(none, year(2003, rocket), none), windows, "which is not NVD's feed of 2002"},
		"a CVE in two feeds":         {fetched(year(2002, bugzilla), year(2003, bugzilla), none), windows, "NVD's feed of 2003: CVE-1999-0001 is in two feeds"},
		"a CVE twice in one feed":    {fetched(year(2002, bugzilla, bugzilla), none), windows, "NVD's feed of 2002: CVE-1999-0001 is in two feeds"},
		"twice in the modified feed": {fetched(year(2002, bugzilla), changes(t, "2026-12-09T20:00:06", fresh, fresh)), windows, "NVD's feed of modified CVEs: CVE-2004-0008 is in the feed twice"},
		"not a CVE":                  {fetched(year(2002, match("CVE-1", "cpe:2.3:a:v:p:*:*:*:*:*:*:*:*")), none), windows, "CVE-1 is not a CVE"},
		"not a CVE, modified":        {fetched(year(2002, bugzilla), changes(t, "2026-12-09T20:00:06", match("CVE-1", "cpe:2.3:a:v:p:*:*:*:*:*:*:*:*"))), windows, "NVD's feed of modified CVEs: CVE-1 is not a CVE"},
		"no time":                    {fetched(year(2002, `{"cve":{"id":"CVE-2002-0001"}}`), none), windows, "CVE-2002-0001: its published time"},
		"no time, modified":          {fetched(year(2002, bugzilla), changes(t, "2026-12-09T20:00:06", `{"cve":{"id":"CVE-2002-0001"}}`)), windows, "NVD's feed of modified CVEs: CVE-2002-0001: its published time"},
		"no time where it changed":   {fetched(year(2002, `{"cve":{"id":"CVE-2003-0010"}}`), changes(t, "2026-12-09T20:00:06", kiteChanged)), windows, "NVD's feed of 2002: CVE-2003-0010: its published time"},
		"not a CPE name":             {fetched(year(2002, match("CVE-2002-0001", "cpe:2.3:a:v:p:*:*:*:*:*:*:*")), none), windows, "CVE-2002-0001: its criteria"},
		"an older CPE name":          {fetched(year(2002, match("CVE-2002-0001", "cpe:2.2:a:v:p:*:*:*:*:*:*:*:*")), none), windows, "is not a CPE 2.3 name"},
		"a vendor that is none":      {fetched(year(2002, match("CVE-2002-0001", "cpe:2.3:a::p:*:*:*:*:*:*:*:*")), none), windows, "CVE-2002-0001: its vendor is empty"},
		"a version a terminal reads": {fetched(year(2002, match("CVE-2002-0001", `cpe:2.3:a:v:p:1\u001b0:*:*:*:*:*:*:*`)), none), windows, "a version of it holds a control character"},
		"cut short":                  {fetched(part{yearFeed(2002), cut[:len(cut)-6]}, none), windows, "NVD's feed of 2002"},
		"not gzip":                   {fetched(part{yearFeed(2002), []byte(feed("2026-12-08T03:00:06", bugzilla))}, none), windows, "NVD's feed of 2002"},
		"followed by more":           {fetched(part{yearFeed(2002), append(slices.Clone(cut), 'x')}, none), windows, "data follows NVD's feed of 2002"},
		"modified followed by more":  {fetched(year(2002, bugzilla), part{modifiedFeed, append(slices.Clone(cut), 'x')}), windows, "data follows NVD's feed of modified CVEs"},
		"not a feed":                 {fetched(part{yearFeed(2002), gzipped(t, `{"vulnerabilities":7}`)}, none), windows, "NVD's feed of 2002: not a feed of NVD's"},
		"no application":             {fetched(year(2002, system, withdrawn), none), windows, "hold no CVE of an application"},
	} {
		if err := (Applications{}).Keep(tt.fetched, tt.host, io.Discard); err == nil || !strings.Contains(err.Error(), tt.says) {
			t.Errorf("%s: kept, %v; want a refusal saying %q", name, err, tt.says)
		}
	}
}

// Check refuses a host the dataset is not for, and kept data that is not
// compressed, of another form, with a member Keep does not write, whose
// counts are not of its CVEs, count none, or count more from the modified
// feed than there are, that ends without its counts or
// has text after them, that names a CVE twice, or with a CVE whose
// identifier, times, vector, description, or what it affects is not as Keep
// keeps it.
func TestApplicationsCheckRefuses(t *testing.T) {
	end := func(records, bySource int) string {
		return `{"end":{"records":` + strconv.Itoa(records) + `,"by_source":` + strconv.Itoa(bySource) + `,"modified":0,"unnamed":0,"unstated":0,"left_stated":0,"written":"2026-12-08T03:00:06"}}`
	}
	cve := func(members string) string {
		return `{"id":"CVE-2002-0001","published":"2002-01-02T03:04:05Z","modified":"2026-11-12T02:00:01Z",` + members + `}`
	}
	app := `"applications":[{"vendor":"v","product":"p","versions":[{}]}]`
	said := `"stated":[{"vendor":"v","product":"p"}]`
	if _, err := (Applications{}).Check(bytes.NewReader(gzipped(t, `{"format":1}`+"\n"+cve(app)+"\n"+strings.Replace(cve(said), "CVE-2002-0001", "CVE-2002-0002", 1)+"\n"+end(2, 1))), windows); err != nil {
		t.Fatalf("sound data was refused: %v", err)
	}
	for name, tt := range map[string]struct {
		lines []string
		host  *osfingerprint.OSInfo
		says  string
	}{
		"a Linux host":             {[]string{`{"format":1}`, cve(app), end(1, 0)}, linux, "nvd-applications is for Windows and macOS hosts"},
		"another form":             {[]string{`{"format":2}`, cve(app), end(1, 0)}, windows, "kept in form 2, where this version of owatch reads 1"},
		"a header Keep never made": {[]string{`{"format":1,"from":"nvd"}`, cve(app), end(1, 0)}, windows, "not NVD's data kept"},
		"a member Keep never made": {[]string{`{"format":1}`, cve(app + `,"cwe":"CWE-79"`), end(1, 0)}, windows, "line 1 after the header cannot be read"},
		"more CVEs than counted":   {[]string{`{"format":1}`, cve(app), end(2, 0)}, windows, "holds 1 CVEs, 0 of them by what their source states, where it counts 2 and 0"},
		"more by source":           {[]string{`{"format":1}`, cve(app), end(1, 1)}, windows, "where it counts 1 and 1"},
		"no CVE":                   {[]string{`{"format":1}`, end(0, 0)}, windows, "counts no CVE"},
		"modified below none":      {[]string{`{"format":1}`, cve(app), strings.Replace(end(1, 0), `"modified":0`, `"modified":-1`, 1)}, windows, "counts no CVE"},
		"more modified than CVEs":  {[]string{`{"format":1}`, cve(app), strings.Replace(end(1, 0), `"modified":0`, `"modified":2`, 1)}, windows, "counts no CVE"},
		"unnamed below none":       {[]string{`{"format":1}`, cve(app), strings.Replace(end(1, 0), `"unnamed":0`, `"unnamed":-1`, 1)}, windows, "counts no CVE"},
		"unstated below none":      {[]string{`{"format":1}`, cve(app), strings.Replace(end(1, 0), `"unstated":0`, `"unstated":-1`, 1)}, windows, "counts no CVE"},
		"left below none":          {[]string{`{"format":1}`, cve(app), strings.Replace(end(1, 0), `"left_stated":0`, `"left_stated":-1`, 1)}, windows, "counts no CVE"},
		"undescribed below none":   {[]string{`{"format":1}`, cve(app), strings.Replace(end(1, 0), `"written"`, `"undescribed":-1,"written"`, 1)}, windows, "counts no CVE"},
		"no time written":          {[]string{`{"format":1}`, cve(app), strings.Replace(end(1, 0), `2026-12-08T03:00:06`, `yesterday`, 1)}, windows, `written at "yesterday", which is not a time`},
		"no counts":                {[]string{`{"format":1}`, cve(app)}, windows, "ends without the counts that close it"},
		"text after the counts":    {[]string{`{"format":1}`, cve(app), end(1, 0), cve(app)}, windows, "text follows the counts"},
		"two CVEs on a line":       {[]string{`{"format":1}`, cve(app) + strings.Replace(cve(app), "CVE-2002-0001", "CVE-2002-0002", 1), end(2, 0)}, windows, "line 1 after the header cannot be read: it holds more than one value"},
		"a line that is none":      {[]string{`{"format":1}`, cve(app), "", end(1, 0)}, windows, "line 2 after the header cannot be read"},
		"a header and a CVE":       {[]string{`{"format":1}` + cve(app), end(1, 0)}, windows, "not NVD's data kept: it holds more than one value"},
		"no line after the counts": {[]string{`{"format":1}`, cve(app), end(1, 0), "x"}, windows, "text follows the counts"},
		"the second CVE unsound":   {[]string{`{"format":1}`, cve(app), strings.Replace(cve(app), "2002-01-02T03:04:05Z", "2002", 1), cve(app), end(3, 0)}, windows, "its published time"},
		"a CVE twice":              {[]string{`{"format":1}`, cve(app), cve(app), end(2, 0)}, windows, "CVE-2002-0001 is named twice"},
		"not a CVE":                {[]string{`{"format":1}`, strings.Replace(cve(app), "CVE-2002-0001", "GHSA-1", 1), end(1, 0)}, windows, "GHSA-1 is not a CVE"},
		"no published time":        {[]string{`{"format":1}`, strings.Replace(cve(app), "2002-01-02T03:04:05Z", "2002", 1), end(1, 0)}, windows, "its published time"},
		"no modified time":         {[]string{`{"format":1}`, strings.Replace(cve(app), "2026-11-12T02:00:01Z", "2026", 1), end(1, 0)}, windows, "its modified time"},
		"a vector too long":        {[]string{`{"format":1}`, cve(app + `,"vector":"` + strings.Repeat("A", dataset.MaxText+1) + `"`), end(1, 0)}, windows, "its vector is longer"},
		"described elsewhere":      {[]string{`{"format":1}`, cve(app + `,"description":{"text":"A flaw.","address":"https://example.com/CVE-2002-0001"}`), end(1, 0)}, windows, "which is not its page"},
		"described by nothing":     {[]string{`{"format":1}`, cve(app + `,"description":{"text":"","cut":true}`), end(1, 0)}, windows, "its description is said to be cut"},
		"affecting nothing":        {[]string{`{"format":1}`, cve(`"vector":"CVSS:3.1/AV:N"`), end(1, 0)}, windows, "does not state what it affects one way"},
		"affecting both ways":      {[]string{`{"format":1}`, cve(app + "," + said), end(1, 1)}, windows, "does not state what it affects one way"},
		"an application unnamed":   {[]string{`{"format":1}`, cve(`"applications":[{"vendor":"v","product":"","versions":[{}]}]`), end(1, 0)}, windows, "its product is empty"},
		"no versions":              {[]string{`{"format":1}`, cve(`"applications":[{"vendor":"v","product":"p","versions":[]}]`), end(1, 0)}, windows, "names no versions"},
		"an edition too long":      {[]string{`{"format":1}`, cve(`"applications":[{"vendor":"v","product":"p","edition":"` + strings.Repeat("A", dataset.MaxText+1) + `","versions":[{}]}]`), end(1, 0)}, windows, "its edition is longer"},
		"a software edition acts":  {[]string{`{"format":1}`, cve(`"applications":[{"vendor":"v","product":"p","sw_edition":"a\u001bb","versions":[{}]}]`), end(1, 0)}, windows, "its software edition holds a control character"},
		"a target a terminal acts": {[]string{`{"format":1}`, cve(`"applications":[{"vendor":"v","product":"p","target":"a\u001bb","versions":[{}]}]`), end(1, 0)}, windows, "its target holds a control character"},
		"a bound a terminal acts":  {[]string{`{"format":1}`, cve(`"applications":[{"vendor":"v","product":"p","versions":[{"before":"1\u001b"}]}]`), end(1, 0)}, windows, "a version of it holds a control character"},
		"a statement with no name": {[]string{`{"format":1}`, cve(`"stated":[{"vendor":"","product":"p"}]`), end(1, 1)}, windows, "its vendor is empty"},
		"a status a terminal acts": {[]string{`{"format":1}`, cve(`"stated":[{"vendor":"v","product":"p","versions":[{"status":"a\u001b"}]}]`), end(1, 1)}, windows, "a version of it holds a control character"},
		"a default too long":       {[]string{`{"format":1}`, cve(`"stated":[{"vendor":"v","product":"p","default":"` + strings.Repeat("A", dataset.MaxText+1) + `"}]`), end(1, 1)}, windows, "its default status is longer"},
	} {
		data := gzipped(t, strings.Join(tt.lines, "\n")+"\n")
		if _, err := (Applications{}).Check(bytes.NewReader(data), tt.host); err == nil || !strings.Contains(err.Error(), tt.says) {
			t.Errorf("%s: checked, %v; want a refusal saying %q", name, err, tt.says)
		}
	}
	if _, err := (Applications{}).Check(strings.NewReader(`{"format":1}`), windows); err == nil || !strings.Contains(err.Error(), "not NVD's data kept") {
		t.Errorf("data that is not compressed was checked, %v", err)
	}
	whole := gzipped(t, `{"format":1}`+"\n"+cve(app)+"\n"+end(1, 0)+"\n")
	if _, err := (Applications{}).Check(bytes.NewReader(append(slices.Clone(whole), 'x')), windows); err == nil || !strings.Contains(err.Error(), "data follows the kept NVD data") {
		t.Errorf("data with a byte after it was checked, %v", err)
	}
}
