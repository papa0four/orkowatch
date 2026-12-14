// internal/dataset/cvelist/keep_test.go

package cvelist

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"io"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/papa0four/orkowatch/internal/dataset"
)

const (
	// base is where the files of a release are, and notes the notes of
	// hourly.
	base  = "https://github.com/CVEProject/cvelistV5/releases/download/"
	notes = base + hourly + "/release_notes.md"
)

// stating is the containers of a record that states the weakness cwe.
func stating(cwe string) string {
	return `"problemTypes":[{"descriptions":[{"cweId":"` + cwe + `"}]}]`
}

// list is the zip of the whole list, of records.
func list(t *testing.T, records ...[]byte) []byte {
	t.Helper()
	var entries []entry
	for i, raw := range records {
		entries = append(entries, entry{name: "cves/2026/0xxx/CVE-" + string(rune('a'+i)) + ".json", data: string(raw), method: zip.Deflate})
	}
	return wholeZip(t, entries...)
}

// delta is a zip of what changed, of records.
func delta(t *testing.T, records ...[]byte) []byte {
	t.Helper()
	var entries []entry
	for i, raw := range records {
		entries = append(entries, entry{name: "deltaCves/CVE-" + string(rune('a'+i)) + ".json", data: string(raw), method: zip.Deflate})
	}
	return zipOf(t, entries...)
}

// part is a file fetched from address.
type part struct {
	address string
	data    []byte
}

// fetchedAs is what a refresh fetched in parts from the list's address, at
// the place of standing, over held.
func fetchedAs(standing string, held dataset.Held, parts ...part) dataset.Fetched {
	var data []byte
	f := dataset.Fetched{From: dataset.Place{URL: latest, Standing: standing}, Held: held}
	for _, p := range parts {
		f.Parts = append(f.Parts, dataset.Part{URL: p.address, Offset: int64(len(data)), Size: int64(len(p.data))})
		data = append(data, p.data...)
	}
	f.Data, f.Size = bytes.NewReader(data), int64(len(data))
	return f
}

// holding is a copy held, of data.
func holding(data []byte) dataset.Held {
	return func(consume func(io.Reader) error) error { return consume(bytes.NewReader(data)) }
}

// lines are the lines of a kept copy, expanded.
func lines(t *testing.T, copy []byte) []string {
	t.Helper()
	gz, err := gzip.NewReader(bytes.NewReader(copy))
	if err != nil {
		t.Fatal(err)
	}
	text, err := io.ReadAll(gz)
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSuffix(string(text), "\n"), "\n")
}

// keepOf is what Keep keeps of fetched, which Check must pass.
func keepOf(t *testing.T, fetched dataset.Fetched) []byte {
	t.Helper()
	var b bytes.Buffer
	if err := (List{}).Keep(fetched, nil, &b); err != nil {
		t.Fatalf("Keep gave %v", err)
	}
	if _, err := (List{}).Check(bytes.NewReader(b.Bytes()), nil); err != nil {
		t.Fatalf("what Keep kept is refused: %v", err)
	}
	return b.Bytes()
}

// The newest release is named by the address its own answered from, and
// its notes and files are under its tag: the whole list of a release made
// at an hour from that release, and of one that closes a day from the
// release that opened the day.
func TestAssetsOfARelease(t *testing.T) {
	at := func(tag string) *url.URL {
		return &url.URL{Scheme: "https", Host: "github.com", Path: "/CVEProject/cvelistV5/releases/tag/" + tag}
	}
	if got, err := listNotes(at(hourly), reading{}); err != nil || !slices.Equal(got, []string{notes}) {
		t.Errorf("the notes of %s are %q, %v", hourly, got, err)
	}
	for name, tt := range map[string]struct {
		at   *url.URL
		what string
	}{
		"not redirected": {&url.URL{Scheme: "https", Host: "github.com", Path: "/CVEProject/cvelistV5/releases/latest"}, "which is not the address of a release"},
		"another tag":    {at("v1.0"), `"v1.0" is not a release of the CVE list`},
		"a path below":   {at(hourly + "/more"), "is not a release of the CVE list"},
	} {
		if got, err := listNotes(tt.at, reading{}); err == nil || !strings.Contains(err.Error(), tt.what) {
			t.Errorf("%s gave %q, %v, want it refused: %s", name, got, err, tt.what)
		}
		if got, err := listAssets(tt.at, nil, reading{}); err == nil || !strings.Contains(err.Error(), tt.what) {
			t.Errorf("%s gave the files %q, %v, want it refused: %s", name, got.Pages, err, tt.what)
		}
	}
	for tag, want := range map[string][]string{
		hourly: {base + hourly + "/2026-12-12_all_CVEs_at_midnight.zip.zip", base + hourly + "/2026-12-12_delta_CVEs_at_0300Z.zip"},
		daily: {base + "cve_2026-12-11_0000Z/2026-12-11_all_CVEs_at_midnight.zip.zip",
			base + "cve_2026-12-11_at_end_of_day/2026-12-11_delta_CVEs_at_end_of_day.zip"},
		"cve_2026-12-12_0000Z": {base + "cve_2026-12-12_0000Z/2026-12-12_all_CVEs_at_midnight.zip.zip", base + "cve_2026-12-12_0000Z/2026-12-12_delta_CVEs_at_0000Z.zip"},
	} {
		got, err := listAssets(at(tag), nil, reading{})
		if err != nil || !slices.Equal(got.Pages, want) || got.Size != 0 {
			t.Errorf("with no copy held the files of %s are %q, %v, want %q", tag, got.Pages, err, want)
		}
	}
	if tag, ok := notesOf(notes); !ok || tag != hourly {
		t.Errorf("%s are the notes of %q, %v", notes, tag, ok)
	}
	for _, address := range []string{base + hourly + "/other.md", "https://example.com/" + hourly + "/release_notes.md", notes + "x"} {
		if tag, ok := notesOf(address); ok {
			t.Errorf("%s is taken for the notes of %q", address, tag)
		}
	}
}

// The release before one made at an hour is the one made at the hour
// before, before the one that opens a day the one that closes the day
// before, and before the one that closes a day the day's last made at an
// hour, across the end of a month and of a year.
func TestReleaseBefore(t *testing.T) {
	for tag, want := range map[string]string{
		hourly:                         "cve_2026-12-12_0200Z",
		"cve_2026-12-12_0100Z":         "cve_2026-12-12_0000Z",
		"cve_2026-12-12_2300Z":         "cve_2026-12-12_2200Z",
		"cve_2026-12-12_0000Z":         daily,
		daily:                          "cve_2026-12-11_2300Z",
		"cve_2026-12-01_0000Z":         "cve_2026-11-30_at_end_of_day",
		"cve_2027-01-01_0000Z":         "cve_2026-12-31_at_end_of_day",
		"cve_2028-03-01_0000Z":         "cve_2028-02-29_at_end_of_day",
		"cve_2026-12-31_at_end_of_day": "cve_2026-12-31_2300Z",
	} {
		r, err := readRelease(tag)
		if err != nil {
			t.Fatal(err)
		}
		got := r.before()
		if earlier, err := readRelease(got); got != want || err != nil || earlier.at().After(r.at()) {
			t.Errorf("the release before %s is %s, %v, want %s", tag, got, err, want)
		}
	}
}

// A place that reads the release before the newest names that release's
// notes and files, chosen over the copy held as the newest's are: the whole
// list of the day before where the newest opens a day, the one file of what
// changed where the copy held is of the same day, and none where the copy
// held is of that release. A copy held that is current to the newest is not
// given up for the release before.
func TestAssetsOfTheReleaseBefore(t *testing.T) {
	at := func(tag string) *url.URL {
		return &url.URL{Scheme: "https", Host: "github.com", Path: releasePath + tag}
	}
	before := readings[beforeStanding]
	if before != (reading{before: true}) || readings[""] != (reading{}) || readings[wholeStanding] != (reading{whole: true}) {
		t.Fatalf("the places read as %+v", readings)
	}
	opened := "cve_2026-12-12_0000Z"
	if got, err := listNotes(at(opened), before); err != nil || !slices.Equal(got, []string{base + daily + "/release_notes.md"}) {
		t.Errorf("the notes of the release before %s are %q, %v", opened, got, err)
	}
	wholeDay := []string{base + "cve_2026-12-11_0000Z/2026-12-11_all_CVEs_at_midnight.zip.zip", base + daily + "/2026-12-11_delta_CVEs_at_end_of_day.zip"}
	earlier := "cve_2026-12-12_0200Z"
	wholeEarlier := []string{base + earlier + "/2026-12-12_all_CVEs_at_midnight.zip.zip", base + earlier + "/2026-12-12_delta_CVEs_at_0200Z.zip"}
	for name, tt := range map[string]struct {
		newest string
		held   dataset.Held
		how    reading
		want   []string
	}{
		"no copy, a day opened":            {opened, nil, before, wholeDay},
		"no copy, an hour":                 {hourly, nil, before, wholeEarlier},
		"a copy of the release before":     {hourly, holding(copyOf(t, earlier)), before, nil},
		"a copy of the day's close":        {opened, holding(copyOf(t, daily)), before, nil},
		"a copy earlier the same day":      {hourly, holding(copyOf(t, "cve_2026-12-12_0100Z")), before, wholeEarlier[1:]},
		"a copy of an earlier day":         {hourly, holding(copyOf(t, "cve_2026-12-10_0500Z")), before, wholeEarlier},
		"a copy earlier in the day closed": {opened, holding(copyOf(t, "cve_2026-12-11_0500Z")), before, wholeDay[1:]},
	} {
		got, err := listAssets(at(tt.newest), tt.held, tt.how)
		if err != nil || !slices.Equal(got.Pages, tt.want) || len(got.Pages) > maxAssets {
			t.Errorf("%s: the files are %q, %v, want %q", name, got.Pages, err, tt.want)
		}
	}
	if got, err := listAssets(at(hourly), holding(copyOf(t, hourly)), before); err == nil || !strings.Contains(err.Error(), "before "+hourly+", which the copy held is current to") {
		t.Errorf("over a copy of the newest the release before gave %q, %v", got.Pages, err)
	}
	if got, err := listNotes(at("v1.0"), before); err == nil {
		t.Errorf("a tag that is none named the notes %q", got)
	}
}

// copyOf is a kept copy of the whole list read from tag, holding xz.
func copyOf(t *testing.T, tag string) []byte {
	t.Helper()
	return gzipped(t, strings.ReplaceAll(head, hourly, tag), xz, end(1))
}

// The files a refresh fetches are chosen over the copy held: none where it
// is current; the whole list where none is held, it cannot be read, it is
// of an earlier day, or the file of what changed is gone; and otherwise the
// one file of what changed since the day's midnight, of the newest
// release's hour or of its day.
func TestChoose(t *testing.T) {
	eod := base + "cve_2026-12-11_at_end_of_day/2026-12-11_delta_CVEs_at_end_of_day.zip"
	hour := base + hourly + "/2026-12-12_delta_CVEs_at_0300Z.zip"
	whole := []string{base + hourly + "/2026-12-12_all_CVEs_at_midnight.zip.zip", hour}
	wholeDay := []string{base + "cve_2026-12-11_0000Z/2026-12-11_all_CVEs_at_midnight.zip.zip", eod}
	for name, tt := range map[string]struct {
		newest string
		held   dataset.Held
		whole  bool
		assets []string
		why    string
	}{
		"no copy":                      {hourly, nil, false, whole, whyNone},
		"no copy, whole asked":         {hourly, nil, true, whole, whyNone},
		"a copy that is none":          {hourly, holding([]byte("not gzip")), false, whole, whyUnread},
		"a copy of another form":       {hourly, holding(gzipped(t, strings.Replace(head, `"format":1`, `"format":0`, 1), xz, end(1))), false, whole, whyUnread},
		"current":                      {hourly, holding(copyOf(t, hourly)), false, nil, ""},
		"current, whole asked":         {hourly, holding(copyOf(t, hourly)), true, nil, ""},
		"closed, the next day held":    {daily, holding(copyOf(t, "cve_2026-12-12_0000Z")), false, nil, ""},
		"opened, the day before held":  {"cve_2026-12-12_0000Z", holding(copyOf(t, daily)), false, []string{base + "cve_2026-12-12_0000Z/2026-12-12_all_CVEs_at_midnight.zip.zip", base + "cve_2026-12-12_0000Z/2026-12-12_delta_CVEs_at_0000Z.zip"}, whyOlder},
		"earlier the same day":         {hourly, holding(copyOf(t, "cve_2026-12-12_0100Z")), false, []string{hour}, ""},
		"the day's start":              {hourly, holding(copyOf(t, "cve_2026-12-12_0000Z")), false, []string{hour}, ""},
		"the file gone":                {hourly, holding(copyOf(t, "cve_2026-12-12_0100Z")), true, whole, whyMissing},
		"the day before closed":        {hourly, holding(copyOf(t, daily)), false, whole, whyOlder},
		"the day before's last hour":   {hourly, holding(copyOf(t, "cve_2026-12-11_2300Z")), false, whole, whyOlder},
		"days before":                  {hourly, holding(copyOf(t, "cve_2026-12-09_1200Z")), false, whole, whyOlder},
		"days before, whole asked":     {hourly, holding(copyOf(t, "cve_2026-12-09_1200Z")), true, whole, whyOlder},
		"to a closed day, the same":    {daily, holding(copyOf(t, "cve_2026-12-11_0500Z")), false, []string{eod}, ""},
		"to a closed day, its start":   {daily, holding(copyOf(t, "cve_2026-12-11_0000Z")), false, []string{eod}, ""},
		"to a closed day, gone":        {daily, holding(copyOf(t, "cve_2026-12-11_0500Z")), true, wholeDay, whyMissing},
		"to a closed day, from before": {daily, holding(copyOf(t, "cve_2026-12-10_2300Z")), false, wholeDay, whyOlder},
		"to a closed day, from closed": {daily, holding(copyOf(t, "cve_2026-12-10_at_end_of_day")), false, wholeDay, whyOlder},
	} {
		got, err := choose(tt.newest, tt.held, tt.whole)
		if err != nil || got.why != tt.why || got.tag != tt.newest || !slices.Equal(got.assets, tt.assets) || len(got.assets) > maxAssets {
			t.Errorf("%s: chose %+v, %v, want %q for the reason %q", name, got, err, tt.assets, tt.why)
		}
		if (got.over.Release == "") != (tt.why != "") {
			t.Errorf("%s: chose over the copy of %q", name, got.over.Release)
		}
	}
	for held, newest := range map[string]string{"cve_2026-12-12_0400Z": hourly, "cve_2026-12-11_at_end_of_day": "cve_2026-12-11_2300Z", "cve_2026-12-12_0100Z": daily} {
		if got, err := choose(newest, holding(copyOf(t, held)), false); err == nil ||
			!strings.Contains(err.Error(), "the newest release of the CVE list is "+newest+", before "+held+", which the copy held is current to") {
			t.Errorf("%s, before the copy held of %s, chose %+v, %v", newest, held, got, err)
		}
	}
	if got, err := choose("latest", nil, false); err == nil {
		t.Errorf("a tag that is none chose %+v", got)
	}
}

// The whole list is kept as its records are, in their order, with what the
// zip of what changed since says of each in its place, and what that zip
// alone holds after them by identifier; a rejected record and one that
// states nothing are not kept.
func TestKeepWhole(t *testing.T) {
	whole := list(t,
		recorded("CVE-2026-0003", "PUBLISHED", stating("CWE-1")),
		recorded("CVE-2026-0001", "PUBLISHED", stating("CWE-2")),
		recorded("CVE-2026-0005", "PUBLISHED", stating("CWE-3")),
		recorded("CVE-2026-0006", "REJECTED", stating("CWE-4")),
		recorded("CVE-2026-0007", "PUBLISHED", `"title":"states nothing"`),
		recorded("CVE-2026-0008", "PUBLISHED", `"title":"states nothing yet"`),
	)
	changed := delta(t,
		recorded("CVE-2026-0009", "PUBLISHED", stating("CWE-9")),
		recorded("CVE-2026-0001", "PUBLISHED", stating("CWE-20")),
		recorded("CVE-2026-0005", "REJECTED", ""),
		recorded("CVE-2026-0008", "PUBLISHED", stating("CWE-8")),
		recorded("CVE-2026-0002", "PUBLISHED", stating("CWE-22")),
		recorded("CVE-2026-0010", "REJECTED", ""),
	)
	r, err := readRelease(hourly)
	if err != nil {
		t.Fatal(err)
	}
	assets := wholeAssets(hourly, r)
	got := lines(t, keepOf(t, fetchedAs("", nil, part{notes, []byte("notes")}, part{assets[0], whole}, part{assets[1], changed})))
	want := []string{head,
		`{"id":"CVE-2026-0003","cwe":["CWE-1"]}`, `{"id":"CVE-2026-0001","cwe":["CWE-20"]}`, `{"id":"CVE-2026-0008","cwe":["CWE-8"]}`,
		`{"id":"CVE-2026-0002","cwe":["CWE-22"]}`, `{"id":"CVE-2026-0009","cwe":["CWE-9"]}`, end(5)}
	if !slices.Equal(got, want) {
		t.Errorf("kept\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}

	// Read whole where a file of what changed is gone, over a copy that
	// would otherwise be kept current, and over one of an earlier day.
	for standing, tt := range map[string]struct{ held, why string }{
		wholeStanding: {"cve_2026-12-12_0100Z", whyMissing},
		"":            {"cve_2026-12-11_2300Z", whyOlder},
	} {
		got := lines(t, keepOf(t, fetchedAs(standing, holding(copyOf(t, tt.held)), part{notes, nil}, part{assets[0], whole}, part{assets[1], changed})))
		if want := strings.Replace(head, `"why":"none"`, `"why":"`+tt.why+`"`, 1); got[0] != want || len(got) != 7 {
			t.Errorf("over a copy of %s kept %d lines under %s, want %s", tt.held, len(got), got[0], want)
		}
	}
}

// What came from a place that reads the release before the newest is kept
// as that release's: the copy is current to it and says the whole list was
// read from it, or is kept current from the one file of what changed. The files
// of the newest release are refused there, as those of the release before
// are at the first place's notes of the newest.
func TestKeepTheReleaseBefore(t *testing.T) {
	const earlier = "cve_2026-12-12_0200Z"
	r, err := readRelease(earlier)
	if err != nil {
		t.Fatal(err)
	}
	assets, earlierNotes := wholeAssets(earlier, r), base+earlier+"/release_notes.md"
	whole := list(t, recorded("CVE-2026-0003", "PUBLISHED", stating("CWE-1")))
	changed := delta(t, recorded("CVE-2026-0009", "PUBLISHED", stating("CWE-9")))
	headOf := func(why string) string {
		return strings.Replace(strings.ReplaceAll(head, hourly, earlier), `"why":"none"`, `"why":"`+why+`"`, 1)
	}
	sameDay := holding(copyOf(t, "cve_2026-12-12_0100Z"))
	for name, tt := range map[string]struct {
		standing string
		held     dataset.Held
		why      string
	}{
		"no copy":        {beforeStanding, nil, whyNone},
		"an earlier day": {beforeStanding, holding(copyOf(t, "cve_2026-12-11_2300Z")), whyOlder},
	} {
		kept := keepOf(t, fetchedAs(tt.standing, tt.held, part{earlierNotes, nil}, part{assets[0], whole}, part{assets[1], changed}))
		got := lines(t, kept)
		want := []string{headOf(tt.why), `{"id":"CVE-2026-0003","cwe":["CWE-1"]}`, `{"id":"CVE-2026-0009","cwe":["CWE-9"]}`, end(2)}
		if !slices.Equal(got, want) {
			t.Errorf("%s: kept\n%s\nwant\n%s", name, strings.Join(got, "\n"), strings.Join(want, "\n"))
		}
		if facts, err := (List{}).Check(bytes.NewReader(kept), nil); err != nil || facts.Version != earlier {
			t.Errorf("%s: the copy is of %q, %v, want %s", name, facts.Version, err, earlier)
		}
	}

	current := lines(t, keepOf(t, fetchedAs(beforeStanding, sameDay, part{earlierNotes, nil}, part{assets[1], changed})))
	if want := `{"format":1,"release":"` + earlier + `","whole":{"release":"cve_2026-12-12_0100Z","why":"none"}}`; current[0] != want || len(current) != 4 {
		t.Errorf("kept current from the release before\n%s", strings.Join(current, "\n"))
	}
	held := copyOf(t, earlier)
	if same := keepOf(t, fetchedAs(beforeStanding, holding(held), part{earlierNotes, nil})); !bytes.Equal(same, held) {
		t.Error("a copy of the release before was not kept as it is")
	}

	newest, err := readRelease(hourly)
	if err != nil {
		t.Fatal(err)
	}
	ofNewest := wholeAssets(hourly, newest)
	for name, tt := range map[string]struct {
		fetched dataset.Fetched
		what    string
	}{
		"the newest's files":      {fetchedAs(beforeStanding, nil, part{earlierNotes, nil}, part{ofNewest[0], whole}, part{ofNewest[1], changed}), "of the release " + earlier},
		"the earlier's at newest": {fetchedAs("", nil, part{notes, nil}, part{assets[0], whole}, part{assets[1], changed}), "of the release " + hourly},
		"a standing not named":    {fetchedAs("read from a mirror", nil, part{earlierNotes, nil}, part{assets[0], whole}, part{assets[1], changed}), `a place of the standing "read from a mirror", which is none the CVE list names`},
	} {
		var b bytes.Buffer
		if err := (List{}).Keep(tt.fetched, nil, &b); err == nil || !strings.Contains(err.Error(), tt.what) {
			t.Errorf("%s gave %v, want it refused: %s", name, err, tt.what)
		}
	}
}

// A copy held is kept current: a CVE that did not change and one that is
// as it is held stay as they are, where they are; one that changed is
// replaced where it is by the last record of it; one rejected or stating
// nothing now is left out; and new ones follow by identifier, with what
// that did counted.
func TestKeepCurrent(t *testing.T) {
	const since = "cve_2026-12-12_0100Z"
	held := gzipped(t, strings.ReplaceAll(head, hourly, since),
		`{"id":"CVE-2026-0003","cwe":["CWE-1"]}`, `{"id":"CVE-2026-0001","cwe":["CWE-2"]}`, `{"id":"CVE-2026-0005","cwe":["CWE-3"]}`,
		`{"id":"CVE-2026-0004","cwe":["CWE-4"],"left_entries":1}`, `{"id":"CVE-2026-0006","cwe":["CWE-6"]}`, `{"end":{"records":5,"left_entries":1,"left_texts":0}}`)
	if _, err := (List{}).Check(bytes.NewReader(held), nil); err != nil {
		t.Fatalf("the copy held is refused: %v", err)
	}
	hour := delta(t,
		recorded("CVE-2026-0001", "PUBLISHED", stating("CWE-19")),
		recorded("CVE-2026-0006", "PUBLISHED", stating("CWE-6")),
		recorded("CVE-2026-0011", "PUBLISHED", stating("CWE-11")),
		recorded("CVE-2026-0001", "PUBLISHED", stating("CWE-20")),
		recorded("CVE-2026-0005", "REJECTED", ""),
		recorded("CVE-2026-0004", "PUBLISHED", `"title":"states nothing now"`),
		recorded("CVE-2026-0009", "PUBLISHED", stating("CWE-9")),
		recorded("CVE-2026-0002", "PUBLISHED", stating("CWE-22")),
		recorded("CVE-2026-0010", "REJECTED", ""),
		recorded("CVE-2026-0012", "PUBLISHED", `"title":"states nothing"`),
	)
	chosen, err := choose(hourly, holding(held), false)
	if err != nil || len(chosen.assets) != 1 {
		t.Fatalf("chose %+v, %v", chosen, err)
	}
	kept := keepOf(t, fetchedAs("", holding(held), part{notes, nil}, part{chosen.assets[0], hour}))
	got := lines(t, kept)
	want := []string{`{"format":1,"release":"` + hourly + `","whole":{"release":"` + since + `","why":"none"}}`,
		`{"id":"CVE-2026-0003","cwe":["CWE-1"]}`, `{"id":"CVE-2026-0001","cwe":["CWE-20"]}`, `{"id":"CVE-2026-0006","cwe":["CWE-6"]}`,
		`{"id":"CVE-2026-0002","cwe":["CWE-22"]}`, `{"id":"CVE-2026-0009","cwe":["CWE-9"]}`, `{"id":"CVE-2026-0011","cwe":["CWE-11"]}`,
		`{"end":{"records":6,"left_entries":0,"left_texts":0},"refresh":{"over":"` + since + `","given":9,"same":1,"replaced":1,"added":3,"removed":2,"not_kept":2,"untouched":1}}`}
	if !slices.Equal(got, want) {
		t.Errorf("kept\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	facts, err := List{}.Check(bytes.NewReader(kept), nil)
	says := "kept current from what changed since the release " + since + ", over the copy of it: of the 9 CVEs that changed, 1 were already held as they are, " +
		"1 replaced one kept, 3 were added, 2 kept before are no longer, rejected or stating nothing now, and 2 are not kept, before or now; " +
		"1 other CVEs kept were left as they were; the whole list was last read from the release " + since
	if err != nil || !strings.Contains(facts.Note, says) || facts.Version != hourly {
		t.Errorf("the facts are %+v, %v, want the note to say %q", facts, err, says)
	}

	// A copy kept current is kept current again, the whole list still
	// read from where it was, and a copy that is current is kept as it is.
	const later = "cve_2026-12-12_0500Z"
	next, err := choose(later, holding(kept), false)
	if err != nil || len(next.assets) != 1 {
		t.Fatalf("chose %+v, %v", next, err)
	}
	laterNotes := base + later + "/release_notes.md"
	again := lines(t, keepOf(t, fetchedAs("", holding(kept), part{laterNotes, nil}, part{next.assets[0], delta(t)})))
	if want := `{"format":1,"release":"` + later + `","whole":{"release":"` + since + `","why":"none"}}`; again[0] != want || !slices.Equal(again[1:7], got[1:7]) ||
		again[7] != `{"end":{"records":6,"left_entries":0,"left_texts":0},"refresh":{"over":"`+hourly+`","given":0,"same":0,"replaced":0,"added":0,"removed":0,"not_kept":0,"untouched":6}}` {
		t.Errorf("kept current again\n%s", strings.Join(again, "\n"))
	}
	if same := keepOf(t, fetchedAs("", holding(kept), part{notes, nil})); !bytes.Equal(same, kept) {
		t.Error("a copy that is current was not kept as it is")
	}
}

// Keep refuses data that is not from the list's address, that does not
// open with a release's notes, whose files are not those the release and
// the copy held call for, whose records are refused, and a CVE twice in the
// whole list.
func TestKeepRefuses(t *testing.T) {
	r, err := readRelease(hourly)
	if err != nil {
		t.Fatal(err)
	}
	assets := wholeAssets(hourly, r)
	one := recorded("CVE-2026-0001", "PUBLISHED", stating("CWE-1"))
	whole, changed := list(t, one), delta(t)
	held := holding(copyOf(t, "cve_2026-12-12_0100Z"))
	hour := base + hourly + "/2026-12-12_delta_CVEs_at_0300Z.zip"
	elsewhere := fetchedAs("", nil, part{notes, nil}, part{assets[0], whole}, part{assets[1], changed})
	elsewhere.From.URL = "https://example.com/releases/latest"
	other := holding(gzipped(t, strings.ReplaceAll(head, hourly, "cve_2026-12-12_0100Z"), xz, end(1)))
	swapped := func(consume func(io.Reader) error) error {
		return consume(bytes.NewReader(gzipped(t, strings.ReplaceAll(head, hourly, "cve_2026-12-12_0200Z"), xz, end(1))))
	}
	calls := 0
	changing := func(consume func(io.Reader) error) error {
		if calls++; calls > 1 {
			return swapped(consume)
		}
		return other(consume)
	}
	for name, tt := range map[string]struct {
		fetched dataset.Fetched
		what    string
	}{
		"another address":        {elsewhere, "the data came from https://example.com/releases/latest, which is not the CVE list's newest release"},
		"no part":                {fetchedAs("", nil), "which is not the CVE list's newest release"},
		"no notes":               {fetchedAs("", nil, part{assets[0], whole}, part{assets[1], changed}), "does not open with the notes of a release"},
		"notes of no release":    {fetchedAs("", nil, part{base + "v1/release_notes.md", nil}), "is not a release of the CVE list"},
		"the whole list alone":   {fetchedAs("", nil, part{notes, nil}, part{assets[0], whole}), "the files fetched are not the zip of the whole CVE list and the zip of what changed since it, of the release " + hourly},
		"files in another order": {fetchedAs("", nil, part{notes, nil}, part{assets[1], changed}, part{assets[0], whole}), "the files fetched are not the zip of the whole CVE list"},
		"whole over a copy":      {fetchedAs("", held, part{notes, nil}, part{assets[0], whole}, part{assets[1], changed}), "the files fetched are not the zip of what changed, which keeps the copy of the release cve_2026-12-12_0100Z current to the release " + hourly},
		"changes with no copy":   {fetchedAs("", nil, part{notes, nil}, part{hour, changed}), "the files fetched are not the zip of the whole CVE list"},
		"changes, whole asked":   {fetchedAs(wholeStanding, held, part{notes, nil}, part{hour, changed}), "the files fetched are not the zip of the whole CVE list"},
		"files over a current":   {fetchedAs("", holding(copyOf(t, hourly)), part{notes, nil}, part{hour, changed}), "the files fetched are not none, where the copy held is current to the newest release, " + hourly},
		"an older release":       {fetchedAs("", holding(copyOf(t, "cve_2026-12-12_0400Z")), part{notes, nil}), "before cve_2026-12-12_0400Z, which the copy held is current to"},
		"a list that is no zip":  {fetchedAs("", nil, part{notes, nil}, part{assets[0], []byte("no zip")}, part{assets[1], changed}), assets[0] + ": not the zip of the CVE list"},
		"changes that are none":  {fetchedAs("", nil, part{notes, nil}, part{assets[0], whole}, part{assets[1], []byte("no zip")}), assets[1] + ": not a zip of CVE records"},
		"a record that is none":  {fetchedAs("", nil, part{notes, nil}, part{assets[0], list(t, []byte("{"))}, part{assets[1], changed}), assets[0] + ": the zip of the CVE list: not a CVE record"},
		"a change that is none":  {fetchedAs("", nil, part{notes, nil}, part{assets[0], whole}, part{assets[1], delta(t, recorded("CVE-2026-0002", "RESERVED", ""))}), assets[1] + ": the record of CVE-2026-0002 is in the state"},
		"a change over a copy":   {fetchedAs("", held, part{notes, nil}, part{hour, delta(t, []byte("{}"))}), hour + ": a record names"},
		"a CVE twice":            {fetchedAs("", nil, part{notes, nil}, part{assets[0], list(t, one, one)}, part{assets[1], changed}), "CVE-2026-0001 is in the whole list twice"},
		"a copy that changed":    {fetchedAs("", changing, part{notes, nil}, part{hour, changed}), "the copy held is not the one the files were chosen over"},
	} {
		var b bytes.Buffer
		if err := (List{}).Keep(tt.fetched, nil, &b); err == nil || !strings.Contains(err.Error(), tt.what) {
			t.Errorf("%s gave %v, want it refused: %s", name, err, tt.what)
		}
	}
}

// Check refuses what keeping a copy current did that the copy does not
// bear out.
func TestCheckRefusesWhatKeepingCurrentDid(t *testing.T) {
	const since = "cve_2026-12-12_0100Z"
	current := `{"format":1,"release":"` + hourly + `","whole":{"release":"cve_2026-12-11_0100Z","why":"none"}}`
	did := func(over string, given, same, replaced, added, removed, notKept, untouched string) string {
		return `{"end":{"records":1,"left_entries":0,"left_texts":0},"refresh":{"over":"` + over + `","given":` + given + `,"same":` + same + `,"replaced":` + replaced +
			`,"added":` + added + `,"removed":` + removed + `,"not_kept":` + notKept + `,"untouched":` + untouched + `}}`
	}
	if _, err := (List{}).Check(bytes.NewReader(gzipped(t, current, xz, did(since, "5", "0", "0", "1", "2", "2", "0"))), nil); err != nil {
		t.Fatalf("a copy kept current gave %v", err)
	}
	for name, tt := range map[string]struct {
		lines []string
		what  string
	}{
		"current with no word":   {[]string{current, xz, end(1)}, "is current to " + hourly + " and read whole from cve_2026-12-11_0100Z, and does not say what keeping it current did"},
		"whole with a word":      {[]string{head, xz, did(since, "1", "0", "0", "1", "0", "0", "0")}, "is said to be kept current to " + hourly + " from a copy of " + since + ", the whole list read from " + hourly},
		"over no release":        {[]string{current, xz, did("yesterday", "1", "0", "0", "1", "0", "0", "0")}, "kept current from a copy of a release that is none"},
		"over itself":            {[]string{current, xz, did(hourly, "1", "0", "0", "1", "0", "0", "0")}, "is said to be kept current to " + hourly + " from a copy of " + hourly},
		"over a later release":   {[]string{current, xz, did("cve_2026-12-12_0400Z", "1", "0", "0", "1", "0", "0", "0")}, "from a copy of cve_2026-12-12_0400Z"},
		"over one before whole":  {[]string{current, xz, did("cve_2026-12-11_0000Z", "1", "0", "0", "1", "0", "0", "0")}, "from a copy of cve_2026-12-11_0000Z, the whole list read from cve_2026-12-11_0100Z"},
		"fewer than none":        {[]string{current, xz, did(since, "1", "0", "0", "2", "-1", "0", "-1")}, "counts fewer than no CVEs in what keeping it current did"},
		"changes not accounted":  {[]string{current, xz, did(since, "3", "0", "0", "1", "0", "1", "0")}, "counts 3 CVEs that changed, and 2 by what became of them"},
		"CVEs not accounted":     {[]string{current, xz, did(since, "1", "0", "0", "1", "0", "0", "1")}, "counts 1 CVEs, and 2 left, held, replaced, or added by keeping it current"},
		"a word on a CVE":        {[]string{current, strings.Replace(xz, `{"id"`, `{"refresh":{"over":"`+since+`","given":0,"same":0,"replaced":0,"added":0,"removed":0,"not_kept":0,"untouched":1},"id"`, 1), end(1)}, "it is more than one kind of line"},
		"a word member not ours": {[]string{current, xz, strings.Replace(did(since, "1", "0", "0", "1", "0", "0", "0"), `"given"`, `"more":1,"given"`, 1)}, "cannot be read"},
	} {
		if _, err := (List{}).Check(bytes.NewReader(gzipped(t, tt.lines...)), nil); err == nil || !strings.Contains(err.Error(), tt.what) {
			t.Errorf("%s gave %v, want it refused: %s", name, err, tt.what)
		}
	}
}

// The origin is the newest release's address, read ahead through a release's
// notes at each of its three places: the newest, the newest read whole, and
// the release before it, each after the first with a standing of its own,
// on hosts the dataset names, with the license and attribution of the CVE
// Program.
func TestOrigin(t *testing.T) {
	o := List{}.Origin(nil)
	hosts, err := o.Hosts()
	if err != nil || !slices.Equal(hosts, []string{"github.com", "release-assets.githubusercontent.com"}) {
		t.Errorf("the origin's hosts are %q, %v", hosts, err)
	}
	places := o.Places()
	standings := []string{"", wholeStanding, beforeStanding}
	if len(places) != len(standings) || len(readings) != len(standings) {
		t.Fatalf("the origin's places are %+v, read as %+v", places, readings)
	}
	for i, place := range places {
		if _, named := readings[place.Standing]; place.URL != latest || place.Standing != standings[i] || !named {
			t.Errorf("place %d is %+v", i, place)
		}
	}
	at := &url.URL{Scheme: "https", Host: "github.com", Path: releasePath + hourly}
	held := holding(copyOf(t, "cve_2026-12-12_0100Z"))
	for i, want := range []struct {
		release string
		files   int
	}{{hourly, 1}, {hourly, 2}, {"cve_2026-12-12_0200Z", 1}} {
		pages := o.PagesAt(places[i])
		if pages.MaxPages != 1 || pages.Then == nil || !pages.Then.Ahead || pages.Then.PerPage != maxAssets || pages.Gate != nil {
			t.Errorf("place %d is read by %+v", i, pages)
		}
		read, err := pages.List(nil, at)
		if err != nil || !slices.Equal(read, []string{base + want.release + "/release_notes.md"}) {
			t.Errorf("place %d reads the notes %q, %v, want those of %s", i, read, err, want.release)
		}
		got, err := pages.Then.List(nil, held, at)
		if err != nil || len(got.Pages) != want.files || !strings.HasPrefix(got.Pages[0], base+want.release+"/") {
			t.Errorf("place %d names %q, %v, want %d files of %s", i, got.Pages, err, want.files, want.release)
		}
	}
	if (List{}).FetchMaxBytes() != maxFetched || o.License == "" || o.Attribution == "" {
		t.Errorf("the origin states %q, %q, and %d bytes", o.License, o.Attribution, List{}.FetchMaxBytes())
	}
	var _ dataset.Keeper = List{}
}
