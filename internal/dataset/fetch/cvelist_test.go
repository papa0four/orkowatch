// internal/dataset/fetch/cvelist_test.go

package fetch

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/papa0four/orkowatch/internal/dataset"
	"github.com/papa0four/orkowatch/internal/dataset/cvelist"
	"github.com/papa0four/orkowatch/internal/dataset/datasettest"
)

const (
	// listRepository is the path of the CVE list's repository at its host,
	// and listDownloads where the files of its releases are.
	listRepository = "/CVEProject/cvelistV5"
	listDownloads  = listRepository + "/releases/download/"
	listHost       = "https://github.com"
)

// rerouted sends every request to the server at to, whatever host it names,
// and answers as if that host had, so a dataset is fetched from its own
// addresses with a test server behind them.
type rerouted struct {
	to *url.URL
	by http.RoundTripper
}

// RoundTrip sends req to the server and gives its answer as req's own.
func (r rerouted) RoundTrip(req *http.Request) (*http.Response, error) {
	sent := req.Clone(req.Context())
	sent.URL.Scheme, sent.URL.Host, sent.Host = r.to.Scheme, r.to.Host, r.to.Host
	resp, err := r.by.RoundTrip(sent)
	if resp != nil {
		resp.Request = req
	}
	return resp, err
}

// listServed is a server that answers as the CVE list's repository does:
// its newest release is newest, and it holds files, each the path of a
// release's file under its tag, and nothing else.
func listServed(t *testing.T, newest string, files ...string) *origin {
	t.Helper()
	handlers := map[string]http.HandlerFunc{
		listRepository + "/releases/latest": func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, listHost+listRepository+"/releases/tag/"+newest, http.StatusFound)
		},
		listRepository + "/releases/tag/" + newest: send(t, "the page of a release", true),
	}
	for _, file := range files {
		handlers[listDownloads+file] = send(t, "the file "+file, true)
	}
	o := serve(t, handlers)
	to, err := url.Parse(o.URL)
	if err != nil {
		t.Fatal(err)
	}
	o.client.transport = rerouted{to: to, by: o.client.transport}
	return o
}

// listHeld is a copy of the CVE list held, current to the release tag.
func listHeld(t *testing.T, tag string) dataset.Held {
	t.Helper()
	return heldOpening(t, `{"format":3,"release":"`+tag+`","whole":{"release":"`+tag+`","why":"none"}}`)
}

// heldOpening is a copy held, compressed with gzip, that holds the line
// header and nothing after it, which is as much of one as naming what to
// fetch over it reads.
func heldOpening(t *testing.T, header string) dataset.Held {
	t.Helper()
	var kept bytes.Buffer
	gz := gzip.NewWriter(&kept)
	if _, err := gz.Write([]byte(header + "\n")); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return func(consume func(io.Reader) error) error { return consume(bytes.NewReader(kept.Bytes())) }
}

// Releases of the CVE list and their files, each under its release's tag:
// one that opened a day, the one that closed the day before, one made at an
// hour, the one made the hour before, and one made earlier that day.
const (
	listOpened  = "cve_2026-12-14_0000Z"
	listClosed  = "cve_2026-12-13_at_end_of_day"
	listHour    = "cve_2026-12-12_0300Z"
	listEarlier = "cve_2026-12-12_0200Z"
	listSameDay = "cve_2026-12-12_0100Z"
	listNotes   = "/release_notes.md"

	dayWhole       = "cve_2026-12-13_0000Z/2026-12-13_all_CVEs_at_midnight.zip.zip"
	dayChanges     = listClosed + "/2026-12-13_delta_CVEs_at_end_of_day.zip"
	openedChanges  = listOpened + "/2026-12-14_delta_CVEs_at_0000Z.zip"
	hourWhole      = listHour + "/2026-12-12_all_CVEs_at_midnight.zip.zip"
	hourChanges    = listHour + "/2026-12-12_delta_CVEs_at_0300Z.zip"
	earlierWhole   = listEarlier + "/2026-12-12_all_CVEs_at_midnight.zip.zip"
	earlierChanges = listEarlier + "/2026-12-12_delta_CVEs_at_0200Z.zip"

	// misnamed is what the release that opened 2026-12-14 held in place of
	// its whole list: the list of the day before, under that day's name.
	misnamed = listOpened + "/2026-12-13_all_CVEs_at_midnight.zip.zip"

	// listBefore is the standing of the place that reads the release before
	// the newest.
	listBefore = "read from the release before the newest, which lacks a file of its own"
)

// listLocated locates the CVE list at a repository whose newest release is
// newest and which holds served, over a copy of the release held, or none.
func listLocated(t *testing.T, newest string, served []string, held string) (*origin, Source, error) {
	t.Helper()
	o := listServed(t, newest, served...)
	var over dataset.Held
	if held != "" {
		over = listHeld(t, held)
	}
	src, err := o.client.Locate(context.Background(), cvelist.List{}, nil, over)
	return o, src, err
}

// The CVE list is located at the first of its places whose files its
// repository holds: the newest release, and the release before it where the
// newest lacks its whole list, as a release that opened a day once held the
// list of the day before under that day's name, or its file of what
// changed. The source states the place's standing and names the notes and
// files of the release read, a copy held that is of the release before is
// left as it is, and a fetch writes the notes and then the files.
func TestCVEListIsReadFromTheReleaseBefore(t *testing.T) {
	daySo := []string{listOpened + listNotes, misnamed, openedChanges, listClosed + listNotes, dayWhole, dayChanges}
	hourSo := []string{listHour + listNotes, listEarlier + listNotes, earlierWhole, earlierChanges}
	for name, tt := range map[string]struct {
		newest   string
		served   []string
		held     string
		standing string
		read     string
		fetched  []string
	}{
		"the newest whole": {listHour, []string{listHour + listNotes, hourWhole, hourChanges, listEarlier + listNotes, earlierWhole, earlierChanges}, "",
			"", listHour, []string{hourWhole, hourChanges}},
		"the newest's changes": {listHour, []string{listHour + listNotes, hourWhole, hourChanges}, listSameDay,
			"", listHour, []string{hourChanges}},
		"the newest's changes gone": {listHour, []string{listHour + listNotes, hourWhole, listEarlier + listNotes, earlierWhole, earlierChanges}, listSameDay,
			listBefore, listEarlier, []string{earlierChanges}},
		"a day opened with the list of the day before":  {listOpened, daySo, "", listBefore, listClosed, []string{dayWhole, dayChanges}},
		"a day opened so, the day's close held":         {listOpened, daySo, listClosed, listBefore, listClosed, nil},
		"a day opened so, an earlier day held":          {listOpened, daySo, listSameDay, listBefore, listClosed, []string{dayWhole, dayChanges}},
		"an hour with no file, no copy":                 {listHour, hourSo, "", listBefore, listEarlier, []string{earlierWhole, earlierChanges}},
		"an hour with no file, the same day held":       {listHour, hourSo, listSameDay, listBefore, listEarlier, []string{earlierChanges}},
		"an hour with no file, the release before held": {listHour, hourSo, listEarlier, listBefore, listEarlier, nil},
	} {
		o, src, err := listLocated(t, tt.newest, tt.served, tt.held)
		var want []string
		for _, file := range tt.fetched {
			want = append(want, listHost+listDownloads+file)
		}
		readNotes := listHost + listDownloads + tt.read + listNotes
		if err != nil || src.Standing != tt.standing || !slices.Equal(src.Pages, want) || len(src.Ahead) != 1 || src.Ahead[0].URL != readNotes ||
			src.URL != listHost+listRepository+"/releases/latest" || src.License == "" || src.Attribution == "" {
			t.Errorf("%s: located %q at the standing %q after the notes %+v, %v; want %q at %q after %s", name, src.Pages, src.Standing, src.Ahead, err, want, tt.standing, readNotes)
			continue
		}
		var got datasettest.Buffer
		if err := o.client.Fetch(context.Background(), cvelist.List{}, src, t.TempDir(), &got); err != nil {
			t.Errorf("%s: fetching gave %v", name, err)
			continue
		}
		var parts []string
		for _, part := range got.Parts() {
			parts = append(parts, part.URL)
		}
		if !slices.Equal(parts, append([]string{readNotes}, want...)) {
			t.Errorf("%s: fetched the parts %q, want the notes and %q", name, parts, want)
		}
	}
}

// Where neither the newest release nor the one before it holds its files, or
// the release before has no notes, locating the CVE list fails and names
// what is missing. A copy held that is current to the newest release is
// left as it is, whatever the release lacks, and one current to a later
// release than the newest ends the fetch at the first place.
func TestCVEListFailsWhereNoReleaseHoldsItsFiles(t *testing.T) {
	for name, tt := range map[string]struct {
		newest string
		served []string
		held   string
		what   string
	}{
		"neither release holds its whole list": {listOpened, []string{listOpened + listNotes, misnamed, openedChanges, listClosed + listNotes, dayChanges}, "", dayWhole},
		"neither holds what changed":           {listHour, []string{listHour + listNotes, hourWhole, listEarlier + listNotes, earlierWhole}, listSameDay, earlierChanges},
		"the release before has no notes":      {listOpened, []string{listOpened + listNotes, misnamed, openedChanges, dayWhole, dayChanges}, "", listClosed + listNotes},
		"no release has notes":                 {listHour, nil, "", listEarlier + listNotes},
	} {
		var fe *Error
		if _, src, err := listLocated(t, tt.newest, tt.served, tt.held); !errors.As(err, &fe) || !fe.missing || !strings.Contains(err.Error(), tt.what) {
			t.Errorf("%s: located %+v, %v; want it missing: %s", name, src.Pages, err, tt.what)
		}
	}

	if _, src, err := listLocated(t, listHour, []string{listHour + listNotes}, listHour); err != nil || src.Standing != "" || len(src.Pages) != 0 || !src.Stated || src.Size != 0 {
		t.Errorf("over a copy of the newest located %+v, %v", src, err)
	}
	if _, src, err := listLocated(t, listHour, []string{listHour + listNotes}, "cve_2026-12-12_0400Z"); !refused(err, "before cve_2026-12-12_0400Z, which the copy held is current to") {
		t.Errorf("over a copy later than the newest located %+v, %v", src.Pages, err)
	}
}
