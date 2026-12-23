// internal/dataset/fetch/fetch_test.go

package fetch

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/papa0four/orkowatch/internal/dataset"
	"github.com/papa0four/orkowatch/internal/dataset/datasettest"
	"github.com/papa0four/orkowatch/internal/dataset/msrc"
	"github.com/papa0four/orkowatch/internal/elevation"
	"github.com/papa0four/orkowatch/internal/osfingerprint"
)

// origin is a TLS server standing in for the source of a dataset, with the
// client that trusts it, a record of what it was sent, and the waits the
// client made between tries, which it records in place of waiting.
type origin struct {
	*httptest.Server
	client *Client

	mu       sync.Mutex
	requests []*http.Request
	waits    []time.Duration
}

// waited returns the waits the client has made.
func (o *origin) waited() []time.Duration {
	o.mu.Lock()
	defer o.mu.Unlock()
	return slices.Clone(o.waits)
}

// serve starts an origin whose paths answer with handlers.
func serve(t *testing.T, handlers map[string]http.HandlerFunc) *origin {
	t.Helper()
	o := &origin{}
	mux := http.NewServeMux()
	for path, handler := range handlers {
		mux.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) {
			o.mu.Lock()
			o.requests = append(o.requests, r.Clone(context.Background()))
			o.mu.Unlock()
			handler(w, r)
		})
	}
	o.Server = httptest.NewTLSServer(mux)
	t.Cleanup(o.Close)

	roots := x509.NewCertPool()
	roots.AddCert(o.Certificate())
	o.client = newClient(roots, nil)
	o.client.pause = func(ctx context.Context, d time.Duration) error {
		o.mu.Lock()
		o.waits = append(o.waits, d)
		o.mu.Unlock()
		return ctx.Err()
	}
	return o
}

// at is the test dataset served at path of the origin.
func (o *origin) at(path string) dataset.Dataset {
	return datasettest.Dataset{Name: "wanted", Applies: true, From: dataset.Origin{URL: o.URL + path}}
}

// fetchDirect fetches d with c from its origin's own address, where Locate
// finds an origin with no index.
func fetchDirect(c *Client, d dataset.Dataset, w dataset.Sink) error {
	o := d.Origin(nil)
	return c.Fetch(context.Background(), d, Source{Origin: o, URL: o.URL, Limit: dataset.FetchLimit(d)}, os.TempDir(), w)
}

// received returns the requests the origin has been sent.
func (o *origin) received() []*http.Request {
	o.mu.Lock()
	defer o.mu.Unlock()
	return slices.Clone(o.requests)
}

// send writes body as the answer, stating its length when stated is set.
func send(t *testing.T, body string, stated bool) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		if stated {
			w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		} else {
			w.(http.Flusher).Flush()
		}
		if _, err := w.Write([]byte(body)); err != nil {
			t.Logf("the test server could not answer: %v", err)
		}
	}
}

// refused reports whether err is a fetch failure that will not clear and
// names what.
func refused(err error, what string) bool {
	var fe *Error
	return errors.As(err, &fe) && !fe.passing && strings.Contains(err.Error(), what)
}

// The data is written as served, its size is what the server states, and
// each request carries the fixed client name, asks for no encoding, and
// holds nothing else: no query, no cookie, no other header.
func TestFetchAndWhatItSends(t *testing.T) {
	o := serve(t, map[string]http.HandlerFunc{"/data": send(t, datasettest.Content, true)})
	d := o.at("/data")

	src, err := o.client.Locate(context.Background(), d, nil, nil)
	if err != nil || !src.Stated || src.Size != int64(len(datasettest.Content)) || src.URL != o.URL+"/data" || src.SHA256 != "" {
		t.Errorf("located %+v, %v", src, err)
	}
	var got datasettest.Buffer
	if err := fetchDirect(o.client, d, &got); err != nil || got.String() != datasettest.Content {
		t.Fatalf("fetched %q, %v", got.String(), err)
	}
	if want := []dataset.Part{{URL: o.URL + "/data", Size: int64(len(datasettest.Content))}}; !slices.Equal(got.Parts(), want) {
		t.Errorf("fetched in the parts %+v, want %+v", got.Parts(), want)
	}

	requests := o.received()
	if len(requests) != 2 || requests[0].Method != http.MethodHead || requests[1].Method != http.MethodGet {
		t.Fatalf("the server received %d requests", len(requests))
	}
	for _, r := range requests {
		var names []string
		for name := range r.Header {
			names = append(names, name)
		}
		slices.Sort(names)
		if !slices.Equal(names, []string{"Accept-Encoding", "User-Agent"}) {
			t.Errorf("%s carried the headers %q", r.Method, names)
		}
		if r.UserAgent() != "owatch" || r.Header.Get("Accept-Encoding") != "identity" || r.URL.RawQuery != "" {
			t.Errorf("%s carried %q, %q, and the query %q", r.Method, r.UserAgent(), r.Header.Get("Accept-Encoding"), r.URL.RawQuery)
		}
	}
}

// lineIndex reads an index of one line, a relative address, a SHA-256, and a
// size, resolving the address against where the index was fetched from.
func lineIndex(index io.Reader, at *url.URL) (dataset.Location, error) {
	var href, sum string
	var size int64
	if _, err := fmt.Fscan(index, &href, &sum, &size); err != nil {
		return dataset.Location{}, err
	}
	ref, err := url.Parse(href)
	if err != nil {
		return dataset.Location{}, err
	}
	return dataset.Location{URL: at.ResolveReference(ref).String(), SHA256: sum, Size: size}, nil
}

// sumOf is the SHA-256 of text in lower-case hexadecimal.
func sumOf(text string) string {
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:])
}

// indexed is the test dataset whose index is at each of places of o, in
// order, read by lineIndex within 1 KiB.
func (o *origin) indexed(places ...string) datasettest.Dataset {
	from := dataset.Origin{URL: o.URL + places[0], Index: &dataset.Index{MaxBytes: 1 << 10, Locate: lineIndex}}
	for _, p := range places[1:] {
		from.Elsewhere = append(from.Elsewhere, dataset.Place{URL: o.URL + p, Standing: "found at " + p})
	}
	return datasettest.Dataset{Name: "wanted", Applies: true, From: from}
}

// status answers with code and nothing else.
func status(code int) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(code) }
}

// An origin with an index is located by reading it: the data's address is
// the index's, resolved against where the index is, with the checksum and
// size it states, and the data is fetched from there. The index is fetched
// once, and nothing is asked with HEAD.
func TestLocateThroughAnIndex(t *testing.T) {
	o := serve(t, map[string]http.HandlerFunc{
		"/repo/repodata/index":         send(t, fmt.Sprintf("data/file.xml %s %d", sumOf(datasettest.Content), len(datasettest.Content)), true),
		"/repo/repodata/data/file.xml": send(t, datasettest.Content, true),
	})
	d := o.indexed("/repo/repodata/index")

	src, err := o.client.Locate(context.Background(), d, nil, nil)
	want := Source{Origin: d.From, URL: o.URL + "/repo/repodata/data/file.xml", SHA256: sumOf(datasettest.Content), Size: int64(len(datasettest.Content)), Stated: true}
	if err != nil || src.URL != want.URL || src.SHA256 != want.SHA256 || src.Size != want.Size || !src.Stated {
		t.Fatalf("located %+v, %v; want %+v", src, err, want)
	}
	var got datasettest.Buffer
	if err := o.client.Fetch(context.Background(), d, src, t.TempDir(), &got); err != nil || got.String() != datasettest.Content {
		t.Fatalf("fetched %q, %v", got.String(), err)
	}
	if parts := []dataset.Part{{URL: want.URL, Size: want.Size}}; !slices.Equal(got.Parts(), parts) {
		t.Errorf("fetched in the parts %+v, want the one the index named, %+v", got.Parts(), parts)
	}
	var asked []string
	for _, r := range o.received() {
		asked = append(asked, r.Method+" "+r.URL.Path)
	}
	if !slices.Equal(asked, []string{"GET /repo/repodata/index", "GET /repo/repodata/data/file.xml"}) {
		t.Errorf("the server was asked %q", asked)
	}
}

// Data whose checksum is not the one its index states is refused for good,
// naming both.
func TestLocatedChecksum(t *testing.T) {
	stated := sumOf("another file")
	o := serve(t, map[string]http.HandlerFunc{
		"/index": send(t, fmt.Sprintf("file %s %d", stated, len(datasettest.Content)), true),
		"/file":  send(t, datasettest.Content, true),
	})
	d := o.indexed("/index")
	src, err := o.client.Locate(context.Background(), d, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	var got datasettest.Buffer
	if err := o.client.Fetch(context.Background(), d, src, t.TempDir(), &got); !refused(err, "is not the file its index names") || !strings.Contains(err.Error(), stated) || !strings.Contains(err.Error(), sumOf(datasettest.Content)) {
		t.Errorf("a file that is not the one its index names gave %v, want it refused for good", err)
	}
}

// redirectedGuide is the Windows dataset with the addresses of its two
// places moved to a test server, its limits and its reading its own.
type redirectedGuide struct {
	msrc.Guide
	from dataset.Origin
}

func (r redirectedGuide) Origin(*osfingerprint.OSInfo) dataset.Origin { return r.from }

// The Windows dataset's own origin falls back to Microsoft's monthly
// documents when the guide answers that it is gone: the documents' listing
// is read, its documents named, its standing, terms, and limit taken, and
// every request of that place asks for JSON, where the guide's asked for
// none. A guide that answers otherwise ends the search there.
func TestTheWindowsDatasetFallsBackToTheDocuments(t *testing.T) {
	host := &osfingerprint.OSInfo{OS: "windows", Platform: "Microsoft Windows 11 Pro", PlatformVersion: "10.0.26300.9711", Architecture: "amd64",
		AdditionalInfo: map[string]string{osfingerprint.InstallationType: "Client"}}
	guideAnswer := status(http.StatusGone)
	var listing string
	o := serve(t, map[string]http.HandlerFunc{
		"/sug":          func(w http.ResponseWriter, r *http.Request) { guideAnswer(w, r) },
		"/cvrf/listing": func(w http.ResponseWriter, r *http.Request) { send(t, listing, true)(w, r) },
		"/cvrf/d/1":     send(t, " one", true),
		"/cvrf/d/2":     send(t, " two", true),
	})
	listing = fmt.Sprintf(`{"value":[{"ID":"2026-Oct","CvrfUrl":"%s/cvrf/d/1"},{"ID":"2026-Nov","CvrfUrl":"%s/cvrf/d/2"}]}`, o.URL, o.URL)
	from := msrc.Guide{}.Origin(host)
	from.URL = o.URL + "/sug"
	from.Elsewhere[0].URL = o.URL + "/cvrf/listing"
	d := redirectedGuide{from: from}

	src, err := o.client.Locate(context.Background(), d, host, nil)
	if err != nil {
		t.Fatal(err)
	}
	documents := msrc.Guide{}.Origin(host).Elsewhere[0]
	if src.URL != o.URL+"/cvrf/listing" || src.Standing != documents.Standing || src.Attribution != documents.Attribution || src.Limit != 1<<30 ||
		src.Accept != "application/json" || !slices.Equal(src.Pages, []string{o.URL + "/cvrf/d/1", o.URL + "/cvrf/d/2"}) {
		t.Fatalf("located %+v", src)
	}
	var got datasettest.Buffer
	if err := o.client.Fetch(context.Background(), d, src, t.TempDir(), &got); err != nil || got.String() != " one two" {
		t.Fatalf("fetched %q, %v", got.String(), err)
	}
	for _, r := range o.received() {
		want := "application/json"
		if r.URL.Path == "/sug" {
			want = ""
		}
		if got := r.Header.Get("Accept"); got != want {
			t.Errorf("%s asked for %q, want %q", r.URL.Path, got, want)
		}
	}

	guideAnswer = status(http.StatusServiceUnavailable)
	before, waited := len(o.received()), len(o.waited())
	if _, err := o.client.Locate(context.Background(), d, host, nil); err == nil {
		t.Error("a guide answering 503 was passed over")
	}
	o.triedOnly(t, "/sug", before, waited)
}

// The Windows dataset's own origin is led from the guide's first row of the
// host's key to the count of every row of the products it names, asking the
// test server where the guide's place was moved, and the pages are those of
// that count; the source is still the guide's place.
func TestTheWindowsDatasetIsLedToEveryProduct(t *testing.T) {
	host := &osfingerprint.OSInfo{OS: "windows", Platform: "Microsoft Windows 11 Pro", PlatformVersion: "10.0.26300.9711", Architecture: "amd64",
		AdditionalInfo: map[string]string{osfingerprint.InstallationType: "Client"}}
	var filters []string
	o := serve(t, map[string]http.HandlerFunc{
		"/sug": func(w http.ResponseWriter, r *http.Request) {
			q := r.URL.Query()
			filter := q.Get("$filter")
			answer := ""
			switch {
			case q.Get("$skip") != "":
				answer = `{"@odata.count":1500,"value":[]}`
			case strings.HasPrefix(filter, "productId eq "):
				answer = `{"@odata.count":1500,"value":[]}`
			case strings.HasSuffix(filter, " and productId gt 21946"):
				answer = `{"@odata.count":0,"value":[]}`
			default:
				answer = `{"@odata.count":1,"value":[{"id":"r1","productId":21946}]}`
			}
			filters = append(filters, filter)
			send(t, answer, true)(w, r)
		},
	})
	from := msrc.Guide{}.Origin(host)
	from.URL = strings.Replace(from.URL, "https://api.msrc.microsoft.com/sug/v2.0/en-US/affectedProduct", o.URL+"/sug", 1)
	src, err := o.client.Locate(context.Background(), redirectedGuide{from: from}, host, nil)
	if err != nil {
		t.Fatal(err)
	}
	if src.URL != from.URL || len(src.Pages) != 2 {
		t.Fatalf("located %+v", src)
	}
	for i, page := range src.Pages {
		u, err := url.Parse(page)
		if err != nil || u.Host != strings.TrimPrefix(o.URL, "https://") || u.Query().Get("$filter") != "productId eq 21946" || u.Query().Get("$skip") != []string{"0", "1000"}[i] {
			t.Errorf("page %d is %q, %v", i, page, err)
		}
	}
	if len(filters) != 3 || !strings.HasSuffix(filters[1], " and productId gt 21946") || filters[2] != "productId eq 21946" {
		t.Errorf("asked %q", filters)
	}
}

// triedOnly checks the requests the origin received since its first before
// and the waits the client made since its first waited: all were of path, and
// each try after the first followed a wait within the bound backoff sets for
// it.
func (o *origin) triedOnly(t *testing.T, path string, before, waited int) {
	t.Helper()
	asked, waits := o.received()[before:], o.waited()[waited:]
	for _, r := range asked {
		if r.URL.Path != path {
			t.Errorf("%s was asked for after %s, which ends the search", r.URL.Path, path)
		}
	}
	if len(asked) != len(waits)+1 {
		t.Errorf("%s was asked %d times after %d waits, want one more ask than waits", path, len(asked), len(waits))
	}
	bound := firstRetryWait
	for i, w := range waits {
		if w < 0 || w > bound {
			t.Errorf("wait %d was %s, want 0 to %s", i+1, w, bound)
		}
		bound *= retryGrowth
	}
}

// A place that answers it holds nothing there, 404 or 410, moves the search
// to the next place, with or without an index, and the source found takes
// the standing of the place it was found at, the origin's own having none; any other answer ends it
// there, and the last place's answer is the search's.
func TestLocateMovesOnFromMissing(t *testing.T) {
	index := send(t, fmt.Sprintf("file %s %d", sumOf(datasettest.Content), len(datasettest.Content)), true)
	o := serve(t, map[string]http.HandlerFunc{
		"/gone":        status(http.StatusNotFound),
		"/removed":     status(http.StatusGone),
		"/down":        status(http.StatusServiceUnavailable),
		"/forbidden":   status(http.StatusForbidden),
		"/archive/idx": index,
		"/data":        send(t, datasettest.Content, true),
	})

	if src, err := o.client.Locate(context.Background(), o.indexed("/gone", "/removed", "/archive/idx"), nil, nil); err != nil || src.URL != o.URL+"/archive/file" || src.Standing != "found at /archive/idx" {
		t.Errorf("an index past two missing places: %+v, %v", src, err)
	}
	plain := datasettest.Dataset{Name: "wanted", Applies: true, From: dataset.Origin{URL: o.URL + "/gone", Elsewhere: []dataset.Place{{URL: o.URL + "/data", Standing: "found at /data"}}}}
	if src, err := o.client.Locate(context.Background(), plain, nil, nil); err != nil || src.URL != o.URL+"/data" || !src.Stated || src.Standing != "found at /data" {
		t.Errorf("data past a missing place: %+v, %v", src, err)
	}
	plain.From.URL = o.URL + "/data"
	if src, err := o.client.Locate(context.Background(), plain, nil, nil); err != nil || src.URL != o.URL+"/data" || src.Standing != "" {
		t.Errorf("data at the origin's own address: %+v, %v, want no standing", src, err)
	}
	termed := datasettest.Dataset{Name: "wanted", Applies: true, From: dataset.Origin{URL: o.URL + "/gone", License: "CC0 1.0", Attribution: "The source",
		Elsewhere: []dataset.Place{{URL: o.URL + "/data", Attribution: "The other publication"}}}}
	if src, err := o.client.Locate(context.Background(), termed, nil, nil); err != nil || src.License != "CC0 1.0" || src.Attribution != "The other publication" {
		t.Errorf("data at a place stating its attribution: %+v, %v", src, err)
	}
	termed.From.URL = o.URL + "/data"
	if src, err := o.client.Locate(context.Background(), termed, nil, nil); err != nil || src.License != "CC0 1.0" || src.Attribution != "The source" {
		t.Errorf("data at the origin's own address: %+v, %v, want the origin's terms", src, err)
	}
	for _, first := range []string{"/down", "/forbidden"} {
		before, waited := len(o.received()), len(o.waited())
		_, err := o.client.Locate(context.Background(), o.indexed(first, "/archive/idx"), nil, nil)
		if err == nil || !strings.Contains(err.Error(), first) {
			t.Errorf("%s first gave %v, want its own failure", first, err)
		}
		o.triedOnly(t, first, before, waited)
	}
	var fe *Error
	if _, err := o.client.Locate(context.Background(), o.indexed("/gone", "/removed"), nil, nil); !errors.As(err, &fe) || fe.passing || !strings.Contains(err.Error(), "/removed") {
		t.Errorf("only missing places gave %v, want the last place's failure", err)
	}
}

// What an index gives is held to its origin before anything is fetched: an
// index past its limit, one its reader refuses, an address that is not HTTPS
// or is on another host, a checksum not written in full, and a size outside
// what the dataset's origin may serve are each refused for good. So is an
// index stated without its limit or reader.
func TestLocateRefuses(t *testing.T) {
	sum := sumOf(datasettest.Content)
	o := serve(t, map[string]http.HandlerFunc{
		"/big":       send(t, strings.Repeat("x", 1<<10+1), true),
		"/garbled":   send(t, "file", true),
		"/plain":     send(t, fmt.Sprintf("http://%s/file %s 10", "127.0.0.1", sum), true),
		"/away":      send(t, fmt.Sprintf("https://elsewhere.example/file %s 10", sum), true),
		"/short-sum": send(t, "file abc123 10", true),
		"/upper-sum": send(t, fmt.Sprintf("file %s 10", strings.ToUpper(sum)), true),
		"/empty":     send(t, fmt.Sprintf("file %s 0", sum), true),
		"/huge":      send(t, fmt.Sprintf("file %s %d", sum, datasettest.MaxBytes+1), true),
	})
	for path, what := range map[string]string{
		"/big":       "more than the 1024 bytes it may hold",
		"/garbled":   "the index at",
		"/plain":     "is not an HTTPS address",
		"/away":      "elsewhere.example is not a host this dataset is fetched from",
		"/short-sum": "gives no SHA-256",
		"/upper-sum": "gives no SHA-256",
		"/empty":     "as 0 bytes",
		"/huge":      fmt.Sprintf("as %d bytes", datasettest.MaxBytes+1),
	} {
		before := len(o.received())
		if _, err := o.client.Locate(context.Background(), o.indexed(path), nil, nil); !refused(err, what) {
			t.Errorf("%s gave %v, want it refused for good: %s", path, err, what)
		}
		if asked := len(o.received()) - before; asked != 1 {
			t.Errorf("%s: the server was asked %d times, want only for the index", path, asked)
		}
	}
	for name, index := range map[string]*dataset.Index{
		"no limit":  {Locate: lineIndex},
		"no reader": {MaxBytes: 1 << 10},
	} {
		d := datasettest.Dataset{Name: "wanted", From: dataset.Origin{URL: o.URL + "/big", Index: index}}
		if _, err := o.client.Locate(context.Background(), d, nil, nil); !refused(err, "states an index without its limit and reader") {
			t.Errorf("an index with %s gave %v", name, err)
		}
	}
}

// lineListing reads a listing of one relative address a line, resolving each
// against where the listing was fetched from.
func lineListing(listing io.Reader, at *url.URL) ([]string, error) {
	data, err := io.ReadAll(listing)
	if err != nil {
		return nil, err
	}
	var pages []string
	for _, line := range strings.Fields(string(data)) {
		ref, err := url.Parse(line)
		if err != nil {
			return nil, err
		}
		pages = append(pages, at.ResolveReference(ref).String())
	}
	return pages, nil
}

// commaListing reads a listing of relative addresses separated by commas,
// resolving each against where the listing was fetched from.
func commaListing(listing io.Reader, at *url.URL) ([]string, error) {
	data, err := io.ReadAll(listing)
	if err != nil {
		return nil, err
	}
	var pages []string
	for _, part := range strings.Split(strings.TrimSpace(string(data)), ",") {
		ref, err := url.Parse(part)
		if err != nil {
			return nil, err
		}
		pages = append(pages, at.ResolveReference(ref).String())
	}
	return pages, nil
}

// A place that states its own pages is read by them, with its own limits,
// where the origin's place is read by the origin's: past a listing that is
// gone, the documents' listing is read as the documents list themselves, its
// standing taken, and its pages fetched in order. A gate its own pages state
// is read before its listing, and one that stands it down leaves it unread.
// Its own pages without a reader are refused before anything is asked.
func TestAPlaceStatesItsOwnPages(t *testing.T) {
	o := serve(t, map[string]http.HandlerFunc{
		"/list":     status(http.StatusGone),
		"/docs":     send(t, "d/1,d/2", true),
		"/d/1":      send(t, " one", true),
		"/d/2":      send(t, " two", true),
		"/inactive": send(t, "inactive", true),
	})
	d := o.paged("/list", 10)
	docs := dataset.Place{URL: o.URL + "/docs", Standing: "from the documents", Pages: &dataset.Pages{MaxBytes: 1 << 10, MaxPages: 2, List: commaListing}}
	d.From.Elsewhere = []dataset.Place{docs}
	src, err := o.client.Locate(context.Background(), d, nil, nil)
	if err != nil || src.Standing != "from the documents" || !slices.Equal(src.Pages, []string{o.URL + "/d/1", o.URL + "/d/2"}) {
		t.Fatalf("located %+v, %v", src, err)
	}
	var got datasettest.Buffer
	if err := o.client.Fetch(context.Background(), d, src, t.TempDir(), &got); err != nil || got.String() != " one two" {
		t.Errorf("fetched %q, %v", got.String(), err)
	}

	docs.Pages = &dataset.Pages{MaxBytes: 1 << 10, MaxPages: 1, List: commaListing}
	d.From.Elsewhere = []dataset.Place{docs}
	if _, err := o.client.Locate(context.Background(), d, nil, nil); !refused(err, "names 2 pages, more than the 1") {
		t.Errorf("the place's own page limit gave %v", err)
	}
	docs.Pages = &dataset.Pages{MaxBytes: 1 << 10, MaxPages: 2, List: commaListing, Gate: o.gated(o.URL + "/inactive").From.Pages.Gate}
	d.From.Elsewhere = []dataset.Place{docs}
	before := len(o.received())
	src, err = o.client.Locate(context.Background(), d, nil, nil)
	if err != nil || src.Standing != "the release is not one the tracker files for" || !slices.Equal(src.Pages, []string{o.URL + "/inactive"}) {
		t.Errorf("a gate the place's pages state located %+v, %v", src, err)
	}
	for _, r := range o.received()[before:] {
		if r.URL.Path == "/docs" {
			t.Error("the place's listing was read past its gate that stood it down")
		}
	}
	docs.Pages = &dataset.Pages{MaxBytes: 1 << 10, MaxPages: 2}
	d.From.Elsewhere = []dataset.Place{docs}
	before = len(o.received())
	if _, err := o.client.Locate(context.Background(), d, nil, nil); !refused(err, "states pages without their limits and reader") {
		t.Errorf("a place's pages with no reader gave %v", err)
	}
	if asked := len(o.received()) - before; asked != 0 {
		t.Errorf("the server was asked %d times for an origin refused as stated", asked)
	}
}

// Pages that state a media type ask for it with the gate, the listing, and
// every page, and pages that state none ask for none.
func TestPagesAskForTheirMediaType(t *testing.T) {
	o := serve(t, map[string]http.HandlerFunc{
		"/list":   status(http.StatusGone),
		"/active": send(t, "active", true),
		"/docs":   send(t, "d/1,d/2", true),
		"/d/1":    send(t, " one", true),
		"/d/2":    send(t, " two", true),
		"/open":   send(t, "p/1", true),
		"/p/1":    send(t, " page", true),
	})
	gated := o.gated(o.URL + "/active")
	gate := gated.From.Pages.Gate
	d := o.paged("/list", 10)
	d.From.Elsewhere = []dataset.Place{{URL: o.URL + "/docs", Pages: &dataset.Pages{MaxBytes: 1 << 10, MaxPages: 2, List: commaListing, Gate: gate, Accept: "application/json"}}}
	src, err := o.client.Locate(context.Background(), d, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := o.client.Fetch(context.Background(), d, src, t.TempDir(), &datasettest.Buffer{}); err != nil {
		t.Fatal(err)
	}
	plain := o.paged("/open", 10)
	src, err = o.client.Locate(context.Background(), plain, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := o.client.Fetch(context.Background(), plain, src, t.TempDir(), &datasettest.Buffer{}); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"/active": "application/json", "/docs": "application/json", "/d/1": "application/json", "/d/2": "application/json", "/open": "", "/p/1": ""}
	asked := map[string]int{}
	for _, r := range o.received() {
		w, ok := want[r.URL.Path]
		if !ok {
			continue
		}
		asked[r.URL.Path]++
		if got := r.Header.Get("Accept"); got != w {
			t.Errorf("%s asked for %q, want %q", r.URL.Path, got, w)
		}
	}
	for path := range want {
		if asked[path] == 0 {
			t.Errorf("%s was not asked for", path)
		}
	}
}

// A place that states its own limit is held to it: its pages together, the
// size an index there gives, and what a plain address there may send, each
// within it, where the origin's own place is held to the dataset's. A place
// that states a limit below none or above what the dataset's origin may serve
// is refused before anything is asked.
func TestAPlaceStatesItsOwnLimit(t *testing.T) {
	page := strings.Repeat("x", 600)
	o := serve(t, map[string]http.HandlerFunc{
		"/list":  status(http.StatusGone),
		"/open":  send(t, "d/1", true),
		"/docs":  send(t, "d/1,d/2", true),
		"/d/1":   send(t, page, true),
		"/d/2":   send(t, page, true),
		"/index": send(t, fmt.Sprintf("file %s %d", sumOf(datasettest.Content), len(datasettest.Content)), true),
		"/file":  send(t, datasettest.Content, true),
	})
	docs := dataset.Place{URL: o.URL + "/docs", Pages: &dataset.Pages{MaxBytes: 1 << 10, MaxPages: 2, List: commaListing}, MaxBytes: 1000}
	d := o.paged("/list", 10)
	d.From.Elsewhere = []dataset.Place{docs}
	src, err := o.client.Locate(context.Background(), d, nil, nil)
	if err != nil || src.Size != 1000 || src.Limit != 1000 || src.Stated {
		t.Fatalf("a place limited to 1000 bytes located %+v, %v", src, err)
	}
	if err := o.client.Fetch(context.Background(), d, src, t.TempDir(), &datasettest.Buffer{}); !refused(err, "of the 1000") {
		t.Errorf("two pages of 600 bytes at a place of 1000 gave %v, want them refused", err)
	}
	if src, err := o.client.Locate(context.Background(), o.paged("/open", 10), nil, nil); err != nil || src.Size != datasettest.MaxBytes || src.Limit != datasettest.MaxBytes {
		t.Errorf("the origin's own place located %+v, %v, want the dataset's limit", src, err)
	}

	indexed := o.indexed("/list", "/index")
	indexed.From.Elsewhere[0].MaxBytes = 5
	if _, err := o.client.Locate(context.Background(), indexed, nil, nil); !refused(err, "may serve 1 to 5") {
		t.Errorf("an index giving more than its place may hold gave %v", err)
	}
	plain := datasettest.Dataset{Name: "wanted", Applies: true, From: dataset.Origin{URL: o.URL + "/list", Elsewhere: []dataset.Place{{URL: o.URL + "/file", MaxBytes: 100}}}}
	if src, err := o.client.Locate(context.Background(), plain, nil, nil); err != nil || src.Limit != 100 {
		t.Errorf("a plain address at a place of 100 bytes located %+v, %v", src, err)
	}

	for _, limit := range []int64{-1, datasettest.MaxBytes + 1} {
		over := o.paged("/list", 10)
		over.From.Elsewhere = []dataset.Place{{URL: o.URL + "/docs", MaxBytes: limit}}
		before := len(o.received())
		if _, err := o.client.Locate(context.Background(), over, nil, nil); !refused(err, fmt.Sprintf("may hold %d bytes, where its origin may serve 1 to %d", limit, datasettest.MaxBytes)) {
			t.Errorf("a place of %d bytes gave %v", limit, err)
		}
		if asked := len(o.received()) - before; asked != 0 {
			t.Errorf("a place of %d bytes: the server was asked %d times", limit, asked)
		}
	}

	own := o.paged("/open", 10)
	own.From.MaxBytes = 1000
	if src, err := o.client.Locate(context.Background(), own, nil, nil); err != nil || src.URL != o.URL+"/open" || src.Size != 1000 || src.Limit != 1000 {
		t.Errorf("an origin limiting its own place to 1000 bytes located %+v, %v", src, err)
	}
	own.From.MaxBytes = datasettest.MaxBytes + 1
	before := len(o.received())
	if _, err := o.client.Locate(context.Background(), own, nil, nil); !refused(err, fmt.Sprintf("may hold %d bytes, where its origin may serve 1 to %d", datasettest.MaxBytes+1, datasettest.MaxBytes)) {
		t.Errorf("an origin's own place over the dataset's limit gave %v", err)
	}
	if asked := len(o.received()) - before; asked != 0 {
		t.Errorf("an origin's own place over the dataset's limit: the server was asked %d times", asked)
	}
}

// paged is the test dataset whose listing is at path of o, read by
// lineListing within 1 KiB and naming at most maxPages pages.
func (o *origin) paged(path string, maxPages int) datasettest.Dataset {
	return datasettest.Dataset{Name: "wanted", Applies: true, From: dataset.Origin{URL: o.URL + path, Pages: &dataset.Pages{MaxBytes: 1 << 10, MaxPages: maxPages, List: lineListing}}}
}

// patience is how long a test waits for what must happen before it fails, so
// a fetch that would hang fails its test instead of the run.
const patience = 10 * time.Second

// await fails the test unless c is closed or sent to within patience.
func await(t *testing.T, what string, c <-chan struct{}) {
	t.Helper()
	select {
	case <-c:
	case <-time.After(patience):
		t.Fatalf("%s did not happen", what)
	}
}

// held answers with then once until is closed, or not at all when the
// request ends first.
func held(until <-chan struct{}, then http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-until:
			then(w, r)
		case <-r.Context().Done():
		case <-time.After(patience):
		}
	}
}

// before answers with h and then closes done.
func before(done chan struct{}, h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		h(w, r)
		close(done)
	}
}

// untilEnded holds a request until the client ends it, then closes ended.
func untilEnded(ended chan struct{}) http.HandlerFunc {
	return func(_ http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
			close(ended)
		case <-time.After(patience):
		}
	}
}

// numbered is a listing of n pages, p/1 to p/n.
func numbered(n int) string {
	var pages []string
	for i := 1; i <= n; i++ {
		pages = append(pages, "p/"+strconv.Itoa(i))
	}
	return strings.Join(pages, " ")
}

// fetching starts a fetch of the n pages the origin's /list names, and
// returns what it wrote and where its result will come.
func (o *origin) fetching(ctx context.Context, t *testing.T, n int) (*datasettest.Buffer, <-chan error) {
	t.Helper()
	d := o.paged("/list", n)
	src, err := o.client.Locate(ctx, d, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	var got datasettest.Buffer
	done := make(chan error, 1)
	go func() { done <- o.client.Fetch(ctx, d, src, t.TempDir(), &got) }()
	return &got, done
}

// roomy is a dataset that keeps less than its origin serves, whose origin
// may serve pages past spillAt.
type roomy struct{ datasettest.Dataset }

func (roomy) FetchMaxBytes() int64 { return 4 * spillAt }

func (roomy) Keep(dataset.Fetched, *osfingerprint.OSInfo, io.Writer) error {
	return nil
}

// filesIn is the names of the files in dir.
func filesIn(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

// awaitFile fails the test unless dir comes to hold one file of size bytes
// within patience.
func awaitFile(t *testing.T, dir string, size int64) {
	t.Helper()
	deadline := time.Now().Add(patience)
	for time.Now().Before(deadline) {
		if names := filesIn(t, dir); len(names) == 1 {
			if info, err := os.Stat(filepath.Join(dir, names[0])); err == nil && info.Size() == size {
				return
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("%s did not come to hold one file of %d bytes: %q", dir, size, filesIn(t, dir))
}

// A page past spillAt is held in a file of the fetch's scratch directory
// while it waits its turn, written in its place, and removed, both once the
// fetch is done and when a page before it fails. A fetch given no directory
// is refused before anything is asked.
func TestAPageLargerThanSpillAtIsHeldInAFile(t *testing.T) {
	big := strings.Repeat("b", spillAt+1)
	for _, fails := range []bool{false, true} {
		release, arrived := make(chan struct{}), make(chan struct{})
		first := send(t, "one ", true)
		if fails {
			first = status(http.StatusForbidden)
		}
		o := serve(t, map[string]http.HandlerFunc{
			"/list": send(t, numbered(3), true),
			"/p/1":  held(release, first),
			"/p/2":  before(arrived, send(t, big, true)),
			"/p/3":  send(t, " three", true),
		})
		d := roomy{o.paged("/list", 3)}
		src, err := o.client.Locate(context.Background(), d, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		scratch := t.TempDir()
		var got datasettest.Buffer
		done := make(chan error, 1)
		go func() { done <- o.client.Fetch(context.Background(), d, src, scratch, &got) }()
		await(t, "the second page", arrived)
		awaitFile(t, scratch, int64(len(big)))
		close(release)
		err = result(t, done)
		switch {
		case !fails && (err != nil || got.String() != "one "+big+" three"):
			t.Errorf("fetched %d bytes, %v, want the three pages in order", got.Len(), err)
		case fails && (err == nil || !strings.Contains(err.Error(), "/p/1")):
			t.Errorf("a first page that failed gave %v, want its failure", err)
		}
		if left := filesIn(t, scratch); len(left) != 0 {
			t.Errorf("fails %v: the fetch left %q", fails, left)
		}
	}

	o := serve(t, map[string]http.HandlerFunc{"/list": send(t, "p/1", true), "/p/1": send(t, "one", true)})
	d := o.paged("/list", 1)
	src, err := o.client.Locate(context.Background(), d, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	before := len(o.received())
	if err := o.client.Fetch(context.Background(), d, src, "", &datasettest.Buffer{}); !refused(err, "no directory to hold its pages in") {
		t.Errorf("a fetch with no directory gave %v", err)
	}
	if asked := len(o.received()) - before; asked != 0 {
		t.Errorf("a fetch with no directory asked %d times", asked)
	}
}

// result is what a fetch started with fetching came to, or fails the test
// when it has not ended within patience.
func result(t *testing.T, done <-chan error) error {
	t.Helper()
	select {
	case err := <-done:
		return err
	case <-time.After(patience):
		t.Fatal("the fetch did not end")
		return nil
	}
}

// asked reports whether the origin was asked for path.
func (o *origin) asked(path string) bool {
	return slices.ContainsFunc(o.received(), func(r *http.Request) bool { return r.URL.Path == path })
}

// An origin with pages is located by reading its listing, each page's
// address held to the origin, and its pages are kept in the listing's order
// whatever order they are answered in, here the first last; the size is not
// stated, so the most the dataset's origin may serve is planned for.
func TestPagesAreKeptInTheListingsOrder(t *testing.T) {
	two, three := make(chan struct{}), make(chan struct{})
	o := serve(t, map[string]http.HandlerFunc{
		"/list":   send(t, "p/1\np/2\np/3\n", true),
		"/p/1":    held(three, send(t, "one ", true)),
		"/p/2":    before(two, send(t, "two ", false)),
		"/p/3":    held(two, before(three, send(t, "three", true))),
		"/unused": send(t, "never", true),
	})
	d := o.paged("/list", 3)
	src, err := o.client.Locate(context.Background(), d, nil, nil)
	want := []string{o.URL + "/p/1", o.URL + "/p/2", o.URL + "/p/3"}
	if err != nil || !slices.Equal(src.Pages, want) || src.Requests() != 3 || src.Stated || src.Size != dataset.FetchLimit(d) || src.URL != o.URL+"/list" {
		t.Fatalf("located %+v, %v", src, err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), patience)
	defer cancel()
	var got datasettest.Buffer
	if err := o.client.Fetch(ctx, d, src, t.TempDir(), &got); err != nil || got.String() != "one two three" {
		t.Fatalf("fetched %q, %v", got.String(), err)
	}
	if parts := []dataset.Part{{URL: want[0], Size: 4}, {URL: want[1], Offset: 4, Size: 4}, {URL: want[2], Offset: 8, Size: 5}}; !slices.Equal(got.Parts(), parts) {
		t.Errorf("fetched in the parts %+v, want %+v", got.Parts(), parts)
	}
	var asked []string
	for _, r := range o.received() {
		asked = append(asked, r.Method+" "+r.URL.Path)
	}
	slices.Sort(asked)
	if !slices.Equal(asked, []string{"GET /list", "GET /p/1", "GET /p/2", "GET /p/3"}) {
		t.Errorf("the server was asked %q", asked)
	}
	if (Source{}).Requests() != 1 {
		t.Error("a source with no pages is not one request")
	}
	if waits := o.waited(); len(waits) != 0 {
		t.Errorf("a server that states no rate was waited for %v", waits)
	}
}

// Every request to the host of a place that states a rate starts the rate's
// gap after the one before, its listing and its pages alike, though the pages
// are asked for at once: one place's rate holds the host's requests to it.
func TestRequestsAreHeldToTheRateTheirServerStates(t *testing.T) {
	o := serve(t, map[string]http.HandlerFunc{"/list": send(t, "p/1\np/2\np/3\n", true),
		"/p/1": send(t, "one ", true), "/p/2": send(t, "two ", true), "/p/3": send(t, "three", true)})
	d := o.paged("/list", 3)
	const gap = 5 * time.Second
	d.From.Elsewhere = []dataset.Place{{URL: o.URL + "/elsewhere", Rate: dataset.Rate{Requests: 2, Per: 2 * gap}}}
	src, err := o.client.Locate(context.Background(), d, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	var got datasettest.Buffer
	if err := o.client.Fetch(context.Background(), d, src, t.TempDir(), &got); err != nil || got.String() != "one two three" {
		t.Fatalf("fetched %q, %v", got.String(), err)
	}
	waits := o.waited()
	slices.Sort(waits)
	if len(waits) != 3 {
		t.Fatalf("the four requests waited %v, want three waits", waits)
	}
	for i, w := range waits {
		if want := time.Duration(i+1) * gap; w > want || w < want-time.Second {
			t.Errorf("wait %d was %s, want %s", i+1, w, want)
		}
	}
}

// A page whose own address answers that it holds nothing is fetched from the
// second address its pages state, kept in its place, and one at neither fails
// as missing, naming both; a page that fails otherwise, and one with no second
// address, fails as it does at its own. The source counts one further request
// for each page with a second address.
func TestAPageNotAtItsAddressIsAskedAtItsSecond(t *testing.T) {
	second := func(page string) string { return strings.Replace(page, "/p/", "/d/", 1) }
	for name, tt := range map[string]struct {
		first     http.HandlerFunc
		otherwise func(string) string
		want      string
		fails     []string
		asked     bool
	}{
		"not found":         {first: status(http.StatusNotFound), otherwise: second, want: "one two", asked: true},
		"gone":              {first: status(http.StatusGone), otherwise: second, want: "one two", asked: true},
		"at neither":        {first: status(http.StatusNotFound), otherwise: func(page string) string { return strings.Replace(page, "/p/", "/none/", 1) }, fails: []string{"/p/1 answered 404", "/none/1 answered 404"}},
		"forbidden":         {first: status(http.StatusForbidden), otherwise: second, fails: []string{"/p/1 answered 403"}},
		"no second address": {first: status(http.StatusNotFound), fails: []string{"/p/1 answered 404"}},
	} {
		o := serve(t, map[string]http.HandlerFunc{
			"/list":   send(t, "p/1 p/2", true),
			"/p/1":    tt.first,
			"/p/2":    send(t, "two", true),
			"/d/1":    send(t, "one ", true),
			"/d/2":    send(t, "never", true),
			"/none/1": status(http.StatusNotFound),
		})
		d := o.paged("/list", 2)
		d.From.Pages.Otherwise = tt.otherwise
		src, err := o.client.Locate(context.Background(), d, nil, nil)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if further := map[bool]int{true: 2, false: 0}[tt.otherwise != nil]; src.Requests() != 2 || src.Further() != further {
			t.Errorf("%s: %d requests and %d further, want 2 and %d", name, src.Requests(), src.Further(), further)
		}
		var got datasettest.Buffer
		err = o.client.Fetch(context.Background(), d, src, t.TempDir(), &got)
		switch {
		case tt.fails == nil && (err != nil || got.String() != tt.want):
			t.Errorf("%s: fetched %q, %v, want %q", name, got.String(), err, tt.want)
		case tt.fails == nil && !slices.Equal(got.Parts(), []dataset.Part{{URL: o.URL + "/d/1", Size: 4}, {URL: o.URL + "/p/2", Offset: 4, Size: 3}}):
			t.Errorf("%s: fetched in the parts %+v, want the first from its second address", name, got.Parts())
		case tt.fails != nil && !failsNaming(err, tt.fails):
			t.Errorf("%s: gave %v, want a failure that will not clear naming %q", name, err, tt.fails)
		}
		if o.asked("/d/1") != tt.asked || o.asked("/d/2") {
			t.Errorf("%s: second addresses asked: /d/1 %v, /d/2 %v; want /d/1 %v and /d/2 never", name, o.asked("/d/1"), o.asked("/d/2"), tt.asked)
		}
	}
}

// failsNaming reports whether err is a fetch failure that will not clear and
// names each of parts.
func failsNaming(err error, parts []string) bool {
	var fe *Error
	if !errors.As(err, &fe) || fe.passing {
		return false
	}
	for _, part := range parts {
		if !strings.Contains(err.Error(), part) {
			return false
		}
	}
	return true
}

// A second address the origin does not allow refuses the listing before any
// page is asked for.
func TestASecondAddressIsHeldToTheOrigin(t *testing.T) {
	o := serve(t, map[string]http.HandlerFunc{"/list": send(t, "p/1", true), "/p/1": send(t, "one", true)})
	d := o.paged("/list", 1)
	d.From.Pages.Otherwise = func(string) string { return "https://elsewhere.example/d/1" }
	if _, err := o.client.Locate(context.Background(), d, nil, nil); !refused(err, "whose second address is refused: elsewhere.example is not a host") {
		t.Errorf("a second address on another host gave %v", err)
	}
	if o.asked("/p/1") {
		t.Error("a listing with a refused second address had its page asked for")
	}
}

// Pages are asked for up to four at a time and no more: with every page held
// until four have been asked for, four are in flight at the most. The client
// keeps a connection for each of them.
func TestPagesInFlight(t *testing.T) {
	const pages = 9
	var inFlight, peak atomic.Int64
	arrived, release := make(chan struct{}, pages), make(chan struct{})
	handlers := map[string]http.HandlerFunc{"/list": send(t, numbered(pages), true)}
	for i := 1; i <= pages; i++ {
		handlers["/p/"+strconv.Itoa(i)] = func(w http.ResponseWriter, r *http.Request) {
			now := inFlight.Add(1)
			for seen := peak.Load(); now > seen && !peak.CompareAndSwap(seen, now); seen = peak.Load() {
			}
			arrived <- struct{}{}
			held(release, send(t, strconv.Itoa(i)+" ", true))(w, r)
			inFlight.Add(-1)
		}
	}
	o := serve(t, handlers)
	freed := sync.OnceFunc(func() { close(release) })
	t.Cleanup(freed)

	got, done := o.fetching(context.Background(), t, pages)
	for range pagesInFlight {
		await(t, "a page of the first four being asked for", arrived)
	}
	freed()
	if err := result(t, done); err != nil || got.String() != "1 2 3 4 5 6 7 8 9 " {
		t.Errorf("fetched %q, %v", got.String(), err)
	}
	if peak.Load() != 4 {
		t.Errorf("%d pages were in flight at the most, want 4", peak.Load())
	}
	if kept := o.client.transport.(*http.Transport).MaxIdleConnsPerHost; kept != pagesInFlight {
		t.Errorf("the client keeps %d idle connections a host, want %d", kept, pagesInFlight)
	}
}

// A page that has arrived and waits for those before it still holds its
// place: with the first page held and the next three answered, the fifth is
// not asked for until the first is written. That it is not asked for can
// only be shown by waiting, so the test waits a moment for a request that
// must not come.
func TestAPageHeldCountsAsInFlight(t *testing.T) {
	const pages = 6
	release, answered, fifth := make(chan struct{}), make(chan struct{}, pages), make(chan struct{}, pages)
	var released, early atomic.Bool
	handlers := map[string]http.HandlerFunc{
		"/list": send(t, numbered(pages), true),
		"/p/1":  held(release, send(t, "1 ", true)),
	}
	for i := 2; i <= pages; i++ {
		handlers["/p/"+strconv.Itoa(i)] = func(w http.ResponseWriter, r *http.Request) {
			if i > pagesInFlight {
				if !released.Load() {
					early.Store(true)
				}
				fifth <- struct{}{}
			}
			send(t, strconv.Itoa(i)+" ", true)(w, r)
			answered <- struct{}{}
		}
	}
	o := serve(t, handlers)
	freed := sync.OnceFunc(func() { close(release) })
	t.Cleanup(freed)

	got, done := o.fetching(context.Background(), t, pages)
	for range pagesInFlight - 1 {
		await(t, "a page after the first being answered", answered)
	}
	select {
	case <-fifth:
	case <-time.After(200 * time.Millisecond):
	}
	released.Store(true)
	freed()
	if err := result(t, done); err != nil || got.String() != "1 2 3 4 5 6 " {
		t.Errorf("fetched %q, %v", got.String(), err)
	}
	if early.Load() {
		t.Error("a fifth page was asked for while four were in flight or held")
	}
}

// counted counts the answers whose bodies are open, for a test to see that
// none is when a fetch has returned, and tells began of each answer as it
// begins to arrive.
type counted struct {
	http.RoundTripper
	open  *atomic.Int64
	began func(path string)
}

func (c counted) RoundTrip(r *http.Request) (*http.Response, error) {
	resp, err := c.RoundTripper.RoundTrip(r)
	if err == nil {
		c.open.Add(1)
		resp.Body = closing{resp.Body, c.open}
		c.began(r.URL.Path)
	}
	return resp, err
}

// closing counts its body closed, once.
type closing struct {
	io.ReadCloser
	open *atomic.Int64
}

func (c closing) Close() error {
	c.open.Add(-1)
	return c.ReadCloser.Close()
}

// A page that cannot be fetched ends the fetch with its own failure, marked
// as it was judged, here one that may clear, and not with that of a page it
// ended: the first page, asked for and not yet answered when the second
// fails, has its request ended; the third, whose answer had begun, is no
// longer being read when the fetch returns, so no page's download outlives
// it; and no page beyond those in flight is asked for. Pages that together
// pass what the dataset's origin may serve are refused for good.
func TestAPageThatFailsEndsTheFetch(t *testing.T) {
	const pages = 9
	half := strings.Repeat("x", datasettest.MaxBytes/2+1)
	arrived, ended, streaming, cut := make(chan struct{}), make(chan struct{}), make(chan struct{}), make(chan struct{})
	both := make(chan struct{})
	go func() {
		<-arrived
		<-streaming
		close(both)
	}()
	handlers := map[string]http.HandlerFunc{
		"/list":  send(t, numbered(pages), true),
		"/large": send(t, "big/1 big/2", true),
		"/p/1": func(w http.ResponseWriter, r *http.Request) {
			close(arrived)
			untilEnded(ended)(w, r)
		},
		"/p/2": held(both, status(http.StatusServiceUnavailable)),
		"/p/3": func(w http.ResponseWriter, r *http.Request) {
			w.(http.Flusher).Flush()
			untilEnded(cut)(w, r)
		},
		"/big/1": send(t, half, true),
		"/big/2": send(t, half, false),
	}
	for i := 4; i <= pages; i++ {
		handlers["/p/"+strconv.Itoa(i)] = send(t, "x", true)
	}
	o := serve(t, handlers)
	var open atomic.Int64
	o.client.transport = counted{o.client.transport, &open, func(path string) {
		if path == "/p/3" {
			close(streaming)
		}
	}}

	_, done := o.fetching(context.Background(), t, pages)
	var fe *Error
	if err := result(t, done); !errors.As(err, &fe) || !fe.passing || !strings.Contains(err.Error(), "/p/2 answered") {
		t.Errorf("a page the server could not answer gave %v", err)
	}
	if n := open.Load(); n != 0 {
		t.Errorf("%d answers were still being read when the fetch returned", n)
	}
	await(t, "the request of the page not yet answered being ended", ended)
	await(t, "the request of the page being read being ended", cut)
	for i := pagesInFlight + 1; i <= pages; i++ {
		if path := "/p/" + strconv.Itoa(i); o.asked(path) {
			t.Errorf("%s, beyond the pages in flight, was asked for", path)
		}
	}

	big := o.paged("/large", 2)
	src, err := o.client.Locate(context.Background(), big, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	var got datasettest.Buffer
	if err := o.client.Fetch(context.Background(), big, src, t.TempDir(), &got); !refused(err, "the dataset's origin may serve") {
		t.Errorf("pages past the limit together gave %v, want them refused for good", err)
	}
}

// A fetch its caller ends is ended, with the caller's ending as its failure,
// which will not clear.
func TestPagesEndWithTheirCaller(t *testing.T) {
	ended := make(chan struct{})
	arrived := make(chan struct{})
	o := serve(t, map[string]http.HandlerFunc{
		"/list": send(t, numbered(2), true),
		"/p/1": func(w http.ResponseWriter, r *http.Request) {
			close(arrived)
			untilEnded(ended)(w, r)
		},
		"/p/2": send(t, "two", true),
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	_, done := o.fetching(ctx, t, 2)
	await(t, "the first page being asked for", arrived)
	cancel()
	var fe *Error
	if err := result(t, done); !errors.As(err, &fe) || fe.passing || !errors.Is(err, context.Canceled) {
		t.Errorf("a fetch its caller ended gave %v", err)
	}
	await(t, "the request of the page in flight being ended", ended)
}

// Every download of a fetch draws on the one size the dataset's origin may
// serve: one that states more than those before it left, or sends more
// without stating it, is refused for good, naming what was left and the
// limit, and downloads that together reach the limit and no more are
// fetched. Pages fetched together draw on it too, in the order they arrive,
// so which of them is refused is not fixed, and is shown one after another.
func TestDownloadsShareTheLimit(t *testing.T) {
	most, rest := strings.Repeat("x", datasettest.MaxBytes-10), strings.Repeat("y", 10)
	o := serve(t, map[string]http.HandlerFunc{
		"/most":          send(t, most, true),
		"/rest":          send(t, rest, false),
		"/over-stated":   send(t, rest+"z", true),
		"/over-unstated": send(t, rest+"z", false),
	})
	after := func(second string) (string, error) {
		left := newBudget(datasettest.MaxBytes)
		src := Source{Origin: o.at("/most").Origin(nil)}
		var got datasettest.Buffer
		if err := o.client.fetchOne(context.Background(), src, o.URL+"/most", left, &got); err != nil {
			t.Fatal(err)
		}
		err := o.client.fetchOne(context.Background(), src, o.URL+second, left, &got)
		return got.String(), err
	}
	if got, err := after("/rest"); err != nil || got != most+rest {
		t.Errorf("downloads that together reach the limit gave %d bytes, %v", len(got), err)
	}
	if _, err := after("/over-stated"); !refused(err, "/over-stated is 11 bytes, more than the 10 left of the 1024 bytes the dataset's origin may serve") {
		t.Errorf("a download stating more than was left gave %v", err)
	}
	if _, err := after("/over-unstated"); !refused(err, "/over-unstated sent more than was left of the 1024 bytes the dataset's origin may serve") {
		t.Errorf("a download sending more than was left gave %v", err)
	}
}

// A listing past its limit, one that names more pages than the dataset may
// take, one its reader refuses, or a page that is not HTTPS or is on another
// host, is refused for good before any page is fetched; so is an origin with
// both an index and pages, or pages without their limits and reader.
func TestPagesRefuses(t *testing.T) {
	o := serve(t, map[string]http.HandlerFunc{
		"/big":     send(t, strings.Repeat("p/1 ", 1<<9), true),
		"/many":    send(t, "p/1 p/2 p/3", true),
		"/away":    send(t, "p/1 https://elsewhere.example/p/2", true),
		"/plain":   send(t, "http://127.0.0.1/p/1", true),
		"/garbled": send(t, "%zz", true),
	})
	for path, tt := range map[string]struct {
		pages int
		what  string
	}{
		"/big":     {10, "more than the 1024 bytes it may hold"},
		"/many":    {2, "names 3 pages, more than the 2 wanted may take"},
		"/away":    {10, "elsewhere.example is not a host this dataset is fetched from"},
		"/plain":   {10, "is not an HTTPS address"},
		"/garbled": {10, "the listing at"},
	} {
		before := len(o.received())
		if _, err := o.client.Locate(context.Background(), o.paged(path, tt.pages), nil, nil); !refused(err, tt.what) {
			t.Errorf("%s gave %v, want it refused for good: %s", path, err, tt.what)
		}
		if asked := len(o.received()) - before; asked != 1 {
			t.Errorf("%s: the server was asked %d times, want only for the listing", path, asked)
		}
	}
	both := o.paged("/many", 10)
	both.From.Index = &dataset.Index{MaxBytes: 1 << 10, Locate: lineIndex}
	if _, err := o.client.Locate(context.Background(), both, nil, nil); !refused(err, "states both an index and pages") {
		t.Errorf("an origin with an index and pages gave %v", err)
	}
	for name, pages := range map[string]*dataset.Pages{
		"no limit":    {MaxPages: 10, List: lineListing},
		"no page cap": {MaxBytes: 1 << 10, List: lineListing},
		"no reader":   {MaxBytes: 1 << 10, MaxPages: 10},
	} {
		d := datasettest.Dataset{Name: "wanted", From: dataset.Origin{URL: o.URL + "/many", Pages: pages}}
		if _, err := o.client.Locate(context.Background(), d, nil, nil); !refused(err, "states pages without their limits and reader") {
			t.Errorf("pages with %s gave %v", name, err)
		}
	}
}

// titled is the test dataset paged from the listing at /list of o, whose
// pages name a further page for each word they hold, t/ and the word beside
// the listing, at most perPage for each page listed.
func (o *origin) titled(perPage int) datasettest.Dataset {
	d := o.paged("/list", 10)
	d.From.Pages.Then = &dataset.Then{PerPage: perPage, List: func(fetched io.Reader, _ dataset.Held, at *url.URL) (dataset.Further, error) {
		data, err := io.ReadAll(fetched)
		if err != nil {
			return dataset.Further{}, err
		}
		var pages []string
		for _, word := range strings.Fields(string(data)) {
			pages = append(pages, at.ResolveReference(&url.URL{Path: "t/" + word}).String())
		}
		return dataset.Further{Pages: pages}, nil
	}}
	return d
}

// The pages a source's pages name are fetched after them, in the order they
// are named, each kept as a part of its own after the pages that named it.
// They are named from the pages as they are kept, in order, beside the
// listing's address, and the most there may be, known once the listing is
// read, is their number for each page listed.
func TestFurtherPagesAreNamedByThePagesFetched(t *testing.T) {
	o := serve(t, map[string]http.HandlerFunc{
		"/list":  send(t, "p/1 p/2", true),
		"/p/1":   send(t, "one two ", true),
		"/p/2":   send(t, "three ", false),
		"/t/one": send(t, "1", true), "/t/two": send(t, "2", false), "/t/three": send(t, "3", true),
	})
	d := o.titled(2)
	src, err := o.client.Locate(context.Background(), d, nil, nil)
	if err != nil || src.Then == nil || src.ThenMost != 4 || src.Requests() != 2 || src.From() != o.URL+"/list" {
		t.Fatalf("located %+v, %v", src, err)
	}
	var got datasettest.Buffer
	if err := o.client.Fetch(context.Background(), d, src, t.TempDir(), &got); err != nil || got.String() != "one two three 123" {
		t.Fatalf("fetched %q, %v", got.String(), err)
	}
	parts := []dataset.Part{{URL: o.URL + "/p/1", Size: 8}, {URL: o.URL + "/p/2", Offset: 8, Size: 6},
		{URL: o.URL + "/t/one", Offset: 14, Size: 1}, {URL: o.URL + "/t/two", Offset: 15, Size: 1}, {URL: o.URL + "/t/three", Offset: 16, Size: 1}}
	if !slices.Equal(got.Parts(), parts) {
		t.Errorf("fetched in the parts %+v, want %+v", got.Parts(), parts)
	}
	if src, err := o.client.Locate(context.Background(), o.paged("/list", 10), nil, nil); err != nil || src.Then != nil || src.ThenMost != 0 {
		t.Errorf("pages that name none located %+v, %v", src, err)
	}
}

// What names the further pages is given the copy held the source was
// located with, and none where it was located with none.
func TestFurtherPagesAreNamedOverTheCopyHeld(t *testing.T) {
	o := serve(t, map[string]http.HandlerFunc{
		"/list": send(t, "p/1", true),
		"/p/1":  send(t, "one", true),
		"/t/x":  send(t, "!", true),
	})
	var gave []string
	d := o.paged("/list", 10)
	d.From.Pages.Then = &dataset.Then{PerPage: 1, List: func(_ io.Reader, held dataset.Held, at *url.URL) (dataset.Further, error) {
		if held == nil {
			gave = append(gave, "none")
			return dataset.Further{}, nil
		}
		err := held(func(r io.Reader) error {
			data, err := io.ReadAll(r)
			gave = append(gave, string(data))
			return err
		})
		return dataset.Further{Pages: []string{at.ResolveReference(&url.URL{Path: "t/x"}).String()}}, err
	}}
	src, err := o.client.Locate(context.Background(), d, nil, nil)
	if err != nil || src.From() != o.URL+"/list" {
		t.Fatalf("located %+v, %v", src, err)
	}
	var got datasettest.Buffer
	if err := o.client.Fetch(context.Background(), d, src, t.TempDir(), &got); err != nil || got.String() != "one" {
		t.Fatalf("with no copy held fetched %q, %v", got.String(), err)
	}
	src, err = o.client.Locate(context.Background(), d, nil, func(consume func(io.Reader) error) error { return consume(strings.NewReader("the copy held")) })
	if err != nil {
		t.Fatal(err)
	}
	got = datasettest.Buffer{}
	if err := o.client.Fetch(context.Background(), d, src, t.TempDir(), &got); err != nil || got.String() != "one!" {
		t.Fatalf("over a copy held fetched %q, %v", got.String(), err)
	}
	if want := []string{"none", "the copy held"}; !slices.Equal(gave, want) {
		t.Errorf("the further pages were named over %q, want %q", gave, want)
	}
}

// Pages that name no further page are the whole fetch, and a reader that
// names its pages without reading every page does not hold the fetch.
func TestFurtherPagesMayBeNone(t *testing.T) {
	o := serve(t, map[string]http.HandlerFunc{
		"/list": send(t, "p/1 p/2", true),
		"/p/1":  send(t, strings.Repeat("x", 300), true),
		"/p/2":  send(t, strings.Repeat("y", 300), true),
		"/t/x":  send(t, "!", true),
	})
	d := o.titled(1)
	for name, tt := range map[string]struct {
		list func(io.Reader, dataset.Held, *url.URL) (dataset.Further, error)
		want string
	}{
		"none named": {func(fetched io.Reader, _ dataset.Held, _ *url.URL) (dataset.Further, error) {
			_, err := io.Copy(io.Discard, fetched)
			return dataset.Further{}, err
		}, strings.Repeat("x", 300) + strings.Repeat("y", 300)},
		"read in part": {func(fetched io.Reader, _ dataset.Held, at *url.URL) (dataset.Further, error) {
			_, err := fetched.Read(make([]byte, 1))
			return dataset.Further{Pages: []string{at.ResolveReference(&url.URL{Path: "t/x"}).String()}}, err
		}, strings.Repeat("x", 300) + strings.Repeat("y", 300) + "!"},
	} {
		d.From.Pages.Then.List = tt.list
		src, err := o.client.Locate(context.Background(), d, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), patience)
		var got datasettest.Buffer
		if err := o.client.Fetch(ctx, d, src, t.TempDir(), &got); err != nil || got.String() != tt.want {
			t.Errorf("%s: fetched %d bytes, %v", name, got.Len(), err)
		}
		cancel()
	}
}

// Further pages that are more than their source may name, one on another
// host, pages their reader refuses, and pages that with those before them
// hold more than the place may serve end the fetch for good, the first two
// before any further page is asked for; a page that cannot be fetched ends
// it as it ends any fetch, and its reader is not waited for. Further pages
// stated without their number or reader are refused before anything is
// asked.
func TestFurtherPagesRefuse(t *testing.T) {
	o := serve(t, map[string]http.HandlerFunc{
		"/list":   send(t, "p/1", true),
		"/p/1":    send(t, "one two", true),
		"/t/one":  send(t, strings.Repeat("1", datasettest.MaxBytes-10), true),
		"/t/two":  send(t, "2222", true),
		"/broken": send(t, "p/gone", true),
		"/p/gone": status(http.StatusNotFound),
	})
	fetch := func(d datasettest.Dataset) (int, error) {
		src, err := o.client.Locate(context.Background(), d, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		before := len(o.received())
		ctx, cancel := context.WithTimeout(context.Background(), patience)
		defer cancel()
		var got datasettest.Buffer
		err = o.client.Fetch(ctx, d, src, t.TempDir(), &got)
		return len(o.received()) - before, err
	}
	if asked, err := fetch(o.titled(1)); !refused(err, "/list name 2 further pages, more than the 1 they may") || asked != 1 {
		t.Errorf("more than may be named gave %v after %d requests", err, asked)
	}
	if asked, err := fetch(o.titled(2)); !refused(err, "left of the 1024 bytes the dataset's origin may serve") || asked != 3 {
		t.Errorf("past what the place may serve gave %v after %d requests", err, asked)
	}
	away := o.titled(2)
	away.From.Pages.Then.List = func(io.Reader, dataset.Held, *url.URL) (dataset.Further, error) {
		return dataset.Further{Pages: []string{"https://elsewhere.example/t/1"}}, nil
	}
	if asked, err := fetch(away); !refused(err, "name a further page that is refused: elsewhere.example is not a host this dataset is fetched from") || asked != 1 {
		t.Errorf("a further page on another host gave %v after %d requests", err, asked)
	}
	failing := o.titled(2)
	failing.From.Pages.Then.List = func(io.Reader, dataset.Held, *url.URL) (dataset.Further, error) {
		return dataset.Further{}, errors.New("a row names no vulnerability")
	}
	if asked, err := fetch(failing); !refused(err, "the further pages of "+o.URL+"/list: a row names no vulnerability") || asked != 1 {
		t.Errorf("pages their reader refuses gave %v after %d requests", err, asked)
	}
	broken := o.titled(2)
	broken.From.URL = o.URL + "/broken"
	if _, err := fetch(broken); err == nil || !strings.Contains(err.Error(), "/p/gone") {
		t.Errorf("a page that cannot be fetched gave %v", err)
	}
	for name, then := range map[string]*dataset.Then{
		"no number": {List: func(io.Reader, dataset.Held, *url.URL) (dataset.Further, error) { return dataset.Further{}, nil }},
		"no reader": {PerPage: 1},
	} {
		d := o.paged("/list", 10)
		d.From.Pages.Then = then
		before := len(o.received())
		if _, err := o.client.Locate(context.Background(), d, nil, nil); !refused(err, "states further pages without their number and reader") || len(o.received()) != before {
			t.Errorf("further pages with %s gave %v", name, err)
		}
	}
}

// A gate that stands the listing down leaves no further page to name, and
// one that does not opens the pages they are named from.
func TestFurtherPagesBehindAGate(t *testing.T) {
	o := serve(t, map[string]http.HandlerFunc{
		"/inactive": send(t, "inactive", true),
		"/active":   send(t, "active ", true),
		"/list":     send(t, "p/1", true),
		"/p/1":      send(t, "one ", true),
		"/t/active": send(t, "A", true), "/t/one": send(t, "1", true),
	})
	gate := func(answer io.Reader) (string, error) {
		text, err := io.ReadAll(answer)
		if strings.HasPrefix(string(text), "inactive") {
			return "stood down", err
		}
		return "", err
	}
	d := o.titled(2)
	d.From.Pages.Gate = &dataset.Gate{URL: o.URL + "/inactive", MaxBytes: 64, Read: gate}
	if src, err := o.client.Locate(context.Background(), d, nil, nil); err != nil || src.Then != nil || src.ThenMost != 0 {
		t.Errorf("a gate that stands the listing down located %+v, %v", src, err)
	}
	d.From.Pages.Gate.URL = o.URL + "/active"
	src, err := o.client.Locate(context.Background(), d, nil, nil)
	if err != nil || src.ThenMost != 2 {
		t.Fatalf("an open gate located %+v, %v", src, err)
	}
	var got datasettest.Buffer
	if err := o.client.Fetch(context.Background(), d, src, t.TempDir(), &got); err != nil || got.String() != "active one A1" {
		t.Errorf("fetched %q, %v", got.String(), err)
	}
}

// gated is the test dataset paged from the listing at /list of o, read after
// the gate at gate, whose answer "inactive" stands the listing down.
func (o *origin) gated(gate string) datasettest.Dataset {
	d := o.paged("/list", 10)
	d.From.Pages.Gate = &dataset.Gate{URL: gate, MaxBytes: 64, Read: func(answer io.Reader) (string, error) {
		text, err := io.ReadAll(answer)
		switch {
		case err != nil:
			return "", err
		case string(text) == "inactive":
			return "the release is not one the tracker files for", nil
		case string(text) == "active":
			return "", nil
		}
		return "", fmt.Errorf("%q is not the gate's answer", text)
	}}
	return d
}

// A gate is read before the listing. One that stands the listing down leaves
// it unread: the source is the gate alone, one request, with the gate's
// standing, and the gate's answer is what is fetched. One that does not opens
// the pages, its answer first.
func TestGateBeforeTheListing(t *testing.T) {
	o := serve(t, map[string]http.HandlerFunc{
		"/inactive": send(t, "inactive", true),
		"/active":   send(t, "active", true),
		"/list":     send(t, "p/1 p/2", true),
		"/p/1":      send(t, " one", true),
		"/p/2":      send(t, " two", true),
	})
	down := o.gated(o.URL + "/inactive")
	src, err := o.client.Locate(context.Background(), down, nil, nil)
	if err != nil || src.Requests() != 1 || src.Standing != "the release is not one the tracker files for" || !slices.Equal(src.Pages, []string{o.URL + "/inactive"}) {
		t.Fatalf("a gate that stands the listing down located %+v, %v", src, err)
	}
	for _, r := range o.received() {
		if r.URL.Path == "/list" {
			t.Error("the listing was read past a gate that stood it down")
		}
	}
	var got datasettest.Buffer
	if err := o.client.Fetch(context.Background(), down, src, t.TempDir(), &got); err != nil || got.String() != "inactive" {
		t.Errorf("fetched %q, %v", got.String(), err)
	}

	up := o.gated(o.URL + "/active")
	src, err = o.client.Locate(context.Background(), up, nil, nil)
	if err != nil || src.Standing != "" || !slices.Equal(src.Pages, []string{o.URL + "/active", o.URL + "/p/1", o.URL + "/p/2"}) {
		t.Fatalf("an open gate located %+v, %v", src, err)
	}
	got.Reset()
	if err := o.client.Fetch(context.Background(), up, src, t.TempDir(), &got); err != nil || got.String() != "active one two" {
		t.Errorf("fetched %q, %v", got.String(), err)
	}
}

// A gate off the origin's hosts, past its limit, refused by its reader, or
// stated without its address, limit, or reader is refused for good, and the
// listing is not read.
func TestGateRefuses(t *testing.T) {
	o := serve(t, map[string]http.HandlerFunc{
		"/big":   send(t, strings.Repeat("x", 65), true),
		"/other": send(t, "neither", true),
		"/list":  send(t, "p/1", true),
	})
	for name, tt := range map[string]struct {
		gate, what string
	}{
		"off the hosts":       {"https://elsewhere.example/gate", "elsewhere.example is not a host this dataset is fetched from"},
		"past its limit":      {o.URL + "/big", "the gate at " + o.URL + "/big is more than the 64 bytes it may hold"},
		"refused by its read": {o.URL + "/other", `"neither" is not the gate's answer`},
	} {
		_, err := o.client.Locate(context.Background(), o.gated(tt.gate), nil, nil)
		var fe *Error
		if err == nil || !strings.Contains(err.Error(), tt.what) || !errors.As(err, &fe) || fe.passing {
			t.Errorf("%s: gave %v, want it refused for good: %s", name, err, tt.what)
		}
	}
	for _, r := range o.received() {
		if r.URL.Path == "/list" {
			t.Error("the listing was read past a gate that was refused")
		}
	}
	d := o.gated(o.URL + "/other")
	d.From.Pages.Gate.Read = nil
	if _, err := o.client.Locate(context.Background(), d, nil, nil); !refused(err, "states a gate without its address, limit, and reader") {
		t.Errorf("a gate with no reader gave %v", err)
	}
}

// chain is a lead that reads a key from the place's answer, asks /next/<key>
// of the place's host for each key after it until one answers nothing, and
// names the listing /lists/<every key, joined by dashes>, as a source asked
// by a version names every product whose rows are then asked for by its key.
func chain() func(io.Reader, *url.URL, func(string) (io.Reader, error)) (string, error) {
	return func(answer io.Reader, at *url.URL, ask func(string) (io.Reader, error)) (string, error) {
		base := at.Scheme + "://" + at.Host
		key, err := io.ReadAll(answer)
		if err != nil {
			return "", err
		}
		keys := []string{string(key)}
		for {
			next, err := ask(base + "/next/" + keys[len(keys)-1])
			if err != nil {
				return "", err
			}
			key, err := io.ReadAll(next)
			if err != nil {
				return "", err
			}
			if len(key) == 0 {
				return base + "/lists/" + strings.Join(keys, "-"), nil
			}
			keys = append(keys, string(key))
		}
	}
}

// led is the test dataset whose place's answer at /first of o leads by chain
// to its listing, the lead asking up to maxAsks answers.
func (o *origin) led(maxAsks int) datasettest.Dataset {
	d := o.paged("/first", 10)
	d.From.Pages.Lead, d.From.Pages.MaxAsks = chain(), maxAsks
	return d
}

// A lead asks the answers it names in turn and gives the listing to read:
// the pages are those the led listing names, resolved against where it was
// read, the source is still the place's, and nothing else is asked. Behind a
// gate, the gate is read first and opens the pages.
func TestALeadFindsTheListing(t *testing.T) {
	o := serve(t, map[string]http.HandlerFunc{
		"/first":     send(t, "a", true),
		"/next/a":    send(t, "b", true),
		"/next/b":    send(t, "", true),
		"/lists/a-b": send(t, "p/1 p/2", true),
		"/lists/p/1": send(t, " one", true),
		"/lists/p/2": send(t, " two", true),
		"/active":    send(t, "active", true),
	})
	d := o.led(2)
	src, err := o.client.Locate(context.Background(), d, nil, nil)
	if err != nil || src.URL != o.URL+"/first" || !slices.Equal(src.Pages, []string{o.URL + "/lists/p/1", o.URL + "/lists/p/2"}) {
		t.Fatalf("located %+v, %v", src, err)
	}
	var asked []string
	for _, r := range o.received() {
		asked = append(asked, r.URL.Path)
	}
	if want := []string{"/first", "/next/a", "/next/b", "/lists/a-b"}; !slices.Equal(asked, want) {
		t.Errorf("asked %q, want %q", asked, want)
	}
	var got datasettest.Buffer
	if err := o.client.Fetch(context.Background(), d, src, t.TempDir(), &got); err != nil || got.String() != " one two" {
		t.Errorf("fetched %q, %v", got.String(), err)
	}

	gated := o.led(2)
	gated.From.Pages.Gate = o.gated(o.URL + "/active").From.Pages.Gate
	src, err = o.client.Locate(context.Background(), gated, nil, nil)
	if err != nil || !slices.Equal(src.Pages, []string{o.URL + "/active", o.URL + "/lists/p/1", o.URL + "/lists/p/2"}) {
		t.Errorf("a lead behind a gate located %+v, %v", src, err)
	}
}

// askOnce is a lead that asks address and names the listing lists/a of
// base, failing as the ask fails.
func askOnce(base, address string) func(io.Reader, *url.URL, func(string) (io.Reader, error)) (string, error) {
	return func(_ io.Reader, _ *url.URL, ask func(string) (io.Reader, error)) (string, error) {
		_, err := ask(address)
		return base + "/lists/a", err
	}
}

// ignoring is a lead that asks each address, logs how each ask failed and
// sets it aside, and names the listing lists/a of base.
func ignoring(t *testing.T, base string, addresses ...string) func(io.Reader, *url.URL, func(string) (io.Reader, error)) (string, error) {
	return func(_ io.Reader, _ *url.URL, ask func(string) (io.Reader, error)) (string, error) {
		for _, address := range addresses {
			if _, err := ask(address); err != nil {
				t.Logf("the lead sets aside %v", err)
			}
		}
		return base + "/lists/a", nil
	}
}

// A lead that asks past its limit, whose answers are past the most they may
// hold, that asks or names an address off the origin's hosts, or that its
// reader refuses, is refused for good, and the listing is not read. So is
// one that gives an address after an ask it made failed, so a listing is
// never read from what a lead gathered past a failure. Answers a lead may
// ask stated as fewer than none, or without a lead, are refused before
// anything is asked.
func TestALeadRefuses(t *testing.T) {
	o := serve(t, map[string]http.HandlerFunc{
		"/first":     send(t, "a", true),
		"/big":       send(t, strings.Repeat("a", 1<<10+1), true),
		"/next/a":    send(t, "b", true),
		"/next/b":    send(t, "", true),
		"/forbidden": status(http.StatusForbidden),
		"/lists/":    send(t, "p/1", true),
	})
	refuse := func(io.Reader, *url.URL, func(string) (io.Reader, error)) (string, error) {
		return "", errors.New("no key")
	}
	away := func(io.Reader, *url.URL, func(string) (io.Reader, error)) (string, error) {
		return "https://elsewhere.example/lists/a", nil
	}
	for name, tt := range map[string]struct {
		lead    func(io.Reader, *url.URL, func(string) (io.Reader, error)) (string, error)
		maxAsks int
		place   string
		what    string
	}{
		"past its asks":         {chain(), 1, "/first", "asks for more than the 1 answers wanted may"},
		"a big first answer":    {chain(), 2, "/big", "the answer at " + o.URL + "/big is more than the 1024 bytes it may hold"},
		"a big asked answer":    {askOnce(o.URL, o.URL+"/big"), 2, "/first", "the answer at " + o.URL + "/big is more than the 1024 bytes it may hold"},
		"asked off the hosts":   {askOnce(o.URL, "https://elsewhere.example/next/a"), 2, "/first", "elsewhere.example is not a host this dataset is fetched from"},
		"led off the hosts":     {away, 2, "/first", "elsewhere.example is not a host this dataset is fetched from"},
		"refused by its reader": {refuse, 2, "/first", "the lead at " + o.URL + "/first: no key"},
		"a failure set aside":   {ignoring(t, o.URL, o.URL+"/forbidden"), 2, "/first", o.URL + "/forbidden answered 403 Forbidden"},
		"its limit set aside":   {ignoring(t, o.URL, o.URL+"/next/a", o.URL+"/next/b"), 1, "/first", "asks for more than the 1 answers wanted may"},
	} {
		d := o.paged(tt.place, 10)
		d.From.Pages.Lead, d.From.Pages.MaxAsks = tt.lead, tt.maxAsks
		before := len(o.received())
		if _, err := o.client.Locate(context.Background(), d, nil, nil); !refused(err, tt.what) {
			t.Errorf("%s: gave %v, want it refused for good: %s", name, err, tt.what)
		}
		for _, r := range o.received()[before:] {
			if strings.HasPrefix(r.URL.Path, "/lists/") {
				t.Errorf("%s: the listing was read", name)
			}
		}
	}
	for name, pages := range map[string]*dataset.Pages{
		"fewer than none": {MaxBytes: 1 << 10, MaxPages: 10, List: lineListing, Lead: chain(), MaxAsks: -1},
		"with no lead":    {MaxBytes: 1 << 10, MaxPages: 10, List: lineListing, MaxAsks: 1},
	} {
		before := len(o.received())
		d := datasettest.Dataset{Name: "wanted", From: dataset.Origin{URL: o.URL + "/first", Pages: pages}}
		if _, err := o.client.Locate(context.Background(), d, nil, nil); !refused(err, "states that a lead may ask") {
			t.Errorf("answers %s gave %v", name, err)
		}
		if asked := len(o.received()) - before; asked != 0 {
			t.Errorf("answers %s: the server was asked %d times", name, asked)
		}
	}
}

// An answer a lead asks for that fails for a moment is tried again from the
// place's own answer, so the lead gathers every key again, and the listing
// is the one a lead that never failed finds. One that answers the server
// holds nothing there moves on to the origin's next place, as the place's
// own answer would.
func TestALeadIsTriedAgainWhole(t *testing.T) {
	var asks atomic.Int64
	o := serve(t, map[string]http.HandlerFunc{
		"/first": send(t, "a", true),
		"/next/a": func(w http.ResponseWriter, r *http.Request) {
			if asks.Add(1) == 1 {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			send(t, "b", true)(w, r)
		},
		"/next/b":    send(t, "", true),
		"/lists/a-b": send(t, "p/1", true),
		"/gone":      send(t, "c", true),
		"/next/c":    status(http.StatusNotFound),
		"/docs":      send(t, "d/1", true),
	})
	src, err := o.client.Locate(context.Background(), o.led(2), nil, nil)
	if err != nil || !slices.Equal(src.Pages, []string{o.URL + "/lists/p/1"}) {
		t.Fatalf("a lead with one answer tried again located %+v, %v", src, err)
	}
	count := map[string]int{}
	for _, r := range o.received() {
		count[r.URL.Path]++
	}
	if count["/first"] != 2 || count["/next/a"] != 2 || count["/next/b"] != 1 || count["/lists/a-b"] != 1 || len(o.waited()) != 1 {
		t.Errorf("asked %v after %d waits, want the lead from its first answer twice", count, len(o.waited()))
	}

	d := o.paged("/gone", 10)
	d.From.Pages.Lead, d.From.Pages.MaxAsks = chain(), 2
	d.From.Elsewhere = []dataset.Place{{URL: o.URL + "/docs", Standing: "from the documents", Pages: &dataset.Pages{MaxBytes: 1 << 10, MaxPages: 1, List: commaListing}}}
	if src, err := o.client.Locate(context.Background(), d, nil, nil); err != nil || src.URL != o.URL+"/docs" || src.Standing != "from the documents" || !slices.Equal(src.Pages, []string{o.URL + "/d/1"}) {
		t.Errorf("a lead that asked for an answer held nowhere located %+v, %v, want the next place", src, err)
	}
}

// Locating is allowed sizeTimeout for every answer the origin's places may
// need, in the order they are tried: the place's own, its gate, each answer
// its lead may ask, the listing the lead names, and each page read ahead
// with its second address.
func TestLocateTimeout(t *testing.T) {
	plain := dataset.Origin{URL: "https://example.com/data"}
	paged := &dataset.Pages{MaxBytes: 1, MaxPages: 1, List: lineListing}
	gated := &dataset.Pages{MaxBytes: 1, MaxPages: 1, List: lineListing, Gate: &dataset.Gate{}}
	led := &dataset.Pages{MaxBytes: 1, MaxPages: 1, List: lineListing, Gate: &dataset.Gate{}, Lead: chain(), MaxAsks: 8}
	ahead := &dataset.Pages{MaxBytes: 1, MaxPages: 3, List: lineListing, Then: &dataset.Then{PerPage: 1, Ahead: true}}
	then := &dataset.Pages{MaxBytes: 1, MaxPages: 3, List: lineListing, Then: &dataset.Then{PerPage: 1}}
	for name, tt := range map[string]struct {
		origin  dataset.Origin
		answers time.Duration
	}{
		"pages read ahead":    {dataset.Origin{URL: plain.URL, Pages: ahead}, 10},
		"pages not read":      {dataset.Origin{URL: plain.URL, Pages: then}, 1},
		"one place":           {plain, 1},
		"paged":               {dataset.Origin{URL: plain.URL, Pages: paged}, 1},
		"gated":               {dataset.Origin{URL: plain.URL, Pages: gated}, 2},
		"led behind a gate":   {dataset.Origin{URL: plain.URL, Pages: led}, 11},
		"led, then elsewhere": {dataset.Origin{URL: plain.URL, Pages: led, Elsewhere: []dataset.Place{{URL: plain.URL, Pages: paged}}}, 12},
	} {
		if got := locateTimeout(tt.origin); got != tt.answers*sizeTimeout {
			t.Errorf("%s: %s, want %s", name, got, tt.answers*sizeTimeout)
		}
	}
}

// A redirect on the same host is followed, and the address it came from is
// not sent on. One to a host the dataset does not list, one to plain HTTP,
// and one too many are each refused, and none is tried again.
func TestRedirects(t *testing.T) {
	var o *origin
	to := func(target func() string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, target(), http.StatusFound) }
	}
	handlers := map[string]http.HandlerFunc{
		"/data":      send(t, datasettest.Content, true),
		"/moved":     to(func() string { return "/data" }),
		"/elsewhere": to(func() string { return strings.Replace(o.URL, "127.0.0.1", "localhost", 1) + "/data" }),
		"/plain":     to(func() string { return strings.Replace(o.URL, "https://", "http://", 1) + "/data" }),
		"/loop":      to(func() string { return "/loop" }),
	}
	// A chain of n redirects ends at the data: /chain/n leads to /chain/n-1.
	for n := 1; n <= maxRedirects+1; n++ {
		next := "/data"
		if n > 1 {
			next = "/chain/" + strconv.Itoa(n-1)
		}
		handlers["/chain/"+strconv.Itoa(n)] = to(func() string { return next })
	}
	o = serve(t, handlers)

	var got datasettest.Buffer
	if err := fetchDirect(o.client, o.at("/moved"), &got); err != nil || got.String() != datasettest.Content {
		t.Fatalf("a redirect on the same host: %q, %v", got.String(), err)
	}
	requests := o.received()
	if last := requests[len(requests)-1]; last.URL.Path != "/data" || last.Referer() != "" {
		t.Errorf("after the redirect the server received %s with the referer %q", last.URL.Path, last.Referer())
	}

	got.Reset()
	if err := fetchDirect(o.client, o.at("/chain/"+strconv.Itoa(maxRedirects)), &got); err != nil || got.String() != datasettest.Content {
		t.Errorf("%d redirects: %q, %v, want them followed", maxRedirects, got.String(), err)
	}

	for path, what := range map[string]string{
		"/chain/" + strconv.Itoa(maxRedirects+1): "more than 5 redirects",
		"/elsewhere":                             "localhost is not a host this dataset is fetched from",
		"/plain":                                 "is not an HTTPS address",
		"/loop":                                  "more than 5 redirects",
	} {
		got.Reset()
		if err := fetchDirect(o.client, o.at(path), &got); !refused(err, what) {
			t.Errorf("%s gave %v, want it refused for good: %s", path, err, what)
		}
		if got.Len() != 0 {
			t.Errorf("%s wrote %q", path, got.String())
		}
	}
}

// An index and a listing that answer through a redirect are read with the
// address that answered, so what they name is resolved against where they
// are and not against the address that led there.
func TestReadersAreGivenTheAddressThatAnswered(t *testing.T) {
	to := func(target string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, target, http.StatusFound) }
	}
	o := serve(t, map[string]http.HandlerFunc{
		"/latest/index":   to("/tag/7/index"),
		"/tag/7/index":    send(t, fmt.Sprintf("file %s %d", sumOf(datasettest.Content), len(datasettest.Content)), true),
		"/latest/listing": to("/tag/7/listing"),
		"/tag/7/listing":  send(t, "one two", true),
	})

	src, err := o.client.Locate(context.Background(), o.indexed("/latest/index"), nil, nil)
	if want := o.URL + "/tag/7/file"; err != nil || src.URL != want {
		t.Errorf("the index located %q, %v; want %q", src.URL, err, want)
	}
	src, err = o.client.Locate(context.Background(), o.paged("/latest/listing", 2), nil, nil)
	if want := []string{o.URL + "/tag/7/one", o.URL + "/tag/7/two"}; err != nil || !slices.Equal(src.Pages, want) {
		t.Errorf("the listing named %q, %v; want %q", src.Pages, err, want)
	}
	if want := o.URL + "/latest/listing"; src.URL != want {
		t.Errorf("the listing's source is recorded at %q, want its place, %q", src.URL, want)
	}
}

// A host a dataset lists is one a redirect may lead to, in any case, and no
// other is.
func TestRedirectWithin(t *testing.T) {
	rule := redirectWithin(dataset.Origin{URL: "https://data.example/k", RedirectHosts: []string{"cdn.example"}})
	for address, allowed := range map[string]bool{
		"https://cdn.example/x":      true,
		"https://CDN.Example/x":      true,
		"https://cdn.example:8443/x": true,
		"https://evil.example/x":     false,
		"https://cdn.example.evil/x": false,
		"http://cdn.example/x":       false,
	} {
		u, err := url.Parse(address)
		if err != nil {
			t.Fatal(err)
		}
		req := &http.Request{URL: u, Header: http.Header{"Referer": {"https://data.example/"}}}
		if err := rule(req, nil); (err == nil) != allowed {
			t.Errorf("%s: %v, want allowed %v", address, err, allowed)
		}
		if req.Header.Get("Referer") != "" {
			t.Errorf("%s: the referer was kept", address)
		}
	}
}

// keeping is a dataset that keeps less than its origin serves, whose origin
// may serve twice what it keeps.
type keeping struct{ datasettest.Dataset }

func (keeping) FetchMaxBytes() int64 { return 2 * datasettest.MaxBytes }

func (keeping) Keep(dataset.Fetched, *osfingerprint.OSInfo, io.Writer) error {
	return nil
}

// A dataset that keeps less than its origin serves is fetched up to the
// origin's limit, not its own, and past it is refused.
func TestFetchLimitOfAKeepingDataset(t *testing.T) {
	within := strings.Repeat("x", datasettest.MaxBytes+1)
	past := strings.Repeat("x", 2*datasettest.MaxBytes+1)
	o := serve(t, map[string]http.HandlerFunc{"/within": send(t, within, true), "/past": send(t, past, false)})

	var got datasettest.Buffer
	if err := fetchDirect(o.client, keeping{o.at("/within").(datasettest.Dataset)}, &got); err != nil || got.String() != within {
		t.Errorf("a file within the origin's limit gave %v and %d bytes", err, got.Len())
	}
	if err := fetchDirect(o.client, keeping{o.at("/past").(datasettest.Dataset)}, &got); !refused(err, "the dataset's origin may serve") {
		t.Errorf("a file past the origin's limit gave %v, want it refused for good", err)
	}
}

// A body over what the dataset's origin may serve is refused, whether the server states
// its length or not, and a download past the time limit is refused. Neither
// is tried again.
func TestLimits(t *testing.T) {
	big := strings.Repeat("x", datasettest.MaxBytes+1)
	release := make(chan struct{})
	o := serve(t, map[string]http.HandlerFunc{
		"/stated":   send(t, big, true),
		"/unstated": send(t, big, false),
		"/slow": func(w http.ResponseWriter, _ *http.Request) {
			w.(http.Flusher).Flush()
			<-release
		},
	})
	t.Cleanup(func() { close(release) })

	var got datasettest.Buffer
	for _, path := range []string{"/stated", "/unstated"} {
		if err := fetchDirect(o.client, o.at(path), &got); !refused(err, "the dataset's origin may serve") {
			t.Errorf("%s gave %v, want it refused for good", path, err)
		}
	}

	o.client.timeout = 200 * time.Millisecond
	started := time.Now()
	if err := fetchDirect(o.client, o.at("/slow"), &got); !refused(err, "the time limit passed") {
		t.Errorf("a download that never ends gave %v, want it refused for good", err)
	}
	if waited := time.Since(started); waited > 5*time.Second {
		t.Errorf("gave up after %v", waited)
	}
}

// A download is allowed its size at 256 KiB a second, and never less than ten
// minutes: an 838 MB file is allowed the 54 minutes it needs at that rate.
func TestTimeLimit(t *testing.T) {
	c := newClient(nil, nil)
	for size, want := range map[int64]time.Duration{
		0:           10 * time.Minute,
		1 << 20:     10 * time.Minute,
		150 << 20:   10 * time.Minute,
		160 << 20:   640 * time.Second,
		837_827_112: 3197 * time.Second,
		2 << 30:     8192 * time.Second,
	} {
		if got := c.TimeLimit(size); got != want {
			t.Errorf("a download of %d bytes is allowed %v, want %v", size, got, want)
		}
	}
}

// A download that receives nothing for the stall time is ended as a failure
// that may clear, while one that keeps receiving runs past it.
func TestStall(t *testing.T) {
	release := make(chan struct{})
	write := func(w http.ResponseWriter, text string) {
		if _, err := w.Write([]byte(text)); err != nil {
			t.Logf("the test server could not answer: %v", err)
		}
		w.(http.Flusher).Flush()
	}
	o := serve(t, map[string]http.HandlerFunc{
		"/stalls": func(w http.ResponseWriter, _ *http.Request) {
			write(w, "owatch")
			<-release
		},
		"/trickles": func(w http.ResponseWriter, _ *http.Request) {
			for range 6 {
				write(w, "x")
				time.Sleep(50 * time.Millisecond)
			}
		},
	})
	// Released before the server closes, which waits for its handlers.
	t.Cleanup(func() { close(release) })
	o.client.stall = 150 * time.Millisecond

	var got datasettest.Buffer
	err := fetchDirect(o.client, o.at("/stalls"), &got)
	var fetchErr *Error
	if !errors.As(err, &fetchErr) || !fetchErr.passing || !strings.Contains(err.Error(), "nothing was received for 150ms") {
		t.Errorf("a stalled download gave %v, want a failure that may clear naming the stall", err)
	}
	got.Reset()
	if err := fetchDirect(o.client, o.at("/trickles"), &got); err != nil || got.String() != "xxxxxx" {
		t.Errorf("a download that kept receiving gave %v and %q", err, got.String())
	}
}

// wide is a dataset whose origin may serve two seconds' worth at the floor
// rate.
type wide struct{ datasettest.Dataset }

func (wide) FetchMaxBytes() int64 { return 2 * floorRate }

func (wide) Keep(dataset.Fetched, *osfingerprint.OSInfo, io.Writer) error {
	return nil
}

// A download whose size the server does not state is allowed the time the
// most its origin may serve needs, not only the floor.
func TestUnstatedSizeIsAllowedTheMost(t *testing.T) {
	o := serve(t, map[string]http.HandlerFunc{
		"/unstated": func(w http.ResponseWriter, _ *http.Request) {
			for range 8 {
				if _, err := w.Write([]byte("x")); err != nil {
					t.Logf("the test server could not answer: %v", err)
				}
				w.(http.Flusher).Flush()
				time.Sleep(100 * time.Millisecond)
			}
		},
	})
	o.client.timeout = 300 * time.Millisecond

	var got datasettest.Buffer
	if err := fetchDirect(o.client, wide{o.at("/unstated").(datasettest.Dataset)}, &got); err != nil || got.Len() != 8 {
		t.Errorf("a download of unstated size within the most its origin may serve gave %v and %d bytes", err, got.Len())
	}
}

// A server briefly unable to answer is a failure that may clear; a missing
// file, a certificate that does not verify, and an address that is not HTTPS
// are not.
func TestWhichFailuresPass(t *testing.T) {
	o := serve(t, map[string]http.HandlerFunc{
		"/unavailable": status(http.StatusServiceUnavailable),
		"/throttled":   status(http.StatusTooManyRequests),
		"/missing":     status(http.StatusNotFound),
		"/forbidden":   status(http.StatusForbidden),
		"/data":        send(t, datasettest.Content, true),
	})
	var got datasettest.Buffer
	for path, passing := range map[string]bool{"/unavailable": true, "/throttled": true, "/missing": false, "/forbidden": false} {
		var fe *Error
		if err := fetchDirect(o.client, o.at(path), &got); !errors.As(err, &fe) || fe.passing != passing {
			t.Errorf("%s gave %v, want a failure with passing %v", path, err, passing)
		}
	}

	untrusting := newClient(x509.NewCertPool(), nil)
	if err := fetchDirect(untrusting, o.at("/data"), &got); !refused(err, "certificate") {
		t.Errorf("an unverified certificate gave %v, want it refused for good", err)
	}
	plain := datasettest.Dataset{Name: "wanted", From: dataset.Origin{URL: strings.Replace(o.URL, "https://", "http://", 1) + "/data"}}
	if err := fetchDirect(o.client, plain, &got); !refused(err, "not an HTTPS address") {
		t.Errorf("a plain HTTP origin gave %v, want it refused for good", err)
	}
	if got.Len() != 0 {
		t.Errorf("a failed fetch wrote %q", got.String())
	}
}

// A server nothing answers at, as on a host with no network, is a failure
// that says no connection could be made; one that answers is not.
func TestUnreachable(t *testing.T) {
	o := serve(t, map[string]http.HandlerFunc{"/missing": status(http.StatusNotFound)})
	var got datasettest.Buffer
	var fe *Error
	if err := fetchDirect(o.client, o.at("/missing"), &got); !errors.As(err, &fe) || fe.Unreachable() {
		t.Errorf("a server that answered gave %v, want a failure that reached it", err)
	}

	gone := o.at("/missing")
	o.Close()
	err := fetchDirect(o.client, gone, &got)
	if !errors.As(err, &fe) || !fe.Unreachable() || !fe.passing || !strings.Contains(err.Error(), "no connection could be made") {
		t.Errorf("a server nothing answers at gave %v, want a failure that says no connection could be made", err)
	}
	if waits := len(o.waited()); waits != unreachableRetries {
		t.Errorf("a server nothing answers at was tried again %d times, want %d", waits, unreachableRetries)
	}
}

// A proxy nothing answers at is a failure that says no connection could be
// made, as a server nothing answers at is; a proxy that answers and refuses
// the request is not.
func TestUnreachableThroughProxy(t *testing.T) {
	o := serve(t, map[string]http.HandlerFunc{"/missing": status(http.StatusNotFound)})
	var got datasettest.Buffer
	var fe *Error

	refusing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	}))
	defer refusing.Close()
	if err := fetchDirect(o.through(t, refusing.URL), o.at("/missing"), &got); !errors.As(err, &fe) || fe.Unreachable() {
		t.Errorf("a proxy that answered gave %v, want a failure that reached it", err)
	}

	gone := httptest.NewServer(http.NotFoundHandler())
	gone.Close()
	before := len(o.waited())
	err := fetchDirect(o.through(t, gone.URL), o.at("/missing"), &got)
	if !errors.As(err, &fe) || !fe.Unreachable() || !fe.passing || !strings.Contains(err.Error(), "no connection could be made") {
		t.Errorf("a proxy nothing answers at gave %v, want a failure that says no connection could be made", err)
	}
	if waits := len(o.waited()) - before; waits != unreachableRetries {
		t.Errorf("a proxy nothing answers at was tried again %d times, want %d", waits, unreachableRetries)
	}
}

// through returns a client that trusts the origin and reaches it through the
// proxy at address, recording its waits as the origin's own client does.
func (o *origin) through(t *testing.T, address string) *Client {
	t.Helper()
	proxy, err := url.Parse(address)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(o.Certificate())
	c := newClient(roots, http.ProxyURL(proxy))
	c.pause = o.client.pause
	return c
}

// A request that fails for a reason that may clear is tried again until it
// has waited with the bound at the most, each wait drawn within its bound,
// and the failure says how many times it was tried; one that will not clear
// is not tried again.
func TestTriesAgain(t *testing.T) {
	o := serve(t, map[string]http.HandlerFunc{
		"/unavailable": status(http.StatusServiceUnavailable),
		"/forbidden":   status(http.StatusForbidden),
	})
	var got datasettest.Buffer
	err := fetchDirect(o.client, o.at("/unavailable"), &got)
	tries := 1
	for bound := firstRetryWait; bound <= maxRetryWait; bound *= retryGrowth {
		tries++
	}
	if err == nil || !strings.Contains(err.Error(), fmt.Sprintf("(tried %d times)", tries)) {
		t.Errorf("a server that stayed unavailable gave %v, want it tried %d times", err, tries)
	}
	o.triedOnly(t, "/unavailable", 0, 0)
	if len(o.received()) != tries {
		t.Errorf("the server was asked %d times, want %d", len(o.received()), tries)
	}

	before := len(o.received())
	if err := fetchDirect(o.client, o.at("/forbidden"), &got); err == nil || len(o.received())-before != 1 {
		t.Errorf("a failure that will not clear gave %v after %d asks, want one", err, len(o.received())-before)
	}
}

// fullSink is a sink on a disk with no space left.
type fullSink struct{ datasettest.Buffer }

func (*fullSink) Write([]byte) (int, error) { return 0, errNoSpace }

func (s *fullSink) Part(string) (io.Writer, error) { return s, nil }

var errNoSpace = errors.New("no space left on device")

// A download the host cannot keep is not asked for again, since the server
// did answer: a full disk stays full however often it is asked.
func TestADownloadThatCannotBeKeptIsNotTriedAgain(t *testing.T) {
	o := serve(t, map[string]http.HandlerFunc{"/data": send(t, "data", true)})
	err := fetchDirect(o.client, o.at("/data"), &fullSink{})
	if !errors.Is(err, errNoSpace) || !strings.Contains(err.Error(), "keep what ") {
		t.Errorf("a download that cannot be kept gave %v, want it to say so", err)
	}
	if asks := len(o.received()); asks != 1 {
		t.Errorf("the server was asked %d times, want once", asks)
	}
}

// A data file whose download broke partway is fetched again from its start,
// the sink restarted, so nothing of the broken download is kept, and what the
// broken download drew is given back to the budget: the file is more than
// half of what the origin may serve, so a second download drawing on what
// the first left would be refused.
func TestABrokenDownloadStartsOver(t *testing.T) {
	whole := strings.Repeat("x", datasettest.MaxBytes/2+1)
	var asks atomic.Int64
	o := serve(t, map[string]http.HandlerFunc{
		"/data": func(w http.ResponseWriter, r *http.Request) {
			if asks.Add(1) == 1 {
				// The length promised is not sent, so the client sees
				// the connection end partway.
				w.Header().Set("Content-Length", strconv.Itoa(len(whole)))
				if _, err := w.Write([]byte(whole[1:])); err != nil {
					t.Logf("the test server could not answer: %v", err)
				}
				return
			}
			send(t, whole, true)(w, r)
		},
	})
	var got datasettest.Buffer
	if err := fetchDirect(o.client, o.at("/data"), &got); err != nil || got.String() != whole {
		t.Errorf("a download that broke and was tried again gave %v and %d bytes, want the %d of the data once", err, got.Len(), len(whole))
	}
	if asks.Load() != 2 {
		t.Errorf("the data was asked for %d times, want twice", asks.Load())
	}
}

// A page that fails is fetched again by itself: the pages that arrived are
// not asked for again, and the data is whole.
func TestAPageIsTriedAgainAlone(t *testing.T) {
	var asks atomic.Int64
	o := serve(t, map[string]http.HandlerFunc{
		"/list": send(t, numbered(3), true),
		"/p/1":  send(t, "one", true),
		"/p/2": func(w http.ResponseWriter, r *http.Request) {
			if asks.Add(1) == 1 {
				w.WriteHeader(http.StatusBadGateway)
				return
			}
			send(t, " two", true)(w, r)
		},
		"/p/3": send(t, " three", true),
	})
	got, done := o.fetching(context.Background(), t, 3)
	if err := result(t, done); err != nil || got.String() != "one two three" {
		t.Fatalf("pages with one tried again gave %v and %q", err, got.String())
	}
	count := map[string]int{}
	for _, r := range o.received() {
		count[r.URL.Path]++
	}
	if count["/list"] != 1 || count["/p/1"] != 1 || count["/p/2"] != 2 || count["/p/3"] != 1 {
		t.Errorf("the server was asked %v, want the failed page twice and every other once", count)
	}
}

// A server that asks a wait with Retry-After is waited that long; one that
// asks past the most owatch waits ends the trying at once, saying so.
func TestRetryAfterIsWaited(t *testing.T) {
	var asks atomic.Int64
	o := serve(t, map[string]http.HandlerFunc{
		"/throttled": func(w http.ResponseWriter, r *http.Request) {
			if asks.Add(1) == 1 {
				w.Header().Set("Retry-After", "3")
				w.WriteHeader(http.StatusTooManyRequests)
				return
			}
			send(t, datasettest.Content, true)(w, r)
		},
		"/away": func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Retry-After", strconv.Itoa(int((maxRetryWait+time.Second)/time.Second)))
			w.WriteHeader(http.StatusServiceUnavailable)
		},
	})
	var got datasettest.Buffer
	if err := fetchDirect(o.client, o.at("/throttled"), &got); err != nil || got.String() != datasettest.Content {
		t.Errorf("a server asking a wait gave %v and %q", err, got.String())
	}
	if waits := o.waited(); !slices.Equal(waits, []time.Duration{3 * time.Second}) {
		t.Errorf("the client waited %v, want the 3s asked", waits)
	}

	before := len(o.received())
	err := fetchDirect(o.client, o.at("/away"), &got)
	if err == nil || !strings.Contains(err.Error(), "asks to be asked again in 33s") || len(o.received())-before != 1 {
		t.Errorf("a server asking past the most owatch waits gave %v after %d asks, want one ask naming its wait", err, len(o.received())-before)
	}
}

// Retry-After is read as seconds or as an HTTP-date, and as no wait when it
// is absent, in neither form, or names a time past; seconds too many to hold
// are the longest wait.
func TestRetryAfter(t *testing.T) {
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	for value, want := range map[string]time.Duration{
		"":                              0,
		"120":                           2 * time.Minute,
		"0":                             0,
		"-5":                            0,
		"soon":                          0,
		"Mon, 30 Nov 2026 12:00:45 GMT": 45 * time.Second,
		"Mon, 30 Nov 2026 11:59:00 GMT": 0,
		"99999999999999999":             math.MaxInt64,
	} {
		h := http.Header{}
		if value != "" {
			h.Set("Retry-After", value)
		}
		if got := retryAfter(h, now); got != want {
			t.Errorf("Retry-After %q is %s, want %s", value, got, want)
		}
	}
}

// Only HTTPS_PROXY names a proxy, and one that is not an address is refused.
func TestProxyFromEnvironment(t *testing.T) {
	t.Setenv("HTTP_PROXY", "http://other.example:1")
	t.Setenv("ALL_PROXY", "http://other.example:1")
	t.Setenv(proxyVariable, "")
	if proxy, err := proxyFromEnvironment(nil); proxy != nil || err != nil {
		t.Errorf("with HTTPS_PROXY unset: %v, %v", proxy, err)
	}
	t.Setenv(proxyVariable, "http://proxy.example:3128")
	if proxy, err := proxyFromEnvironment(nil); err != nil || proxy.Host != "proxy.example:3128" {
		t.Errorf("with HTTPS_PROXY set: %v, %v", proxy, err)
	}
	t.Setenv(proxyVariable, "proxy.example:3128")
	if _, err := proxyFromEnvironment(nil); !errors.Is(err, errProxy) {
		t.Errorf("a proxy that is not an address gave %v", err)
	}
}

// An elevated process is given no client.
func TestNewRefusesElevated(t *testing.T) {
	client, err := New()
	if elevation.Elevated() != errors.Is(err, ErrElevated) || (err == nil) != (client != nil) {
		t.Errorf("elevated %v: %v, %v", elevation.Elevated(), client, err)
	}
}

// An origin with files is located by asking each its size, the origin's own
// address first and then each file, and its data is fetched in that order as
// pages are; the size is stated only when every answer states its own.
func TestFilesAreFetchedInOrder(t *testing.T) {
	o := serve(t, map[string]http.HandlerFunc{
		"/data":     send(t, "one ", true),
		"/f/1":      send(t, "two ", true),
		"/f/2":      send(t, "three", true),
		"/unstated": send(t, "four", false),
	})
	d := datasettest.Dataset{Name: "wanted", Applies: true, From: dataset.Origin{URL: o.URL + "/data", Files: []string{o.URL + "/f/1", o.URL + "/f/2"}}}
	src, err := o.client.Locate(context.Background(), d, nil, nil)
	want := []string{o.URL + "/data", o.URL + "/f/1", o.URL + "/f/2"}
	if err != nil || !slices.Equal(src.Pages, want) || src.Requests() != 3 || !src.Stated || src.Size != 13 || src.URL != o.URL+"/data" {
		t.Fatalf("located %+v, %v", src, err)
	}
	var got datasettest.Buffer
	if err := o.client.Fetch(context.Background(), d, src, t.TempDir(), &got); err != nil || got.String() != "one two three" {
		t.Fatalf("fetched %q, %v", got.String(), err)
	}
	if parts := []dataset.Part{{URL: want[0], Size: 4}, {URL: want[1], Offset: 4, Size: 4}, {URL: want[2], Offset: 8, Size: 5}}; !slices.Equal(got.Parts(), parts) {
		t.Errorf("fetched in the parts %+v, want one for each file, %+v", got.Parts(), parts)
	}
	var asked []string
	for _, r := range o.received() {
		asked = append(asked, r.Method+" "+r.URL.Path)
	}
	if !slices.Equal(asked[:3], []string{"HEAD /data", "HEAD /f/1", "HEAD /f/2"}) {
		t.Errorf("the server was asked %q, want each size in order first", asked)
	}

	d.From.Files = append(d.From.Files, o.URL+"/unstated")
	if src, err := o.client.Locate(context.Background(), d, nil, nil); err != nil || src.Stated || src.Size != dataset.FetchLimit(d) || len(src.Pages) != 4 {
		t.Errorf("with a file whose size is not stated, located %+v, %v", src, err)
	}
}

// Files beside an index, pages, or a place elsewhere are refused for good,
// before the origin is asked anything.
func TestFilesBesideAnotherWayAreRefused(t *testing.T) {
	o := serve(t, map[string]http.HandlerFunc{"/data": send(t, "one", true)})
	files := []string{o.URL + "/data"}
	for name, from := range map[string]dataset.Origin{
		"an index":  {URL: o.URL + "/data", Files: files, Index: &dataset.Index{MaxBytes: 1 << 10, Locate: lineIndex}},
		"pages":     {URL: o.URL + "/data", Files: files, Pages: &dataset.Pages{MaxBytes: 1 << 10, MaxPages: 2, List: lineListing}},
		"elsewhere": {URL: o.URL + "/data", Files: files, Elsewhere: []dataset.Place{{URL: o.URL + "/data"}}},
	} {
		d := datasettest.Dataset{Name: "wanted", Applies: true, From: from}
		if _, err := o.client.Locate(context.Background(), d, nil, nil); !refused(err, "states files beside an index, pages, or a place elsewhere") {
			t.Errorf("files beside %s gave %v", name, err)
		}
	}
	if n := len(o.received()); n != 0 {
		t.Errorf("the origin was asked %d times", n)
	}
}

// ahead is titled with its pages read as the source is located.
func (o *origin) ahead(perPage int) datasettest.Dataset {
	d := o.titled(perPage)
	d.From.Pages.Then.Ahead = true
	return d
}

// paths is the path of each request o received.
func (o *origin) paths() []string {
	var paths []string
	for _, r := range o.received() {
		paths = append(paths, r.URL.Path)
	}
	return paths
}

// Pages read ahead are fetched as their source is located, and the source
// is then the further pages they name, their number and no bound of it, each
// asked its size, which is not stated where one does not state its own. A
// fetch writes the pages as they were read, each a part from its address,
// without asking for them again, and then the further pages.
func TestPagesReadAheadNameWhatIsFetched(t *testing.T) {
	o := serve(t, map[string]http.HandlerFunc{
		"/list":  send(t, "p/1 p/2", true),
		"/p/1":   send(t, "one two ", true),
		"/p/2":   send(t, "three ", false),
		"/t/one": send(t, "1", true), "/t/two": send(t, "2", false), "/t/three": send(t, "3", true),
	})
	d := o.ahead(2)
	src, err := o.client.Locate(context.Background(), d, nil, nil)
	further := []string{o.URL + "/t/one", o.URL + "/t/two", o.URL + "/t/three"}
	read := []Page{{URL: o.URL + "/p/1", Data: []byte("one two ")}, {URL: o.URL + "/p/2", Data: []byte("three ")}}
	if err != nil || !slices.Equal(src.Pages, further) || !reflect.DeepEqual(src.Ahead, read) || src.Requests() != 3 || src.Further() != 0 ||
		src.Then != nil || src.ThenMost != 0 || src.Stated || src.Size != datasettest.MaxBytes || src.URL != o.URL+"/list" || src.From() != o.URL+"/list" {
		t.Fatalf("located %+v, %v", src, err)
	}
	var asked []string
	for _, r := range o.received() {
		asked = append(asked, r.Method+" "+r.URL.Path)
	}
	if want := []string{"GET /list", "GET /p/1", "GET /p/2", "HEAD /t/one", "HEAD /t/two", "HEAD /t/three"}; !slices.Equal(asked, want) {
		t.Fatalf("locating asked for %q, want %q", asked, want)
	}
	var got datasettest.Buffer
	if err := o.client.Fetch(context.Background(), d, src, t.TempDir(), &got); err != nil || got.String() != "one two three 123" {
		t.Fatalf("fetched %q, %v", got.String(), err)
	}
	parts := []dataset.Part{{URL: o.URL + "/p/1", Size: 8}, {URL: o.URL + "/p/2", Offset: 8, Size: 6},
		{URL: o.URL + "/t/one", Offset: 14, Size: 1}, {URL: o.URL + "/t/two", Offset: 15, Size: 1}, {URL: o.URL + "/t/three", Offset: 16, Size: 1}}
	if !slices.Equal(got.Parts(), parts) {
		t.Errorf("fetched in the parts %+v, want %+v", got.Parts(), parts)
	}
	fetched := o.paths()[len(asked):]
	slices.Sort(fetched)
	if want := []string{"/t/one", "/t/three", "/t/two"}; !slices.Equal(fetched, want) {
		t.Errorf("fetching asked for %q, want only each further page, once: %q", fetched, want)
	}
}

// Further pages that pages read ahead name without their size are each asked
// it: the source states their sum where every one answers its own, and is
// refused where that is more than its place may serve. One that holds
// nothing fails its place as missing, so the next place is read, and fails
// the source at its last. Pages that state the size ask for none.
func TestFurtherPagesNamedAheadAreAskedTheirSize(t *testing.T) {
	o := serve(t, map[string]http.HandlerFunc{
		"/list":  send(t, "p/1", true),
		"/p/1":   send(t, "one two", true),
		"/t/one": send(t, "1", true), "/t/two": send(t, "22", true),
		"/gone":      send(t, "p/gone", true),
		"/p/gone":    send(t, "one missing", true),
		"/t/missing": status(http.StatusNotFound),
		"/large":     send(t, "p/large", true),
		"/p/large":   send(t, "one big", true),
		"/t/big":     send(t, strings.Repeat("x", 1<<10), true),
	})
	d := o.ahead(2)
	src, err := o.client.Locate(context.Background(), d, nil, nil)
	if err != nil || !src.Stated || src.Size != 3 || src.Requests() != 2 {
		t.Fatalf("located %+v, %v; want the 3 bytes the further pages answer", src, err)
	}

	gone := o.ahead(2)
	gone.From.URL = o.URL + "/gone"
	var fe *Error
	if _, err := o.client.Locate(context.Background(), gone, nil, nil); !errors.As(err, &fe) || !fe.missing || !strings.Contains(err.Error(), "/t/missing") {
		t.Errorf("a further page that is gone, at the last place, gave %v", err)
	}
	gone.From.Elsewhere = []dataset.Place{{URL: o.URL + "/list", Standing: "read whole"}}
	src, err = o.client.Locate(context.Background(), gone, nil, nil)
	if want := []string{o.URL + "/t/one", o.URL + "/t/two"}; err != nil || src.Standing != "read whole" || !slices.Equal(src.Pages, want) || src.Size != 3 {
		t.Errorf("a further page that is gone located %+v, %v; want the next place's", src, err)
	}

	large := o.ahead(2)
	large.From.URL = o.URL + "/large"
	if _, err := o.client.Locate(context.Background(), large, nil, nil); !refused(err, "/large answer that they hold 1025 bytes, where the dataset's origin may serve up to 1024") {
		t.Errorf("further pages past what the place may serve gave %v", err)
	}

	sized := o.ahead(2)
	sized.From.Pages.Then.List = func(io.Reader, dataset.Held, *url.URL) (dataset.Further, error) {
		return dataset.Further{Pages: []string{o.URL + "/t/missing"}, Size: 9}, nil
	}
	before := len(o.received())
	src, err = o.client.Locate(context.Background(), sized, nil, nil)
	if err != nil || !src.Stated || src.Size != 9 || len(o.received())-before != 2 {
		t.Errorf("pages that state the size located %+v, %v, after %d requests; want it as stated and no page asked", src, err, len(o.received())-before)
	}
}

// Pages read ahead name the further pages over the copy held the source is
// located with. Where they state the size of those, it is the source's,
// stated; where they name none, nothing is left to fetch, and a fetch writes
// the pages read and asks for nothing.
func TestPagesReadAheadStateWhatIsFetched(t *testing.T) {
	o := serve(t, map[string]http.HandlerFunc{
		"/list": send(t, "p/1", true),
		"/p/1":  send(t, "one", true),
		"/t/x":  send(t, "!!", true),
	})
	d := o.paged("/list", 10)
	d.From.Pages.Then = &dataset.Then{PerPage: 1, Ahead: true, List: func(fetched io.Reader, held dataset.Held, at *url.URL) (dataset.Further, error) {
		if _, err := io.ReadAll(fetched); err != nil || held == nil {
			return dataset.Further{}, err
		}
		var over string
		err := held(func(r io.Reader) error {
			data, err := io.ReadAll(r)
			over = string(data)
			return err
		})
		if over != "the copy held" {
			return dataset.Further{}, errors.New("not over the copy held")
		}
		return dataset.Further{Pages: []string{at.ResolveReference(&url.URL{Path: "t/x"}).String()}, Size: 2}, err
	}}
	src, err := o.client.Locate(context.Background(), d, nil, nil)
	if err != nil || src.Requests() != 0 || len(src.Pages) != 0 || len(src.Ahead) != 1 || !src.Stated || src.Size != 0 || src.From() != o.URL+"/list" {
		t.Fatalf("with no copy held located %+v, %v", src, err)
	}
	before := len(o.received())
	var got datasettest.Buffer
	if err := o.client.Fetch(context.Background(), d, src, t.TempDir(), &got); err != nil || got.String() != "one" || len(o.received()) != before ||
		!slices.Equal(got.Parts(), []dataset.Part{{URL: o.URL + "/p/1", Size: 3}}) {
		t.Fatalf("with nothing to fetch fetched %q in %+v, %v, after %d requests", got.String(), got.Parts(), err, len(o.received())-before)
	}
	src, err = o.client.Locate(context.Background(), d, nil, func(consume func(io.Reader) error) error { return consume(strings.NewReader("the copy held")) })
	if err != nil || src.Requests() != 1 || !src.Stated || src.Size != 2 || src.From() != o.URL+"/t/x" || src.URL != o.URL+"/list" {
		t.Fatalf("over a copy held located %+v, %v", src, err)
	}
	got = datasettest.Buffer{}
	if err := o.client.Fetch(context.Background(), d, src, t.TempDir(), &got); err != nil || got.String() != "one!!" {
		t.Errorf("over a copy held fetched %q, %v", got.String(), err)
	}
}

// A page read ahead that its address does not hold is read at its second
// address, and is a part from there; one at neither fails naming both.
func TestPagesReadAheadAtTheirSecondAddress(t *testing.T) {
	o := serve(t, map[string]http.HandlerFunc{
		"/list":   send(t, "p/1 p/gone", true),
		"/p/1":    send(t, "one ", true),
		"/p/gone": status(http.StatusNotFound),
		"/second": send(t, "two ", true),
		"/t/one":  send(t, "1", true), "/t/two": send(t, "2", true),
	})
	d := o.ahead(1)
	d.From.Pages.Otherwise = func(page string) string {
		if strings.HasSuffix(page, "/p/gone") {
			return o.URL + "/second"
		}
		return ""
	}
	src, err := o.client.Locate(context.Background(), d, nil, nil)
	if err != nil || len(src.Ahead) != 2 || src.Ahead[1].URL != o.URL+"/second" || src.Otherwise != nil || src.Further() != 0 {
		t.Fatalf("located %+v, %v", src, err)
	}
	var got datasettest.Buffer
	if err := o.client.Fetch(context.Background(), d, src, t.TempDir(), &got); err != nil || got.String() != "one two 12" || got.Parts()[1].URL != o.URL+"/second" {
		t.Errorf("fetched %q in %+v, %v", got.String(), got.Parts(), err)
	}
	d.From.Pages.Otherwise = func(page string) string {
		if strings.HasSuffix(page, "/p/gone") {
			return o.URL + "/p/gone"
		}
		return ""
	}
	if _, err := o.client.Locate(context.Background(), d, nil, nil); err == nil || strings.Count(err.Error(), "/p/gone") != 2 {
		t.Errorf("a page at neither address gave %v", err)
	}
}

// Locating refuses pages read ahead that hold more than a page may, that
// name more further pages than they may, one on another host, or a size
// those cannot have, that their reader refuses, a listing that names no page
// to read, and pages read ahead behind a gate, the last before anything is
// asked. A fetch refuses pages read that hold more together than the place
// may serve.
func TestPagesReadAheadRefuse(t *testing.T) {
	o := serve(t, map[string]http.HandlerFunc{
		"/list":  send(t, "p/1", true),
		"/p/1":   send(t, "one two", true),
		"/big":   send(t, "p/big", true),
		"/p/big": send(t, strings.Repeat("x", 1<<10+1), true),
		"/none":  send(t, "", true),
		"/wide":  send(t, "p/a p/b", true),
		"/p/a":   send(t, strings.Repeat("a", 600), true),
		"/p/b":   send(t, strings.Repeat("b", 600), true),
	})
	locate := func(d datasettest.Dataset) error {
		_, err := o.client.Locate(context.Background(), d, nil, nil)
		return err
	}
	if err := locate(o.ahead(1)); !refused(err, "/list name 2 further pages, more than the 1 they may") {
		t.Errorf("more than may be named gave %v", err)
	}
	big := o.ahead(1)
	big.From.URL = o.URL + "/big"
	if err := locate(big); !refused(err, "the page at "+o.URL+"/p/big is more than the 1024 bytes it may hold") {
		t.Errorf("a page past its limit gave %v", err)
	}
	none := o.ahead(1)
	none.From.URL = o.URL + "/none"
	if err := locate(none); !refused(err, "the listing at "+o.URL+"/none names no page to read") {
		t.Errorf("a listing of no page gave %v", err)
	}
	for name, tt := range map[string]struct {
		further dataset.Further
		err     error
		says    string
	}{
		"another host":   {dataset.Further{Pages: []string{"https://elsewhere.example/t/1"}}, nil, "name a further page that is refused: elsewhere.example is not a host this dataset is fetched from"},
		"a reader's no":  {dataset.Further{}, errors.New("a row names no vulnerability"), "the further pages of " + o.URL + "/list: a row names no vulnerability"},
		"less than none": {dataset.Further{Pages: []string{o.URL + "/t/one"}, Size: -1}, nil, "state that their further pages hold -1 bytes, where the dataset's origin may serve up to 1024"},
		"past the place": {dataset.Further{Pages: []string{o.URL + "/t/one"}, Size: 1<<10 + 1}, nil, "state that their further pages hold 1025 bytes"},
	} {
		d := o.ahead(2)
		d.From.Pages.Then.List = func(io.Reader, dataset.Held, *url.URL) (dataset.Further, error) { return tt.further, tt.err }
		if err := locate(d); !refused(err, tt.says) {
			t.Errorf("%s gave %v", name, err)
		}
	}
	gated := o.ahead(1)
	gated.From.Pages.Gate = &dataset.Gate{URL: o.URL + "/list", MaxBytes: 64, Read: func(io.Reader) (string, error) { return "", nil }}
	before := len(o.received())
	if err := locate(gated); !refused(err, "states pages read ahead behind a gate") || len(o.received()) != before {
		t.Errorf("pages read ahead behind a gate gave %v", err)
	}
	wide := o.ahead(1)
	wide.From.URL = o.URL + "/wide"
	wide.From.Pages.Then.List = func(io.Reader, dataset.Held, *url.URL) (dataset.Further, error) { return dataset.Further{}, nil }
	src, err := o.client.Locate(context.Background(), wide, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	var got datasettest.Buffer
	if err := o.client.Fetch(context.Background(), wide, src, t.TempDir(), &got); !refused(err, "/wide hold more than the 1024 bytes the dataset's origin may serve") {
		t.Errorf("pages read past what the place may serve gave %v", err)
	}
}
