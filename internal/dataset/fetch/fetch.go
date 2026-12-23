// internal/dataset/fetch/fetch.go

// Package fetch brings a dataset's data from its origin over HTTPS. It is the
// only part of owatch that opens a network connection, and it is held to what
// each dataset states of itself: the address its data is at, and the hosts a
// redirect from that address may lead to. It sends nothing about the host it
// runs on, reads no more than the dataset's origin may serve, and gives up
// when a download runs past the time its size allows or stalls. A request
// that fails for a reason that may clear is tried again, each wait longer
// than the last. It never runs elevated: a privileged process that reads what
// a server sends puts that server's input in front of everything the process
// can do.
package fetch

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/papa0four/orkowatch/internal/dataset"
	"github.com/papa0four/orkowatch/internal/elevation"
	"github.com/papa0four/orkowatch/internal/osfingerprint"
	"github.com/papa0four/orkowatch/internal/radix"
)

const (
	// userAgent names the client and nothing else: it is the same on every
	// host and in every version, so a request says only that it is owatch's.
	userAgent = "owatch"

	// downloadTimeout is the least time one download is allowed, and
	// floorRate the slowest a link may carry it at before a large one runs
	// out of time: a download is allowed its size at floorRate, never less
	// than downloadTimeout. sizeTimeout bounds each answer asked for while
	// finding where the data is and how large it is.
	downloadTimeout = 10 * time.Minute
	floorRate       = 256 << 10
	sizeTimeout     = 30 * time.Second

	// stallTimeout is how long a download may receive nothing before it is
	// given up as stalled, which may clear when it is tried again.
	stallTimeout = 60 * time.Second

	// connectTimeout bounds reaching a server and agreeing on TLS with it,
	// and headerTimeout the wait for its answer to begin.
	connectTimeout = 15 * time.Second
	headerTimeout  = 30 * time.Second

	// maxRedirects is how many redirects one request follows.
	maxRedirects = 5

	// The waits before a request is tried again: truncated binary
	// exponential backoff, with the defaults Google states for gcloud
	// storage (base_retry_delay 1, exponential_sleep_multiplier 2, and
	// max_retry_delay 32 seconds, read on 2026-11-30). Each wait is drawn at
	// random up to its bound, the jitter Google's retry strategy for Cloud
	// Storage advises, so clients that failed together do not come back
	// together. A request is tried until it has waited up to maxRetryWait
	// once, six tries after the first, where gcloud's 32 tries would hold a
	// refresh for minutes on one request.
	firstRetryWait = time.Second
	retryGrowth    = 2
	maxRetryWait   = 32 * time.Second

	// unreachableRetries is how many times a request that reached no server
	// is tried again: enough to tell a host with no network from a moment's
	// loss of one, without a host that has none waiting out the backoff.
	unreachableRetries = 2

	// proxyVariable names the proxy requests go through, when it is set. It
	// is the one environment variable owatch reads for where it connects:
	// many networks reach the internet no other way, and TLS still
	// authenticates the origin through a proxy.
	proxyVariable = "HTTPS_PROXY"
)

// ErrElevated means the process is elevated, where nothing is fetched.
var ErrElevated = errors.New("datasets are never fetched by an elevated run")

// Error is a fetch that failed. One that may clear, a server briefly unable
// to answer or a dropped connection, is passing, and was tried again before
// it was returned; a refused redirect, a certificate that does not verify, or
// a body past the limit is not. after is the wait the server asked for before
// another request. Unreachable says no connection could be made at all, as on
// a host with no network, where no other dataset can be fetched either.
type Error struct {
	err         error
	passing     bool
	unreachable bool
	missing     bool
	after       time.Duration
}

// Error is the failure's own message.
func (e *Error) Error() string { return e.err.Error() }

// Unwrap returns the failure, so errors.Is and errors.As reach what the
// fetch met beneath how it was judged.
func (e *Error) Unwrap() error { return e.err }

// Unreachable reports whether no connection could be made: the server's name
// could not be resolved, or nothing answered where it or the proxy is.
func (e *Error) Unreachable() bool { return e.unreachable }

// lasting is a failure trying again cannot change.
func lasting(format string, args ...any) *Error {
	return &Error{err: fmt.Errorf(format, args...)}
}

// again runs try, which makes one request, until it succeeds or fails for a
// reason that will not clear. Before each new try it waits what the server
// asked, or a time drawn at random up to a bound that starts at
// firstRetryWait and grows by retryGrowth; once it has waited with the bound
// at maxRetryWait it tries no more. A request that reached no server is tried
// unreachableRetries times more. A wait the server asks past maxRetryWait, or
// one that would run past ctx's deadline, ends the trying at once. The failure
// returned says how many times the request was tried.
func (c *Client) again(ctx context.Context, try func() error) error {
	bound := firstRetryWait
	for tries := 1; ; tries++ {
		err := try()
		var fe *Error
		if err == nil || !errors.As(err, &fe) || !fe.passing {
			return err
		}
		wait := fe.after
		if wait <= 0 {
			wait = rand.N(bound + 1) // #nosec G404 -- jitter spreads retries over time; it guards nothing
		}
		deadline, bounded := ctx.Deadline()
		switch {
		case bound > maxRetryWait, fe.unreachable && tries > unreachableRetries:
			fe.err = fmt.Errorf("%w (tried %d times)", fe.err, tries)
			return err
		case fe.after > maxRetryWait:
			fe.err = fmt.Errorf("%w (tried %d times; the server asks to be asked again in %s, past the %s owatch waits)", fe.err, tries, fe.after, maxRetryWait)
			return err
		case bounded && time.Until(deadline) < wait:
			fe.err = fmt.Errorf("%w (tried %d times; another try would pass the time allowed)", fe.err, tries)
			return err
		}
		if perr := c.pause(ctx, wait); perr != nil {
			return &Error{err: fmt.Errorf("%w (tried %d times): %w", fe.err, tries, perr)}
		}
		bound *= retryGrowth
	}
}

// wait waits d, or until ctx ends.
func wait(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// retryAfter is the wait the Retry-After field of h asks for, written as
// seconds or as an HTTP-date (RFC 9110, section 10.2.3), measured from now;
// zero when it asks none, asks it in neither form, or names a time past.
func retryAfter(h http.Header, now time.Time) time.Duration {
	value := h.Get("Retry-After")
	if value == "" {
		return 0
	}
	if seconds, err := strconv.ParseInt(value, radix.Decimal, 64); err == nil {
		if seconds > math.MaxInt64/int64(time.Second) {
			return math.MaxInt64
		}
		return max(0, time.Duration(seconds)*time.Second)
	}
	if at, err := http.ParseTime(value); err == nil {
		return max(0, at.Sub(now))
	}
	return 0
}

// Client fetches datasets. pause waits between the tries of a request, and
// before a request to a host whose server states a rate. next is when the
// next request to each such host may start, so the requests of every fetch
// the client makes, and every try of one, are held to the rate together.
type Client struct {
	transport http.RoundTripper
	timeout   time.Duration
	stall     time.Duration
	pause     func(context.Context, time.Duration) error

	pacing sync.Mutex
	next   map[string]time.Time
}

// errTimeLimit and errStalled are why a download was ended before it
// finished: it ran past the time its size allows, or it received nothing for
// too long.
var (
	errTimeLimit = errors.New("the time limit passed")
	errStalled   = errors.New("the download stalled")
)

// TimeLimit is how long a download of size bytes is allowed: its size at the
// floor rate, and never less than the floor time.
func (c *Client) TimeLimit(size int64) time.Duration {
	return max(c.timeout, time.Duration((size+floorRate-1)/floorRate)*time.Second)
}

// New returns the client owatch fetches with: the system's certificate roots
// and the proxy HTTPS_PROXY names, if any. It refuses in an elevated process.
func New() (*Client, error) {
	if elevation.Elevated() {
		return nil, ErrElevated
	}
	return newClient(nil, proxyFromEnvironment), nil
}

// newClient builds a client that trusts roots, the system's when nil, and
// reaches servers through what proxy returns.
func newClient(roots *x509.CertPool, proxy func(*http.Request) (*url.URL, error)) *Client {
	return &Client{
		timeout: downloadTimeout,
		stall:   stallTimeout,
		pause:   wait,
		transport: &http.Transport{
			Proxy:                 proxy,
			DialContext:           (&net.Dialer{Timeout: connectTimeout}).DialContext,
			TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots},
			TLSHandshakeTimeout:   connectTimeout,
			ResponseHeaderTimeout: headerTimeout,
			ForceAttemptHTTP2:     true,
			MaxIdleConnsPerHost:   pagesInFlight,
			DisableCompression:    true,
		},
	}
}

// proxyFromEnvironment returns the proxy HTTPS_PROXY names, or none. No other
// variable is read, so nothing else in the environment changes where a
// request goes.
func proxyFromEnvironment(*http.Request) (*url.URL, error) {
	value := os.Getenv(proxyVariable)
	if value == "" {
		return nil, nil
	}
	proxy, err := url.Parse(value)
	if err != nil || proxy.Host == "" || (proxy.Scheme != "http" && proxy.Scheme != "https") {
		return nil, fmt.Errorf("%w: %s is not the address of a proxy", errProxy, proxyVariable)
	}
	return proxy, nil
}

// Source is where the data of a dataset is fetched from for one host: the
// origin it was located through, the data's address, the standing of the
// place it was found at and the terms of the data there, the SHA-256 the origin's index states for it, empty
// when the origin has no index, its size when Stated, the most the place
// may serve, which a fetch reads no more than, and the media type its pages
// are asked for in, when they state one. For an origin with pages, URL is the
// listing, Pages the addresses it named, fetched in order, and Otherwise the
// second address of each page its pages state one for. Then, when the
// origin's pages state one, names further pages from those fetched, over the
// copy held the source was located with, no more than ThenMost. Where the
// listing's pages were read ahead, Ahead is those pages as they answered,
// which a fetch writes without asking again, Pages the further pages they
// named, which may be none, and Size theirs, as the pages read state it or
// as the further pages each answer when asked.
type Source struct {
	Origin      dataset.Origin
	URL         string
	Standing    string
	License     string
	Attribution string
	SHA256      string
	Size        int64
	Stated      bool
	Limit       int64
	Accept      string
	Pages       []string
	Otherwise   map[string]string
	Then        func(fetched io.Reader) (dataset.Further, error)
	ThenMost    int
	Ahead       []Page
}

// Page is a page read as its source was located: the address that answered,
// and what it answered.
type Page struct {
	URL  string
	Data []byte
}

// Requests is how many requests fetching the source takes: none where its
// pages were read ahead and named no further page.
func (s Source) Requests() int {
	if len(s.Ahead) > 0 {
		return len(s.Pages)
	}
	return max(1, len(s.Pages))
}

// Further is how many more requests fetching the source may take: one for
// each page with a second address, asked when its own holds nothing.
func (s Source) Further() int { return len(s.Otherwise) }

// From is the address a fetch of the source asks: the one further page its
// pages named, where they were read ahead and named one, and URL otherwise.
func (s Source) From() string {
	if len(s.Ahead) > 0 && len(s.Pages) == 1 {
		return s.Pages[0]
	}
	return s.URL
}

// sumPattern is a SHA-256 written as an index must state one.
var sumPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

// Locate finds where the data of d is for host, trying the places its origin
// names in order and moving on only from one that answers it holds nothing
// there. An origin with no index is asked how large its data is; one with an
// index has the index read for the data's address, checksum, and size, each
// held to the origin before anything is fetched. held is the copy held, or
// nil, which pages that name further pages name them over.
func (c *Client) Locate(ctx context.Context, d dataset.Dataset, host *osfingerprint.OSInfo, held dataset.Held) (Source, error) {
	origin := d.Origin(host)
	if _, err := origin.Hosts(); err != nil {
		return Source{}, &Error{err: err}
	}
	if err := checkWays(d, origin); err != nil {
		return Source{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, locateTimeout(origin))
	defer cancel()
	places := origin.Places()
	for i, place := range places {
		var src Source
		err := c.again(ctx, func() (err error) {
			src, err = c.locateAt(ctx, d, origin, place, held)
			return err
		})
		src.License, src.Attribution = origin.TermsAt(place)
		var fe *Error
		if err == nil || !errors.As(err, &fe) || !fe.missing || i == len(places)-1 {
			return src, err
		}
	}
	return Source{}, lasting("%s names no place to fetch from", d.ID())
}

// locateTimeout is how long locating the data of origin may take:
// sizeTimeout for every answer its places and files may need, in the order
// they are tried, so a place led to its listing through several answers is
// not cut short by a limit sized for one.
func locateTimeout(origin dataset.Origin) time.Duration {
	answers := len(origin.Files)
	for _, place := range origin.Places() {
		answers++
		pages := origin.PagesAt(place)
		if pages == nil {
			continue
		}
		if pages.Gate != nil {
			answers++
		}
		if pages.Lead != nil {
			// Each answer the lead may ask, and the listing it leads to.
			answers += pages.MaxAsks + 1
		}
		if pages.Then != nil && pages.Then.Ahead {
			// Each page read ahead, its second address, and the size of
			// each further page it may name.
			answers += (2 + pages.Then.PerPage) * pages.MaxPages
		}
	}
	return sizeTimeout * time.Duration(answers)
}

// checkWays refuses an origin whose index, or whose pages at any of its
// places, cannot be read as stated: files beside any other way, an index
// with pages, and an index, pages,
// or a gate without what reading it needs, answers a lead may ask stated
// without a lead or as fewer than none, pages read ahead behind a gate,
// whose answer they are not read with, and a place that may hold more than
// the origin may serve.
func checkWays(d dataset.Dataset, origin dataset.Origin) error {
	if len(origin.Files) > 0 && (origin.Index != nil || origin.Pages != nil || len(origin.Elsewhere) > 0) {
		return lasting("%s states files beside an index, pages, or a place elsewhere", d.ID())
	}
	if origin.Index != nil && (origin.Index.MaxBytes <= 0 || origin.Index.Locate == nil) {
		return lasting("%s states an index without its limit and reader", d.ID())
	}
	for _, place := range origin.Places() {
		if place.MaxBytes < 0 || place.MaxBytes > dataset.FetchLimit(d) {
			return lasting("%s states that %s may hold %d bytes, where its origin may serve 1 to %d", d.ID(), place.URL, place.MaxBytes, dataset.FetchLimit(d))
		}
		switch pages := origin.PagesAt(place); {
		case pages == nil:
		case origin.Index != nil:
			return lasting("%s states both an index and pages", d.ID())
		case pages.MaxBytes <= 0 || pages.MaxPages <= 0 || pages.List == nil:
			return lasting("%s states pages without their limits and reader", d.ID())
		case pages.Gate != nil && (pages.Gate.URL == "" || pages.Gate.MaxBytes <= 0 || pages.Gate.Read == nil):
			return lasting("%s states a gate without its address, limit, and reader", d.ID())
		case pages.MaxAsks < 0 || (pages.Lead == nil && pages.MaxAsks != 0):
			return lasting("%s states that a lead may ask %d answers, where it may ask none or more and only with a lead", d.ID(), pages.MaxAsks)
		case pages.Then != nil && (pages.Then.PerPage <= 0 || pages.Then.List == nil):
			return lasting("%s states further pages without their number and reader", d.ID())
		case pages.Then != nil && pages.Then.Ahead && pages.Gate != nil:
			return lasting("%s states pages read ahead behind a gate", d.ID())
		}
	}
	return nil
}

// locateAt locates the data of d at place, one of origin's places, read by
// the pages it states or the origin's, the source taking the place's
// standing.
func (c *Client) locateAt(ctx context.Context, d dataset.Dataset, origin dataset.Origin, place dataset.Place, held dataset.Held) (src Source, err error) {
	pages, limit := origin.PagesAt(place), place.Limit(d)
	if len(origin.Files) > 0 {
		return c.locateFiles(ctx, origin, place, limit)
	}
	method := http.MethodHead
	if origin.Index != nil || pages != nil {
		method = http.MethodGet
	}
	if pages != nil && pages.Gate != nil {
		standing, err := c.readGate(ctx, origin, pages.Gate, pages.Accept)
		if err != nil || standing != "" {
			return Source{Origin: origin, URL: place.URL, Standing: standing, Size: limit, Limit: limit, Accept: pages.Accept, Pages: []string{pages.Gate.URL}}, err
		}
	}
	accept := ""
	if pages != nil {
		accept = pages.Accept
	}
	resp, err := c.do(ctx, method, origin, place.URL, accept)
	if err != nil {
		return Source{}, err
	}
	defer func() { err = errors.Join(err, resp.Body.Close()) }()
	switch {
	case origin.Index != nil:
		src, err = c.readIndex(ctx, d, origin, place, resp)
	case pages != nil && pages.Lead != nil:
		src, err = c.readLead(ctx, d, origin, pages, place, resp, held)
	case pages != nil:
		src, err = c.readListing(ctx, d, origin, pages, place, place.URL, resp, held)
	default:
		return Source{Origin: origin, URL: place.URL, Standing: place.Standing, Size: resp.ContentLength, Stated: resp.ContentLength >= 0, Limit: limit}, nil
	}
	src.Standing = place.Standing
	return src, err
}

// locateFiles locates the data of an origin with files at place, its own:
// place's address and then each file, fetched in that order as pages are,
// each asked its size first. The size is stated only when every answer
// states its own, and is otherwise the most place may serve.
func (c *Client) locateFiles(ctx context.Context, origin dataset.Origin, place dataset.Place, limit int64) (Source, error) {
	addresses := append([]string{place.URL}, origin.Files...)
	size, stated, err := c.sizes(ctx, origin, addresses, "")
	if err != nil {
		return Source{}, err
	}
	if !stated {
		size = limit
	}
	return Source{Origin: origin, URL: place.URL, Standing: place.Standing, Size: size, Stated: stated, Limit: limit, Pages: addresses}, nil
}

// sizes asks each of addresses, held to origin, its size, in order, with the
// media type accept names when it names one, and gives their sum, stated
// only when every answer states its own. An address that holds nothing fails
// as missing, so what cannot be fetched is known before a fetch begins.
func (c *Client) sizes(ctx context.Context, origin dataset.Origin, addresses []string, accept string) (size int64, stated bool, err error) {
	stated = true
	for _, address := range addresses {
		resp, err := c.do(ctx, http.MethodHead, origin, address, accept)
		if err != nil {
			return 0, false, err
		}
		if err := resp.Body.Close(); err != nil {
			return 0, false, err
		}
		size += resp.ContentLength
		stated = stated && resp.ContentLength >= 0
	}
	return size, stated, nil
}

// readLimited reads resp, the answer to asking place, refusing more than
// limit bytes, which what names. It gives the address that answered, which
// is place's own unless a redirect led elsewhere, so what the answer names
// is resolved against where the answer is.
func readLimited(ctx context.Context, resp *http.Response, limit int64, place, what string) ([]byte, *url.URL, error) {
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	switch {
	case err != nil:
		return nil, nil, failure(ctx, fmt.Errorf("read %s: %w", place, err))
	case int64(len(data)) > limit:
		return nil, nil, lasting("the %s at %s is more than the %d bytes it may hold", what, place, limit)
	}
	return data, resp.Request.URL, nil
}

// readGate reads gate, held to origin and its limit, and gives the standing
// its reader gives when the listing is not to be read.
func (c *Client) readGate(ctx context.Context, origin dataset.Origin, gate *dataset.Gate, accept string) (string, error) {
	answer, err := c.readAnswer(ctx, origin, gate.URL, gate.MaxBytes, accept, "gate")
	if err != nil {
		return "", err
	}
	standing, err := gate.Read(bytes.NewReader(answer))
	if err != nil {
		return "", lasting("the gate at %s: %w", gate.URL, err)
	}
	return standing, nil
}

// readAnswer asks address, held to origin, and reads its answer, refusing
// more than limit bytes, which what names.
func (c *Client) readAnswer(ctx context.Context, origin dataset.Origin, address string, limit int64, accept, what string) ([]byte, error) {
	resp, err := c.do(ctx, http.MethodGet, origin, address, accept)
	if err != nil {
		return nil, err
	}
	answer, _, err := readLimited(ctx, resp, limit, address, what)
	if err = errors.Join(err, resp.Body.Close()); err != nil {
		return nil, err
	}
	return answer, nil
}

// readLead reads the answer at place from resp by how's lead for the
// listing's address, and reads the listing there. The lead may ask no more
// answers than how states, so its hops are bounded however the source
// answers. A failure asking for an answer is the lead's failure whatever the
// lead gives, so a listing is never read from what a lead gathered past one,
// and is returned as it is, so it is tried again, or moves on from a place
// that holds nothing, as any fetch does. A try again starts from the place's
// own answer, so what the lead gathers is never a part of what the source
// holds.
func (c *Client) readLead(ctx context.Context, d dataset.Dataset, origin dataset.Origin, how *dataset.Pages, place dataset.Place, resp *http.Response, held dataset.Held) (src Source, err error) {
	first, at, err := readLimited(ctx, resp, how.MaxBytes, place.URL, "answer")
	if err != nil {
		return Source{}, err
	}
	asked, failed := 0, error(nil)
	ask := func(address string) (io.Reader, error) {
		if failed != nil {
			return nil, failed
		}
		if asked == how.MaxAsks {
			failed = lasting("the lead at %s asks for more than the %d answers %s may", place.URL, how.MaxAsks, d.ID())
			return nil, failed
		}
		asked++
		answer, err := c.readAnswer(ctx, origin, address, how.MaxBytes, how.Accept, "answer")
		if err != nil {
			failed = err
			return nil, err
		}
		return bytes.NewReader(answer), nil
	}
	address, err := how.Lead(bytes.NewReader(first), at, ask)
	switch {
	case failed != nil:
		return Source{}, failed
	case err != nil:
		return Source{}, lasting("the lead at %s: %w", place.URL, err)
	}
	listing, err := c.do(ctx, http.MethodGet, origin, address, how.Accept)
	if err != nil {
		return Source{}, err
	}
	defer func() { err = errors.Join(err, listing.Body.Close()) }()
	return c.readListing(ctx, d, origin, how, place, address, listing, held)
}

// readIndex reads the index at place from resp for where the data of d is.
func (c *Client) readIndex(ctx context.Context, d dataset.Dataset, origin dataset.Origin, place dataset.Place, resp *http.Response) (Source, error) {
	index, at, err := readLimited(ctx, resp, origin.Index.MaxBytes, place.URL, "index")
	if err != nil {
		return Source{}, err
	}
	loc, err := origin.Index.Locate(bytes.NewReader(index), at)
	if err != nil {
		return Source{}, lasting("the index at %s: %w", place.URL, err)
	}
	return located(d, origin, place, loc)
}

// readListing reads the listing of place, read from address, the place's own
// or the one its lead named, from resp by how, for the pages the data of d is
// in, no more than it may name, and the second address how states for each,
// every address held to origin, and how the further pages are named over
// held, when how states it, or the further pages themselves where its pages
// are read ahead. The size is not stated: the most its place may serve is
// what the pages may hold together.
func (c *Client) readListing(ctx context.Context, d dataset.Dataset, origin dataset.Origin, how *dataset.Pages, place dataset.Place, address string, resp *http.Response, held dataset.Held) (Source, error) {
	listing, at, err := readLimited(ctx, resp, how.MaxBytes, address, "listing")
	if err != nil {
		return Source{}, err
	}
	pages, err := how.List(bytes.NewReader(listing), at)
	switch {
	case err != nil:
		return Source{}, lasting("the listing at %s: %w", address, err)
	case len(pages) > how.MaxPages:
		return Source{}, lasting("the listing at %s names %d pages, more than the %d %s may take", address, len(pages), how.MaxPages, d.ID())
	}
	var otherwise map[string]string
	for _, page := range pages {
		if err := allowed(origin, page); err != nil {
			return Source{}, lasting("the listing at %s names a page that is refused: %w", address, err)
		}
		if how.Otherwise == nil {
			continue
		}
		second := how.Otherwise(page)
		if second == "" {
			continue
		}
		if err := allowed(origin, second); err != nil {
			return Source{}, lasting("the listing at %s names a page whose second address is refused: %w", address, err)
		}
		if otherwise == nil {
			otherwise = make(map[string]string)
		}
		otherwise[page] = second
	}
	limit := place.Limit(d)
	src := Source{Origin: origin, URL: place.URL, Size: limit, Limit: limit, Accept: how.Accept, Pages: pages, Otherwise: otherwise}
	switch then := how.Then; {
	case then != nil && then.Ahead:
		return c.readAhead(ctx, how, src, held, at)
	case then != nil:
		src.Then = func(fetched io.Reader) (dataset.Further, error) { return then.List(fetched, held, at) }
		src.ThenMost = then.PerPage * len(pages)
	}
	if how.Gate != nil {
		src.Pages = append([]string{how.Gate.URL}, pages...)
	}
	return src, nil
}

// readAhead reads the pages of src, whose listing answered from at, and
// names the further pages from them over held, as how states. It gives src
// as a fetch of those alone, with the pages read and the size the further
// pages are stated to have, or none where none is named. Where the pages
// read state no size, each further page is asked its own, so the size is
// stated when every one answers it, and one that holds nothing fails the
// place as missing before a fetch begins. A listing that names no page to
// read, further pages that may not be fetched, and a size they cannot have
// are refused.
func (c *Client) readAhead(ctx context.Context, how *dataset.Pages, src Source, held dataset.Held, at *url.URL) (Source, error) {
	if len(src.Pages) == 0 {
		return Source{}, lasting("the listing at %s names no page to read", src.URL)
	}
	var read bytes.Buffer
	for _, address := range src.Pages {
		page, err := c.readPage(ctx, src.Origin, how, address, src.Otherwise[address])
		if err != nil {
			return Source{}, err
		}
		src.Ahead = append(src.Ahead, page)
		read.Write(page.Data)
	}
	further, err := how.Then.List(&read, held, at)
	if err != nil {
		return Source{}, lasting("the further pages of %s: %w", src.URL, err)
	}
	if err := checkFurther(src, further.Pages, how.Then.PerPage*len(src.Pages)); err != nil {
		return Source{}, err
	}
	if further.Size < 0 || further.Size > src.Limit {
		return Source{}, lasting("the pages of %s state that their further pages hold %d bytes, where the dataset's origin may serve up to %d", src.URL, further.Size, src.Limit)
	}
	src.Pages, src.Otherwise = further.Pages, nil
	if len(further.Pages) == 0 || further.Size > 0 {
		src.Size, src.Stated = further.Size, true
		return src, nil
	}
	size, stated, err := c.sizes(ctx, src.Origin, further.Pages, how.Accept)
	switch {
	case err != nil:
		return Source{}, err
	case stated && size > src.Limit:
		return Source{}, lasting("the further pages of %s answer that they hold %d bytes, where the dataset's origin may serve up to %d", src.URL, size, src.Limit)
	case stated:
		src.Size, src.Stated = size, true
	}
	return src, nil
}

// readPage reads address, a page read ahead, held to how's limit, or its
// second address when it has one and its own answers that it holds nothing
// there. A page that is at neither fails as the second does, naming both.
func (c *Client) readPage(ctx context.Context, origin dataset.Origin, how *dataset.Pages, address, second string) (Page, error) {
	data, err := c.readAnswer(ctx, origin, address, how.MaxBytes, how.Accept, "page")
	var first *Error
	if err == nil || second == "" || !errors.As(err, &first) || !first.missing {
		return Page{URL: address, Data: data}, err
	}
	data, err = c.readAnswer(ctx, origin, second, how.MaxBytes, how.Accept, "page")
	if fe := (*Error)(nil); errors.As(err, &fe) {
		fe.err = fmt.Errorf("%w, and %w", first.err, fe.err)
	}
	return Page{URL: second, Data: data}, err
}

// checkFurther refuses pages, the further pages those of src named, when
// they are more than most or one is an address src's origin does not allow.
func checkFurther(src Source, pages []string, most int) error {
	if len(pages) > most {
		return lasting("the pages of %s name %d further pages, more than the %d they may", src.URL, len(pages), most)
	}
	for _, page := range pages {
		if err := allowed(src.Origin, page); err != nil {
			return lasting("the pages of %s name a further page that is refused: %w", src.URL, err)
		}
	}
	return nil
}

// allowed refuses address when it is not an address or origin does not allow
// it.
func allowed(origin dataset.Origin, address string) error {
	u, err := url.Parse(address)
	if err != nil {
		return fmt.Errorf("%q is not an address", dataset.Printable(address))
	}
	return origin.Allows(u)
}

// located is the source an index at place gives, held to origin: an address
// the origin allows, a SHA-256 written in full, and a size its place may
// serve.
func located(d dataset.Dataset, origin dataset.Origin, place dataset.Place, loc dataset.Location) (Source, error) {
	u, err := url.Parse(loc.URL)
	if err != nil {
		return Source{}, lasting("the index at %s gives %q, which is not an address", place.URL, loc.URL)
	}
	if err := origin.Allows(u); err != nil {
		return Source{}, lasting("the index at %s gives an address that is refused: %w", place.URL, err)
	}
	if !sumPattern.MatchString(loc.SHA256) {
		return Source{}, lasting("the index at %s gives no SHA-256 for %s", place.URL, u.Redacted())
	}
	limit := place.Limit(d)
	if loc.Size <= 0 || loc.Size > limit {
		return Source{}, lasting("the index at %s gives %s as %d bytes, where the dataset's origin may serve 1 to %d", place.URL, u.Redacted(), loc.Size, limit)
	}
	return Source{Origin: origin, URL: loc.URL, SHA256: loc.SHA256, Size: loc.Size, Stated: true, Limit: limit}, nil
}

// pagesInFlight is the most pages of one fetch asked for or held at once.
// Measured on 40 pages of Fedora's tracking bugs: 21.4 s one at a time,
// 5.4 s four at a time, and 3.0 s eight at a time; four takes nearly all of
// the gain at half the load of eight on servers that state no limit.
const pagesInFlight = 4

// spillAt is the most of a page held in memory while it waits its turn;
// past it the page is held in a file. The Security Update Guide's pages,
// about 1.9 MB, and Fedora's tracking bugs stay in memory; 14 of Microsoft's
// 218 monthly CVRF documents, up to 32 MB, went to a file on 2026-11-29. So
// pages in flight hold at most pagesInFlight times this in memory, whatever
// a source serves.
const spillAt = 4 << 20

// heldPage is a page fetched ahead of its turn, from address: in memory
// until it passes spillAt, then in a file of dir.
type heldPage struct {
	address string
	dir     string
	mem     bytes.Buffer
	file    *os.File
}

// Write holds p, moving what is held to a file once it would pass spillAt.
func (h *heldPage) Write(p []byte) (int, error) {
	if h.file == nil && h.mem.Len()+len(p) > spillAt {
		f, err := os.CreateTemp(h.dir, "page-*")
		if err != nil {
			return 0, err
		}
		h.file = f
		if _, err := h.mem.WriteTo(f); err != nil {
			return 0, err
		}
	}
	if h.file != nil {
		return h.file.Write(p)
	}
	return h.mem.Write(p)
}

// writeTo writes the page to sink as a part fetched from its address.
func (h *heldPage) writeTo(sink dataset.Sink) error {
	w, err := sink.Part(h.address)
	if err != nil {
		return err
	}
	if h.file == nil {
		_, err = h.mem.WriteTo(w)
		return err
	}
	if _, err := h.file.Seek(0, io.SeekStart); err != nil {
		return err
	}
	_, err = io.Copy(w, h.file)
	return err
}

// discard removes the page's file, when it has one.
func (h *heldPage) discard() error {
	if h.file == nil {
		return nil
	}
	return errors.Join(h.file.Close(), os.Remove(h.file.Name()))
}

// budget is what a dataset's origin may still serve of one fetch: its limit,
// less what the fetch has received. Every download of a fetch draws on the
// one budget, so pages fetched together hold to the one limit. It is safe
// for concurrent use.
type budget struct {
	limit int64
	left  atomic.Int64
}

// newBudget is the budget of a fetch that may receive limit bytes.
func newBudget(limit int64) *budget {
	b := &budget{limit: limit}
	b.left.Store(limit)
	return b
}

// drawing reads r, drawing what it reads from its budget and counting it in
// n, and ends the read, over, once the budget is spent, so a source that
// sends more than it may is told from one that ended within it.
type drawing struct {
	r    io.Reader
	from *budget
	n    int64
	over bool
}

func (d *drawing) Read(p []byte) (int, error) {
	n, err := d.r.Read(p)
	d.n += int64(n)
	if n > 0 && d.from.left.Add(-int64(n)) < 0 {
		d.over = true
		return n, io.EOF
	}
	return n, err
}

// Fetch writes the data of d to w from src, where Locate found it. It reads
// at most what src's place may serve, and refuses data whose checksum is not
// the one src's index states. Each download is allowed the time its stated
// size needs, or the most it may serve when the server does not say, and is
// ended when it receives nothing for the stall time. A source in pages has
// them fetched up to pagesInFlight at a time and written one after another
// in the order its listing gave them; a page that cannot be fetched ends the
// fetch. The further pages a source names from those are fetched after them,
// alike, and pages read as the source was located are written as they were
// read, not asked for again. A page past spillAt is held in a file in scratch while it waits its
// turn, and every such file is removed before Fetch returns. Each page, and
// data in one file, is written to w as a part fetched from the address that
// answered. A download that fails for a reason that may clear is tried again:
// a page by itself, and data in one file from its start, w restarted first.
func (c *Client) Fetch(ctx context.Context, d dataset.Dataset, src Source, scratch string, w dataset.Sink) error {
	if scratch == "" {
		return lasting("%s: no directory to hold its pages in was given", d.ID())
	}
	left := newBudget(src.Limit)
	if len(src.Ahead) > 0 {
		return c.fetchAfter(ctx, src, left, scratch, w)
	}
	if len(src.Pages) == 0 {
		tried := false
		return c.again(ctx, func() error {
			if tried {
				if err := w.Restart(); err != nil {
					return err
				}
			}
			tried = true
			part, err := w.Part(src.URL)
			if err != nil {
				return err
			}
			return c.fetchOne(ctx, src, src.URL, left, part)
		})
	}
	if src.Then == nil {
		return c.fetchPages(ctx, src, left, scratch, w)
	}
	return c.fetchThen(ctx, src, left, scratch, w)
}

// feeding is a sink whose parts are also written to to.
type feeding struct {
	dataset.Sink
	to io.Writer
}

// Part starts a part of the sink that is written to both.
func (f feeding) Part(address string) (io.Writer, error) {
	part, err := f.Sink.Part(address)
	if err != nil {
		return nil, err
	}
	return io.MultiWriter(part, f.to), nil
}

// fetchAfter writes to w the pages read as src was located, each a part
// from the address that answered, drawn on left as a page fetched is, and
// then src's pages, the further pages those named.
func (c *Client) fetchAfter(ctx context.Context, src Source, left *budget, scratch string, w dataset.Sink) error {
	for _, page := range src.Ahead {
		if left.left.Add(-int64(len(page.Data))) < 0 {
			return lasting("the pages of %s hold more than the %d bytes the dataset's origin may serve", src.URL, left.limit)
		}
		part, err := w.Part(page.URL)
		if err != nil {
			return err
		}
		if _, err := part.Write(page.Data); err != nil {
			return failure(ctx, fmt.Errorf("write the pages: %w", err))
		}
	}
	return c.fetchPages(ctx, src, left, scratch, w)
}

// fetchThen writes src's pages to w, giving each to src.Then as it is
// written, and then the pages it names, drawing on left as the first did.
// Then reads the pages as they arrive, so none is held for it, and what it
// leaves unread is read past, so a reader that stops early does not hold the
// fetch. More pages than src may name, a page its origin does not allow, and
// a failure naming them end the fetch.
func (c *Client) fetchThen(ctx context.Context, src Source, left *budget, scratch string, w dataset.Sink) error {
	fetched, feed := io.Pipe()
	var further dataset.Further
	var named error
	var naming sync.WaitGroup
	naming.Go(func() {
		further, named = src.Then(fetched)
		_, err := io.Copy(io.Discard, fetched)
		named = cmp.Or(named, err)
	})
	err := c.fetchPages(ctx, src, left, scratch, feeding{Sink: w, to: feed})
	feed.CloseWithError(err)
	naming.Wait()
	switch {
	case err != nil:
		return err
	case named != nil:
		return lasting("the further pages of %s: %w", src.URL, named)
	}
	if err := checkFurther(src, further.Pages, src.ThenMost); err != nil {
		return err
	}
	src.Pages = further.Pages
	return c.fetchPages(ctx, src, left, scratch, w)
}

// fetchPages writes src's pages to w in the order its listing gave them,
// fetching up to pagesInFlight at a time. A page takes a slot before it is
// asked for and gives it back once it is written, so no more are asked for or
// held than that, whatever order they arrive in. Only the caller's goroutine
// writes to w. A page that cannot be fetched delivers nothing: it ends the
// fetch with its failure as the cause, so the first to fail is the fetch's
// failure and no page it ended is taken for it. No page's download outlives
// the call. A page that cannot be fetched, and one that arrived after the
// fetch ended, has its file removed.
func (c *Client) fetchPages(ctx context.Context, src Source, left *budget, scratch string, w dataset.Sink) (err error) {
	arrived := make([]chan *heldPage, len(src.Pages))
	for i := range arrived {
		arrived[i] = make(chan *heldPage, 1)
	}
	defer func() { err = errors.Join(err, discardArrived(arrived)) }()
	var fetching sync.WaitGroup
	defer fetching.Wait()
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)

	slots := make(chan struct{}, pagesInFlight)
	fetching.Go(func() {
		for i, address := range src.Pages {
			select {
			case slots <- struct{}{}:
			case <-ctx.Done():
				return
			}
			fetching.Go(func() {
				page, err := c.fetchPage(ctx, src, address, left, scratch)
				if err != nil {
					cancel(err)
					return
				}
				arrived[i] <- page
			})
		}
	})

	for i := range src.Pages {
		select {
		case page := <-arrived[i]:
			if err := errors.Join(page.writeTo(w), page.discard()); err != nil {
				return failure(ctx, fmt.Errorf("write the pages: %w", err))
			}
			<-slots
		case <-ctx.Done():
			return ended(ctx)
		}
	}
	return nil
}

// fetchPage fetches address, one of src's pages, into a page held in scratch,
// drawing on left, or from its second address when address answers that it
// holds nothing there. A page that is at neither fails as the second does,
// naming both.
func (c *Client) fetchPage(ctx context.Context, src Source, address string, left *budget, scratch string) (*heldPage, error) {
	page, err := c.fetchHeld(ctx, src, address, left, scratch)
	second, ok := src.Otherwise[address]
	var first *Error
	if err == nil || !ok || !errors.As(err, &first) || !first.missing {
		return page, err
	}
	page, err = c.fetchHeld(ctx, src, second, left, scratch)
	if fe := (*Error)(nil); errors.As(err, &fe) {
		fe.err = fmt.Errorf("%w, and %w", first.err, fe.err)
	}
	return page, err
}

// fetchHeld fetches address into a page held in scratch, drawing on left. A
// try that fails for a reason that may clear is followed by one from an empty
// page, so a page is fetched again by itself. A page that cannot be fetched
// has its file removed.
func (c *Client) fetchHeld(ctx context.Context, src Source, address string, left *budget, scratch string) (*heldPage, error) {
	page := &heldPage{address: address, dir: scratch}
	err := c.again(ctx, func() error {
		if err := page.discard(); err != nil {
			return err
		}
		*page = heldPage{address: address, dir: scratch}
		return c.fetchOne(ctx, Source{Origin: src.Origin, Accept: src.Accept}, address, left, page)
	})
	if err != nil {
		return nil, errors.Join(err, page.discard())
	}
	return page, nil
}

// discardArrived removes the file of each page that arrived and was not
// written, once nothing more can arrive.
func discardArrived(arrived []chan *heldPage) error {
	var err error
	for _, a := range arrived {
		select {
		case page := <-a:
			err = errors.Join(err, page.discard())
		default:
		}
	}
	return err
}

// ended is why a fetch of pages ended early: the failure of the first page
// that could not be fetched, as it was judged, or the caller's own ending.
func ended(ctx context.Context) error {
	cause := context.Cause(ctx)
	if fe := (*Error)(nil); errors.As(cause, &fe) {
		return cause
	}
	return &Error{err: cause}
}

// fetchOne writes what address, one of src's, answers to w, drawing what it
// reads from left, what the dataset's origin may still serve of the fetch.
func (c *Client) fetchOne(ctx context.Context, src Source, address string, left *budget, w io.Writer) (err error) {
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	resp, err := c.do(ctx, http.MethodGet, src.Origin, address, src.Accept)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, resp.Body.Close()) }()

	remaining := left.left.Load()
	if resp.ContentLength > remaining {
		return lasting("%s is %d bytes, more than the %d left of the %d bytes the dataset's origin may serve", address, resp.ContentLength, remaining, left.limit)
	}
	size := resp.ContentLength
	if size < 0 {
		size = remaining
	}
	allowed := c.TimeLimit(size)
	whole := time.AfterFunc(allowed, func() { cancel(fmt.Errorf("%w: %s", errTimeLimit, allowed)) })
	defer whole.Stop()
	body := &watched{r: resp.Body, every: c.stall, timer: time.AfterFunc(c.stall, func() {
		cancel(fmt.Errorf("%w: nothing was received for %s", errStalled, c.stall))
	})}
	defer body.timer.Stop()

	hash := sha256.New()
	drawn := &drawing{r: body, from: left}
	defer func() {
		if err != nil {
			// What a failed try drew is not held, so a try after it
			// draws from the budget as the first did.
			left.left.Add(drawn.n)
		}
	}()
	landed := &landing{w: w}
	_, err = io.Copy(io.MultiWriter(landed, hash), drawn)
	switch {
	case landed.err != nil:
		return lasting("keep what %s sent: %w", address, landed.err)
	case err != nil:
		return failure(ctx, fmt.Errorf("read %s: %w", address, err))
	case drawn.over:
		return lasting("%s sent more than was left of the %d bytes the dataset's origin may serve", address, left.limit)
	}
	if sum := hex.EncodeToString(hash.Sum(nil)); src.SHA256 != "" && sum != src.SHA256 {
		return lasting("%s is not the file its index names: its SHA-256 is %s, where the index states %s", address, sum, src.SHA256)
	}
	return nil
}

// landing writes a download to w and holds how a write failed. That is the
// host's failure and not the server's, as a full disk is, so asking the server
// again cannot clear it.
type landing struct {
	w   io.Writer
	err error
}

func (l *landing) Write(p []byte) (int, error) {
	n, err := l.w.Write(p)
	l.err = err
	return n, err
}

// watched reads r and restarts timer, which ends a stalled download, each
// time something is received.
type watched struct {
	r     io.Reader
	every time.Duration
	timer *time.Timer
}

func (w *watched) Read(p []byte) (int, error) {
	n, err := w.r.Read(p)
	if n > 0 {
		w.timer.Reset(w.every)
	}
	return n, err
}

// do sends one request for address, one of origin's, and returns the answer
// when it is 200. The address and every redirect are held to origin's hosts,
// and the request carries the fixed headers, and the media type accept
// names when it names one, and no other that owatch chooses. An answer that
// the server holds nothing there is a failure marked missing, so a fetch can
// look in the origin's next place.
func (c *Client) do(ctx context.Context, method string, origin dataset.Origin, address, accept string) (*http.Response, error) {
	u, err := url.Parse(address)
	if err != nil {
		return nil, &Error{err: err}
	}
	if err := origin.Allows(u); err != nil {
		return nil, &Error{err: err}
	}
	if rate, ok := origin.RateAt(u.Hostname()); ok {
		if err := c.paced(ctx, strings.ToLower(u.Hostname()), rate); err != nil {
			return nil, failure(ctx, err)
		}
	}
	req, err := http.NewRequestWithContext(ctx, method, address, nil)
	if err != nil {
		return nil, &Error{err: err}
	}
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("Accept-Encoding", "identity")
	if accept != "" {
		req.Header.Set("Accept", accept)
	}

	client := &http.Client{Transport: c.transport, CheckRedirect: redirectWithin(origin)}
	resp, err := client.Do(req)
	if err != nil {
		return nil, failure(ctx, err)
	}
	if resp.StatusCode != http.StatusOK {
		status := &Error{
			err:     fmt.Errorf("%s answered %s", address, resp.Status),
			passing: resp.StatusCode >= http.StatusInternalServerError || resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusRequestTimeout,
			missing: resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusGone,
		}
		// RFC 9110 states Retry-After for a 503, and RFC 6585 for a 429.
		if resp.StatusCode == http.StatusServiceUnavailable || resp.StatusCode == http.StatusTooManyRequests {
			status.after = retryAfter(resp.Header, time.Now())
		}
		return nil, errors.Join(status, resp.Body.Close())
	}
	return resp, nil
}

// paced waits until a request to host may start under rate: one every
// rate.Per/rate.Requests after the one before. Each request takes the next
// start before it waits, so requests made at once start that gap apart.
func (c *Client) paced(ctx context.Context, host string, rate dataset.Rate) error {
	gap := rate.Per / time.Duration(rate.Requests)
	c.pacing.Lock()
	now := time.Now()
	start := now
	if next := c.next[host]; next.After(now) {
		start = next
	}
	if c.next == nil {
		c.next = map[string]time.Time{}
	}
	c.next[host] = start.Add(gap)
	c.pacing.Unlock()
	if wait := start.Sub(now); wait > 0 {
		return c.pause(ctx, wait)
	}
	return nil
}

// errRedirect marks a redirect that was refused, and errProxy a proxy that
// could not be used as named.
var (
	errRedirect = errors.New("redirect refused")
	errProxy    = errors.New("proxy unusable")
)

// redirectWithin returns the rule for following a redirect: only to an
// address origin allows, and only so many times. The address a request was
// redirected from is not sent on.
func redirectWithin(origin dataset.Origin) func(*http.Request, []*http.Request) error {
	return func(req *http.Request, via []*http.Request) error {
		req.Header.Del("Referer")
		// via holds the request made first and each redirect followed.
		if len(via) > maxRedirects {
			return fmt.Errorf("%w: more than %d redirects", errRedirect, maxRedirects)
		}
		if err := origin.Allows(req.URL); err != nil {
			return fmt.Errorf("%w: %w", errRedirect, err)
		}
		return nil
	}
}

// failure says whether a request that did not complete may clear. A download
// that stalled may; the time limit, a refused redirect, a certificate that
// does not verify, and a run that was canceled will not; a connection that
// could not be made at all may, and says so; anything else on the way to a
// server may.
func failure(ctx context.Context, err error) *Error {
	var (
		unknownAuthority x509.UnknownAuthorityError
		hostname         x509.HostnameError
		invalid          x509.CertificateInvalidError
		verification     *tls.CertificateVerificationError
		lookup           *net.DNSError
	)
	cause := context.Cause(ctx)
	switch {
	case errors.Is(cause, errStalled):
		return &Error{err: fmt.Errorf("%w: %w", cause, err), passing: true}
	case errors.Is(cause, errTimeLimit):
		return &Error{err: fmt.Errorf("%w: %w", cause, err)}
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		return &Error{err: fmt.Errorf("the time limit passed: %w", err)}
	case errors.Is(err, context.Canceled), errors.Is(err, errRedirect), errors.Is(err, errProxy):
		return &Error{err: err}
	case errors.As(err, &unknownAuthority), errors.As(err, &hostname), errors.As(err, &invalid), errors.As(err, &verification):
		return &Error{err: err}
	case errors.As(err, &lookup), dialFailed(err):
		return &Error{err: fmt.Errorf("no connection could be made: %w", err), passing: true, unreachable: true}
	}
	return &Error{err: err, passing: true}
}

// dialFailed says whether a connection could not be made, to the server or to
// a proxy on the way. The transport wraps a failed dial to a proxy in an error
// of its own, so every network error in the chain is looked at, not the first.
func dialFailed(err error) bool {
	var op *net.OpError
	for errors.As(err, &op) {
		if op.Op == "dial" {
			return true
		}
		err = op.Err
	}
	return false
}
