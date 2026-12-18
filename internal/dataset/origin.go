// internal/dataset/origin.go

package dataset

import (
	"cmp"
	"fmt"
	"io"
	"net/url"
	"slices"
	"strings"
	"time"
)

// Origin is where a dataset's data is fetched from and the terms it comes
// under, as its source states them.
type Origin struct {
	// URL is the HTTPS address of the data, or of its index when Index is
	// set.
	URL string

	// MaxBytes, when set, is the most the data at URL may hold, less than
	// the dataset's origin may serve, as a place of Elsewhere states its
	// own: a dataset whose places hold the same facts in forms of different
	// sizes states each.
	MaxBytes int64

	// Elsewhere are further places of the same thing, tried in order when
	// the one before answers that it holds nothing there, as a release moved
	// to an archive does. Any other failure ends the fetch.
	Elsewhere []Place

	// Index is set when the data's address is read from an index at URL,
	// as a repository names a file by its checksum, and is nil when URL is
	// the data itself.
	Index *Index

	// Pages is set when the data is in pages a listing at URL names, as a
	// tracker that answers a fixed number of entries a request is read, and
	// is nil otherwise. It is also how the data is found at each place of
	// Elsewhere that states no pages of its own. An origin with an index has
	// no pages at any place.
	Pages *Pages

	// Files are further addresses fetched after URL, in order, for data a
	// source publishes in parts no listing names, as a tracker beside the
	// archive indexes its fixes are judged by; Keep is given them with URL's
	// as one file. An origin with files has no index, no pages, and no place
	// elsewhere.
	Files []string

	// RedirectHosts are the hosts, other than those of URL and Elsewhere,
	// that a redirect may lead to. A redirect anywhere else is refused, so
	// a source lists here only hosts it is known to use.
	RedirectHosts []string

	// License and Attribution are what the source asks to be stated with
	// its data, recorded in the manifest of every copy fetched.
	License     string
	Attribution string
}

// Index is how a dataset finds its data in an index: the most the index may
// hold, and how to read the data's address from it. Locate is given the
// address the index answered from, the one a redirect led to where its place
// redirects, which a relative address in it is resolved against.
type Index struct {
	MaxBytes int64
	Locate   func(index io.Reader, at *url.URL) (Location, error)
}

// Pages is how a dataset finds its data in pages a listing names: the most
// the listing may hold, the most pages it may name, and how to read their
// addresses from it. List is given the address the listing answered from,
// the one a redirect led to where the listing's own redirects, as a source
// names its newest release only in the address it redirects to. The pages
// are fetched a few at a time and kept as one file in the
// order List gives them, so the set is the one the listing named however long
// the fetch takes.
//
// A Gate, when set, is read before the listing. Its answer can stand the
// listing down, as a tracker says a release is no longer one it files for:
// the listing is then not read, the gate's answer is the data, and its
// standing is recorded. Otherwise the gate's answer opens the data, before
// the pages.
//
// A Lead, when set, is how the listing is found: it is given the answer at
// the place's own address and the address that answered, may ask the origin
// for up to MaxAsks answers more, and gives the listing's address, as a
// source asked by a version names every product whose rows are then asked
// for by the product's own
// key. Every answer is held to MaxBytes and every address to the origin, and
// the source is still recorded at the place.
//
// Accept, when set, is the media type asked for with the gate, the listing,
// and every page, for a source that answers in more than one form and
// chooses by the request's Accept header, as Microsoft's CVRF documents
// answer XML unless asked for JSON.
//
// Otherwise, when set, gives for a page the address asked when the page's own
// answers that it holds nothing there, or none, as a source that publishes
// its documents in a second form from a date it does not state is asked for
// that form first and for the first where it has none. The address is held
// to the origin as a page is.
//
// Then, when set, names further pages from the pages fetched, as a source
// whose rows state no title is asked for the titles of the vulnerabilities
// its rows name.
type Pages struct {
	MaxBytes  int64
	MaxPages  int
	List      func(listing io.Reader, at *url.URL) ([]string, error)
	Gate      *Gate
	Lead      func(answer io.Reader, at *url.URL, ask func(address string) (io.Reader, error)) (listing string, err error)
	MaxAsks   int
	Accept    string
	Otherwise func(page string) string
	Then      *Then
}

// Then is how a dataset names further pages from the pages its listing
// named: the most it may name for each of those, so the most a fetch may ask
// for is known before it begins, and how to read their addresses. List is
// given the pages fetched as one stream, in the order they are kept, a gate's
// answer first, the copy held as the refresh began, so a source that states
// what changed is asked for no more than that, and the address the listing
// answered from. The further
// pages are held to the origin and to what its place may serve, fetched as
// pages are, and kept after them in the order List gives them.
//
// Ahead says the listing's pages are read as a refresh is planned, each held
// to the listing's MaxBytes, so the plan states the further pages a refresh
// will ask for over the copy held, and not the most it may. Where List
// states no size for further pages it names, each is asked its own as the
// refresh is planned, and one its source no longer holds fails its place as
// missing, so the next place is read. Such pages are read behind no gate.
type Then struct {
	PerPage int
	Ahead   bool
	List    func(fetched io.Reader, held Held, at *url.URL) (Further, error)
}

// Further is the further pages a dataset names, and their size together
// where its source states it, or 0.
type Further struct {
	Pages []string
	Size  int64
}

// Gate is an address read before a listing: the most its answer may hold,
// and how to read from it whether the listing is read. Read gives a standing
// when it is not, and none when it is.
type Gate struct {
	URL      string
	MaxBytes int64
	Read     func(answer io.Reader) (standing string, err error)
}

// Place is an address data may be at, and its standing: what holding the data
// there says of it, as an archive says a copy was fetched from it, which
// the manifest of a copy fetched from it records and every report shows. A
// place with nothing to say has no standing. Pages, when set, is how the data
// is found in pages there in place of the origin's, as a source that
// publishes the same facts in another form lists them its own way. MaxBytes,
// when set, is the most the data there may hold, less than the dataset's
// origin may serve, as the same facts take less room in one form than
// another. License and Attribution, when set, are the terms of the data
// there where they are not the origin's, as a second publication of the same
// facts is attributed to itself, so no copy credits a source it did not come
// from. Rate, when set, is the most requests the place's server takes, which
// every request a fetch makes to its host is held to.
type Place struct {
	URL         string
	Standing    string
	Pages       *Pages
	MaxBytes    int64
	License     string
	Attribution string
	Rate        Rate
}

// Rate is the most requests a server takes in a window, as the server states
// it. A fetch starts its requests to the host one every Per/Requests, so no
// window holds more than Requests and each request is that gap apart.
type Rate struct {
	Requests int
	Per      time.Duration
}

// RateAt is the rate of the origin's place on host, and whether one states
// it.
func (o Origin) RateAt(host string) (Rate, bool) {
	for _, place := range o.Places() {
		if u, err := url.Parse(place.URL); err == nil && place.Rate != (Rate{}) && strings.EqualFold(u.Hostname(), host) {
			return place.Rate, true
		}
	}
	return Rate{}, false
}

// Location is where an index places the data: its address, the SHA-256 the
// index states for it in lower-case hexadecimal, and its size.
type Location struct {
	URL    string
	SHA256 string
	Size   int64
}

// Places returns the places the origin names, in the order they are tried:
// URL, which has no standing, with the limit the origin states for it, then
// each of Elsewhere.
func (o Origin) Places() []Place {
	return append([]Place{{URL: o.URL, MaxBytes: o.MaxBytes}}, o.Elsewhere...)
}

// PagesAt is how the data is found in pages at place: the place's own, or
// the origin's when it states none.
func (o Origin) PagesAt(place Place) *Pages {
	if place.Pages != nil {
		return place.Pages
	}
	return o.Pages
}

// TermsAt is the license and attribution of the data at place: each the
// place's own where it states one, and the origin's otherwise.
func (o Origin) TermsAt(place Place) (license, attribution string) {
	return cmp.Or(place.License, o.License), cmp.Or(place.Attribution, o.Attribution)
}

// Limit is the most the data at p may hold for d: what p states, or the most
// d's origin may serve when it states none.
func (p Place) Limit(d Dataset) int64 {
	if p.MaxBytes > 0 {
		return p.MaxBytes
	}
	return FetchLimit(d)
}

// Hosts returns the hosts a fetch of the data may reach: those of its places,
// its files, and the redirect hosts, in lower case, each once. It refuses an
// origin with a place or file that is not an HTTPS address of a host, a place
// whose standing or terms a terminal would act on, or an empty redirect host,
// so a fetch never starts from an origin it could not hold to its list.
func (o Origin) Hosts() ([]string, error) {
	var hosts []string
	add := func(h string) {
		if h = strings.ToLower(h); !slices.Contains(hosts, h) {
			hosts = append(hosts, h)
		}
	}
	var sources []string
	for _, place := range o.Places() {
		if err := place.validTexts(); err != nil {
			return nil, err
		}
		if r := place.Rate; r != (Rate{}) && (r.Requests <= 0 || r.Per <= 0) {
			return nil, refuse("the rate of %s is %d requests in %s, which is no rate", place.URL, r.Requests, r.Per)
		}
		sources = append(sources, place.URL)
	}
	for _, source := range append(sources, o.Files...) {
		if err := validSource(source); err != nil {
			return nil, err
		}
		u, err := url.Parse(source)
		if err != nil {
			return nil, refuse("the source %q is not an address", source)
		}
		add(u.Hostname())
	}
	for _, h := range o.RedirectHosts {
		if h == "" || strings.ContainsAny(h, "/:@ ") {
			return nil, refuse("%q is not a host a redirect may lead to", h)
		}
		add(h)
	}
	return hosts, nil
}

// validTexts refuses a place whose standing or terms a terminal would act
// on.
func (p Place) validTexts() error {
	for name, text := range map[string]string{"standing": p.Standing, "license": p.License, "attribution": p.Attribution} {
		if err := validText(name, text); err != nil {
			return err
		}
	}
	return nil
}

// Allows refuses an address a fetch of the data may not reach: one that is
// not HTTPS, names a user, or is on a host the origin does not list. A
// redirect and an address an index gives are held to the same rule.
func (o Origin) Allows(u *url.URL) error {
	hosts, err := o.Hosts()
	if err != nil {
		return err
	}
	switch {
	case u.Scheme != "https":
		return fmt.Errorf("%s is not an HTTPS address", u.Redacted())
	case u.User != nil:
		return fmt.Errorf("%s names a user", u.Redacted())
	case !slices.Contains(hosts, strings.ToLower(u.Hostname())):
		return fmt.Errorf("%s is not a host this dataset is fetched from", u.Hostname())
	}
	return nil
}
