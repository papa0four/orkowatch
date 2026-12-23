// internal/dataset/dataset_test.go

package dataset

import (
	"bytes"
	"errors"
	"io"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/papa0four/orkowatch/internal/duration"
	"github.com/papa0four/orkowatch/internal/osfingerprint"
)

// testDataset is a dataset made for the tests, holding at most 1 KiB.
type testDataset struct{}

func (testDataset) ID() string                           { return "test-data" }
func (testDataset) AppliesTo(*osfingerprint.OSInfo) bool { return true }
func (testDataset) Gives() string                        { return "the tests' data" }
func (testDataset) MaxBytes() int64                      { return 1 << 10 }
func (testDataset) Origin(*osfingerprint.OSInfo) Origin  { return Origin{} }

func (testDataset) Check(io.Reader, *osfingerprint.OSInfo) (Facts, error) { return Facts{}, nil }

var now = time.Date(2026, 11, 22, 12, 0, 0, 0, time.UTC)

// goodManifest is a manifest of testDataset that Validate accepts.
func goodManifest() Manifest {
	return Manifest{
		Format:      ManifestFormat,
		ID:          "test-data",
		Source:      "https://data.example/test.json",
		Fetched:     now.Add(-time.Hour),
		SHA256:      strings.Repeat("ab", 32),
		Size:        512,
		License:     "CC0 1.0",
		Attribution: "Made for the tests",
	}
}

func TestValidID(t *testing.T) {
	for id, want := range map[string]bool{
		"kev":                   true,
		"debian-12":             true,
		"ubuntu-22-04":          true,
		"":                      false,
		"KEV":                   false,
		"-kev":                  false,
		"kev-":                  false,
		"kev--epss":             false,
		"../kev":                false,
		"kev/epss":              false,
		`kev\epss`:              false,
		"kev.json":              false,
		strings.Repeat("a", 64): true,
		strings.Repeat("a", 65): false,
	} {
		if got := ValidID(id); got != want {
			t.Errorf("ValidID(%q) = %v, want %v", id, got, want)
		}
	}
}

func TestValidCVE(t *testing.T) {
	for id, want := range map[string]bool{
		"CVE-1999-0001":                       true,
		"CVE-2026-123456":                     true,
		"CVE-2026-" + strings.Repeat("9", 19): true,
		"CVE-2026-" + strings.Repeat("9", 20): false,
		"CVE-2026-123":                        false,
		"CVE-26-1234":                         false,
		"cve-2026-1234":                       false,
		"CVE-2026-1234 ":                      false,
		"CVE-2026-1234\n":                     false,
		"GHSA-2026-1234":                      false,
		"":                                    false,
	} {
		if got := ValidCVE(id); got != want {
			t.Errorf("ValidCVE(%q) = %v, want %v", id, got, want)
		}
	}
}

// A manifest round-trips through Encode and DecodeManifest, and is accepted.
func TestManifestRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	if err := goodManifest().Encode(&buf); err != nil {
		t.Fatal(err)
	}
	m, err := DecodeManifest(&buf)
	if err != nil {
		t.Fatal(err)
	}
	if m != goodManifest() {
		t.Errorf("decoded %+v, want %+v", m, goodManifest())
	}
	if err := m.Validate(testDataset{}, now); err != nil {
		t.Errorf("a good manifest was refused: %v", err)
	}

	// A manifest of a copy fetched from a place with a standing keeps it,
	// in the same format as one without.
	archived := goodManifest()
	archived.Standing = "fetched from Fedora's archive"
	buf.Reset()
	if err := archived.Encode(&buf); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), `"standing":`) {
		t.Errorf("the manifest was written as %s", buf.String())
	}
	if m, err := DecodeManifest(&buf); err != nil || m != archived || m.Validate(testDataset{}, now) != nil {
		t.Errorf("decoded %+v, %v, want %+v", m, err, archived)
	}
}

// A manifest that is too large, holds a field this version does not know, is
// not JSON, or has text after it, is refused before anything in it is used.
func TestDecodeManifestRefuses(t *testing.T) {
	var good bytes.Buffer
	if err := goodManifest().Encode(&good); err != nil {
		t.Fatal(err)
	}
	for name, text := range map[string]string{
		"too large":      `{"id":"` + strings.Repeat("a", maxManifestBytes) + `"}`,
		"an unknown key": strings.Replace(good.String(), `"format"`, `"extra": 1, "format"`, 1),
		"not JSON":       "id = test-data",
		"text after it":  good.String() + `{"id":"other"}`,
		"empty":          "",
	} {
		if _, err := DecodeManifest(strings.NewReader(text)); !errors.Is(err, ErrManifest) {
			t.Errorf("%s: gave %v, want ErrManifest", name, err)
		}
	}
	large := `{"id":"` + strings.Repeat("a", maxManifestBytes) + `"}`
	if _, err := DecodeManifest(strings.NewReader(large)); err == nil || !strings.Contains(err.Error(), "larger than "+Size(maxManifestBytes)) {
		t.Errorf("a manifest too large gave %v, want its limit named as sizes are", err)
	}
}

// Each way a manifest can misdescribe its dataset is refused.
func TestValidateRefuses(t *testing.T) {
	for name, change := range map[string]func(*Manifest){
		"another format":            func(m *Manifest) { m.Format = ManifestFormat + 1 },
		"an id that is a path":      func(m *Manifest) { m.ID = "../test-data" },
		"another dataset's id":      func(m *Manifest) { m.ID = "other-data" },
		"no fetch time":             func(m *Manifest) { m.Fetched = time.Time{} },
		"a fetch time to come":      func(m *Manifest) { m.Fetched = now.Add(time.Second) },
		"a short checksum":          func(m *Manifest) { m.SHA256 = "abcd" },
		"an upper-case checksum":    func(m *Manifest) { m.SHA256 = strings.Repeat("AB", 32) },
		"a checksum not in hex":     func(m *Manifest) { m.SHA256 = strings.Repeat("zz", 32) },
		"no size":                   func(m *Manifest) { m.Size = 0 },
		"a size over the limit":     func(m *Manifest) { m.Size = testDataset{}.MaxBytes() + 1 },
		"a plain HTTP source":       func(m *Manifest) { m.Source = "http://data.example/test.json" },
		"a source with no host":     func(m *Manifest) { m.Source = "https:///test.json" },
		"a source with a password":  func(m *Manifest) { m.Source = "https://user:pw@data.example/test.json" },
		"a license with an escape":  func(m *Manifest) { m.License = "CC0\x1b[2J" },
		"a standing with an escape": func(m *Manifest) { m.Standing = "archived\x1b[2J" },
		"an attribution too long":   func(m *Manifest) { m.Attribution = strings.Repeat("a", maxTextLen+1) },
	} {
		m := goodManifest()
		change(&m)
		if err := m.Validate(testDataset{}, now); !errors.Is(err, ErrManifest) {
			t.Errorf("%s: gave %v, want ErrManifest", name, err)
		}
	}

	// The limits themselves are accepted.
	m := goodManifest()
	m.Fetched, m.Size = now, testDataset{}.MaxBytes()
	if err := m.Validate(testDataset{}, now); err != nil {
		t.Errorf("a manifest at its limits was refused: %v", err)
	}
}

// testKeeper is testDataset keeping less than its origin serves, which may
// serve 4 KiB.
type testKeeper struct{ testDataset }

func (testKeeper) FetchMaxBytes() int64 { return 4 << 10 }

func (testKeeper) Keep(Fetched, *osfingerprint.OSInfo, io.Writer) error { return nil }

// A dataset's fetch limit is its own limit unless it keeps less than its
// origin serves, and then the limit it states for the origin's file.
func TestFetchLimit(t *testing.T) {
	if got := FetchLimit(testDataset{}); got != 1<<10 {
		t.Errorf("a dataset kept whole may fetch %d bytes, want 1024", got)
	}
	if got := FetchLimit(testKeeper{}); got != 4<<10 {
		t.Errorf("a dataset that keeps less may fetch %d bytes, want 4096", got)
	}
}

// A manifest records the fetched file of a dataset that keeps less, and that
// record is refused when it could not describe a file the origin serves.
func TestValidateTheFetchedFile(t *testing.T) {
	recorded := func(m *Manifest) { m.OriginSHA256, m.OriginSize = strings.Repeat("cd", 32), 4<<10 }
	m := goodManifest()
	recorded(&m)
	if err := m.Validate(testKeeper{}, now); err != nil {
		t.Errorf("a manifest recording the fetched file was refused: %v", err)
	}
	if err := goodManifest().Validate(testKeeper{}, now); err != nil {
		t.Errorf("a manifest recording no fetched file was refused: %v", err)
	}
	for name, change := range map[string]func(*Manifest){
		"a checksum that is not one":  func(m *Manifest) { m.OriginSHA256 = "abcd" },
		"a checksum without a size":   func(m *Manifest) { m.OriginSize = 0 },
		"a size without a checksum":   func(m *Manifest) { m.OriginSHA256 = "" },
		"a size over the fetch limit": func(m *Manifest) { m.OriginSize = 4<<10 + 1 },
		"a negative size":             func(m *Manifest) { m.OriginSize = -1 },
	} {
		m := goodManifest()
		recorded(&m)
		change(&m)
		if err := m.Validate(testKeeper{}, now); !errors.Is(err, ErrManifest) {
			t.Errorf("%s: gave %v, want ErrManifest", name, err)
		}
	}
}

// A dataset is current for seven days after it is fetched, out of sync for
// the seven after that, and stale from then on. The days are written out
// rather than taken from the constants, so a change to either is a change
// this test sees.
func TestStateAt(t *testing.T) {
	fetched := now
	for _, tt := range []struct {
		age  time.Duration
		want State
	}{
		{0, StateCurrent},
		{6 * duration.Day, StateCurrent},
		{7 * duration.Day, StateCurrent},
		{7*duration.Day + time.Second, StateOutOfSync},
		{13 * duration.Day, StateOutOfSync},
		{14 * duration.Day, StateOutOfSync},
		{14*duration.Day + time.Second, StateStale},
		{30 * duration.Day, StateStale},
	} {
		if got := StateAt(fetched, fetched.Add(tt.age)); got != tt.want {
			t.Errorf("at %v after the fetch the state is %q, want %q", tt.age, got, tt.want)
		}
	}
}

// An origin's hosts are its address's own and the redirect hosts it lists,
// in lower case; an address that is not HTTPS, and a redirect host that is a
// path or holds a port, are refused.
func TestOriginHosts(t *testing.T) {
	hosts, err := Origin{URL: "https://Data.Example/kev.json", RedirectHosts: []string{"CDN.example"}}.Hosts()
	if err != nil || len(hosts) != 2 || hosts[0] != "data.example" || hosts[1] != "cdn.example" {
		t.Errorf("hosts %q, %v", hosts, err)
	}
	hosts, err = Origin{URL: "https://data.example/k", Files: []string{"https://Files.example/a", "https://data.example/b"}}.Hosts()
	if err != nil || !slices.Equal(hosts, []string{"data.example", "files.example"}) {
		t.Errorf("with files, hosts %q, %v", hosts, err)
	}
	for name, o := range map[string]Origin{
		"plain HTTP":                {URL: "http://data.example/kev.json"},
		"no address":                {},
		"a redirect with path":      {URL: "https://data.example/k", RedirectHosts: []string{"cdn.example/x"}},
		"a redirect with port":      {URL: "https://data.example/k", RedirectHosts: []string{"cdn.example:8443"}},
		"an empty redirect":         {URL: "https://data.example/k", RedirectHosts: []string{""}},
		"a file over HTTP":          {URL: "https://data.example/k", Files: []string{"http://files.example/f"}},
		"an empty file":             {URL: "https://data.example/k", Files: []string{""}},
		"elsewhere over HTTP":       {URL: "https://data.example/k", Elsewhere: []Place{{URL: "http://archive.example/k"}}},
		"elsewhere empty":           {URL: "https://data.example/k", Elsewhere: []Place{{}}},
		"a standing with an escape": {URL: "https://data.example/k", Elsewhere: []Place{{URL: "https://archive.example/k", Standing: "archived\x1b[2J"}}},
		"a rate of no requests":     {URL: "https://data.example/k", Elsewhere: []Place{{URL: "https://api.example/k", Rate: Rate{Per: time.Second}}}},
		"a rate in no time":         {URL: "https://data.example/k", Elsewhere: []Place{{URL: "https://api.example/k", Rate: Rate{Requests: 5}}}},
		"a rate below none":         {URL: "https://data.example/k", Elsewhere: []Place{{URL: "https://api.example/k", Rate: Rate{Requests: -1, Per: time.Second}}}},
	} {
		if _, err := o.Hosts(); !errors.Is(err, ErrManifest) {
			t.Errorf("%s: gave %v, want it refused", name, err)
		}
	}
}

// The rate of a host is that of the origin's place on it, whatever the case
// of its name, and a host whose place states none, or no place's, has none.
func TestOriginRateAt(t *testing.T) {
	rate := Rate{Requests: 5, Per: 30 * time.Second}
	o := Origin{URL: "https://data.example/k", Elsewhere: []Place{{URL: "https://API.example/cves?q=1", Rate: rate}}}
	if got, ok := o.RateAt("api.EXAMPLE"); !ok || got != rate {
		t.Errorf("the rate of the place's host is %+v, %v", got, ok)
	}
	for _, host := range []string{"data.example", "elsewhere.example"} {
		if got, ok := o.RateAt(host); ok {
			t.Errorf("%s has the rate %+v", host, got)
		}
	}
}

// The places an origin names are its address and then each elsewhere in
// order, and every place's host is one a fetch may reach.
func TestOriginPlaces(t *testing.T) {
	o := Origin{URL: "https://data.example/k", Elsewhere: []Place{{URL: "https://Archive.example/k", Standing: "archived"}, {URL: "https://data.example/old/k"}}}
	if got := o.Places(); len(got) != 3 || got[0] != (Place{URL: o.URL}) || got[1] != o.Elsewhere[0] || got[2] != o.Elsewhere[1] {
		t.Errorf("places %+v", got)
	}
	hosts, err := o.Hosts()
	if err != nil || len(hosts) != 2 || hosts[0] != "data.example" || hosts[1] != "archive.example" {
		t.Errorf("hosts %q, %v", hosts, err)
	}
	o.MaxBytes = 512
	if got := o.Places(); got[0] != (Place{URL: o.URL, MaxBytes: 512}) || got[0].Limit(testDataset{}) != 512 || got[1] != o.Elsewhere[0] {
		t.Errorf("with a limit for its own place, places %+v", got)
	}
}

// The terms of the data at a place are the place's own where it states them,
// each apart, and the origin's otherwise; a place's terms that a terminal
// would act on are refused as its standing is.
func TestTermsAtAPlace(t *testing.T) {
	o := Origin{URL: "https://data.example/k", License: "CC0 1.0", Attribution: "The source",
		Elsewhere: []Place{{URL: "https://other.example/k", Attribution: "The other publication"}}}
	places := o.Places()
	if license, attribution := o.TermsAt(places[0]); license != "CC0 1.0" || attribution != "The source" {
		t.Errorf("the origin's own place has %q, %q", license, attribution)
	}
	if license, attribution := o.TermsAt(places[1]); license != "CC0 1.0" || attribution != "The other publication" {
		t.Errorf("a place stating its attribution has %q, %q", license, attribution)
	}
	o.Elsewhere[0].Attribution = "The other\x1b[2J"
	if _, err := o.Hosts(); err == nil {
		t.Error("a place's attribution holding an escape was taken")
	}
}

// An origin allows an HTTPS address on one of its hosts, its files' among
// them, in any case and on any port, and no other.
func TestOriginAllows(t *testing.T) {
	o := Origin{URL: "https://data.example/k", Elsewhere: []Place{{URL: "https://archive.example/k"}}, Files: []string{"https://Files.example/f"},
		RedirectHosts: []string{"cdn.example"}}
	for address, allowed := range map[string]bool{
		"https://files.example/other":  true,
		"https://cdn.example/x":        true,
		"https://CDN.Example/x":        true,
		"https://cdn.example:8443/x":   true,
		"https://archive.example/y":    true,
		"https://evil.example/x":       false,
		"https://cdn.example.evil/x":   false,
		"http://cdn.example/x":         false,
		"https://user@cdn.example/x":   false,
		"https:///no-host":             false,
		"ftp://data.example/k":         false,
		"https://data.example/k#frag":  true,
		"https://data.example/k?query": true,
	} {
		u, err := url.Parse(address)
		if err != nil {
			t.Fatal(err)
		}
		if err := o.Allows(u); (err == nil) != allowed {
			t.Errorf("%s: %v, want allowed %v", address, err, allowed)
		}
	}
	if err := (Origin{}).Allows(&url.URL{Scheme: "https", Host: "data.example"}); err == nil {
		t.Error("an origin with no address allowed an address")
	}
}

// Later gives the later of two times in either order, and the other where one
// is zero.
func TestLater(t *testing.T) {
	early, late := time.Date(2026, 8, 31, 0, 0, 0, 0, time.UTC), time.Date(2026, 11, 20, 0, 0, 0, 0, time.UTC)
	for _, tt := range [][2]time.Time{{early, late}, {late, early}, {time.Time{}, late}, {late, time.Time{}}} {
		if got := Later(tt[0], tt[1]); !got.Equal(late) {
			t.Errorf("Later(%v, %v) = %v", tt[0], tt[1], got)
		}
	}
}

// A manifest and a place whose standing and terms hold more than one fault
// are refused for the same one on every run: the standing, then the
// license, then the attribution.
func TestTermsOfTwoFaultsAreRefusedForTheFirst(t *testing.T) {
	now := time.Date(2026, 11, 27, 0, 0, 0, 0, time.UTC)
	for range 100 {
		m := goodManifest()
		m.Fetched, m.Standing, m.License, m.Attribution = now, "a\x1b", "b\x1b", "c\x1b"
		if err := m.Validate(testDataset{}, now); err == nil || !strings.Contains(err.Error(), "its standing") {
			t.Fatalf("a manifest gave %v, want it refused for its standing", err)
		}
		p := Place{Standing: "a\x1b", License: "b\x1b", Attribution: "c\x1b"}
		if err := p.validTexts(); err == nil || !strings.Contains(err.Error(), "its standing") {
			t.Fatalf("a place gave %v, want it refused for its standing", err)
		}
	}
}
