// cmd/commands/refresh/refreshtest/refreshtest.go

// Package refreshtest stands in for the datasets' origins in the tests of a
// refresh, so no test opens a connection. It names the connecting package
// for the types a fetcher is given and returns, and nothing else of it.
package refreshtest

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/papa0four/orkowatch/internal/dataset"
	"github.com/papa0four/orkowatch/internal/dataset/datasettest"
	"github.com/papa0four/orkowatch/internal/dataset/fetch"
	"github.com/papa0four/orkowatch/internal/osfingerprint"
)

// Served stands in for the datasets' origins: the size each states, the most
// its place may serve when that is less than its dataset's limit, the
// address each is found at when it is not its origin's own, or the error
// locating it gives; what each sends when that is not the test content;
// which had their pages read as they were located; and a record of which
// were located, over a copy held or none, and which fetched, and from where.
type Served struct {
	Sizes        map[string]int64
	Limits       map[string]int64
	Attributions map[string]string
	Pages        map[string]int
	Further      map[string]int
	Then         map[string]int
	Ahead        map[string]bool
	Addresses    map[string]string
	Standings    map[string]string
	LocateErrs   map[string]error
	Fails        map[string]error
	Sends        map[string]string
	Located      []string
	Fetched      []string
	From         []string
	Over         []bool
}

// New is origins that state the size of the dataset wanted and fail nothing.
func New() *Served {
	return &Served{Sizes: map[string]int64{"wanted": int64(len(datasettest.Content))}, Fails: map[string]error{}}
}

// Locate is where d is for host as the origins state it.
func (s *Served) Locate(_ context.Context, d dataset.Dataset, host *osfingerprint.OSInfo, held dataset.Held) (fetch.Source, error) {
	s.Located = append(s.Located, d.ID())
	s.Over = append(s.Over, held != nil)
	if err := s.LocateErrs[d.ID()]; err != nil {
		return fetch.Source{}, err
	}
	origin := d.Origin(host)
	address, ok := s.Addresses[d.ID()]
	if !ok {
		address = origin.URL
	}
	size, stated := s.Sizes[d.ID()]
	limit, ok := s.Limits[d.ID()]
	if !ok {
		limit = dataset.FetchLimit(d)
	}
	src := fetch.Source{Origin: origin, URL: address, Standing: s.Standings[d.ID()], Attribution: s.Attributions[d.ID()], Size: size, Stated: stated, Limit: limit}
	for i := range s.Pages[d.ID()] {
		src.Pages = append(src.Pages, fmt.Sprintf("%s?page=%d", address, i))
	}
	for i := range s.Further[d.ID()] {
		if src.Otherwise == nil {
			src.Otherwise = make(map[string]string)
		}
		src.Otherwise[src.Pages[i]] = fmt.Sprintf("%s?second=%d", address, i)
	}
	src.ThenMost = s.Then[d.ID()]
	if s.Ahead[d.ID()] {
		// Its pages were read as it was located, so it is the pages they
		// named alone, which may be none.
		src.Ahead = []fetch.Page{{URL: address + "?read", Data: []byte("read")}}
	}
	return src, nil
}

// TimeLimit allows every download ten minutes.
func (*Served) TimeLimit(int64) time.Duration { return 10 * time.Minute }

// Fetch sends what the origins send as d's data, the test content when they
// name nothing else, or fails as the origins say.
func (s *Served) Fetch(_ context.Context, d dataset.Dataset, src fetch.Source, _ string, w dataset.Sink) error {
	s.Fetched = append(s.Fetched, d.ID())
	s.From = append(s.From, src.URL)
	if err := s.Fails[d.ID()]; err != nil {
		return err
	}
	data, ok := s.Sends[d.ID()]
	if !ok {
		data = datasettest.Content
	}
	return datasettest.Write(w, src.URL, data)
}

// ForDebian is a test dataset that applies to Debian hosts alone.
type ForDebian struct{ datasettest.Dataset }

// AppliesTo reports whether host is Debian.
func (ForDebian) AppliesTo(host *osfingerprint.OSInfo) bool { return host.Platform == "debian" }

// At is the origin of the test dataset named id.
func At(id string) dataset.Origin {
	return dataset.Origin{URL: "https://data.example/" + id, License: "CC0 1.0", Attribution: "Served for the tests"}
}

// Known is one dataset for every host and one for Debian, each served from
// its origin.
func Known() []dataset.Dataset {
	return []dataset.Dataset{
		datasettest.Dataset{Name: "wanted", Applies: true, From: At("wanted")},
		ForDebian{datasettest.Dataset{Name: "debian-data", From: At("debian-data")}},
	}
}

// Unreachable is a fetch that could make no connection at all, as the fetch
// package reports one on a host with no network.
type Unreachable struct{}

// Error states that no connection could be made, as the fetch package's
// failure on a host with no network does.
func (Unreachable) Error() string { return "no connection could be made" }

// Unreachable reports that no connection could be made.
func (Unreachable) Unreachable() bool { return true }

// Holds reports whether the store in root holds the dataset id.
func Holds(root, id string) bool {
	_, err := os.Stat(filepath.Join(root, id, "manifest.json"))
	return err == nil
}

// FetchedOnly reports whether fetched names id and nothing else, once or as
// many times as the store tried again.
func FetchedOnly(fetched []string, id string) bool {
	return len(fetched) > 0 && !slices.ContainsFunc(fetched, func(f string) bool { return f != id })
}
