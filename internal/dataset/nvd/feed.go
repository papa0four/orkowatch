// internal/dataset/nvd/feed.go

package nvd

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strconv"
	"time"

	"github.com/papa0four/orkowatch/internal/dataset"
)

const (
	// feedPrefix and feedSuffix are where NVD publishes its CVEs as files,
	// around a file's name: a year's, or that of the CVEs it lately
	// published or changed. Each is one page in the API's form, compressed
	// with gzip, that holds every CVE it counts.
	feedPrefix = "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-"
	feedSuffix = ".json.gz"

	// modifiedFeed is the feed of the CVEs NVD lately published or changed:
	// 13,376 on 2026-12-10, changed since 2026-12-01.
	modifiedFeed = feedPrefix + "modified" + feedSuffix

	// firstYear is the first year with a feed, which also holds the CVEs
	// of the years before it.
	firstYear = 2002

	// feedFormat and feedVersion are what a feed states of its form.
	feedFormat  = "NVD_CVE"
	feedVersion = "2.0"

	// writtenLayout is how the time a feed was written is kept, as NVD
	// writes it to the second. NVD states no zone of it.
	writtenLayout = "2006-01-02T15:04:05"
)

// yearFeed is the address of the feed of the CVEs of year.
func yearFeed(year int) string { return feedPrefix + strconv.Itoa(year) + feedSuffix }

// listFeeds reads the modified feed, compressed, for the yearly feeds: one
// for each year from firstYear to the year the newest of its CVEs was
// published in, since nothing NVD serves lists them. A feed that holds no
// CVE is refused.
func listFeeds(r io.Reader, _ *url.URL) ([]string, error) {
	feed, err := dataset.OpenGzipped(r, maxModifiedExpanded, "NVD's feed of modified CVEs")
	if err != nil {
		return nil, fmt.Errorf("not a feed of NVD's: %w", err)
	}
	var newest time.Time
	if _, err := readFeed(feed, func(c CVE) error {
		published, _, err := c.Times()
		if err != nil {
			return fmt.Errorf("%s: %w", dataset.Printable(c.ID), err)
		}
		newest = dataset.Later(newest, published)
		return nil
	}); err != nil {
		return nil, feed.Err(err)
	}
	if err := feed.End(); err != nil {
		return nil, err
	}
	if newest.Year() < firstYear {
		return nil, errors.New("NVD's feed of modified CVEs holds no CVE published since its first yearly feed")
	}
	var feeds []string
	for year := firstYear; year <= newest.Year(); year++ {
		feeds = append(feeds, yearFeed(year))
	}
	return feeds, nil
}

// readFeed reads a feed, expanded, and gives each of its CVEs to each as it
// is read, so no feed is held whole. It returns when NVD wrote the feed. A
// feed in another form, one that does not hold the CVEs it counts, and text
// after it are refused. An error each returns is returned as it is.
func readFeed(r io.Reader, each func(CVE) error) (written time.Time, err error) {
	dec := json.NewDecoder(r)
	if err := delim(dec, '{'); err != nil {
		return time.Time{}, fmt.Errorf("not a feed of NVD's: %w", err)
	}
	var (
		format, version, stamp string
		total                  *int
		read                   = -1
	)
	for dec.More() {
		key, err := dec.Token()
		if err != nil {
			return time.Time{}, fmt.Errorf("not a feed of NVD's: %w", err)
		}
		switch key {
		case "format":
			err = dec.Decode(&format)
		case "version":
			err = dec.Decode(&version)
		case "timestamp":
			err = dec.Decode(&stamp)
		case "totalResults":
			err = dec.Decode(&total)
		case "vulnerabilities":
			if read >= 0 {
				return time.Time{}, errors.New("the feed lists its CVEs twice")
			}
			read, err = eachEntry(dec, each)
			if err != nil {
				return time.Time{}, err
			}
		default:
			var skipped json.RawMessage
			err = dec.Decode(&skipped)
		}
		if err != nil {
			return time.Time{}, fmt.Errorf("not a feed of NVD's: %w", err)
		}
	}
	if err := delim(dec, '}'); err != nil {
		return time.Time{}, fmt.Errorf("not a feed of NVD's: %w", err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return time.Time{}, errors.New("text follows the feed")
	}
	switch {
	case format != feedFormat || version != feedVersion:
		return time.Time{}, fmt.Errorf("the feed is in form %q, version %q, where owatch reads %s %s",
			dataset.Printable(format), dataset.Printable(version), feedFormat, feedVersion)
	case total == nil || read != *total:
		return time.Time{}, fmt.Errorf("the feed holds %d CVEs, which is not the count it states", max(read, 0))
	}
	if written, err = time.Parse(timeLayout, stamp); err != nil {
		return time.Time{}, fmt.Errorf("the feed states that it was written at %q, which is not a time", dataset.Printable(stamp))
	}
	return written, nil
}

// eachEntry reads a feed's array of CVEs one at a time, giving them to each
// in turn, and returns how many it held. An error each returns is returned
// as it is.
func eachEntry(dec *json.Decoder, each func(CVE) error) (int, error) {
	if err := delim(dec, '['); err != nil {
		return 0, fmt.Errorf("not a feed of NVD's: %w", err)
	}
	read := 0
	for ; dec.More(); read++ {
		var e Entry
		if err := dec.Decode(&e); err != nil {
			return 0, fmt.Errorf("CVE %d of the feed cannot be read: %w", read+1, err)
		}
		if err := each(e.CVE); err != nil {
			return 0, err
		}
	}
	if err := delim(dec, ']'); err != nil {
		return 0, fmt.Errorf("not a feed of NVD's: %w", err)
	}
	return read, nil
}

// delim reads the next token of dec, refusing any other than want.
func delim(dec *json.Decoder, want json.Delim) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	if got, ok := tok.(json.Delim); !ok || got != want {
		return fmt.Errorf("%s where %v is expected", dataset.Printable(fmt.Sprint(tok)), want)
	}
	return nil
}
