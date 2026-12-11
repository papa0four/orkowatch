// internal/dataset/nvd/feed.go

package nvd

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"slices"
	"strconv"
	"strings"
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
	// 12,585 on 2026-12-10, the oldest change 8 days and 9 hours before the
	// feed was written.
	modifiedFeed = feedPrefix + "modified" + feedSuffix

	// firstYear is the first year with a feed, which also holds the CVEs
	// of the years before it.
	firstYear = 2002

	// feedFormat and feedVersion are what a feed states of its form.
	feedFormat  = "NVD_CVE"
	feedVersion = "2.0"

	// metaSuffix ends the address of a feed's META file, which NVD asks to
	// be consulted before the feed is fetched, and modifiedMeta is that of
	// the modified feed.
	metaSuffix   = ".meta"
	modifiedMeta = feedPrefix + "modified" + metaSuffix

	// metaWritten, metaGzSize, and metaSHA256 are the members of a META
	// file that are read: when NVD last wrote the feed, which opens the
	// file, the size of the feed as it is fetched, compressed with gzip, and
	// the SHA-256 of the feed expanded.
	metaWritten = "lastModifiedDate"
	metaGzSize  = "gzSize"
	metaSHA256  = "sha256"
)

// yearFeed is the address of the feed of the CVEs of year.
func yearFeed(year int) string { return feedPrefix + strconv.Itoa(year) + feedSuffix }

// yearMeta is the address of the META file of the feed of year.
func yearMeta(year int) string { return feedPrefix + strconv.Itoa(year) + metaSuffix }

// meta is what a feed's META file states of it: when NVD last wrote the
// feed, with the offset NVD states, the SHA-256 of the feed expanded, in
// lower-case hexadecimal, and the size of the feed as it is fetched, or 0
// where the file states none.
type meta struct {
	written time.Time
	sha256  string
	gzSize  int64
}

// readMetas reads META files that follow one another, as a fetch gives the
// pages it fetched, each a line for each member, the time the feed was
// written first. A member that is not read is passed over, as readFeed
// passes over one. A line that states no member, a time with no offset, a
// SHA-256 or a size that is none or stated twice, a file that states no
// SHA-256, and no file at all are refused.
func readMetas(r io.Reader) ([]meta, error) {
	var metas []meta
	lines := bufio.NewScanner(r)
	for lines.Scan() {
		key, value, ok := strings.Cut(lines.Text(), ":")
		switch {
		case !ok:
			return nil, fmt.Errorf("not a META file of NVD's: the line %q states no member", dataset.Printable(lines.Text()))
		case key == metaWritten:
			written, err := time.Parse(time.RFC3339, value)
			if err != nil {
				return nil, fmt.Errorf("the META file states that its feed was written at %q, which is not a time with its offset", dataset.Printable(value))
			}
			metas = append(metas, meta{written: written})
		case len(metas) == 0:
			return nil, fmt.Errorf("not a META file of NVD's: it opens with %q, where %s is expected", dataset.Printable(key), metaWritten)
		case key == metaSHA256:
			last := &metas[len(metas)-1]
			if sum, err := hex.DecodeString(value); err != nil || len(sum) != sha256.Size || last.sha256 != "" {
				return nil, fmt.Errorf("the META file states the SHA-256 %q, which is none or a second one", dataset.Printable(value))
			}
			last.sha256 = strings.ToLower(value)
		case key == metaGzSize:
			last := &metas[len(metas)-1]
			size, err := strconv.ParseInt(value, 10, 64)
			if err != nil || size <= 0 || last.gzSize != 0 {
				return nil, fmt.Errorf("the META file states that its feed is fetched as %q bytes, which is no size or a second one", dataset.Printable(value))
			}
			last.gzSize = size
		}
	}
	if err := lines.Err(); err != nil {
		return nil, fmt.Errorf("not a META file of NVD's: %w", err)
	}
	if len(metas) == 0 {
		return nil, errors.New("not a META file of NVD's: it holds nothing")
	}
	for _, m := range metas {
		if m.sha256 == "" {
			return nil, fmt.Errorf("the META file of the feed written at %s states no SHA-256", m.written.Format(time.RFC3339))
		}
	}
	return metas, nil
}

// listMetas reads the modified feed's META file for the META files a
// refresh reads: it, and that of the year it was written in, the newest NVD
// may have a feed of, since nothing NVD serves lists its feeds.
func listMetas(r io.Reader, _ *url.URL) ([]string, error) {
	metas, err := readMetas(r)
	if err != nil {
		return nil, err
	}
	return []string{modifiedMeta, yearMeta(metas[0].written.Year())}, nil
}

// listFeeds reads the META files a refresh fetched for the feeds it
// fetches, chosen over held, the copy held: none, the modified feed alone,
// with the size its META file states, or every yearly feed and then the
// modified feed, whose sizes together the two files do not state.
func listFeeds(fetched io.Reader, held dataset.Held, _ *url.URL) (dataset.Further, error) {
	metas, err := readMetas(fetched)
	if err != nil {
		return dataset.Further{}, err
	}
	chosen, err := choose(metas, held)
	further := dataset.Further{Pages: chosen.feeds}
	if slices.Equal(chosen.feeds, []string{modifiedFeed}) {
		further.Size = metas[0].gzSize
	}
	return further, err
}

// newestYear is the newest year NVD has a feed of, read from the META files
// a refresh fetched, the modified feed's and then the newest year's: the
// year the modified feed was written in, or the one before where the second
// file is the first again, fetched where NVD has not written that year's.
// Any other number of files, and a year before the first feed, are refused.
func newestYear(metas []meta) (int, error) {
	if len(metas) != metaPages {
		return 0, fmt.Errorf("%d META files were fetched, where a refresh reads %d", len(metas), metaPages)
	}
	newest := metas[0].written.Year()
	if metas[1].sha256 == metas[0].sha256 {
		newest--
	}
	if newest < firstYear {
		return 0, fmt.Errorf("NVD's feed of modified CVEs is said to be written in %d, before its first yearly feed", metas[0].written.Year())
	}
	return newest, nil
}

// wholeFeeds are the feeds that hold every CVE: one for each year from
// firstYear to newest, and then the modified feed.
func wholeFeeds(newest int) []string {
	var feeds []string
	for year := firstYear; year <= newest; year++ {
		feeds = append(feeds, yearFeed(year))
	}
	return append(feeds, modifiedFeed)
}

// readFeed reads a feed, expanded, and gives each of its CVEs to each as it
// is read, so no feed is held whole. A feed in another form, one that does
// not hold the CVEs it counts, and text after it are refused. An error each
// returns is returned as it is.
func readFeed(r io.Reader, each func(CVE) error) error {
	dec := json.NewDecoder(r)
	if err := delim(dec, '{'); err != nil {
		return fmt.Errorf("not a feed of NVD's: %w", err)
	}
	var (
		format, version string
		total           *int
		read            = -1
	)
	for dec.More() {
		key, err := dec.Token()
		if err != nil {
			return fmt.Errorf("not a feed of NVD's: %w", err)
		}
		switch key {
		case "format":
			err = dec.Decode(&format)
		case "version":
			err = dec.Decode(&version)
		case "totalResults":
			err = dec.Decode(&total)
		case "vulnerabilities":
			if read >= 0 {
				return errors.New("the feed lists its CVEs twice")
			}
			read, err = eachEntry(dec, each)
			if err != nil {
				return err
			}
		default:
			var skipped json.RawMessage
			err = dec.Decode(&skipped)
		}
		if err != nil {
			return fmt.Errorf("not a feed of NVD's: %w", err)
		}
	}
	if err := delim(dec, '}'); err != nil {
		return fmt.Errorf("not a feed of NVD's: %w", err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("text follows the feed")
	}
	switch {
	case format != feedFormat || version != feedVersion:
		return fmt.Errorf("the feed is in form %q, version %q, where owatch reads %s %s",
			dataset.Printable(format), dataset.Printable(version), feedFormat, feedVersion)
	case total == nil || read != *total:
		return fmt.Errorf("the feed holds %d CVEs, which is not the count it states", max(read, 0))
	}
	return nil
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
