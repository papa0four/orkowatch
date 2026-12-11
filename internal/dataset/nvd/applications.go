// internal/dataset/nvd/applications.go

package nvd

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/url"
	"slices"
	"strconv"
	"time"

	"github.com/papa0four/orkowatch/internal/dataset"
	"github.com/papa0four/orkowatch/internal/osfingerprint"
	"github.com/papa0four/orkowatch/internal/vulnrecord"
)

const (
	applicationsID = "nvd-applications"

	// maxModified and maxModifiedExpanded bound the modified feed, 5.7 MB
	// and 74 MB expanded on 2026-12-10; maxFeeds the yearly feeds, 25;
	// maxFetched what they may hold together, 250 MB; maxFeedExpanded what
	// one may expand to, 602 MB the largest; and maxKept and maxExpanded
	// what is kept, compressed and expanded, 45 MB and 252 MB as measured
	// before the dataset was written.
	maxModified         = 64 << 20
	maxModifiedExpanded = 512 << 20
	maxFeeds            = 64
	maxFetched          = 1 << 30
	maxFeedExpanded     = 2 << 30
	maxKept             = 256 << 20
	maxExpanded         = 1 << 30

	// keptFormat is the form Keep keeps the data in. Data kept in another
	// is refused until it is refreshed.
	keptFormat = 1

	// applicationHosts is the hosts the dataset is for, as a refusal names
	// them.
	applicationHosts = "nvd-applications is for Windows and macOS hosts"

	// The fields of a CPE name's formatted string that are read, how many
	// it has, what opens it, the part of an application, and the value of a
	// field that names anything.
	cpeFieldCount = 13
	cpeScheme     = 0
	cpeRelease    = 1
	cpePart       = 2
	cpeVendor     = 3
	cpeProduct    = 4
	cpeVersion    = 5
	cpeUpdate     = 6
	cpeEdition    = 7
	cpeSWEdition  = 9
	cpeTargetSW   = 10
	cpeOpens      = "cpe"
	cpeIs         = "2.3"
	cpeApp        = "a"
	cpeAny        = "*"
)

type (
	// Applications is NVD's CVEs of applications as a dataset of a Windows
	// or macOS host, whose applications no distribution tracks.
	Applications struct{}

	// header opens what is kept: its form.
	header struct {
		Format int `json:"format"`
	}

	// kept is a CVE as owatch keeps it: when it was published and last
	// changed, its CVSS version 3 vector where NVD gives one, NVD's
	// description, and what it affects: the applications NVD's
	// configurations of it mark vulnerable, or, where NVD states no
	// configuration, what the CVE's own source states.
	kept struct {
		ID           string          `json:"id"`
		Published    string          `json:"published"`
		Modified     string          `json:"modified"`
		Vector       string          `json:"vector,omitempty"`
		Description  vulnrecord.Text `json:"description,omitzero"`
		Applications []application   `json:"applications,omitempty"`
		Stated       []statement     `json:"stated,omitempty"`
	}

	// application is an application NVD marks vulnerable, by the vendor and
	// product of its CPE names and, where they name them, its edition, as
	// the name's edition and software edition state it, and what it runs
	// on, with the versions they cover.
	application struct {
		Vendor    string `json:"vendor"`
		Product   string `json:"product"`
		Edition   string `json:"edition,omitempty"`
		SWEdition string `json:"sw_edition,omitempty"`
		Target    string `json:"target,omitempty"`
		Versions  []span `json:"versions"`
	}

	// span is versions one CPE match covers: the version and update it
	// names, and its bounds, each empty where the match states none. One
	// that states nothing covers every version.
	span struct {
		Version string `json:"version,omitempty"`
		Update  string `json:"update,omitempty"`
		From    string `json:"from,omitempty"`
		After   string `json:"after,omitempty"`
		To      string `json:"to,omitempty"`
		Before  string `json:"before,omitempty"`
	}

	// statement is a product a CVE's source states it affects, as the
	// source writes it.
	statement struct {
		Vendor   string   `json:"vendor"`
		Product  string   `json:"product"`
		Default  string   `json:"default,omitempty"`
		Versions []stated `json:"versions,omitempty"`
	}

	// stated is versions of a product as a source writes them.
	stated struct {
		Version string `json:"version,omitempty"`
		Status  string `json:"status,omitempty"`
		Before  string `json:"before,omitempty"`
		AtMost  string `json:"at_most,omitempty"`
		Type    string `json:"type,omitempty"`
	}

	// counts closes what is kept: how many CVEs precede it, how many of
	// them by what their source states and how many as the modified feed
	// gives them, how many were left out for naming no application or
	// stating nothing that can be kept, how many products a source states
	// were left out, how many CVEs are kept without a description, and when
	// the newest feed was written.
	counts struct {
		Records     int                 `json:"records"`
		BySource    int                 `json:"by_source"`
		Modified    int                 `json:"modified"`
		Unnamed     int                 `json:"unnamed"`
		Unstated    int                 `json:"unstated"`
		LeftStated  int                 `json:"left_stated"`
		Undescribed dataset.Undescribed `json:"undescribed,omitempty"`
		Written     string              `json:"written"`
	}

	// closing is the last line of what is kept.
	closing struct {
		End counts `json:"end"`
	}

	// line is a line of what is kept after its header: a CVE, or the
	// counts that close it.
	line struct {
		kept
		End *counts `json:"end"`
	}
)

// ID names the dataset.
func (Applications) ID() string { return applicationsID }

// AppliesTo reports whether host is a Windows or macOS host.
func (Applications) AppliesTo(host *osfingerprint.OSInfo) bool {
	return host != nil && (host.OS == osfingerprint.OSWindows || host.OS == osfingerprint.OSDarwin)
}

// Gives is what the dataset gives a run.
func (Applications) Gives() string { return "matching of the installed applications" }

// MaxBytes is the most what is kept may hold, compressed.
func (Applications) MaxBytes() int64 { return maxKept }

// FetchMaxBytes is the most the feeds may hold together.
func (Applications) FetchMaxBytes() int64 { return maxFetched }

// Origin is NVD's modified feed, which names the yearly feeds that are
// fetched as its pages, and is itself fetched after them and as the second
// address of the newest year's, the one feed NVD may not have written yet.
// It is the same for every host the dataset applies to.
func (Applications) Origin(*osfingerprint.OSInfo) dataset.Origin {
	var newest string
	list := func(r io.Reader, at *url.URL) ([]string, error) {
		years, err := listFeeds(r, at)
		if err != nil {
			return nil, err
		}
		newest = years[len(years)-1]
		return append(years, modifiedFeed), nil
	}
	otherwise := func(feed string) string {
		if feed != newest {
			return ""
		}
		return modifiedFeed
	}
	return dataset.Origin{
		URL:         modifiedFeed,
		Pages:       &dataset.Pages{MaxBytes: maxModified, MaxPages: maxFeeds, List: list, Otherwise: otherwise},
		License:     License,
		Attribution: Attribution,
	}
}

// Keep reads the modified feed, the last part, and then each yearly feed as
// a stream, from firstYear in order, and writes each CVE of an application
// as owatch keeps it, compressed with gzip, as it is read. A CVE the
// modified feed gives as changed since its year's feed was written is kept
// as the modified feed gives it, whole, and one no yearly feed holds yet is
// kept after them: the same identifier is the one thing that makes two
// records one CVE. The newest year's part may be the modified feed, fetched
// where NVD has not written that year's feed. A rejected CVE is passed over.
// A part from anywhere else, a CVE in two yearly feeds or twice in one feed,
// and feeds that leave no CVE are refused.
func (d Applications) Keep(fetched dataset.Fetched, host *osfingerprint.OSInfo, w io.Writer) error {
	last := len(fetched.Parts) - 1
	switch {
	case !d.AppliesTo(host):
		return errors.New(applicationHosts)
	case fetched.From.URL != modifiedFeed:
		return fmt.Errorf("the data came from %s, which is not NVD's feeds", dataset.Printable(fetched.From.URL))
	case last < 1 || fetched.Parts[last].URL != modifiedFeed:
		return errors.New("the data does not end with NVD's feed of modified CVEs after its yearly feeds")
	}
	out, err := dataset.BeginKept(w, header{Format: keptFormat})
	if err != nil {
		return err
	}
	k := keeping{out: out, changed: map[string]change{}, seen: map[string]bool{}}
	section := func(part dataset.Part) io.Reader { return io.NewSectionReader(fetched.Data, part.Offset, part.Size) }
	newest, err := k.modified(section(fetched.Parts[last]))
	if err != nil {
		return err
	}
	for i, part := range fetched.Parts[:last] {
		year := firstYear + i
		if part.URL == modifiedFeed && i == last-1 {
			continue
		}
		if part.URL != yearFeed(year) {
			return fmt.Errorf("part %d came from %s, which is not NVD's feed of %d", i+1, dataset.Printable(part.URL), year)
		}
		written, err := k.year(section(part), year)
		if err != nil {
			return err
		}
		newest = dataset.Later(newest, written)
	}
	for _, id := range slices.Sorted(maps.Keys(k.changed)) {
		if err := k.write(k.changed[id].cve, true); err != nil {
			return err
		}
	}
	if k.end.Records == 0 {
		return errors.New("NVD's feeds hold no CVE of an application")
	}
	k.end.Written = newest.Format(writtenLayout)
	if err := out.Add(closing{End: k.end}); err != nil {
		return err
	}
	return out.End()
}

// keeping is a Keep as it reads its feeds: where it writes, what it has
// counted, the CVEs of the modified feed no yearly feed has given yet, and
// the CVEs the yearly feeds have given.
type keeping struct {
	out     *dataset.Kept
	end     counts
	changed map[string]change
	seen    map[string]bool
}

// change is a CVE as the modified feed gives it, and when it last changed.
type change struct {
	cve CVE
	at  time.Time
}

// modified reads the modified feed, compressed, and holds each of its CVEs.
// It returns when NVD wrote the feed.
func (k *keeping) modified(r io.Reader) (time.Time, error) {
	const what = "NVD's feed of modified CVEs"
	return readCompressed(r, maxModifiedExpanded, what, func(c CVE) error {
		if _, held := k.changed[c.ID]; held {
			return fmt.Errorf("%s is in the feed twice", c.ID)
		}
		_, at, err := c.Times()
		if err != nil {
			return fmt.Errorf("%s: %w", c.ID, err)
		}
		k.changed[c.ID] = change{cve: c, at: at}
		return nil
	})
}

// year reads the feed of year, compressed, and writes each CVE of it that is
// kept: as the modified feed gives it, where that is the later, and as the
// yearly feed does otherwise. It returns when NVD wrote the feed.
func (k *keeping) year(r io.Reader, year int) (time.Time, error) {
	return readCompressed(r, maxFeedExpanded, "NVD's feed of "+strconv.Itoa(year), func(c CVE) error {
		if k.seen[c.ID] {
			return fmt.Errorf("%s is in two feeds", c.ID)
		}
		k.seen[c.ID] = true
		later, held := k.changed[c.ID]
		if !held {
			return k.write(c, false)
		}
		delete(k.changed, c.ID)
		_, was, err := c.Times()
		if err != nil {
			return fmt.Errorf("%s: %w", c.ID, err)
		}
		if later.at.After(was) {
			return k.write(later.cve, true)
		}
		return k.write(c, false)
	})
}

// write writes c where it is kept, counting it as the modified feed's when
// it is.
func (k *keeping) write(c CVE, modified bool) error {
	record, ok, err := k.end.keep(c)
	if err != nil {
		return fmt.Errorf("%s: %w", c.ID, err)
	}
	if !ok {
		return nil
	}
	if modified {
		k.end.Modified++
	}
	return k.out.Add(record)
}

// readCompressed reads a feed compressed as one gzip member that may expand
// to limit bytes, named what in a refusal, and gives each of its CVEs to
// each. An identifier that is no CVE is refused. It returns when NVD wrote
// the feed.
func readCompressed(r io.Reader, limit int64, what string, each func(CVE) error) (time.Time, error) {
	feed, err := dataset.OpenGzipped(r, limit, what)
	if err != nil {
		return time.Time{}, fmt.Errorf("%s: %w", what, err)
	}
	written, err := readFeed(feed, func(c CVE) error {
		if !dataset.ValidCVE(c.ID) {
			return fmt.Errorf("%s is not a CVE", dataset.Printable(c.ID))
		}
		return each(c)
	})
	if err != nil {
		return time.Time{}, fmt.Errorf("%s: %w", what, feed.Err(err))
	}
	return written, feed.End()
}

// keep is c as it is kept, counted in n, and whether it is kept: one that
// is rejected, whose configurations name no application, or that has no
// configuration and no product its source states that can be kept, is not.
func (n *counts) keep(c CVE) (kept, bool, error) {
	if c.Status == rejected {
		return kept{}, false, nil
	}
	published, modified, err := c.Times()
	if err != nil {
		return kept{}, false, err
	}
	k := kept{ID: c.ID, Published: published.Format(time.RFC3339), Modified: modified.Format(time.RFC3339), Vector: c.Vector()}
	if len(c.Configurations) > 0 {
		if k.Applications, err = applicationsOf(c); err != nil {
			return kept{}, false, err
		}
		if len(k.Applications) == 0 {
			n.Unnamed++
			return kept{}, false, nil
		}
	} else {
		var left int
		k.Stated, left = statedOf(c)
		n.LeftStated += left
		if len(k.Stated) == 0 {
			n.Unstated++
			return kept{}, false, nil
		}
		n.BySource++
	}
	if text, cut := n.Undescribed.Keep(c.Description()); text != "" {
		k.Description = vulnrecord.Text{Text: text, Cut: cut, Address: Detail(c.ID)}
	}
	n.Records++
	return k, true, nil
}

// applicationsOf are the applications c's configurations mark vulnerable,
// each vendor, product, edition, and target once with every differing span of
// versions its matches cover. A name that is no CPE name, and one whose text
// cannot be kept, are refused: a match depends on them.
func applicationsOf(c CVE) ([]application, error) {
	var apps []application
	for _, m := range c.matches() {
		app, s, ok, err := m.application()
		if err != nil {
			return nil, err
		}
		if !ok {
			continue
		}
		at := slices.IndexFunc(apps, func(a application) bool {
			return a.Vendor == app.Vendor && a.Product == app.Product && a.Edition == app.Edition && a.SWEdition == app.SWEdition && a.Target == app.Target
		})
		if at < 0 {
			at = len(apps)
			apps = append(apps, app)
		}
		if !slices.Contains(apps[at].Versions, s) {
			apps[at].Versions = append(apps[at].Versions, s)
		}
	}
	for _, app := range apps {
		if err := app.valid(); err != nil {
			return nil, err
		}
	}
	return apps, nil
}

// matches are the CPE matches of every node of c's configurations, in
// order.
func (c CVE) matches() []Match {
	var matches []Match
	for _, configuration := range c.Configurations {
		for _, node := range configuration.Nodes {
			matches = append(matches, node.Matches...)
		}
	}
	return matches
}

// application is the application m marks vulnerable and the span of its
// versions m covers, or not ok for a match that is not vulnerable, what the
// vulnerable product runs on or with, or one of an operating system or
// hardware. A name that is no CPE 2.3 name is refused.
func (m Match) application() (app application, s span, ok bool, err error) {
	f := cpeFields(m.Criteria)
	if len(f) != cpeFieldCount || f[cpeScheme] != cpeOpens || f[cpeRelease] != cpeIs {
		return application{}, span{}, false, fmt.Errorf("its criteria %q is not a CPE 2.3 name", dataset.Printable(m.Criteria))
	}
	if !m.Vulnerable || f[cpePart] != cpeApp {
		return application{}, span{}, false, nil
	}
	app = application{Vendor: f[cpeVendor], Product: f[cpeProduct],
		Edition: specific(f[cpeEdition]), SWEdition: specific(f[cpeSWEdition]), Target: specific(f[cpeTargetSW])}
	s = span{Version: specific(f[cpeVersion]), Update: specific(f[cpeUpdate]),
		From: m.StartIncluding, After: m.StartExcluding, To: m.EndIncluding, Before: m.EndExcluding}
	return app, s, true, nil
}

// cpeFields are the fields of a CPE name's formatted string, split at each
// colon no backslash quotes.
func cpeFields(name string) []string {
	var fields []string
	start := 0
	for i := 0; i < len(name); i++ {
		switch name[i] {
		case '\\':
			i++
		case ':':
			fields = append(fields, name[start:i])
			start = i + 1
		}
	}
	return append(fields, name[start:])
}

// specific is field, a field of a CPE name, or nothing where it names
// anything.
func specific(field string) string {
	if field == cpeAny {
		return ""
	}
	return field
}

// statedOf are the products c's own source states it affects, as the source
// writes them, and how many it states that are left out: one with no vendor
// or no product, or with text that cannot be kept. A product is left out
// whole, since one kept without a version its source states would say more
// or less is affected than the source does.
func statedOf(c CVE) (statements []statement, left int) {
	for _, source := range c.Affected {
		for _, p := range source.Data {
			s := statement{Vendor: p.Vendor, Product: p.Product, Default: p.Default}
			for _, v := range p.Versions {
				s.Versions = append(s.Versions, stated(v))
			}
			if s.valid() != nil {
				left++
				continue
			}
			statements = append(statements, s)
		}
	}
	return statements, left
}

// optional refuses text that is not empty and that dataset.CheckText
// refuses.
func optional(what, text string) error {
	if text == "" {
		return nil
	}
	return dataset.CheckText(what, text)
}

// valid refuses an application whose names or versions are not as Keep
// keeps them.
func (a application) valid() error {
	if err := errors.Join(dataset.CheckText("its vendor", a.Vendor), dataset.CheckText("its product", a.Product),
		optional("its edition", a.Edition), optional("its software edition", a.SWEdition), optional("its target", a.Target)); err != nil {
		return err
	}
	if len(a.Versions) == 0 {
		return errors.New("an application of it names no versions")
	}
	for _, s := range a.Versions {
		for _, text := range []string{s.Version, s.Update, s.From, s.After, s.To, s.Before} {
			if err := optional("a version of it", text); err != nil {
				return err
			}
		}
	}
	return nil
}

// valid refuses a statement whose names or versions are not as Keep keeps
// them.
func (s statement) valid() error {
	if err := errors.Join(dataset.CheckText("its vendor", s.Vendor), dataset.CheckText("its product", s.Product), optional("its default status", s.Default)); err != nil {
		return err
	}
	for _, v := range s.Versions {
		for _, text := range []string{v.Version, v.Status, v.Before, v.AtMost, v.Type} {
			if err := optional("a version of it", text); err != nil {
				return err
			}
		}
	}
	return nil
}

// valid refuses a kept CVE whose identifier, dates, vector, description, or
// what it affects are not as Keep keeps them, and gives when it was last
// changed.
func (k kept) valid() (modified time.Time, err error) {
	if !dataset.ValidCVE(k.ID) {
		return time.Time{}, fmt.Errorf("%s is not a CVE", dataset.Printable(k.ID))
	}
	if _, err := time.Parse(time.RFC3339, k.Published); err != nil {
		return time.Time{}, fmt.Errorf("its published time %q is not a time", dataset.Printable(k.Published))
	}
	if modified, err = time.Parse(time.RFC3339, k.Modified); err != nil {
		return time.Time{}, fmt.Errorf("its modified time %q is not a time", dataset.Printable(k.Modified))
	}
	if err := errors.Join(optional("its vector", k.Vector), dataset.CheckReadAt("its description", k.Description, Detail(k.ID))); err != nil {
		return time.Time{}, err
	}
	if (len(k.Applications) == 0) == (len(k.Stated) == 0) {
		return time.Time{}, errors.New("it does not state what it affects one way")
	}
	for _, a := range k.Applications {
		if err := a.valid(); err != nil {
			return time.Time{}, err
		}
	}
	for _, s := range k.Stated {
		if err := s.valid(); err != nil {
			return time.Time{}, err
		}
	}
	return modified, nil
}

// Check reads what was kept whole and refuses it unless it is NVD's CVEs of
// applications as Keep keeps them: its form, each CVE once, and the counts
// that close it. The data's date is its newest change, and its version when
// NVD wrote the newest feed it was kept from.
func (d Applications) Check(data io.Reader, host *osfingerprint.OSInfo) (dataset.Facts, error) {
	return d.read(data, host, func(kept) error { return nil })
}

// read is Check, with each CVE given to each in the order it is kept. The
// lines are decoded and checked on several goroutines, and counted, told
// from one another, and closed in their order, so what is refused, and at
// which line, is the same on every run.
func (d Applications) read(data io.Reader, host *osfingerprint.OSInfo, each func(kept) error) (dataset.Facts, error) {
	if !d.AppliesTo(host) {
		return dataset.Facts{}, errors.New(applicationHosts)
	}
	stored, err := dataset.OpenGzipped(data, maxExpanded, "the kept NVD data")
	if err != nil {
		return dataset.Facts{}, fmt.Errorf("not NVD's data kept: %w", err)
	}
	in := bufio.NewReader(stored)
	var head header
	first, err := in.ReadBytes('\n')
	if err == nil || errors.Is(err, io.EOF) {
		err = decodeLine(first, &head)
	}
	if err != nil {
		return dataset.Facts{}, stored.Err(fmt.Errorf("not NVD's data kept: %w", err))
	}
	if head.Format != keptFormat {
		return dataset.Facts{}, fmt.Errorf("the NVD data was kept in form %d, where this version of owatch reads %d", head.Format, keptFormat)
	}

	var newest time.Time
	var read counts
	closed := false
	named := map[string]bool{}
	err = dataset.Lines(in, readLine, func(l readOf) error {
		switch {
		case closed:
			return errors.New("text follows the counts that close the CVEs")
		case l.unread != nil:
			return fmt.Errorf("line %d after the header cannot be read: %w", read.Records+1, l.unread)
		case l.End != nil:
			if err := l.End.check(read); err != nil {
				return err
			}
			read, closed = *l.End, true
			return nil
		case l.invalid != nil:
			return fmt.Errorf("%s: %w", dataset.Printable(l.ID), l.invalid)
		case named[l.ID]:
			return fmt.Errorf("%s is named twice", l.ID)
		}
		named[l.ID] = true
		newest = dataset.Later(newest, l.modified)
		read.Records++
		if len(l.Stated) > 0 {
			read.BySource++
		}
		return each(l.kept)
	})
	switch {
	case err != nil:
		return dataset.Facts{}, stored.Err(err)
	case !closed:
		return dataset.Facts{}, stored.Err(errors.New("the NVD data kept ends without the counts that close it"))
	}
	if err := stored.End(); err != nil {
		return dataset.Facts{}, err
	}
	return dataset.Facts{Date: newest, Version: "feeds written " + read.Written, Note: read.note()}, nil
}

// readOf is a line of what is kept as a worker read it: the line, or why it
// cannot be read, and for a CVE when it was last changed, or why it is not
// as Keep keeps one. What a line is wrong by is told with its place among
// the lines, which only their order gives.
type readOf struct {
	line
	modified        time.Time
	unread, invalid error
}

// readLine reads and checks one line after the header.
func readLine(raw []byte) (readOf, error) {
	var l readOf
	if l.unread = decodeLine(raw, &l.line); l.End == nil {
		l.modified, l.invalid = l.valid()
	}
	return l, nil
}

// decodeLine reads raw, one line of what is kept, into v, and refuses a
// member Keep never writes and a line that holds more than one value.
func decodeLine(raw []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("it holds more than one value")
	}
	return nil
}

// check refuses counts that are not those of read, the CVEs before them, or
// that count nothing, less than nothing, or no time the feeds were written.
func (n counts) check(read counts) error {
	if _, err := time.Parse(writtenLayout, n.Written); err != nil {
		return fmt.Errorf("the NVD data is said to be of feeds written at %q, which is not a time", dataset.Printable(n.Written))
	}
	switch {
	case n.Records != read.Records || n.BySource != read.BySource:
		return fmt.Errorf("the NVD data kept holds %d CVEs, %d of them by what their source states, where it counts %d and %d",
			read.Records, read.BySource, n.Records, n.BySource)
	case n.Records <= 0 || n.Modified < 0 || n.Modified > n.Records || n.Unnamed < 0 || n.Unstated < 0 || n.LeftStated < 0 || n.Undescribed < 0:
		return errors.New("the NVD data kept counts no CVE")
	}
	return nil
}

// note is what the data is of, how many of its CVEs are kept by what their
// source states and how many as the modified feed gives them, what was left
// out, and how many are kept without a description.
func (n counts) note() string {
	note := fmt.Sprintf("NVD's CVEs of applications, %d of them", n.Records)
	if n.BySource > 0 {
		note += fmt.Sprintf(", %d by what their own source states they affect, NVD stating no configuration of them", n.BySource)
	}
	if n.Modified > 0 {
		note += fmt.Sprintf("; %d as NVD's feed of modified CVEs gives them, changed or published since their year's feed was written", n.Modified)
	}
	if n.Unnamed > 0 {
		note += fmt.Sprintf("; %d left out, their configurations naming no application", n.Unnamed)
	}
	if n.Unstated > 0 {
		note += fmt.Sprintf("; %d left out, with no configuration and no product their source states that can be kept", n.Unstated)
	}
	if n.LeftStated > 0 {
		note += fmt.Sprintf("; %d products a source states left out, with no vendor or name or with text that cannot be kept", n.LeftStated)
	}
	if left := n.Undescribed.Note(); left != "" {
		note += "; " + left
	}
	return note
}
