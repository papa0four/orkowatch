// internal/dataset/nvd/applications.go

package nvd

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/papa0four/orkowatch/internal/dataset"
	"github.com/papa0four/orkowatch/internal/osfingerprint"
	"github.com/papa0four/orkowatch/internal/vulnrecord"
)

const (
	applicationsID = "nvd-applications"

	// maxMeta bounds a META file, 164 bytes on 2026-12-10; metaPages is how
	// many a refresh reads, the modified feed's and the newest year's;
	// feedsPerMeta the feeds it may fetch for each, 26 in all then;
	// maxModifiedExpanded what the modified feed may expand to, 70 MB then;
	// maxFetched what the feeds may hold together, 250 MB; maxFeedExpanded
	// what one may expand to, 652 MB the largest; and maxKept and
	// maxExpanded what is kept, compressed and expanded, 45 MB and 252 MB as
	// measured before the dataset was written.
	maxMeta             = 4 << 10
	metaPages           = 2
	feedsPerMeta        = 32
	maxModifiedExpanded = 512 << 20
	maxFetched          = 1 << 30
	maxFeedExpanded     = 2 << 30
	maxKept             = 256 << 20
	maxExpanded         = 1 << 30

	// keptFormat is the form Keep keeps the data in. Data kept in another
	// is refused until it is refreshed.
	keptFormat = 2

	// whyUnnamed and whyUnstated are why a CVE is left out: its
	// configurations name no application, or it has no configuration and no
	// product its source states that can be kept.
	whyUnnamed  = "unnamed"
	whyUnstated = "unstated"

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

	// header opens what is kept: its form, and the modified feed it is
	// current to.
	header struct {
		Format int   `json:"format"`
		Feed   stamp `json:"feed"`
	}

	// stamp is a feed as its META file states it: when NVD wrote it, with
	// NVD's offset, and the SHA-256 of it expanded.
	stamp struct {
		Written string `json:"written"`
		SHA256  string `json:"sha256"`
	}

	// kept is a CVE as owatch keeps it: when it was published and last
	// changed, its CVSS version 3 vector where NVD gives one, NVD's
	// description, and what it affects: the applications NVD's
	// configurations of it mark vulnerable, or, where NVD states no
	// configuration, what the CVE's own source states. It carries what it
	// adds to the counts that the rest of it does not show: that it is as
	// the modified feed gave it, that its description could not be kept, and
	// how many products its source states were left out.
	kept struct {
		ID           string          `json:"id"`
		Published    string          `json:"published"`
		Modified     string          `json:"modified"`
		Vector       string          `json:"vector,omitempty"`
		Description  vulnrecord.Text `json:"description,omitzero"`
		Applications []application   `json:"applications,omitempty"`
		Stated       []statement     `json:"stated,omitempty"`
		AsModified   bool            `json:"as_modified,omitempty"`
		Undescribed  bool            `json:"undescribed,omitempty"`
		LeftStated   int             `json:"left_stated,omitempty"`
	}

	// leftOut is a CVE that is not kept: when it last changed, why it is
	// left out, and how many products its source states were left out with
	// it. It is recorded so the counts stay those of every CVE NVD gives when
	// one changes.
	leftOut struct {
		ID         string `json:"id"`
		Modified   string `json:"modified"`
		Why        string `json:"why"`
		LeftStated int    `json:"left_stated,omitempty"`
	}

	// leaving is the line of a CVE left out.
	leaving struct {
		Left leftOut `json:"left"`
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

	// counts closes what is kept: how many CVEs are kept, how many of them
	// by what their source states and how many as the modified feed gives
	// them, how many were left out for naming no application or stating
	// nothing that can be kept, how many products a source states were left
	// out, and how many CVEs are kept without a description. Each is the
	// count of the lines before it.
	counts struct {
		Records     int                 `json:"records"`
		BySource    int                 `json:"by_source"`
		Modified    int                 `json:"modified"`
		Unnamed     int                 `json:"unnamed"`
		Unstated    int                 `json:"unstated"`
		LeftStated  int                 `json:"left_stated"`
		Undescribed dataset.Undescribed `json:"undescribed,omitempty"`
	}

	// closing is the last line of what is kept.
	closing struct {
		End counts `json:"end"`
	}

	// line is a line of what is kept after its header: a CVE, a CVE left
	// out, or the counts that close it.
	line struct {
		kept
		Left *leftOut `json:"left"`
		End  *counts  `json:"end"`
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

// Origin is the META file of NVD's modified feed, which NVD asks to be
// consulted before a feed is fetched. Its pages are that file and the META
// file of the year it was written in, whose second address is the first's,
// since NVD may not have written that year's feed yet; the feeds are named
// from the two. It is the same for every host the dataset applies to.
func (Applications) Origin(*osfingerprint.OSInfo) dataset.Origin {
	otherwise := func(page string) string {
		if page == modifiedMeta {
			return ""
		}
		return modifiedMeta
	}
	return dataset.Origin{
		URL: modifiedMeta,
		Pages: &dataset.Pages{MaxBytes: maxMeta, MaxPages: metaPages, List: listMetas, Otherwise: otherwise,
			Then: &dataset.Then{PerPage: feedsPerMeta, List: listFeeds}},
		License:     License,
		Attribution: Attribution,
	}
}

// Keep reads the two META files, then the modified feed, the last part, and
// then each yearly feed as a stream, from firstYear in order, and writes each
// CVE of an application as owatch keeps it, and each left out as one left
// out, compressed with gzip, as it is read. A CVE the modified feed gives as
// changed since its year's feed was written is kept as the modified feed
// gives it, whole, and one no yearly feed holds yet is kept after them: the
// same identifier is the one thing that makes two records one CVE. A rejected
// CVE is passed over. Parts that are not the feeds the META files name, a
// modified feed that is not the one its META file states, a CVE in two yearly
// feeds or twice in one feed, and feeds that leave no CVE are refused.
func (d Applications) Keep(fetched dataset.Fetched, host *osfingerprint.OSInfo, w io.Writer) error {
	switch {
	case !d.AppliesTo(host):
		return errors.New(applicationHosts)
	case fetched.From.URL != modifiedMeta:
		return fmt.Errorf("the data came from %s, which is not NVD's feeds", dataset.Printable(fetched.From.URL))
	case len(fetched.Parts) < metaPages || fetched.Parts[0].URL != modifiedMeta:
		return errors.New("the data does not open with the META file of NVD's feed of modified CVEs and that of its newest year")
	}
	section := func(part dataset.Part) io.Reader { return io.NewSectionReader(fetched.Data, part.Offset, part.Size) }
	metas, err := readMetas(io.MultiReader(section(fetched.Parts[0]), section(fetched.Parts[1])))
	if err != nil {
		return err
	}
	newest, err := newestYear(metas)
	if err != nil {
		return err
	}
	feeds := fetched.Parts[metaPages:]
	if !slices.EqualFunc(feeds, wholeFeeds(newest), func(part dataset.Part, feed string) bool { return part.URL == feed }) {
		return fmt.Errorf("the feeds fetched are not NVD's yearly feeds from %d to %d and then its feed of modified CVEs", firstYear, newest)
	}
	out, err := dataset.BeginKept(w, header{Format: keptFormat, Feed: metas[0].stamp()})
	if err != nil {
		return err
	}
	k := keeping{out: out, changed: map[string]change{}, seen: map[string]bool{}}
	last := len(feeds) - 1
	if err := k.modified(section(feeds[last]), metas[0].sha256); err != nil {
		return err
	}
	for i, part := range feeds[:last] {
		if err := k.year(section(part), firstYear+i); err != nil {
			return err
		}
	}
	for _, id := range slices.Sorted(maps.Keys(k.changed)) {
		if err := k.write(k.changed[id].cve, true); err != nil {
			return err
		}
	}
	if k.end.Records == 0 {
		return errors.New("NVD's feeds hold no CVE of an application")
	}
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
// A feed that does not expand to what has the SHA-256 sum, which its META
// file states, is refused.
func (k *keeping) modified(r io.Reader, sum string) error {
	const what = "NVD's feed of modified CVEs"
	return readCompressed(r, maxModifiedExpanded, what, sum, func(c CVE) error {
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

// year reads the feed of year, compressed, and writes each CVE of it: as the
// modified feed gives it, where that is the later, and as the yearly feed
// does otherwise.
func (k *keeping) year(r io.Reader, year int) error {
	return readCompressed(r, maxFeedExpanded, "NVD's feed of "+strconv.Itoa(year), "", func(c CVE) error {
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

// write writes the line c is, kept or left out, and counts it, a kept one
// as the modified feed's when it is.
func (k *keeping) write(c CVE, modified bool) error {
	l, err := lineOf(c)
	if err != nil {
		return fmt.Errorf("%s: %w", c.ID, err)
	}
	switch {
	case l.Left != nil:
		k.end.add(l)
		return k.out.Add(leaving{Left: *l.Left})
	case l.ID != "":
		l.AsModified = modified
		k.end.add(l)
		return k.out.Add(l.kept)
	}
	return nil
}

// add counts l, a CVE kept or left out.
func (n *counts) add(l line) {
	if l.Left != nil {
		switch l.Left.Why {
		case whyUnnamed:
			n.Unnamed++
		case whyUnstated:
			n.Unstated++
		}
		n.LeftStated += l.Left.LeftStated
		return
	}
	n.Records++
	n.LeftStated += l.LeftStated
	if len(l.Stated) > 0 {
		n.BySource++
	}
	if l.AsModified {
		n.Modified++
	}
	if l.Undescribed {
		n.Undescribed++
	}
}

// readCompressed reads a feed compressed as one gzip member that may expand
// to limit bytes, named what in a refusal, and gives each of its CVEs to
// each. An identifier that is no CVE is refused, and so, where sum is not
// empty, is a feed that does not expand to what has that SHA-256.
func readCompressed(r io.Reader, limit int64, what, sum string, each func(CVE) error) error {
	feed, err := dataset.OpenGzipped(r, limit, what)
	if err != nil {
		return fmt.Errorf("%s: %w", what, err)
	}
	expanded, hash := io.Reader(feed), sha256.New()
	if sum != "" {
		expanded = io.TeeReader(feed, hash)
	}
	if err := readFeed(expanded, func(c CVE) error {
		if !dataset.ValidCVE(c.ID) {
			return fmt.Errorf("%s is not a CVE", dataset.Printable(c.ID))
		}
		return each(c)
	}); err != nil {
		return fmt.Errorf("%s: %w", what, feed.Err(err))
	}
	if err := feed.End(); err != nil {
		return err
	}
	if got := hex.EncodeToString(hash.Sum(nil)); sum != "" && got != sum {
		return fmt.Errorf("%s is not the feed its META file states: its SHA-256 is %s, where the file states %s; NVD may have written the feed between the two, which another refresh settles", what, got, sum)
	}
	return nil
}

// lineOf is the line c is kept as: the CVE as it is kept, one left out,
// whose configurations name no application or that has no configuration and
// no product its source states that can be kept, or neither for one that is
// rejected.
func lineOf(c CVE) (line, error) {
	if c.Status == rejected {
		return line{}, nil
	}
	published, modified, err := c.Times()
	if err != nil {
		return line{}, err
	}
	k := kept{ID: c.ID, Published: published.Format(time.RFC3339), Modified: modified.Format(time.RFC3339), Vector: c.Vector()}
	if len(c.Configurations) > 0 {
		if k.Applications, err = applicationsOf(c); err != nil {
			return line{}, err
		}
		if len(k.Applications) == 0 {
			return line{Left: &leftOut{ID: k.ID, Modified: k.Modified, Why: whyUnnamed}}, nil
		}
	} else {
		k.Stated, k.LeftStated = statedOf(c)
		if len(k.Stated) == 0 {
			return line{Left: &leftOut{ID: k.ID, Modified: k.Modified, Why: whyUnstated, LeftStated: k.LeftStated}}, nil
		}
	}
	var unkept dataset.Undescribed
	if text, cut := unkept.Keep(c.Description()); text != "" {
		k.Description = vulnrecord.Text{Text: text, Cut: cut, Address: Detail(c.ID)}
	}
	k.Undescribed = unkept > 0
	return line{kept: k}, nil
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
	switch {
	case (len(k.Applications) == 0) == (len(k.Stated) == 0):
		return time.Time{}, errors.New("it does not state what it affects one way")
	case k.Undescribed && k.Description.Text != "":
		return time.Time{}, errors.New("it is said to be kept without its description and has one")
	case k.LeftStated < 0 || k.LeftStated > 0 && len(k.Stated) == 0:
		return time.Time{}, fmt.Errorf("it counts %d products left out of what its source states", k.LeftStated)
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

// valid refuses a CVE left out whose identifier, time, or why it is left out
// is not as Keep writes it, or that counts products left out where its
// source could have stated none.
func (l leftOut) valid() error {
	if !dataset.ValidCVE(l.ID) {
		return fmt.Errorf("%s is not a CVE", dataset.Printable(l.ID))
	}
	if _, err := time.Parse(time.RFC3339, l.Modified); err != nil {
		return fmt.Errorf("its modified time %q is not a time", dataset.Printable(l.Modified))
	}
	switch {
	case l.Why != whyUnnamed && l.Why != whyUnstated:
		return fmt.Errorf("it is left out as %q, which is no reason Keep gives", dataset.Printable(l.Why))
	case l.LeftStated < 0 || l.LeftStated > 0 && l.Why != whyUnstated:
		return fmt.Errorf("it counts %d products left out of what its source states", l.LeftStated)
	}
	return nil
}

// stamp is m as what is kept states it.
func (m meta) stamp() stamp {
	return stamp{Written: m.written.Format(time.RFC3339), SHA256: m.sha256}
}

// valid refuses a stamp that is not as a META file is kept: a time with its
// offset, and a SHA-256 in lower-case hexadecimal.
func (s stamp) valid() error {
	if _, err := time.Parse(time.RFC3339, s.Written); err != nil {
		return fmt.Errorf("its feed is said to be written at %q, which is not a time with its offset", dataset.Printable(s.Written))
	}
	if sum, err := hex.DecodeString(s.SHA256); err != nil || len(sum) != sha256.Size || s.SHA256 != strings.ToLower(s.SHA256) {
		return fmt.Errorf("its feed is said to have the SHA-256 %q, which is none in lower case", dataset.Printable(s.SHA256))
	}
	return nil
}

// Check reads what was kept whole and refuses it unless it is NVD's CVEs of
// applications as Keep keeps them: its form, the feed it is current to, each
// CVE once, kept or left out, and the counts that close it, which are those
// of its lines. The data's date is its newest change, and its version when
// NVD wrote the modified feed it is current to.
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
	if err := head.Feed.valid(); err != nil {
		return dataset.Facts{}, fmt.Errorf("not NVD's data kept: %w", err)
	}

	var newest time.Time
	var read counts
	lines, closed := 0, false
	named := map[string]bool{}
	err = dataset.Lines(in, readLine, func(l readOf) error {
		lines++
		switch {
		case closed:
			return errors.New("text follows the counts that close the CVEs")
		case l.unread != nil:
			return fmt.Errorf("line %d after the header cannot be read: %w", lines, l.unread)
		case l.End != nil:
			closed = true
			return l.End.check(read)
		case l.invalid != nil:
			return fmt.Errorf("%s: %w", dataset.Printable(l.id()), l.invalid)
		case named[l.id()]:
			return fmt.Errorf("%s is named twice", l.id())
		}
		named[l.id()] = true
		read.add(l.line)
		if l.Left != nil {
			return nil
		}
		newest = dataset.Later(newest, l.modified)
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
	return dataset.Facts{Date: newest, Version: "feed of modified CVEs written " + head.Feed.Written, Note: read.note()}, nil
}

// id is the identifier of the CVE l is of, kept or left out.
func (l line) id() string {
	if l.Left != nil {
		return l.Left.ID
	}
	return l.ID
}

// readOf is a line of what is kept as a worker read it: the line, or why it
// cannot be read, and for a CVE when it was last changed, or why it or one
// left out is not as Keep writes one. What a line is wrong by is told with its place among
// the lines, which only their order gives.
type readOf struct {
	line
	modified        time.Time
	unread, invalid error
}

// readLine reads and checks one line after the header.
func readLine(raw []byte) (readOf, error) {
	var l readOf
	l.unread = decodeLine(raw, &l.line)
	switch {
	case l.unread != nil:
	case l.ID != "" && (l.Left != nil || l.End != nil), l.Left != nil && l.End != nil:
		l.unread = errors.New("it is more than one kind of line")
	case l.Left != nil:
		l.invalid = l.Left.valid()
	case l.End == nil:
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

// check refuses counts that are not those of read, the lines before them,
// or that count no CVE.
func (n counts) check(read counts) error {
	switch {
	case n != read:
		return fmt.Errorf("the NVD data kept counts %s, where its lines are %s", n.stated(), read.stated())
	case n.Records <= 0:
		return errors.New("the NVD data kept counts no CVE")
	}
	return nil
}

// stated is the counts as a refusal states them.
func (n counts) stated() string {
	return fmt.Sprintf("%d CVEs, %d by what their source states, %d as the modified feed gives them, and %d without a description, with %d and %d left out and %d products left out",
		n.Records, n.BySource, n.Modified, n.Undescribed, n.Unnamed, n.Unstated, n.LeftStated)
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
