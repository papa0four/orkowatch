// internal/dataset/cvelist/cvelist.go

// Package cvelist states the CVE Program's list of CVE records as a
// dataset: what owatch keeps of each record beyond what a match rests on,
// and how what is kept is told from anything else.
package cvelist

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/papa0four/orkowatch/internal/dataset"
	"github.com/papa0four/orkowatch/internal/osfingerprint"
	"github.com/papa0four/orkowatch/internal/vulnrecord"
)

const (
	// id names the list in the store.
	id = "cve-list"

	// keptFormat is the form the list is kept in.
	keptFormat = 1

	// maxKept is the most what is kept may hold, and maxExpanded the most
	// it may expand to. In late 2026 the 256,061 CVEs kept held 3.6 MB and
	// expanded to under 30 MB.
	maxKept     = 16 << 20
	maxExpanded = 128 << 20

	// recordPages is where the list's repository shows a record's file,
	// which states every text of the record whole.
	recordPages = "https://github.com/CVEProject/cvelistV5/blob/main/cves/"

	// recordGroup is how many records a directory of the repository holds,
	// as digits of a CVE's number, and groupMark what stands for them in
	// the directory's name.
	recordGroup = 3
	groupMark   = "xxx"

	// The reasons a copy is kept from the whole list and not from what
	// changed since the copy held.
	whyNone    = "none"
	whyUnread  = "unread"
	whyOlder   = "older"
	whyMissing = "missing"

	// dayLayout and hourLayout are how a release's tag writes its day and
	// its hour, in UTC, and endOfDay the day's length, when the release
	// that closes a day is current to.
	dayLayout  = "2006-01-02"
	hourLayout = "1504"
	endOfDay   = 24 * time.Hour
)

var (
	// tagPattern is a release's tag: its day, and the hour it was made at
	// or that it closes the day.
	tagPattern = regexp.MustCompile(`^cve_([0-9]{4}-[0-9]{2}-[0-9]{2})_(?:([0-9]{4})Z|at_end_of_day)$`)

	// cwePattern and capecPattern are a weakness and an attack pattern as
	// MITRE numbers them.
	cwePattern   = regexp.MustCompile(`^CWE-[0-9]{1,9}$`)
	capecPattern = regexp.MustCompile(`^CAPEC-[0-9]{1,9}$`)

	// wholeReasons are the reasons a copy is kept from the whole list, as a
	// note states them.
	wholeReasons = map[string]string{
		whyNone:    "no copy being held",
		whyUnread:  "the copy held not being one this version of owatch reads",
		whyOlder:   "the copy held being of an earlier day than the newest release, where no file states all that changed between two days",
		whyMissing: "the file that states what changed since the copy held being gone",
	}
)

type (
	// List is the CVE Program's list of CVE records as a dataset.
	List struct{}

	// Index is what the list states of the CVEs a read was asked to keep.
	Index struct {
		details map[string]vulnrecord.Detail
	}

	// header opens what is kept: its form, the release it is current to,
	// and the release the whole list was last read from, with why it was.
	header struct {
		Format  int    `json:"format"`
		Release string `json:"release"`
		Whole   whole  `json:"whole"`
	}

	// whole is the release the whole list was last read from, and why it
	// was read whole.
	whole struct {
		Release string `json:"release"`
		Why     string `json:"why"`
	}

	// kept is a CVE as owatch keeps it: what its record states, and what
	// it adds to the counts that the rest of it does not show, how many
	// entries of its lists and how many of its texts could not be kept.
	kept struct {
		ID string `json:"id"`
		vulnrecord.Detail
		LeftEntries int `json:"left_entries,omitempty"`
		LeftTexts   int `json:"left_texts,omitempty"`
	}

	// counts closes what is kept: how many CVEs are kept, and how many
	// entries and texts of theirs were left out. Each is the count of the
	// lines before it.
	counts struct {
		Records     int `json:"records"`
		LeftEntries int `json:"left_entries"`
		LeftTexts   int `json:"left_texts"`
	}

	// closing is the last line of what is kept: its counts, and, in a copy
	// kept current from what changed, what that did.
	closing struct {
		End     counts `json:"end"`
		Refresh *tally `json:"refresh,omitempty"`
	}

	// line is a line of what is kept after its header: a CVE, or the
	// counts that close it, with what keeping it current did.
	line struct {
		kept
		End     *counts `json:"end"`
		Refresh *tally  `json:"refresh"`
	}

	// release is a release of the list as its tag names it: its day, and
	// how far into the day it is current to.
	release struct {
		day  time.Time
		into time.Duration
	}
)

// ID names the list.
func (List) ID() string { return id }

// AppliesTo reports true: the list covers CVEs in the software of every
// system owatch runs on.
func (List) AppliesTo(*osfingerprint.OSInfo) bool { return true }

// Gives is what the list gives a run: what each matched CVE's own record
// states of it.
func (List) Gives() string { return "detail of each CVE from its own record" }

// MaxBytes is the most what is kept may hold.
func (List) MaxBytes() int64 { return maxKept }

// Detail is what the list states of cve, and whether the read kept it.
func (x Index) Detail(cve string) (vulnrecord.Detail, bool) {
	d, ok := x.details[cve]
	return d, ok
}

// Check reads what was kept whole and refuses it unless it is the list as
// Keep keeps it: its form, the release it is current to and the one it was
// read whole from, each CVE once, stating something, and the counts that
// close it, which are those of its lines, with what keeping it current did
// where it was kept current. The list is the same for every
// host, so the host is not consulted. The data's date is when its release
// is current to, and its version the release.
func (List) Check(data io.Reader, _ *osfingerprint.OSInfo) (dataset.Facts, error) {
	return scan(data, func(header) error { return nil }, func(kept) error { return nil })
}

// Read is Check, keeping what the list states of each CVE wanted reports
// true for, and none when wanted is nil. A run asks for the CVEs it
// matched, so it holds what the host needs and not the whole list. Each
// text is given with the page of its record, where it is read whole.
func (List) Read(data io.Reader, wanted func(cve string) bool) (Index, dataset.Facts, error) {
	x := Index{details: map[string]vulnrecord.Detail{}}
	facts, err := scan(data, func(header) error { return nil }, func(k kept) error {
		if wanted != nil && wanted(k.ID) {
			page := recordPage(k.ID)
			k.Workarounds, k.Solutions = readAt(k.Workarounds, page), readAt(k.Solutions, page)
			x.details[k.ID] = k.Detail
		}
		return nil
	})
	if err != nil {
		return Index{}, dataset.Facts{}, err
	}
	return x, facts, nil
}

// recordPage is where the repository shows the record of cve, a valid CVE:
// under its year, in the directory of the records whose numbers differ from
// its own only in their last digits.
func recordPage(cve string) string {
	year, number, _ := strings.Cut(strings.TrimPrefix(cve, "CVE-"), "-")
	return recordPages + year + "/" + number[:len(number)-recordGroup] + groupMark + "/" + cve + ".json"
}

// readAt is texts, each said to be read at page.
func readAt(texts []vulnrecord.Text, page string) []vulnrecord.Text {
	out := slices.Clone(texts)
	for i := range out {
		out[i].Address = page
	}
	return out
}

// readRelease reads tag as a release of the list.
func readRelease(tag string) (release, error) {
	parts := tagPattern.FindStringSubmatch(tag)
	if parts == nil {
		return release{}, fmt.Errorf("%q is not a release of the CVE list as its tags name one", dataset.Printable(tag))
	}
	day, err := time.Parse(dayLayout, parts[1])
	if err != nil {
		return release{}, fmt.Errorf("the release %s names no day: %w", tag, err)
	}
	if parts[2] == "" {
		return release{day: day, into: endOfDay}, nil
	}
	hour, err := time.Parse(hourLayout, parts[2])
	if err != nil {
		return release{}, fmt.Errorf("the release %s names no hour: %w", tag, err)
	}
	return release{day: day, into: time.Duration(hour.Hour())*time.Hour + time.Duration(hour.Minute())*time.Minute}, nil
}

// at is when r is current to.
func (r release) at() time.Time { return r.day.Add(r.into) }

// daily reports whether r closes its day.
func (r release) daily() bool { return r.into == endOfDay }

// valid refuses a header that is not as Keep writes one, and gives when
// the release it is current to is current to.
func (h header) valid() (time.Time, error) {
	current, err := readRelease(h.Release)
	if err != nil {
		return time.Time{}, err
	}
	read, err := readRelease(h.Whole.Release)
	switch {
	case err != nil:
		return time.Time{}, fmt.Errorf("the whole list is said to be read from a release that is none: %w", err)
	case read.at().After(current.at()):
		return time.Time{}, fmt.Errorf("the whole list is said to be read from %s, after %s, which the copy is current to", h.Whole.Release, h.Release)
	case wholeReasons[h.Whole.Why] == "":
		return time.Time{}, fmt.Errorf("the whole list is said to be read for the reason %q, which is none", dataset.Printable(h.Whole.Why))
	}
	return current.at(), nil
}

// valid refuses a CVE that is not as Keep writes one.
func (k kept) valid() error {
	switch {
	case !dataset.ValidCVE(k.ID):
		return errors.New("it is not a CVE identifier")
	case k.Empty():
		return errors.New("it states nothing")
	case k.LeftEntries < 0 || k.LeftTexts < 0:
		return fmt.Errorf("it counts %d entries and %d texts left out", k.LeftEntries, k.LeftTexts)
	}
	for _, list := range []struct {
		what    string
		entries []string
		pattern *regexp.Regexp
	}{
		{"file", k.Files, nil}, {"component", k.Components, nil}, {"routine", k.Routines, nil},
		{"weakness", k.CWE, cwePattern}, {"attack pattern", k.CAPEC, capecPattern},
	} {
		for i, entry := range list.entries {
			switch {
			case !entryKept(entry, list.pattern):
				return fmt.Errorf("its %s %q is not one Keep keeps", list.what, dataset.Printable(entry))
			case slices.Contains(list.entries[:i], entry):
				return fmt.Errorf("its %s %q is kept twice", list.what, entry)
			}
		}
	}
	for _, list := range []struct {
		what  string
		texts []vulnrecord.Text
	}{{"workaround", k.Workarounds}, {"solution", k.Solutions}} {
		for i, text := range list.texts {
			if err := dataset.CheckOwnPage("its "+list.what, text); err != nil {
				return err
			}
			switch {
			case text.Text == "":
				return fmt.Errorf("its %s holds no text", list.what)
			case slices.Contains(list.texts[:i], text):
				return fmt.Errorf("its %s is kept twice", list.what)
			}
		}
	}
	return nil
}

// entryKept reports whether entry is one a list keeps: text CheckText
// allows with no space at either end, and one pattern matches where the
// list has one.
func entryKept(entry string, pattern *regexp.Regexp) bool {
	return dataset.CheckText("entry", entry) == nil && entry == strings.TrimSpace(entry) && (pattern == nil || pattern.MatchString(entry))
}

// add counts k.
func (n *counts) add(k kept) {
	n.Records++
	n.LeftEntries += k.LeftEntries
	n.LeftTexts += k.LeftTexts
}

// check refuses counts that are not those of read, the lines before them,
// or that count no CVE.
func (n counts) check(read counts) error {
	switch {
	case n != read:
		return fmt.Errorf("the CVE list kept counts %s, where its lines are %s", n.stated(), read.stated())
	case n.Records <= 0:
		return errors.New("the CVE list kept counts no CVE")
	}
	return nil
}

// stated is n as a refusal states it.
func (n counts) stated() string {
	return fmt.Sprintf("%d CVEs with %d entries and %d texts left out", n.Records, n.LeftEntries, n.LeftTexts)
}

// note is what the data's facts say of what is kept, did what keeping it
// current did where it was.
func (n counts) note(head header, did *tally) string {
	note := fmt.Sprintf("what the records of %d CVEs state of them", n.Records)
	if did == nil {
		note += "; kept from the whole list, " + wholeReasons[head.Whole.Why]
	} else {
		note += fmt.Sprintf("; kept current from what changed since the release %s, over the copy of it: of the %d CVEs that changed, "+
			"%d were already held as they are, %d replaced one kept, %d were added, %d kept before are no longer, rejected or stating nothing now, "+
			"and %d are not kept, before or now; %d other CVEs kept were left as they were; the whole list was last read from the release %s",
			did.Over, did.Given, did.Same, did.Replaced, did.Added, did.Removed, did.NotKept, did.Untouched, head.Whole.Release)
	}
	if n.LeftEntries > 0 {
		note += fmt.Sprintf("; %d files, components, routines, weaknesses, and attack patterns left out, each text that cannot be kept or no identifier of its kind", n.LeftEntries)
	}
	if n.LeftTexts > 0 {
		note += fmt.Sprintf("; %d workarounds and solutions left out, each holding a character a terminal would act on", n.LeftTexts)
	}
	return note
}

// readOf is a line of what is kept as a worker read it: the line, or why
// it cannot be read, and for a CVE why it is not as Keep writes one. What
// a line is wrong by is told with its place among the lines, which only
// their order gives.
type readOf struct {
	line
	unread, invalid error
}

// readLine reads and checks one line after the header.
func readLine(raw []byte) (readOf, error) {
	var l readOf
	l.unread = dataset.DecodeLine(raw, &l.line)
	switch {
	case l.unread != nil:
	case l.End != nil && (l.ID != "" || !l.Empty() || l.LeftEntries != 0 || l.LeftTexts != 0), l.Refresh != nil && l.End == nil:
		l.unread = errors.New("it is more than one kind of line")
	case l.End == nil:
		l.invalid = l.valid()
	}
	return l, nil
}

// readHeader reads the header of what is kept from in, and refuses one of
// another form or that is not as Keep writes one, giving when its release
// is current to.
func readHeader(in *bufio.Reader) (header, time.Time, error) {
	var head header
	first, err := in.ReadBytes('\n')
	if err == nil || errors.Is(err, io.EOF) {
		err = dataset.DecodeLine(first, &head)
	}
	switch {
	case err != nil:
		return header{}, time.Time{}, fmt.Errorf("not the CVE list kept: %w", err)
	case head.Format != keptFormat:
		return header{}, time.Time{}, fmt.Errorf("the CVE list was kept in form %d, where this version of owatch reads %d", head.Format, keptFormat)
	}
	at, err := head.valid()
	if err != nil {
		return header{}, time.Time{}, fmt.Errorf("not the CVE list kept: %w", err)
	}
	return head, at, nil
}

// scan reads what was kept and refuses it as Check does, giving its header
// to opened before any line is read and then each CVE to each in the order
// it is kept. The lines are decoded and checked on several goroutines, and
// counted, told from one another, and closed in their order, so what is
// refused, and at which line, is the same on every run.
func scan(data io.Reader, opened func(header) error, each func(kept) error) (dataset.Facts, error) {
	stored, err := dataset.OpenGzipped(data, maxExpanded, "the kept CVE list")
	if err != nil {
		return dataset.Facts{}, fmt.Errorf("not the CVE list kept: %w", err)
	}
	in := bufio.NewReader(stored)
	head, at, err := readHeader(in)
	if err != nil {
		return dataset.Facts{}, stored.Err(err)
	}
	if err := opened(head); err != nil {
		return dataset.Facts{}, err
	}

	var read counts
	var did *tally
	lines, closed := 0, false
	named := map[string]bool{}
	err = dataset.Lines(in, readLine, func(l readOf) error {
		lines++
		switch {
		case closed:
			return errors.New("text follows the counts that close the CVE list")
		case l.unread != nil:
			return fmt.Errorf("line %d after the header cannot be read: %w", lines, l.unread)
		case l.End != nil:
			closed, did = true, l.Refresh
			if err := l.End.check(read); err != nil {
				return err
			}
			return did.valid(head, read)
		case l.invalid != nil:
			return fmt.Errorf("%s: %w", dataset.Printable(l.ID), l.invalid)
		case named[l.ID]:
			return fmt.Errorf("%s is named twice", l.ID)
		}
		named[l.ID] = true
		read.add(l.kept)
		return each(l.kept)
	})
	switch {
	case err != nil:
		return dataset.Facts{}, stored.Err(err)
	case !closed:
		return dataset.Facts{}, stored.Err(errors.New("the CVE list kept ends without the counts that close it"))
	}
	if err := stored.End(); err != nil {
		return dataset.Facts{}, err
	}
	return dataset.Facts{Date: at, Version: head.Release, Note: read.note(head, did)}, nil
}

// keeping writes what is kept: the header, each CVE, and the counts of
// those written, which close it.
type keeping struct {
	out *dataset.Kept
	n   counts
}

// begin opens what is kept in w with head.
func begin(w io.Writer, head header) (*keeping, error) {
	out, err := dataset.BeginKept(w, head)
	return &keeping{out: out}, err
}

// put writes k and counts it.
func (k *keeping) put(l kept) error {
	k.n.add(l)
	return k.out.Add(l)
}

// close writes the counts, with did, what keeping the copy current did
// where it was, and ends what is kept.
func (k *keeping) close(did *tally) error {
	if err := k.out.Add(closing{End: k.n, Refresh: did}); err != nil {
		return err
	}
	return k.out.End()
}
