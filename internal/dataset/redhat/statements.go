// internal/dataset/redhat/statements.go

// Package redhat states Red Hat's VEX files as a dataset: what Red Hat
// states of a mitigation for each CVE, and the releases of Red Hat
// Enterprise Linux it states it of.
package redhat

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"time"

	"github.com/papa0four/orkowatch/internal/dataset"
	"github.com/papa0four/orkowatch/internal/osfingerprint"
	"github.com/papa0four/orkowatch/internal/vulnrecord"
)

const (
	// id names the statements in the store.
	id = "redhat-vex"

	// keptFormat is the form the statements are kept in.
	keptFormat = 1

	// maxKept is the most what is kept may hold, and maxExpanded the most
	// it may expand to. On 2026-12-13 the statements of 5,663 CVEs held
	// 0.6 MB and expanded to 2.5 MB.
	maxKept     = 16 << 20
	maxExpanded = 64 << 20

	// cvePages is where Red Hat publishes its page of a CVE, which every
	// VEX file gives as its vulnerability's own reference and states the
	// whole of what the file does.
	cvePages = "https://access.redhat.com/security/cve/"

	// product is the product whose releases a statement is kept for, and
	// stating who a statement read for a host is stated by.
	product = "Red Hat Enterprise Linux"
	stating = "Red Hat, of " + product + " %d"

	// dayLayout is how an archive's name writes its day.
	dayLayout = "2006-01-02"
)

var (
	// platforms are the hosts the statements are shown on, each built from
	// the release of Red Hat Enterprise Linux its own major release names,
	// or, as CentOS Stream is, ahead of it, so what Red Hat states of that
	// release is stated of what the host runs. A distribution is added here once its packages are matched.
	platforms = map[string]bool{"redhat": true, "almalinux": true, "rocky": true, "oracle": true, "centos-stream": true}

	// archiveName is the name of an archive of the VEX files, after its
	// day.
	archiveName = regexp.MustCompile(`^(csaf_vex_([0-9]{4}-[0-9]{2}-[0-9]{2}))\.tar\.zst$`)

	// checksum is a SHA-256 checksum in lower-case hexadecimal.
	checksum = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

type (
	// Statements is what Red Hat's VEX files state of mitigations, as a
	// dataset.
	Statements struct{}

	// Index is what the files state of the CVEs a read was asked to keep,
	// for the release it was read for.
	Index struct {
		details map[string]vulnrecord.Detail
	}

	// header opens what is kept: its form, and the archive it was read
	// from, by name and by the checksum Red Hat publishes for it.
	header struct {
		Format  int    `json:"format"`
		Archive string `json:"archive"`
		SHA256  string `json:"sha256"`
	}

	// statement is a statement as owatch keeps it: its text, and the major
	// releases of Red Hat Enterprise Linux it is stated for, in order.
	statement struct {
		vulnrecord.Text
		Releases []int `json:"releases"`
	}

	// kept is a CVE as owatch keeps it: each statement its file makes of a
	// mitigation for a release of Red Hat Enterprise Linux.
	kept struct {
		ID         string      `json:"id"`
		Statements []statement `json:"statements"`
	}

	// counts closes what is kept: how many CVEs are kept, which is the
	// count of the lines before it, and of the archive they were read from
	// how many files it held and how many statements were left out, as
	// stating only that there is no mitigation, as stated of no release of
	// Red Hat Enterprise Linux, and as text that cannot be kept.
	counts struct {
		Records       int `json:"records"`
		Files         int `json:"files"`
		NoMitigation  int `json:"no_mitigation"`
		OtherProducts int `json:"other_products"`
		LeftTexts     int `json:"left_texts"`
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

// ID names the statements.
func (Statements) ID() string { return id }

// AppliesTo reports whether host is one the statements are shown on: a
// Linux host of platforms whose version states a major release.
func (Statements) AppliesTo(host *osfingerprint.OSInfo) bool {
	_, err := majorOf(host)
	return err == nil
}

// Gives is what the statements give a run.
func (Statements) Gives() string {
	return "what Red Hat states of a mitigation for each matched CVE"
}

// MaxBytes is the most what is kept may hold.
func (Statements) MaxBytes() int64 { return maxKept }

// majorOf is the major release of Red Hat Enterprise Linux host is of,
// built from, or built ahead of, refusing a host the statements are not
// shown on.
func majorOf(host *osfingerprint.OSInfo) (int, error) {
	if host == nil || host.OS != osfingerprint.OSLinux || !platforms[host.Platform] {
		return 0, errors.New("the host is not one Red Hat's statements are shown on")
	}
	major, err := dataset.MajorOf(product, host.PlatformVersion)
	switch {
	case err != nil:
		return 0, err
	case major < 1 || major > maxMajor:
		return 0, dataset.NotRelease(product, host.PlatformVersion)
	}
	return major, nil
}

// Detail is what Red Hat states of cve for the release the index was read
// for, and whether the read kept any.
func (x Index) Detail(cve string) (vulnrecord.Detail, bool) {
	d, ok := x.details[cve]
	return d, ok
}

// Check reads what was kept whole and refuses it unless it is the
// statements as Keep keeps them: the form, the archive by its name and
// checksum, each CVE once with statements Keep would keep, and the counts
// that close it. The statements are the same for every host, so the host is
// not consulted. The data's date is the archive's day, and its version the
// archive's name.
func (Statements) Check(data io.Reader, _ *osfingerprint.OSInfo) (dataset.Facts, error) {
	return scan(data, func(kept) error { return nil })
}

// Read is Check, keeping what Red Hat states, for the release of Red Hat
// Enterprise Linux system is of, built from, or built ahead of, of each CVE
// wanted reports true for, and none when wanted is nil. Each statement is
// given as a workaround, which is what Red Hat files every one as, named as
// Red Hat's of that release and read at Red Hat's page of the CVE.
func (Statements) Read(data io.Reader, system *osfingerprint.OSInfo, wanted func(cve string) bool) (Index, dataset.Facts, error) {
	major, err := majorOf(system)
	if err != nil {
		return Index{}, dataset.Facts{}, err
	}
	x := Index{details: map[string]vulnrecord.Detail{}}
	facts, err := scan(data, func(k kept) error {
		if wanted == nil || !wanted(k.ID) {
			return nil
		}
		var d vulnrecord.Detail
		for _, s := range k.Statements {
			if slices.Contains(s.Releases, major) {
				d.Workarounds = append(d.Workarounds, vulnrecord.Text{Text: s.Text.Text, Cut: s.Cut, By: fmt.Sprintf(stating, major), Address: cvePages + k.ID})
			}
		}
		if !d.Empty() {
			x.details[k.ID] = d
		}
		return nil
	})
	if err != nil {
		return Index{}, dataset.Facts{}, err
	}
	return x, facts, nil
}

// valid refuses a header that is not as Keep writes one, and gives the day
// of its archive.
func (h header) valid() (time.Time, error) {
	named := archiveName.FindStringSubmatch(h.Archive)
	switch {
	case h.Format != keptFormat:
		return time.Time{}, fmt.Errorf("what is kept of Red Hat's statements is in form %d, where this version of owatch reads %d", h.Format, keptFormat)
	case named == nil:
		return time.Time{}, fmt.Errorf("%q is not an archive of Red Hat's VEX files as it names one", dataset.Printable(h.Archive))
	case !checksum.MatchString(h.SHA256):
		return time.Time{}, errors.New("the archive's checksum is not a SHA-256 checksum")
	}
	day, err := time.Parse(dayLayout, named[2])
	if err != nil {
		return time.Time{}, fmt.Errorf("the archive %s names no day: %w", h.Archive, err)
	}
	return day, nil
}

// version is what the archive h names is called.
func (h header) version() string { return archiveName.FindStringSubmatch(h.Archive)[1] }

// valid refuses a CVE that is not as Keep writes one.
func (k kept) valid() error {
	switch {
	case !dataset.ValidCVE(k.ID):
		return errors.New("it is not a CVE identifier")
	case len(k.Statements) == 0:
		return errors.New("it states nothing")
	}
	for i, s := range k.Statements {
		if err := dataset.CheckOwnPage("its statement", s.Text); err != nil {
			return err
		}
		_, placeholder := dataset.NoMitigation(s.Text.Text)
		switch {
		case s.Text.Text == "":
			return errors.New("its statement holds no text")
		case placeholder:
			return errors.New("its statement opens by stating that Red Hat gives no mitigation, which Keep leaves out")
		case len(s.Releases) == 0 || s.Releases[0] < 1 || s.Releases[len(s.Releases)-1] > maxMajor || !slices.IsSorted(s.Releases) || len(slices.Compact(slices.Clone(s.Releases))) != len(s.Releases):
			return fmt.Errorf("its statement is said to be of the releases %v, which are not major releases in their order, each once", s.Releases)
		case slices.ContainsFunc(k.Statements[:i], func(other statement) bool { return other.Text == s.Text }):
			return errors.New("its statement is kept twice")
		}
	}
	return nil
}

// valid refuses counts that are not those of records, the lines before
// them, that count no CVE, or that count fewer than none of anything.
func (n counts) valid(records int) error {
	switch {
	case n.Records != records:
		return fmt.Errorf("the counts of Red Hat's statements kept are of %d CVEs, where their lines are %d", n.Records, records)
	case n.Records <= 0:
		return errors.New("the counts of Red Hat's statements kept are of no CVE")
	case n.Files < n.Records || min(n.NoMitigation, n.OtherProducts, n.LeftTexts) < 0:
		return fmt.Errorf("the counts of Red Hat's statements kept are of %d files for %d CVEs, and of %d, %d, and %d statements left out", n.Files, n.Records, n.NoMitigation, n.OtherProducts, n.LeftTexts)
	}
	return nil
}

// note is what the data's facts say of what is kept.
func (n counts) note() string {
	note := fmt.Sprintf("what Red Hat states of a mitigation for %d CVEs, each for the releases of %s it names, of the %d VEX files of the archive", n.Records, product, n.Files)
	if n.NoMitigation > 0 {
		note += fmt.Sprintf("; %d statements left out, each stating only that Red Hat gives no mitigation", n.NoMitigation)
	}
	if n.OtherProducts > 0 {
		note += fmt.Sprintf("; %d statements left out, each of other products and of no release of %s", n.OtherProducts, product)
	}
	if n.LeftTexts > 0 {
		note += fmt.Sprintf("; %d statements left out, each holding a character a terminal would act on", n.LeftTexts)
	}
	return note
}

// readOf is a line of what is kept as a worker read it: the line, or why
// it cannot be read, and for a CVE why it is not as Keep writes one.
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
	case l.End != nil && (l.ID != "" || l.Statements != nil):
		l.unread = errors.New("it is more than one kind of line")
	case l.End == nil:
		l.invalid = l.valid()
	}
	return l, nil
}

// readHeader reads the header of what is kept from in and refuses one that
// is not as Keep writes one, giving the day of its archive.
func readHeader(in *bufio.Reader) (header, time.Time, error) {
	var head header
	first, err := in.ReadBytes('\n')
	if err == nil || errors.Is(err, io.EOF) {
		err = dataset.DecodeLine(first, &head)
	}
	if err != nil {
		return header{}, time.Time{}, fmt.Errorf("not Red Hat's statements kept: %w", err)
	}
	day, err := head.valid()
	if err != nil {
		return header{}, time.Time{}, fmt.Errorf("not Red Hat's statements kept: %w", err)
	}
	return head, day, nil
}

// scan reads what was kept and refuses it as Check does, giving each CVE to
// each in the order it is kept.
func scan(data io.Reader, each func(kept) error) (dataset.Facts, error) {
	stored, err := dataset.OpenGzipped(data, maxExpanded, "Red Hat's statements kept")
	if err != nil {
		return dataset.Facts{}, fmt.Errorf("not Red Hat's statements kept: %w", err)
	}
	in := bufio.NewReader(stored)
	head, day, err := readHeader(in)
	if err != nil {
		return dataset.Facts{}, stored.Err(err)
	}
	var end *counts
	lines := 0
	named := map[string]bool{}
	err = dataset.Lines(in, readLine, func(l readOf) error {
		lines++
		switch {
		case end != nil:
			return errors.New("text follows the counts that close Red Hat's statements")
		case l.unread != nil:
			return fmt.Errorf("line %d after the header cannot be read: %w", lines, l.unread)
		case l.End != nil:
			end = l.End
			return end.valid(len(named))
		case l.invalid != nil:
			return fmt.Errorf("%s: %w", dataset.Printable(l.ID), l.invalid)
		case named[l.ID]:
			return fmt.Errorf("%s is named twice", l.ID)
		}
		named[l.ID] = true
		return each(l.kept)
	})
	switch {
	case err != nil:
		return dataset.Facts{}, stored.Err(err)
	case end == nil:
		return dataset.Facts{}, stored.Err(errors.New("what is kept of Red Hat's statements ends without the counts that close it"))
	}
	if err := stored.End(); err != nil {
		return dataset.Facts{}, err
	}
	return dataset.Facts{Date: day, Version: head.version(), Note: end.note()}, nil
}
