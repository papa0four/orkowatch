// internal/dataset/vuxml/vuxml.go

// Package vuxml reads VuXML, the FreeBSD project's document of the
// vulnerabilities of the Ports Collection, which pkg audit reads, as the
// dataset a FreeBSD host's packages are matched against. The file is kept as
// fetched, the same bytes pkg audit reads, and read as a stream of entries on
// each run.
package vuxml

import (
	"compress/bzip2"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/papa0four/orkowatch/internal/dataset"
	"github.com/papa0four/orkowatch/internal/dataset/xmldoc"
	"github.com/papa0four/orkowatch/internal/osfingerprint"
	"github.com/papa0four/orkowatch/internal/pkgversion"
	"github.com/papa0four/orkowatch/internal/softwarelist"
	"github.com/papa0four/orkowatch/internal/vulnmatch"
	"github.com/papa0four/orkowatch/internal/vulnrecord"
)

const (
	id      = "vuxml"
	address = "https://vuxml.freebsd.org/freebsd/vuln.xml.bz2"

	// maxBytes bounds the file fetched and kept. It was 1.4 MiB on
	// 2026-11-26.
	maxBytes = 8 << 20

	// maxExpanded bounds what the file may expand to. It was 10.1 MiB on
	// 2026-11-26.
	maxExpanded = 64 << 20

	// namespace is the namespace of VuXML's own elements.
	namespace = "http://www.vuxml.org/apps/vuxml-1"

	// release is what a match against VuXML is of: one document serves
	// every FreeBSD release, so every FreeBSD host's match carries it, and
	// a saved FreeBSD report is judged by it.
	release = "FreeBSD ports"

	// entryPage is where VuXML publishes each entry, the address pkg audit
	// prints for it.
	entryPage = "https://vuxml.FreeBSD.org/freebsd/"

	// advisoryPage is where FreeBSD publishes a security advisory an entry
	// refers to, the advisory's name following it: FreeBSD-SA-26:77.netlink.asc.
	advisoryPage = "https://www.freebsd.org/security/advisories/FreeBSD-"

	license     = "BSD 2-clause"
	attribution = "VuXML, the FreeBSD Ports Collection's vulnerability document, https://vuxml.freebsd.org, " +
		"copyright Jacques Vidrine and contributors"

	// day is how VuXML writes a date.
	day = "2006-01-02"
)

// vidPattern is an entry's identifier, a UUID, which the address of its page
// is built from.
var vidPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// advisoryName is a FreeBSD security advisory's name as FreeBSD publishes
// it, SA-26:77.netlink, whose page the name gives. VuXML holds a few older
// names in other forms, as SA-16:07, which are kept with no page.
var advisoryName = regexp.MustCompile(`^SA-[0-9]{2}:[0-9]{2}\.[a-z0-9_.-]+$`)

// kinds are the bounds of a range each of VuXML's range elements states.
var kinds = map[string]vulnrecord.Kind{
	"ge": vulnrecord.From,
	"gt": vulnrecord.After,
	"lt": vulnrecord.Before,
	"le": vulnrecord.UpTo,
	"eq": vulnrecord.Exactly,
}

type (
	// Document is VuXML as a dataset.
	Document struct{}

	// entry is one vuln element: its identifier, its topic and what it
	// states of itself as the markup that is written in, which together are
	// its description, whether it was cancelled, the packages it affects,
	// the CVEs and FreeBSD security advisories it names, and its dates.
	entry struct {
		VID    string `xml:"vid,attr"`
		Topic  string `xml:"topic"`
		Stated struct {
			Markup string `xml:",innerxml"`
		} `xml:"description"`
		Cancelled  *struct{}  `xml:"cancelled"`
		Packages   []packages `xml:"affects>package"`
		CVEs       []string   `xml:"references>cvename"`
		Advisories []string   `xml:"references>freebsdsa"`
		Discovery  string     `xml:"dates>discovery"`
		Entered    string     `xml:"dates>entry"`
		Modified   string     `xml:"dates>modified"`
	}

	// packages is one package element: the names of the packages it
	// covers and their ranges.
	packages struct {
		Names  []string `xml:"name"`
		Ranges []bounds `xml:"range"`
	}

	// bounds is one range element and the bounds it holds, in their order.
	bounds struct {
		Bounds []bound `xml:",any"`
	}

	// bound is one bound of a range, as its element names it, and its
	// version.
	bound struct {
		XMLName xml.Name
		Version string `xml:",chardata"`
	}
)

// ID names the dataset.
func (Document) ID() string { return id }

// AppliesTo reports whether host runs FreeBSD, whose packages VuXML covers.
func (Document) AppliesTo(host *osfingerprint.OSInfo) bool {
	return host != nil && host.OS == osfingerprint.OSFreeBSD
}

// Gives is what the document gives a run: the installed packages matched
// against the Ports Collection's vulnerabilities.
func (Document) Gives() string { return "matching of the installed packages" }

// MaxBytes is the most the file may hold.
func (Document) MaxBytes() int64 { return maxBytes }

// Origin is the document as vuxml.freebsd.org publishes it, compressed with
// bzip2, one for every FreeBSD release.
func (Document) Origin(*osfingerprint.OSInfo) dataset.Origin {
	return dataset.Origin{URL: address, License: license, Attribution: attribution}
}

// Manager is the package manager whose packages the document names, and so
// whose version order its ranges are in.
func (Document) Manager() string { return softwarelist.ManagerPkg }

// Combining is how the document's entries of one vulnerability combine: a
// version any entry's range holds is affected, as pkg audit judges it, since
// a later entry widens what an earlier one covered and one entry can name a
// package in two places.
func (Document) Combining() vulnrecord.Combining { return vulnrecord.AnyRange }

// The packages the document names FreeBSD's base system by: its userland,
// and its kernel.
const (
	baseUserland = "FreeBSD"
	baseKernel   = "FreeBSD-kernel"
)

// Systems is the units of host's base system, as the document names them
// and pkg's base audit reads them, and those it cannot judge, with why: the
// userland at its release and patch level, the running kernel, and the
// installed kernel where it differs, each kernel named by its release; a
// version that names no release and patch level is not judged, nor is the
// kernel of a jail, which sees none of its own, nor anything of a base
// system whose versions were not read. A host that is not FreeBSD has none.
func (Document) Systems(host *osfingerprint.OSInfo) ([]softwarelist.SoftwareEntry, []vulnmatch.System) {
	if host == nil || host.FreeBSD == nil {
		return nil, nil
	}
	b := host.FreeBSD
	if b.NotRead != "" {
		return nil, []vulnmatch.System{{Name: baseUserland, NotJudged: "its versions were not read: " + b.NotRead}}
	}
	var units []softwarelist.SoftwareEntry
	var unjudged []vulnmatch.System
	unit := func(name, version, kernel string, running bool) {
		if v, ok := pkgversion.FreeBSDRelease(version); ok {
			units = append(units, softwarelist.SoftwareEntry{Name: name, Version: v, Manager: softwarelist.ManagerPkg, Kernel: kernel})
			return
		}
		unjudged = append(unjudged, vulnmatch.System{Name: name, Installed: version, Kernel: kernel, Running: running,
			NotJudged: "VuXML names the base system by release and patch level, which " + version + " does not state"})
	}
	unit(baseUserland, b.Userland, "", false)
	if b.Jailed {
		return units, append(unjudged, vulnmatch.System{Name: baseKernel, Installed: b.KernelRunning, NotJudged: "a jail does not see the host's kernel"})
	}
	unit(baseKernel, b.KernelRunning, b.KernelRunning, true)
	if b.KernelInstalled != b.KernelRunning {
		unit(baseKernel, b.KernelInstalled, b.KernelInstalled, false)
	}
	return units, unjudged
}

// Release is the name of what a match of host reads, the Version that match
// carries: the one document of every FreeBSD release.
func (d Document) Release(host *osfingerprint.OSInfo) (string, error) {
	if !d.AppliesTo(host) {
		return "", errors.New("vuxml is for FreeBSD hosts")
	}
	return release, nil
}

// Check reads the document whole and refuses it unless it is VuXML in the
// form vuxml.freebsd.org publishes. It gives the newest date the entries give
// as the data's date, and the document's release as its version.
func (d Document) Check(data io.Reader, host *osfingerprint.OSInfo) (dataset.Facts, error) {
	return d.Records(data, host, nil)
}

// Records is Check that gives each entry to each, in the form matching
// reads, as it is read, so the entries are read once and never held
// together. The entries are sound only when Records returns no error: one
// that fails after some were given means none of them may be used. An error
// each returns ends the read. A cancelled entry is not given.
func (d Document) Records(data io.Reader, host *osfingerprint.OSInfo, each func(vulnrecord.Record) error) (dataset.Facts, error) {
	if !d.AppliesTo(host) {
		return dataset.Facts{}, errors.New("vuxml is for FreeBSD hosts")
	}
	return read(bzip2.NewReader(data), maxExpanded, each)
}

// reader is one read of an expanded document: its decoder, what each entry
// is given to, what the entries so far say of the data, and left how many of
// them are given without a description.
type reader struct {
	dec     *xml.Decoder
	each    func(vulnrecord.Record) error
	newest  time.Time
	given   int
	left    dataset.Undescribed
	stopped error
}

// read reads the expanded document, refusing it when it expands past limit.
// An error each returns is returned as it is.
func read(expanded io.Reader, limit int64, each func(vulnrecord.Record) error) (dataset.Facts, error) {
	counted := dataset.Limited(expanded, limit)
	r := &reader{dec: xml.NewDecoder(counted), each: each}
	facts, err := r.entries()
	switch {
	case r.stopped != nil:
		return dataset.Facts{}, r.stopped
	case counted.Past():
		return dataset.Facts{}, fmt.Errorf("the document expands past %d bytes", limit)
	}
	return facts, err
}

// entries reads the document from its root to its end, giving each entry as
// it is read.
func (r *reader) entries() (dataset.Facts, error) {
	if err := xmldoc.Root(r.dec, xml.Name{Space: namespace, Local: "vuxml"}, "VuXML"); err != nil {
		return dataset.Facts{}, err
	}
	for {
		tok, err := r.dec.Token()
		if err != nil {
			return dataset.Facts{}, fmt.Errorf("the document ends before its last entry: %w", err)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if err := r.entry(t); err != nil {
				return dataset.Facts{}, err
			}
		case xml.EndElement:
			return r.finish()
		case xml.CharData:
			if len(strings.TrimSpace(string(t))) > 0 {
				return dataset.Facts{}, errors.New("the document holds text between its entries")
			}
		}
	}
}

// entry reads the entry that start opens and gives it, unless it affects
// nothing.
func (r *reader) entry(start xml.StartElement) error {
	if start.Name.Space != namespace || start.Name.Local != "vuln" {
		return fmt.Errorf("%s is not an entry of VuXML", dataset.Printable(start.Name.Local))
	}
	var e entry
	if err := r.dec.DecodeElement(&e, &start); err != nil {
		return fmt.Errorf("an entry cannot be read: %w", err)
	}
	rec, dated, err := e.record(&r.left)
	switch {
	case err != nil:
		return fmt.Errorf("entry %s: %w", dataset.Printable(e.VID), err)
	case rec == nil:
		return nil
	}
	r.given++
	r.newest = dataset.Later(r.newest, dated)
	if r.each != nil {
		if err := r.each(*rec); err != nil {
			r.stopped = err
			return err
		}
	}
	return nil
}

// finish reads past the root's end to the end of the file and gives what the
// entries say of the data: the newest date they give, the release, and how
// many are given without a description.
func (r *reader) finish() (dataset.Facts, error) {
	if err := xmldoc.End(r.dec); err != nil {
		return dataset.Facts{}, err
	}
	if r.given == 0 {
		return dataset.Facts{}, errors.New("the document holds no entry")
	}
	return dataset.Facts{Date: r.newest, Version: release, Note: r.left.Note()}, nil
}

// record is the entry as matching reads it, and the newest date it gives,
// or nil for an entry that affects nothing: one that was cancelled, or whose
// every range holds no version. A name in its references that is not a CVE,
// such as the CAN- names of 2005, is left out; an entry naming no CVE is
// matched by its identifier. It is described by
// its topic and, a line apart, the text of what it states of itself, as its
// project or advisory reports it. Where the two cannot be kept together it
// is described by its topic alone, and an entry any of whose text cannot be
// kept is counted in left, once.
func (e entry) record(left *dataset.Undescribed) (*vulnrecord.Record, time.Time, error) {
	if !vidPattern.MatchString(e.VID) {
		return nil, time.Time{}, errors.New("its identifier is not a UUID")
	}
	if e.Cancelled != nil {
		return nil, time.Time{}, nil
	}
	dated, err := e.newest()
	if err != nil {
		return nil, time.Time{}, err
	}
	if len(e.Packages) == 0 {
		return nil, time.Time{}, errors.New("it names no package")
	}
	affected, err := e.affected()
	if err != nil || len(affected) == 0 {
		return nil, time.Time{}, err
	}
	r := vulnrecord.Record{ID: e.VID, Advisory: entryPage + e.VID + ".html", Affected: affected}
	var lost dataset.Undescribed
	if r.Description.Text, r.Description.Cut = lost.Keep(e.Topic + "\n\n" + dataset.ProseOf(e.Stated.Markup)); r.Description.Text == "" {
		r.Description.Text, r.Description.Cut = lost.Keep(e.Topic)
	}
	if lost > 0 {
		*left++
	}
	for _, sa := range e.Advisories {
		if err := dataset.CheckText("its security advisory", sa); err != nil {
			return nil, time.Time{}, err
		}
		ref := vulnrecord.Reference{ID: sa}
		if advisoryName.MatchString(sa) {
			ref.Address = advisoryPage + sa + ".asc"
		}
		if !slices.Contains(r.References, ref) {
			r.References = append(r.References, ref)
		}
	}
	for _, cve := range e.CVEs {
		if dataset.ValidCVE(cve) && !slices.Contains(r.Vulnerabilities, cve) {
			r.Vulnerabilities = append(r.Vulnerabilities, cve)
		}
	}
	return &r, dated, nil
}

// affected is what each package element of the entry covers, in the order
// the entry names them.
func (e entry) affected() ([]vulnrecord.Affected, error) {
	var out []vulnrecord.Affected
	for _, p := range e.Packages {
		affected, err := p.affected()
		if err != nil {
			return nil, err
		}
		out = append(out, affected...)
	}
	return out, nil
}

// newest is the newest of the entry's dates. It must give the date it was
// entered; the others are kept to when given.
func (e entry) newest() (time.Time, error) {
	if e.Entered == "" {
		return time.Time{}, errors.New("it gives no date it was entered")
	}
	var newest time.Time
	for _, value := range []string{e.Discovery, e.Entered, e.Modified} {
		if value == "" {
			continue
		}
		t, err := time.Parse(day, value)
		if err != nil {
			return time.Time{}, fmt.Errorf("%q is not a date", dataset.Printable(value))
		}
		newest = dataset.Later(newest, t)
	}
	return newest, nil
}

// affected is each name the package element covers, once, with its ranges
// that hold a version, or none where no range of it does.
func (p packages) affected() ([]vulnrecord.Affected, error) {
	if len(p.Names) == 0 {
		return nil, errors.New("a package names no package")
	}
	if len(p.Ranges) == 0 {
		return nil, fmt.Errorf("%s has no range of versions", dataset.Printable(p.Names[0]))
	}
	for _, name := range p.Names {
		if err := dataset.CheckText("a package's name", name); err != nil {
			return nil, err
		}
	}
	var ranges [][]vulnrecord.Bound
	for _, r := range p.Ranges {
		converted, err := r.bounds()
		if err != nil {
			return nil, fmt.Errorf("%s: %w", dataset.Printable(p.Names[0]), err)
		}
		if holdsNone(converted) {
			continue
		}
		ranges = append(ranges, converted)
	}
	if len(ranges) == 0 {
		return nil, nil
	}
	var out []vulnrecord.Affected
	var seen []string
	for _, name := range p.Names {
		if slices.Contains(seen, name) {
			continue
		}
		seen = append(seen, name)
		out = append(out, vulnrecord.Affected{Package: name, Ecosystem: release, Ranges: ranges})
	}
	return out, nil
}

// bounds is the range as matching reads it. A bare * is the first version,
// as pkg reads it: pkg audit takes >= * as every version and < * as none. A
// range that states no lower bound runs from the first version, which the
// walk that judges ranges needs to enter it.
func (r bounds) bounds() ([]vulnrecord.Bound, error) {
	if len(r.Bounds) == 0 {
		return nil, errors.New("a range has no bound")
	}
	var out []vulnrecord.Bound
	lower := false
	for _, b := range r.Bounds {
		kind, ok := kinds[b.XMLName.Local]
		if !ok || b.XMLName.Space != namespace {
			return nil, fmt.Errorf("%q is not a bound of a range", dataset.Printable(b.XMLName.Local))
		}
		if err := dataset.CheckText("a version", b.Version); err != nil {
			return nil, err
		}
		version := b.Version
		if version == "*" {
			version = vulnrecord.First
		}
		out = append(out, vulnrecord.Bound{Kind: kind, Version: version})
		lower = lower || kind == vulnrecord.From || kind == vulnrecord.After || kind == vulnrecord.Exactly
	}
	if !lower {
		out = append([]vulnrecord.Bound{{Kind: vulnrecord.From, Version: vulnrecord.First}}, out...)
	}
	return out, nil
}

// holdsNone reports whether a range holds no version: its lower bound is
// above its upper bound in pkg's order, or at it where either bound leaves
// that version out. pkg audit reads a range as both its bounds holding, so
// such a range, a slip in the document such as from 16.0.0 before 15.1.0, or
// an upper bound written without the epoch its lower bound has, matches
// nothing; the walk that judges ranges in their versions' order would read
// it as open above its lower bound. A range whose versions pkg cannot order
// is kept, for the matcher to report.
func holdsNone(bounds []vulnrecord.Bound) bool {
	var lower, upper *vulnrecord.Bound
	for i := range bounds {
		switch bounds[i].Kind {
		case vulnrecord.From, vulnrecord.After:
			lower = &bounds[i]
		case vulnrecord.Before, vulnrecord.UpTo:
			upper = &bounds[i]
		}
	}
	if lower == nil || upper == nil {
		return false
	}
	at, err := pkgversion.Pkg(lower.Version, upper.Version)
	if err != nil {
		return false
	}
	return at > 0 || at == 0 && (lower.Kind == vulnrecord.After || upper.Kind == vulnrecord.Before)
}
