// cmd/commands/held/held.go

// Package held reads the datasets a run of owatch uses. It opens the store the
// process reads once a run, the first time a module needs it, and says of
// each dataset read what it was, or why nothing was read and what to run.
// Every module that reads a dataset reads it here, so a run installs the
// operator's datasets once and every report words a missing dataset alike.
package held

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/papa0four/orkowatch/internal/dataset"
	"github.com/papa0four/orkowatch/internal/dataset/apple"
	"github.com/papa0four/orkowatch/internal/dataset/contents"
	"github.com/papa0four/orkowatch/internal/dataset/cvelist"
	"github.com/papa0four/orkowatch/internal/dataset/elts"
	"github.com/papa0four/orkowatch/internal/dataset/epss"
	"github.com/papa0four/orkowatch/internal/dataset/fedora"
	"github.com/papa0four/orkowatch/internal/dataset/kev"
	"github.com/papa0four/orkowatch/internal/dataset/lifecycle"
	"github.com/papa0four/orkowatch/internal/dataset/msrc"
	"github.com/papa0four/orkowatch/internal/dataset/nvd"
	"github.com/papa0four/orkowatch/internal/dataset/oracle"
	"github.com/papa0four/orkowatch/internal/dataset/osv"
	"github.com/papa0four/orkowatch/internal/dataset/redhat"
	"github.com/papa0four/orkowatch/internal/dataset/store"
	"github.com/papa0four/orkowatch/internal/dataset/vuxml"
	"github.com/papa0four/orkowatch/internal/osfingerprint"
	"github.com/papa0four/orkowatch/internal/render"
	"github.com/papa0four/orkowatch/internal/softwarelist"
	"github.com/papa0four/orkowatch/internal/vulnmatch"
	"github.com/papa0four/orkowatch/internal/vulnrecord"
)

// Source is a dataset of security records that a host's installed packages,
// and the units of its system, are matched against: the manager whose
// packages it names, how its records of one vulnerability combine, its
// records given one at a time as they are checked, the release whose records
// a match of a host reads, which a match carries as its Version, and the
// units of host's system its records name, with those of them it cannot
// judge, each saying why.
type Source interface {
	dataset.Dataset
	Manager() string
	Combining() vulnrecord.Combining
	Records(data io.Reader, host *osfingerprint.OSInfo, each func(vulnrecord.Record) error) (dataset.Facts, error)
	Release(host *osfingerprint.OSInfo) (string, error)
	Systems(host *osfingerprint.OSInfo) ([]softwarelist.SoftwareEntry, []vulnmatch.System)
}

// SnapSource is a dataset whose records judge the packages inside a host's
// snaps: whether it judges those of a release on host, the manager whose
// packages it names and how its records combine, and its records of the
// binary packages wanted of each release, each given with the release it is
// of, with the releases its data holds, read in part from data a store gave
// whole with the place of its index and the index.
type SnapSource interface {
	dataset.Dataset
	Manager() string
	Combining() vulnrecord.Combining
	Carries(host *osfingerprint.OSInfo, of softwarelist.Release) bool
	CarriedRecords(data io.ReaderAt, at int64, index []byte, host *osfingerprint.OSInfo, wanted map[softwarelist.Release][]string,
		each func(softwarelist.Release, vulnrecord.Record) error) (dataset.Facts, []softwarelist.Release, error)
}

// SnapSources lists the datasets the packages inside snaps are matched
// against: Ubuntu's records of each release a host's snaps name. Each is a
// SnapSource, so one that does not give what that matching reads does not
// build.
func SnapSources() []SnapSource { return []SnapSource{osv.Snaps{}} }

// SnapFiles is a dataset that names the packages of a release that install
// a file, by which the package inside a snap that installs one is known:
// whether it lists the files of a release for host, why it holds no file at
// a path, where it holds none there, and the packages that install each of
// the paths wanted of each release, with the releases its data holds, read
// in part from data a store gave whole with the place of its index and the
// index.
type SnapFiles interface {
	dataset.Dataset
	Lists(host *osfingerprint.OSInfo, of softwarelist.Release) bool
	NotKept(path string) string
	Files(data io.ReaderAt, at int64, index []byte, host *osfingerprint.OSInfo, wanted map[softwarelist.Release][]string) (dataset.Facts, map[softwarelist.Release]map[string][]string, []softwarelist.Release, error)
}

// SnapFileSource is the dataset the files inside snaps are named from, the
// file lists of Ubuntu's archive. It is a SnapFiles, so one that does not
// give what that naming reads does not build.
func SnapFileSource() SnapFiles { return contents.Ubuntu{} }

// Opener opens the store a process reads, made ready to read for host at now,
// with known the datasets it may install from the operator's store.
type Opener func(ctx context.Context, known []dataset.Dataset, host *osfingerprint.OSInfo, now time.Time) (store.Store, store.Adoption, error)

// Run is the datasets one run reads: the store, opened the first time the
// run asks anything of it and kept for the rest of the run, what an elevated
// run installed from the operator's store on opening it, and the time the
// run reads it at. A run's modules read one after another, so it is not made
// safe for concurrent use.
type Run struct {
	open  Opener
	known []dataset.Dataset
	now   time.Time

	opened   bool
	store    store.Store
	adoption store.Adoption
	operator *dataset.Operator
	err      error

	// exploited is the catalog of known-exploited vulnerabilities, read the
	// first time it is asked for, since the software module and the audit
	// both consult it.
	exploitedRead bool
	exploited     kev.Index
	exploitedUse  dataset.Use
}

// Known lists the datasets this version of owatch knows: the CVE list, the
// catalog, the scores, the record of the releases of the host's product, its
// vendor's own record of them, Red Hat's statements of mitigations, the file
// lists of Ubuntu's archive, and those installed packages are matched
// against. A source is added here, or to Matched, as a type that satisfies
// dataset.Dataset; the commands and the store read every source through
// that interface and name none. They are listed in name order, which is the
// order status shows them in. Those that keep less than they fetch are
// listed as keepers, so one whose Keep is not what dataset.Keeper states
// does not build.
func Known() []dataset.Dataset {
	known := append(keepers(cvelist.List{}, osv.Snaps{}, redhat.Statements{}, contents.Ubuntu{}), epss.Scores{}, kev.Catalog{}, lifecycle.Releases{}, lifecycle.Vendor{})
	known = append(known, Datasets(Matched())...)
	slices.SortFunc(known, func(a, b dataset.Dataset) int { return strings.Compare(a.ID(), b.ID()) })
	return known
}

// Matched lists the datasets installed packages are matched against, of
// which a host reads those that apply to it, the first the one its match is
// of: OSV's for each distribution it covers, then Freexian's Extended LTS
// tracker beside Debian's for a release past Debian's LTS, Fedora's updates
// and then its tracking bugs, Oracle's advisories of Oracle Linux, the
// National Vulnerability Database's CVEs of applications, which are the
// packages of Windows and macOS, Microsoft's Security Update Guide on
// Windows, Apple's security releases on macOS, and VuXML on FreeBSD, and
// last those that judge a kernel alone, the Linux kernel's own and Ubuntu's
// as read for the kernel of a container's host, each of which names a
// kernel no package installs, and the guide's rows of the Windows Subsystem
// for Linux, which name the WSL package and Microsoft's kernel: a host's
// packages are what its match is of, where a dataset covers them. Each is a
// Source, so a dataset that does not give all of what matching reads does
// not build, and each that keeps less than it fetches is listed as keeping,
// so one whose Keep is not what dataset.Keeper states does not build
// either.
func Matched() []Source {
	var sources, kernels []Source
	for _, d := range osv.Datasets() {
		if d.KernelAlone() {
			kernels = append(kernels, kept(d)...)
			continue
		}
		sources = append(sources, kept(d)...)
	}
	sources = append(append(sources, kept(elts.Tracker{}, fedora.Updates{}, fedora.TrackingBugs{}, oracle.OVAL{}, nvd.Applications{}, msrc.Guide{}, apple.MacOS{})...), vuxml.Document{})
	return append(append(sources, kernels...), kept(msrc.WSL{})...)
}

// keeping is a Source that keeps less than its origin serves. The store tells
// one by asserting dataset.Keeper, and would hold the whole download of a
// source whose Keep had drifted from it, so Matched lists each through this.
type keeping interface {
	Source
	dataset.Keeper
}

// kept is keepers as the sources they are.
func kept(keepers ...keeping) []Source {
	out := make([]Source, 0, len(keepers))
	for _, k := range keepers {
		out = append(out, k)
	}
	return out
}

// keepers is each of keeping as the dataset it is.
func keepers(keeping ...dataset.Keeper) []dataset.Dataset {
	out := make([]dataset.Dataset, 0, len(keeping))
	for _, k := range keeping {
		out = append(out, k)
	}
	return out
}

// Datasets is sources as the datasets they are, for what reads or installs
// any dataset.
func Datasets(sources []Source) []dataset.Dataset {
	out := make([]dataset.Dataset, 0, len(sources))
	for _, s := range sources {
		out = append(out, s)
	}
	return out
}

// ForHost is a run that reads this process's store, with the datasets owatch
// knows, now.
func ForHost() *Run { return New(store.ForReading, Known(), time.Now()) }

// New is a run that opens its store with open, with known the datasets it may
// install, at now.
func New(open Opener, known []dataset.Dataset, now time.Time) *Run {
	return &Run{open: open, known: known, now: now}
}

// Open is the run's store, opened for host the first time it is asked for and
// kept for the rest of the run, so an elevated run installs the operator's
// datasets once and Operator can say what it did.
func (r *Run) Open(ctx context.Context, host *osfingerprint.OSInfo) (store.Store, error) {
	if !r.opened {
		r.store, r.adoption, r.err = r.open(ctx, r.known, host, r.now)
		r.operator = operatorOf(r.adoption)
		r.opened = true
	}
	return r.store, r.err
}

// Operator is what the run, elevated, did with the operator's datasets on
// opening its store: which it installed, which it left alone and why, and
// what to run. It is nil when there is nothing to say, as for a run that is
// not elevated, found nothing newer, or never opened its store.
func (r *Run) Operator() *dataset.Operator { return r.operator }

// ElevatedHelp is what the help of a command that reads datasets says of an
// elevated run, so every such command says it alike.
const ElevatedHelp = `Run as root or from an elevated terminal, the command reads the protected
store, and first installs there what the account behind the run holds newer,
as owatch data status does. The report says what was installed and what was
left alone and why: at the head of its text, under operator in JSON and YAML,
and in the results browser's Datasets tab, whose name is drawn in orange when
something needs doing.`

// Carried is the route by which datasets reach host when it has no network:
// a refresh for host on a host with one, into a directory carried here and
// imported. Every command that sends the operator there words it here, so a
// refresh that could not connect and a run that does not hold its datasets
// say it alike. A host its target cannot name, or one not identified, is
// pointed to the Target line owatch osinfo prints.
func Carried(host *osfingerprint.OSInfo) string {
	forHost := "<the Target line owatch osinfo prints here>"
	if host != nil {
		if target := host.Target(); target != "" {
			forHost = strconv.Quote(target)
		}
	}
	return "On a host with no network, run owatch data refresh --to <directory> --for " + forHost +
		" on a host with one, and owatch data import <directory> here"
}

// AskHelp is what the help of a command that reads datasets says of the
// question it asks before it starts, so every such command says it alike.
const AskHelp = `Before it collects anything, the command checks the datasets it reads, each
judged from its manifest and the size of its data without reading the data. On
a terminal, it names each that is not held or cannot be used, with what the run
would lack without it, and asks whether to go on before it asks anything else;
anything but y ends it with what to run to get them, and no flag answers it.
With no terminal it goes on and says in one line on standard error what it goes
without.`

// noOperatorAdvice is what an elevated run with no one behind it is told,
// since it has no account's store to install from and never fetches itself.
const noOperatorAdvice = "No account is behind this elevated run, so no dataset was installed from one. " +
	"Fetch as an ordinary account with owatch data refresh --to <directory>, then run owatch data import <directory> here."

// operatorOf is what a report says of adoption, or nil when it says nothing.
func operatorOf(a store.Adoption) *dataset.Operator {
	if a.NoOperator {
		return &dataset.Operator{Advice: noOperatorAdvice}
	}
	o := dataset.Operator{Store: a.From}
	for _, outcome := range a.Outcomes {
		switch {
		case outcome.Result == store.Installed:
			o.Installed = append(o.Installed, outcome.ID)
		case outcome.NeedsAttention():
			o.Refused = append(o.Refused, dataset.Refusal{ID: outcome.ID, Reason: outcome.Reason})
		}
	}
	switch {
	case len(o.Refused) > 0:
		o.Advice = "To install what was not installed, as a deliberate act, run owatch data import " + a.From
	case len(o.Installed) == 0:
		return nil
	}
	return &o
}

// Read reads d for host from the run's store with consume, which gives the
// facts of the data it read, and says what was read or why nothing was. A
// store that cannot be opened, a dataset that is not held, and one whose data
// consume refuses are each a reason with what to run, never an error of the
// module reading it.
func (r *Run) Read(ctx context.Context, d dataset.Dataset, host *osfingerprint.OSInfo, consume func(io.Reader) (dataset.Facts, error)) dataset.Use {
	var facts dataset.Facts
	return r.used(ctx, d, host, &facts, func() (dataset.Manifest, error) {
		return r.store.Read(d, r.now, func(data io.Reader) (err error) {
			facts, err = consume(data)
			return err
		})
	})
}

// ReadPart is Read for a dataset kept in blocks, of which consume reads
// some: it is given the data, the place of its index, and the index, as the
// store's ReadPart gives them.
func (r *Run) ReadPart(ctx context.Context, d dataset.Dataset, host *osfingerprint.OSInfo, consume func(data io.ReaderAt, at int64, index []byte) (dataset.Facts, error)) dataset.Use {
	var facts dataset.Facts
	return r.used(ctx, d, host, &facts, func() (dataset.Manifest, error) {
		return r.store.ReadPart(d, r.now, func(data io.ReaderAt, at int64, index []byte) (err error) {
			facts, err = consume(data, at, index)
			return err
		})
	})
}

// used is what read read of d for host, which gives the manifest of the
// data and sets facts, or why nothing was read, as Read states it.
func (r *Run) used(ctx context.Context, d dataset.Dataset, host *osfingerprint.OSInfo, facts *dataset.Facts, read func() (dataset.Manifest, error)) dataset.Use {
	notDone := func(reason string) dataset.Use {
		return dataset.Use{Provenance: dataset.Provenance{ID: d.ID()}, NotDone: reason}
	}
	if _, err := r.Open(ctx, host); err != nil {
		return notDone("the dataset store could not be read: " + err.Error())
	}
	manifest, err := read()
	switch {
	case errors.Is(err, store.ErrNotHeld):
		return notDone(fmt.Sprintf("%s is not held; fetch it with owatch data refresh, or install it with owatch data import", d.ID()))
	case err != nil:
		return notDone(fmt.Sprintf("%s cannot be used: %s; fetch it again with owatch data refresh", d.ID(), strings.TrimSpace(err.Error())))
	}
	return dataset.Use{Provenance: dataset.ProvenanceOf(d.ID(), manifest, *facts, r.now)}
}

// Exploited is CISA's catalog of known-exploited vulnerabilities as the run
// read it for host, read once however often it is asked for: its index, empty
// when it was not read, and what was read or why nothing was.
func (r *Run) Exploited(ctx context.Context, host *osfingerprint.OSInfo) (kev.Index, dataset.Use) {
	if !r.exploitedRead {
		catalog := kev.Catalog{}
		r.exploitedUse = r.Read(ctx, catalog, host, func(data io.Reader) (facts dataset.Facts, err error) {
			r.exploited, facts, err = catalog.Read(data, host)
			return facts, err
		})
		if r.exploitedUse.NotDone != "" {
			r.exploited = kev.Index{}
		}
		r.exploitedRead = true
	}
	return r.exploited, r.exploitedUse
}

// noReleases is why nothing is stated of the support of a system no record
// of releases owatch reads names.
const noReleases = "no dataset owatch knows states the releases of this system"

// Support is what the run's datasets state of the support of host's release:
// endoflife.date's record of it, with its vendor's own record where the
// vendor publishes one and the run holds it, or what the host's own product
// states where no vendor's record is read, and what was read of each; or
// why nothing is stated, as a record not held or one that names no release
// of host.
func (r *Run) Support(ctx context.Context, host *osfingerprint.OSInfo) *osfingerprint.Support {
	releases, vendor := lifecycle.Releases{}, lifecycle.Vendor{}
	if !releases.AppliesTo(host) {
		return &osfingerprint.Support{NotStated: noReleases}
	}
	var release lifecycle.Release
	read := r.Read(ctx, releases, host, func(data io.Reader) (facts dataset.Facts, err error) {
		release, facts, err = releases.Read(data, host)
		return facts, err
	})
	if read.NotDone != "" {
		return &osfingerprint.Support{NotStated: read.NotDone}
	}
	lines := read.Lines()
	var own lifecycle.VendorRelease
	if vendor.AppliesTo(host) {
		read := r.Read(ctx, vendor, host, func(data io.Reader) (facts dataset.Facts, err error) {
			own, facts, err = vendor.Read(data, host)
			return facts, err
		})
		lines = append(lines, read.Lines()...)
	} else if stated, ok := lifecycle.HostStates(host); ok {
		own = stated
	}
	support := lifecycle.Statement(release, own, r.now)
	support.Datasets = lines
	return &support
}

// SupportReads is what Support reads, of which a host reads those that
// apply to it.
func SupportReads(*osfingerprint.OSInfo) []dataset.Dataset {
	return []dataset.Dataset{lifecycle.Releases{}, lifecycle.Vendor{}}
}

// Catalog is the catalog of known-exploited vulnerabilities, which Exploited
// reads, as a run that consults it names it among the datasets it reads.
func Catalog() dataset.Dataset { return kev.Catalog{} }

// ErrDeclined is a run the operator chose not to start without the datasets
// it does not hold. The error that carries it says what to run to get them.
var ErrDeclined = errors.New("run canceled: datasets it reads are not held")

// Gap is a dataset a run reads that its store cannot give it: the dataset,
// what the run lacks without it, and why it cannot be read.
type Gap struct {
	ID, Gives, Reason string
}

// String is the gap as the question before a run names it.
func (g Gap) String() string {
	return fmt.Sprintf("%s (%s): %s", g.ID, g.Gives, g.Reason)
}

// missing is what of needed, the datasets a run reads, the run's store cannot
// give it for host, each named once in the order needed first gives it. It
// opens the store as a read does, so an elevated run has installed what the
// operator holds newer before it is judged, and judges each dataset that
// applies to host as a read would before reading its data, without reading
// any. A dataset that does not apply to host is not read, and is no gap.
func (r *Run) missing(ctx context.Context, host *osfingerprint.OSInfo, needed []dataset.Dataset) []Gap {
	var gaps []Gap
	seen := make(map[string]bool, len(needed))
	for _, d := range needed {
		if seen[d.ID()] || !d.AppliesTo(host) {
			continue
		}
		seen[d.ID()] = true
		if reason := r.unreadable(ctx, d, host); reason != "" {
			gaps = append(gaps, Gap{ID: d.ID(), Gives: d.Gives(), Reason: reason})
		}
	}
	return gaps
}

// unreadable is why d cannot be read for host from the run's store, or
// nothing when it can.
func (r *Run) unreadable(ctx context.Context, d dataset.Dataset, host *osfingerprint.OSInfo) string {
	if _, err := r.Open(ctx, host); err != nil {
		return "the dataset store could not be read: " + err.Error()
	}
	switch err := r.store.Usable(d, r.now); {
	case errors.Is(err, store.ErrNotHeld):
		return "not held"
	case err != nil:
		return "cannot be used: " + strings.TrimSpace(err.Error())
	}
	return ""
}

// Reads is what a run reads for host: the datasets each part of it would
// read, which for some depend on the host's distribution.
type Reads func(host *osfingerprint.OSInfo) []dataset.Dataset

// Ask settles, before anything of a run is collected, whether the run goes on
// without the datasets it reads that it cannot read here, so it learns at its
// start, not in its report, what it would go without. No flag answers it: a
// flag given to answer another question would hide this one. A run that reads
// no dataset, reads nil, goes on, and nothing is judged and the host is not
// identified. Otherwise the host is identified as its fingerprint
// reads it, or taken as unknown when it cannot be, so only the datasets that
// apply to every host are judged and the module that reads the fingerprint
// reports why; the datasets are judged as missing does, and the run settles
// as settle does.
func (r *Run) Ask(ctx context.Context, reads Reads, interactive bool, in io.Reader, out io.Writer) error {
	if reads == nil {
		return nil
	}
	host, err := osfingerprint.GetOSFingerprint(ctx)
	if err != nil {
		host = nil
	}
	return r.settle(ctx, r.missing(ctx, host, reads(host)), host, interactive, in, out)
}

// settle is whether a run goes on without gaps. With none it goes on. With no
// one at the terminal to answer, it goes on and says on out, in one line, what
// it goes without, since the report then says what was not read and a script
// is not stopped. Otherwise it names each gap and asks; anything but yes is
// ErrDeclined with what to run for host.
func (r *Run) settle(ctx context.Context, gaps []Gap, host *osfingerprint.OSInfo, interactive bool, in io.Reader, out io.Writer) error {
	if len(gaps) == 0 {
		return nil
	}
	named := make([]string, len(gaps))
	for i, g := range gaps {
		named[i] = render.HostText(g.String())
	}
	if !interactive {
		_, err := fmt.Fprintln(out, "This run goes without "+strings.Join(named, "; ")+"; its report says what was not read.")
		return err
	}
	if _, err := fmt.Fprintln(out, "This run reads datasets it cannot read here, and would go without what they give:\n  "+strings.Join(named, "\n  ")); err != nil {
		return err
	}
	switch ok, err := render.Confirm(in, out, "Continue without them?"); {
	case err != nil:
		return err
	case !ok:
		return fmt.Errorf("%w. %s", ErrDeclined, r.ToFetch(ctx, host))
	}
	return nil
}

// ToFetch is what to run for host to hold what a run reads: a refresh by the
// account behind the run, and the route for a host with no network. An
// elevated run is told to refresh as the account behind it and install what
// that fetched, since an elevated run never fetches, and one with no account
// behind it is told how datasets reach the host. It opens the run's store if
// nothing has, since what it says rests on what opening the store did, and
// names a store that cannot be opened first.
func (r *Run) ToFetch(ctx context.Context, host *osfingerprint.OSInfo) string {
	if _, err := r.Open(ctx, host); err != nil {
		return "The dataset store could not be read: " + err.Error() + ". Run owatch data refresh. " + Carried(host) + "."
	}
	switch {
	case r.adoption.NoOperator:
		return noOperatorAdvice
	case r.adoption.From != "":
		return "As the account whose store is " + r.adoption.From + ", not elevated, run owatch data refresh, " +
			"then run owatch data status elevated to install what it fetched. " + Carried(host) + "."
	}
	return "Run owatch data refresh. " + Carried(host) + "."
}
