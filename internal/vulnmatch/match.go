// internal/vulnmatch/match.go

// Package vulnmatch matches the packages installed on a host against a
// distribution's security records, and states what it found: which packages
// are affected by which CVEs, with the version that fixes each or none, which
// it could not judge and why, and which no record covers. A package is never
// called clean: one no record names is not covered, which is not the same.
package vulnmatch

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"github.com/papa0four/orkowatch/internal/apptie"
	"github.com/papa0four/orkowatch/internal/pkgversion"
	"github.com/papa0four/orkowatch/internal/softwarelist"
	"github.com/papa0four/orkowatch/internal/vulnrecord"
)

// moduleMarks are what the release of a package built for a module stream
// holds: .module_el on AlmaLinux and .module+el on Rocky Linux and Red Hat,
// as in 1:20.20.2-1.module_el9.7.0+226+88d36870. The records of several
// streams name one package, and those of a source that states no stream do
// not say which stream each fix is for.
var moduleMarks = []string{".module_el", ".module+el"}

// Matcher matches one manager's installed packages, and the units of the
// host's system, against records given one at a time, so the records are
// never held together. A unit of the system may be of another manager than
// the packages, as a kernel no package installs is, and is then ordered as
// its own manager orders versions and judged by that manager's records alone.
// An installed application is a package of any match, in its own order, and
// is judged by the records that name a vendor and product it is.
type Matcher struct {
	manager   string
	combining vulnrecord.Combining
	installed map[string][]*unit
	bySource  map[string][]*unit
	pairs     map[pairKey]*pair

	// byProduct is the applications by each product name they answer to,
	// as apptie.Fold leaves it, and ofSystem how many applications given
	// are the system's own and so not held.
	byProduct map[string][]*unit
	ofSystem  int

	// running is the release of the kernel the host runs, as uname -r names
	// it, empty when the match judges no kernel.
	running string
}

// noRecord is why a unit of the host's system no record names was not judged.
const noRecord = "no record names it"

// unit is a package as the records name it, at one installed version: the
// source package on dpkg and apk, whose records name sources, and the binary
// package on rpm, whose records name binaries. A unit of the host's system is
// held apart from a package of the same name and version. A unit is of the
// manager whose records name it, and its versions are ordered as that manager
// orders them. module is the module and stream its package is built for,
// where its manager states one.
type unit struct {
	manager  string
	compare  pkgversion.Compare
	name     string
	version  string
	module   string
	binaries []string
	covered  bool
	system   bool

	// kernel is the release, as uname -r names it, of the Linux kernel an
	// entry of the unit installs.
	kernel string

	// names are what an application answers to, stated its entry's own
	// version where version is the one its name states, and tied each
	// vendor and product a record named that it is.
	names  apptie.Names
	stated string
	tied   []Tie
}

// asSystem is u as a view lists a unit of the host's system: not judged when
// no record names it, the running kernel when it installs the kernel the
// host runs, and with the order its versions were compared in when that is
// not the packages'.
func (m *Matcher) asSystem(u *unit) System {
	s := System{Name: u.name, Installed: u.version, Kernel: u.kernel, Running: u.kernel != "" && u.kernel == m.running}
	if u.manager != m.manager {
		s.Order = u.manager
	}
	if !u.covered {
		s.NotJudged = noRecord
	}
	return s
}

// pairKey is one vulnerability and one installed unit.
type pairKey struct {
	id      string
	manager string
	name    string
	version string
	system  bool
}

// pair is what every record naming one vulnerability and one unit said, its
// fixed versions held by the terms each is published under, those of them
// its records give without stating a module stream, combined as the
// source of its records states, each text its records state of the
// vulnerability once, the detail they state of it together, and each
// publisher that states it is exploited.
type pair struct {
	combining    vulnrecord.Combining
	judgments    []judgment
	fixes        map[vulnrecord.Terms][]string
	unstreamed   map[vulnrecord.Terms][]string
	records      []string
	advisories   []Advisory
	descriptions []Description
	detail       vulnrecord.Detail
	exploitedPer []string
	severity     []vulnrecord.Score
	ratings      []string
	err          string
}

// New returns a matcher of the packages in entries that manager installed,
// and of the units of the host's system in systems, whose records of one
// vulnerability combine as combining states. A system unit is judged as a
// package is and kept apart from the packages, so the system is never counted
// as one of them; an installed package named as a system unit at its version,
// as Ubuntu's kernel modules are named as the kernel built from their source,
// is part of that unit, so the two are not judged twice. Every kernel a
// package installs is a system unit, and running is the release of the one
// the host runs, empty when systems holds no kernel. A manager whose version
// order is not known cannot be matched, and a system unit of such a manager
// is refused, since its version cannot be ordered; one of a manager other
// than the packages' is held in its own order. An application in entries is
// held whatever manager is, since no manager installed it.
func New(manager string, combining vulnrecord.Combining, entries, systems []softwarelist.SoftwareEntry, running string) (*Matcher, error) {
	compare, ok := pkgversion.For(manager)
	if !ok {
		return nil, fmt.Errorf("no version order is known for packages of %q", manager)
	}
	m := &Matcher{manager: manager, combining: combining, installed: map[string][]*unit{}, bySource: map[string][]*unit{}, pairs: map[pairKey]*pair{},
		byProduct: map[string][]*unit{}, running: running}
	for _, e := range systems {
		own, ok := pkgversion.For(e.Manager)
		if !ok {
			return nil, fmt.Errorf("no version order is known for the system unit %q, of %q", e.Name, e.Manager)
		}
		m.include(e, true, own)
	}
	for _, e := range entries {
		switch e.Manager {
		case softwarelist.ManagerApplication:
			m.includeApplication(e)
		case manager:
			m.include(e, false, compare)
		}
	}
	return m, nil
}

// includeApplication adds e, an application, as a unit named as e is, unless
// it is the system's own, which is counted. Entries of one name and version
// are one unit, with the names of the first. The unit is found by each
// product name it answers to.
func (m *Matcher) includeApplication(e softwarelist.SoftwareEntry) {
	names := apptie.Of(e)
	if names.System {
		m.ofSystem++
		return
	}
	version := comparedVersion(names.Version, e.Version)
	if slices.ContainsFunc(m.installed[e.Name], func(u *unit) bool {
		return u.manager == e.Manager && u.version == version && !u.system
	}) {
		return
	}
	u := &unit{manager: e.Manager, compare: pkgversion.Application, name: e.Name, version: version, names: names}
	if e.Version != version {
		u.stated = e.Version
	}
	m.installed[e.Name] = append(m.installed[e.Name], u)
	for _, product := range names.Products() {
		m.byProduct[product] = append(m.byProduct[product], u)
	}
}

// comparedVersion is the version an application is compared by, of the one
// its name states and its entry's own. The entry's is compared where the
// name states none or the entry's begins with the name's numbers, being the
// fuller: 4.8.03928 for a name that states 4.8. Otherwise the name's is,
// since the entry's is of another numbering than the vendor's releases, as
// 3.12.3150.0 is for Python 3.12.3.
func comparedVersion(named, own string) string {
	if named == "" || own == named || strings.HasPrefix(own, named+".") {
		return own
	}
	return named
}

// include adds e to the unit it is named as: a unit of the host's system when
// system is set or a system unit of e's name and version is held, an
// installed package otherwise. A unit names the installed packages that are
// part of it, so a system unit that is no installed package, as Windows at
// its build, names none. The unit is of e's manager, whose order compare is.
func (m *Matcher) include(e softwarelist.SoftwareEntry, system bool, compare pkgversion.Compare) {
	name, version := e.Named()
	at := slices.IndexFunc(m.installed[name], func(u *unit) bool {
		return u.manager == e.Manager && u.version == version && (u.system || !system)
	})
	if at < 0 {
		m.installed[name] = append(m.installed[name], &unit{manager: e.Manager, compare: compare, name: name, version: version, module: e.Module, system: system})
		at = len(m.installed[name]) - 1
	}
	u := m.installed[name][at]
	if !system && !slices.Contains(u.binaries, e.Name) {
		u.binaries = append(u.binaries, e.Name)
	}
	if e.Kernel != "" {
		u.kernel = e.Kernel
	}
	if e.Source != "" && !slices.Contains(m.bySource[e.Source], u) {
		m.bySource[e.Source] = append(m.bySource[e.Source], u)
	}
}

// Add judges one record of the matcher's own manager against the installed
// packages it names: those of the name, or for a package named as a source,
// each installed package built from it.
func (m *Matcher) Add(r vulnrecord.Record) error {
	return m.add(ownDataset, m.manager, m.combining, r)
}

// From is Add for the records of the dataset id, a source of manager's
// packages, which combine as combining states: each is judged against the
// units of that manager alone, so a record never judges a unit of another
// manager that has its package's name.
func (m *Matcher) From(id, manager string, combining vulnrecord.Combining) func(vulnrecord.Record) error {
	return func(r vulnrecord.Record) error { return m.add(id, manager, combining, r) }
}

// ownDataset names, among a match's records, the dataset the match is of,
// whose records Add gives; From names any other by its identifier.
const ownDataset = ""

// add judges r, a record of the dataset of, a source of manager's packages
// whose records combine as combining states, against the units of manager
// it names.
func (m *Matcher) add(of, manager string, combining vulnrecord.Combining, r vulnrecord.Record) error {
	ids := r.Vulnerabilities
	if len(ids) == 0 {
		ids = []string{r.ID}
	}
	for _, a := range r.Affected {
		for _, u := range m.named(a) {
			if u.manager != manager || !u.is(a) {
				continue
			}
			u.covered = true
			j, err := judge(u.version, a.Ranges, u.compare)
			j.claim, j.terms = r.Claim, a.Terms
			for _, id := range ids {
				m.pair(pairKey{id: id, manager: u.manager, name: u.name, version: u.version, system: u.system}, combining).note(of, id, r, a, j, err)
			}
		}
	}
	return nil
}

// named are the units a names: those of its name, for a package named as a
// source each installed package built from it, and for a product of a vendor
// the applications that answer to its name.
func (m *Matcher) named(a vulnrecord.Affected) []*unit {
	switch {
	case a.Vendor != "":
		return m.byProduct[apptie.Fold(a.Package)]
	case a.Source:
		return m.bySource[a.Package]
	}
	return m.installed[a.Package]
}

// is reports whether u is what a names, which a unit a names by its package
// is unless a states a module stream u is not built for or text the release
// of u's version does not hold, and an application is where its names
// confirm a's vendor; the vendor and product are then noted as tied to it,
// once.
func (u *unit) is(a vulnrecord.Affected) bool {
	switch {
	case a.Module != "" && a.Module != u.module:
		return false
	case a.ReleaseHolds != "" && !strings.Contains(u.version[strings.LastIndexByte(u.version, '-')+1:], a.ReleaseHolds):
		return false
	case a.Vendor == "":
		return true
	}
	by, tied := u.names.Tied(a.Vendor, a.Package)
	if tie := (Tie{Vendor: a.Vendor, Product: a.Package, By: by}); tied && !slices.Contains(u.tied, tie) {
		u.tied = append(u.tied, tie)
	}
	return tied
}

// note records what r, a record of the dataset of, said of the pair of the
// vulnerability id through its package a: the record, with what it states of
// it as its own, the word it marks a with among them, and the product of a
// fix where a's ecosystem is one, the text it states of the vulnerability,
// and its judgment, fixed versions, and scores, or that the versions could
// not be compared. A record whose ranges the version is outside says nothing
// of it, as an advisory of another repository's builds or another kernel
// series, so it is not noted: it neither names the vulnerability of the
// pair nor rates it.
func (p *pair) note(of, id string, r vulnrecord.Record, a vulnrecord.Affected, j judgment, err error) {
	if err == nil && j.verdict == outside {
		return
	}
	if !slices.Contains(p.records, r.ID) {
		p.records = append(p.records, r.ID)
		p.advisories = append(p.advisories, Advisory{ID: r.ID, Address: r.Advisory, Severity: placedBy(r.Scores, ratingOf(r)), References: r.References})
		p.describe(of, id, r)
		p.detail.Add(r.Detail)
		if r.ExploitedPer != "" {
			p.exploitedPer = appendNew(p.exploitedPer, r.ExploitedPer)
		}
	}
	own := &p.advisories[slices.Index(p.records, r.ID)]
	if own.Marked == "" {
		own.Marked, own.MarkedBy = a.Marked, a.MarkedBy
	}
	if err != nil {
		p.err = cmp.Or(p.err, err.Error())
		return
	}
	fixes := fixedIn(a.Ranges)
	own.Fixed = appendNew(own.Fixed, fixes...)
	if len(fixes) > 0 {
		own.addProduct(a.Ecosystem, fixes, needsOf(a))
		if !a.ByProduct {
			own.releaseOwn = appendNew(own.releaseOwn, a.Ecosystem)
		}
	}
	for _, s := range r.Scores {
		if !slices.Contains(own.Scores, s) {
			own.Scores = append(own.Scores, s)
		}
	}
	p.judgments = append(p.judgments, j)
	if p.fixes == nil {
		p.fixes = map[vulnrecord.Terms][]string{}
	}
	p.fixes[a.Terms] = appendNew(p.fixes[a.Terms], fixes...)
	p.noteUnstreamed(a, j, fixes)
	if r.Rating != "" {
		p.ratings = appendNew(p.ratings, r.Rating)
	}
	for _, s := range r.Scores {
		if !slices.Contains(p.severity, s) {
			p.severity = append(p.severity, s)
		}
	}
}

// describe notes the text r, a record of the dataset of, states of the
// vulnerability id: each of its own of that vulnerability where it states
// them of each, and the record's otherwise. A text another record of the
// pair states names r beside that record, so a text is held once however
// many state it, with the address of the first of them that gives one, the
// text's own before its record's advisory; a text no other states is held as
// its own, so records that differ are each shown.
func (p *pair) describe(of, id string, r vulnrecord.Record) {
	texts, ok := r.Described[id]
	if !ok {
		texts = []vulnrecord.Text{r.Description}
	}
	for _, text := range texts {
		if text.Text == "" {
			continue
		}
		at := slices.IndexFunc(p.descriptions, func(d Description) bool { return d.Text == text.Text && d.Cut == text.Cut })
		if at < 0 {
			p.descriptions = append(p.descriptions, Description{Text: text.Text, Cut: text.Cut, of: of})
			at = len(p.descriptions) - 1
		}
		d := &p.descriptions[at]
		d.Records = append(d.Records, r.ID)
		d.Address = cmp.Or(d.Address, text.Address, r.Advisory)
	}
}

// addProduct notes fixed as published for product, each version once, with
// what a fix there needs.
func (a *Advisory) addProduct(product string, fixed []string, needs string) {
	at := slices.IndexFunc(a.Products, func(p ProductFix) bool { return p.Product == product })
	if at < 0 {
		a.Products = append(a.Products, ProductFix{Product: product, Needs: needs})
		at = len(a.Products) - 1
	}
	a.Products[at].Fixed = appendNew(a.Products[at].Fixed, fixed...)
}

// shown is advisories as every view shows them: each with the release's own
// streams it was noted with kept only for the versions a product of the
// release publishes as well, in that record or another of the same
// vulnerability, so a fix the release carries is named with the release
// beside the product that also publishes it, whichever record names each, and
// a fix no product publishes names neither.
func shown(advisories []Advisory) []Advisory {
	var named []string
	for _, a := range advisories {
		for _, p := range a.Products {
			if !slices.Contains(a.releaseOwn, p.Product) {
				named = appendNew(named, p.Fixed...)
			}
		}
	}
	out := make([]Advisory, len(advisories))
	for i, a := range advisories {
		out[i] = a
		out[i].releaseOwn = nil
		if len(a.releaseOwn) == 0 {
			continue
		}
		out[i].Products = nil
		for _, p := range a.Products {
			if slices.Contains(a.releaseOwn, p.Product) {
				p.Fixed = slices.DeleteFunc(slices.Clone(p.Fixed), func(v string) bool { return !slices.Contains(named, v) })
			}
			if len(p.Fixed) > 0 {
				out[i].Products = append(out[i].Products, p)
			}
		}
	}
	return out
}

// The needs of a fix whose source gives no words of its own on its terms.
const (
	needsSubscription = "a subscription"
	needsUnstated     = "terms not stated by its vendor"
	needsUpstream     = "upstream"
	needsNotReleased  = "not released for this edition"
)

// needsOf is what a fix published for a's product needs, as a view states
// it: nothing where the release's repositories carry it, the words of its
// terms where they are not stated, upstream, or not released for the host's
// edition, and for a subscription the source's own words where it gives
// them.
func needsOf(a vulnrecord.Affected) string {
	switch a.Terms {
	case vulnrecord.Carried:
		return ""
	case vulnrecord.Unstated:
		return needsUnstated
	case vulnrecord.Upstream:
		return needsUpstream
	case vulnrecord.NotReleased:
		return needsNotReleased
	}
	return cmp.Or(a.Needs, needsSubscription)
}

// ratingOf is r's rating as severityOf reads ratings, or none.
func ratingOf(r vulnrecord.Record) []string {
	if r.Rating == "" {
		return nil
	}
	return []string{r.Rating}
}

// noteUnstreamed holds, of the fixes a gives, those that state no module
// stream, under a's terms. Where any range holding a version affects it,
// only a module build whose range holds the version, as j judged it, is
// held: a fix that is no module build judges a module build by its range
// as it does any version, and a version past a fix's range is not affected
// by it whatever stream the fix is of.
func (p *pair) noteUnstreamed(a vulnrecord.Affected, j judgment, fixes []string) {
	if a.Module != "" {
		return
	}
	if p.combining == vulnrecord.AnyRange {
		fixes = slices.DeleteFunc(slices.Clone(fixes), func(fix string) bool { return j.verdict != inside || !isModuleBuild(fix) })
	}
	if p.unstreamed == nil {
		p.unstreamed = map[vulnrecord.Terms][]string{}
	}
	p.unstreamed[a.Terms] = appendNew(p.unstreamed[a.Terms], fixes...)
}

// unstreamedFixes are p's fixed versions of the first terms fixStatuses
// names that any record gives one under, those decide fixes a version at,
// that its records give without stating a module stream: a module build is
// judged by them alone, since a fix published for another product, as a
// support stream, says which product it is for, and one a record states the
// build's own stream of is that stream's, where several of one terms that
// state none do not say which module stream each is for. Where the lowest
// fix clearing a version settles it, a fix that is no module build is held
// too, since it would clear a build of another stream.
func (p *pair) unstreamedFixes() []string {
	for _, f := range fixStatuses {
		if len(p.fixes[f.terms]) > 0 {
			return p.unstreamed[f.terms]
		}
	}
	return nil
}

// streamUnknown is why version, a module build, is not judged by p's fixes
// that state no module stream, or nothing where it is judged. Where any
// range holding a version affects it, one such fix whose range holds the
// version is enough, since its range would judge a build of any stream.
// Where the lowest fix clearing a
// version settles it, a source that states no stream gives one fix of a
// release's module, and more than one does not say which is the build's.
func (p *pair) streamUnknown(version string) string {
	fixes := p.unstreamedFixes()
	allowed := 1
	if p.combining == vulnrecord.AnyRange {
		allowed = 0
	}
	switch {
	case !isModuleBuild(version) || len(fixes) <= allowed:
		return ""
	case len(fixes) == 1:
		return "a module build, and a record gives a fixed version without saying which module stream it is for"
	}
	return fmt.Sprintf("a module build, and the records give %d fixed versions without saying which module stream each is for", len(fixes))
}

// pair returns the pair of key, made when it is new, its records combining
// as combining states.
func (m *Matcher) pair(key pairKey, combining vulnrecord.Combining) *pair {
	p, ok := m.pairs[key]
	if !ok {
		p = &pair{combining: combining}
		m.pairs[key] = p
	}
	return p
}

// Result is what the records given said of the installed packages. For each
// vulnerability and package, a record whose fix is installed clears it: a
// package at or above the lowest fixed version any record gives is not
// affected. Otherwise one in a range of a record is affected, with the lowest
// fixed version above it, or unfixed when no record gives one. A version that
// cannot be ordered, and a module build whose records give more than one
// fixed version without stating its stream, are not matched, with the
// reason. The host's system is listed ahead of the packages and is not
// counted as one. An application no record was tied to is named as not
// mapped.
func (m *Matcher) Result() View {
	v := m.held()
	affected := map[unitKey]*PackageMatches{}
	for key, p := range m.pairs {
		switch {
		case p.err != "":
			v.NotMatched = append(v.NotMatched, NotMatched{ID: key.id, Package: key.name, Installed: key.version, System: key.system, Reason: "the versions cannot be compared: " + p.err})
		case p.streamUnknown(key.version) != "":
			v.NotMatched = append(v.NotMatched, NotMatched{ID: key.id, Package: key.name, Installed: key.version, System: key.system, Reason: p.streamUnknown(key.version)})
		default:
			found, ok, err := m.decide(key, p)
			switch {
			case err != nil:
				v.NotMatched = append(v.NotMatched, NotMatched{ID: key.id, Package: key.name, Installed: key.version, System: key.system, Reason: "the versions cannot be compared: " + err.Error()})
			case ok:
				m.packageOf(affected, key).Vulnerabilities = append(m.packageOf(affected, key).Vulnerabilities, found)
			}
		}
	}
	for _, pkg := range affected {
		slices.SortFunc(pkg.Vulnerabilities, vulnerabilityOrder)
		v.Packages = append(v.Packages, *pkg)
	}
	m.markNewer(&v, affected)
	slices.SortFunc(v.Packages, func(a, b PackageMatches) int {
		return cmp.Or(systemFirst(a.System, b.System), strings.Compare(a.Package, b.Package), strings.Compare(a.Installed, b.Installed), strings.Compare(a.Order, b.Order))
	})
	slices.SortFunc(v.NotMatched, func(a, b NotMatched) int {
		return cmp.Or(systemFirst(a.System, b.System), strings.Compare(a.Package, b.Package), strings.Compare(a.Installed, b.Installed), strings.Compare(a.ID, b.ID), strings.Compare(a.Reason, b.Reason))
	})
	slices.SortFunc(v.Systems, func(a, b System) int {
		return cmp.Or(strings.Compare(a.Name, b.Name), strings.Compare(a.Installed, b.Installed), strings.Compare(a.Order, b.Order))
	})
	v.count()
	return v
}

// held is the view of the units the matcher holds, before any is judged:
// the units of the host's system, how many packages are installed and how
// many of them no record names, and each application among those, which is
// one no record was tied to.
func (m *Matcher) held() View {
	v := View{Order: m.manager, Packages: []PackageMatches{}, OfSystem: m.ofSystem}
	for _, units := range m.installed {
		for _, u := range units {
			switch {
			case u.system:
				v.Systems = append(v.Systems, m.asSystem(u))
				continue
			case !u.covered && u.manager == softwarelist.ManagerApplication:
				v.NotMapped = append(v.NotMapped, Unmapped{Package: u.name, Installed: u.version})
				fallthrough
			case !u.covered:
				v.NotCovered++
			}
			v.Installed++
		}
	}
	slices.SortFunc(v.NotMapped, func(a, b Unmapped) int {
		return cmp.Or(strings.Compare(a.Package, b.Package), strings.Compare(a.Installed, b.Installed))
	})
	return v
}

// statusOrder puts the vulnerabilities with a fix ahead of the unfixed, a fix
// the release carries first.
var statusOrder = map[string]string{
	StatusFixAvailable: "0", StatusFixSubscription: "1", StatusFixUnstated: "2", StatusFixUpstream: "3", StatusFixNotReleased: "4",
	StatusUnfixed: "5", StatusTracked: "6", StatusUnversioned: "7", StatusUnconfirmed: "8",
}

// fixStatuses are the statuses of a vulnerability with a fix above its
// installed version, by the terms of that fix, in the order decide prefers
// them: one the release's repositories carry, then one a stated
// subscription gives, which says how to get it, then one whose terms are not
// stated, then one published upstream, which reaches the host with no more
// than an update once its builder ships it, then one not released for the
// host's edition, which it cannot get at all.
var fixStatuses = []struct {
	terms  vulnrecord.Terms
	status string
}{
	{vulnrecord.Carried, StatusFixAvailable},
	{vulnrecord.Subscription, StatusFixSubscription},
	{vulnrecord.Unstated, StatusFixUnstated},
	{vulnrecord.Upstream, StatusFixUpstream},
	{vulnrecord.NotReleased, StatusFixNotReleased},
}

// claimStatuses are the statuses of a vulnerability that only records making
// a claim name, in the order decide prefers them: a fix named without a
// version first, since it says a fix exists, then a package named at no
// version, then a tracking bug, which says the least of the package.
var claimStatuses = []struct {
	claim  vulnrecord.Claim
	status string
}{
	{vulnrecord.FixUnversioned, StatusUnversioned},
	{vulnrecord.NoVersion, StatusUnconfirmed},
	{vulnrecord.Tracks, StatusTracked},
}

// vulnerabilityOrder is the one order every view lists vulnerabilities in,
// within a package and across packages. Those known to be exploited come
// first, since a vulnerability exploited now outranks its score; then, in
// each part alike, the surest, since a severity says nothing of a version not
// known to be affected; then the most severe first, the likeliest to be exploited
// first by its EPSS score, one with no score after every one with a score, a
// fix available ahead of the unfixed, and the identifier.
func vulnerabilityOrder(a, b Vulnerability) int {
	known := func(v Vulnerability) int {
		if v.KnownExploited != nil {
			return 0
		}
		return 1
	}
	score := func(v Vulnerability) float64 {
		if v.ExploitPrediction == nil {
			return -1
		}
		return v.ExploitPrediction.Score
	}
	return cmp.Or(
		cmp.Compare(known(a), known(b)),
		cmp.Compare(a.Certainty(), b.Certainty()),
		cmp.Compare(a.Severity.rank(), b.Severity.rank()),
		cmp.Compare(score(b), score(a)),
		strings.Compare(statusOrder[a.Status], statusOrder[b.Status]),
		strings.Compare(a.ID, b.ID))
}

// unitKey is an installed package as the records name it, at one version, or
// a unit of the host's system.
type unitKey struct {
	manager string
	name    string
	version string
	system  bool
}

// packageOf returns the affected package of key in affected, made with the
// binaries built from it when it is new.
func (m *Matcher) packageOf(affected map[unitKey]*PackageMatches, key pairKey) *PackageMatches {
	k := unitKey{manager: key.manager, name: key.name, version: key.version, system: key.system}
	pkg, ok := affected[k]
	if !ok {
		pkg = &PackageMatches{Package: key.name, Installed: key.version, System: key.system}
		if u := m.unit(key); u != nil {
			pkg.Binaries, pkg.Stated, pkg.Tied = u.binaries, u.stated, u.tied
			if !u.system && u.manager != m.manager {
				pkg.Order = u.manager
			}
		}
		affected[k] = pkg
	}
	return pkg
}

// markNewer sets on the running kernel among v's units of the system the
// kernel installed above it, from affected, each unit's vulnerabilities.
func (m *Matcher) markNewer(v *View, affected map[unitKey]*PackageMatches) {
	for i, s := range v.Systems {
		if u := m.unit(pairKey{manager: cmp.Or(s.Order, m.manager), name: s.Name, version: s.Installed, system: true}); u != nil && s.Running {
			v.Systems[i].Newer = m.newerKernel(u, affected, v.NotMatched)
		}
	}
}

// newestAbove is the newest kernel installed under u's name, u itself when
// none is above it. A kernel whose version cannot be ordered against the
// newest found is passed over.
func (m *Matcher) newestAbove(u *unit) *unit {
	kernels := map[string]*unit{}
	var versions []string
	for _, c := range m.installed[u.name] {
		if c.manager == u.manager && c.system && c.kernel != "" {
			kernels[c.version] = c
			versions = append(versions, c.version)
		}
	}
	if newest, ok := kernels[pkgversion.Newest(u.compare, u.version, versions)]; ok {
		return newest
	}
	return u
}

// idsOf is the identifiers of pkg's vulnerabilities, none when pkg is nil.
func idsOf(pkg *PackageMatches) map[string]bool {
	ids := map[string]bool{}
	if pkg != nil {
		for _, found := range pkg.Vulnerabilities {
			ids[found.ID] = true
		}
	}
	return ids
}

// newerKernel is the newest kernel installed beside u, the running kernel,
// under its name and above its version in the manager's order, with the
// vulnerabilities of u that kernel does not have, in the order u lists them;
// or nil when none is installed above it. A kernel whose version cannot be
// ordered against u's is passed over, since it cannot be said to be newer,
// and a vulnerability whose pair with the newer kernel was not matched is not
// counted as fixed, since what it is there is not known.
func (m *Matcher) newerKernel(u *unit, affected map[unitKey]*PackageMatches, notMatched []NotMatched) *NewerKernel {
	newest := m.newestAbove(u)
	if newest == u {
		return nil
	}
	has := idsOf(affected[unitKey{manager: newest.manager, name: newest.name, version: newest.version, system: true}])
	for _, n := range notMatched {
		if n.System && n.Package == newest.name && n.Installed == newest.version {
			has[n.ID] = true
		}
	}
	fixed := []string{}
	if pkg := affected[unitKey{manager: u.manager, name: u.name, version: u.version, system: true}]; pkg != nil {
		for _, found := range pkg.Vulnerabilities {
			if !has[found.ID] {
				fixed = append(fixed, found.ID)
			}
		}
	}
	return &NewerKernel{Installed: newest.version, Fixed: fixed}
}

// decide is the vulnerability the judgments of one pair make, if they make
// one, combined as the source of its records states: under FixClears a record that
// cleared the version settles it, and under AnyRange a record that holds it
// does. A version in a range is fixed at the lowest fix above it of the first
// terms fixStatuses names that any record gives one under. Fixed versions of
// those terms that cannot be ordered among themselves are an error.
func (m *Matcher) decide(key pairKey, p *pair) (Vulnerability, bool, error) {
	above := map[vulnrecord.Terms][]string{}
	in, fixed := false, false
	claimed := map[vulnrecord.Claim]bool{}
	for _, j := range p.judgments {
		switch {
		case j.verdict == cleared && p.combining == vulnrecord.FixClears:
			return Vulnerability{}, false, nil
		case j.verdict == cleared:
			fixed = true
		case j.verdict == inside && j.claim != vulnrecord.Affects:
			claimed[j.claim] = true
		case j.verdict == inside:
			in = true
			above[j.terms] = append(above[j.terms], j.above...)
		}
	}
	if !in {
		// A record that does not say the version is affected says nothing
		// of a version a fix another record gives has reached.
		if fixed {
			return Vulnerability{}, false, nil
		}
		for _, c := range claimStatuses {
			if claimed[c.claim] {
				return p.found(key.id, c.status), true, nil
			}
		}
		return Vulnerability{}, false, nil
	}
	found := p.found(key.id, StatusUnfixed)
	for _, f := range fixStatuses {
		if fixes := above[f.terms]; len(fixes) > 0 {
			lowest, err := lowest(fixes, m.unit(key).compare)
			if err != nil {
				return Vulnerability{}, false, err
			}
			found.Fixed, found.Status = lowest, f.status
			break
		}
	}
	return found, true, nil
}

// found is the vulnerability id as p's records state it, with status, and
// with their detail where they state any.
func (p *pair) found(id, status string) Vulnerability {
	placed, others := severitiesOf(p.severity, p.ratings)
	found := Vulnerability{ID: id, Status: status, Severity: placed, OtherSeverities: others, Scores: p.severity,
		Descriptions: p.descriptions, Records: p.records, Advisories: shown(p.advisories), StatedExploitedBy: p.exploitedPer}
	if !p.detail.Empty() {
		found.Detail = &p.detail
	}
	return found
}

// lowest is the lowest of versions, which holds at least one, in compare's
// order.
func lowest(versions []string, compare pkgversion.Compare) (string, error) {
	low := versions[0]
	for _, v := range versions[1:] {
		at, err := order(v, low, compare)
		if err != nil {
			return "", err
		}
		if at < 0 {
			low = v
		}
	}
	return low, nil
}

// unit returns the installed unit of key.
func (m *Matcher) unit(key pairKey) *unit {
	for _, u := range m.installed[key.name] {
		if u.manager == key.manager && u.version == key.version && u.system == key.system {
			return u
		}
	}
	return nil
}

// systemFirst orders a unit of the host's system ahead of the packages.
func systemFirst(a, b bool) int {
	switch {
	case a == b:
		return 0
	case a:
		return -1
	}
	return 1
}

// isModuleBuild reports whether version is a package built for a module
// stream.
func isModuleBuild(version string) bool {
	return slices.ContainsFunc(moduleMarks, func(mark string) bool { return strings.Contains(version, mark) })
}

// fixedIn lists the fixed versions ranges give: the version of each Before
// bound, which is the version that leaves the range.
func fixedIn(ranges [][]vulnrecord.Bound) []string {
	var fixes []string
	for _, bounds := range ranges {
		for _, b := range bounds {
			if b.Kind == vulnrecord.Before {
				fixes = appendNew(fixes, b.Version)
			}
		}
	}
	return fixes
}

// appendNew appends to list each of values it does not hold.
func appendNew(list []string, values ...string) []string {
	for _, v := range values {
		if !slices.Contains(list, v) {
			list = append(list, v)
		}
	}
	return list
}
