// internal/dataset/osv/record.go

package osv

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/papa0four/orkowatch/internal/dataset"
	"github.com/papa0four/orkowatch/internal/vulnrecord"
)

// boundOf is the bound of a matching range each event of a kept range
// names: introduced is from its version, fixed before it, last affected up to
// it, and a limit ends the range there.
var boundOf = map[string]vulnrecord.Kind{
	eventIntroduced:   vulnrecord.From,
	eventFixed:        vulnrecord.Before,
	eventLastAffected: vulnrecord.UpTo,
	eventLimit:        vulnrecord.Limit,
}

// matching is r as the matcher reads it, each event of its ranges the bound
// it names, what its details state of a CVE given beside what it states of
// itself as what it states of that CVE, each package named as the unit rel's records judge where they
// judge one, and each package's ecosystem what rel says it is: a product of
// the release or not, and the terms its fixes are published under, with the
// word it is marked with named with who marked it. A kept record's ranges
// hold those four events alone, each naming one version, as validRange holds
// them.
func (r Record) matching(rel release) vulnrecord.Record {
	m := r.bare()
	for _, a := range r.Affected {
		m.Affected = append(m.Affected, a.matching(rel))
	}
	return m
}

// bare is r as the matcher reads it, with no package it affects: what it
// states of itself and of each CVE it names, and its scores.
func (r Record) bare() vulnrecord.Record {
	m := vulnrecord.Record{ID: r.ID, Vulnerabilities: r.CVEs, Published: r.Published, Modified: r.Modified, Advisory: r.Advisory, Rating: r.Rating,
		Description: r.Description}
	for cve, text := range r.Stated {
		if m.Described == nil {
			m.Described = map[string][]vulnrecord.Text{}
		}
		m.Described[cve] = []vulnrecord.Text{r.Description, text}
	}
	for _, s := range r.Severity {
		m.Scores = append(m.Scores, vulnrecord.Score{Type: s.Type, Score: s.Score})
	}
	return m
}

// matching is a, a package of a record of rel, as the matcher reads it.
func (a Affected) matching(rel release) vulnrecord.Affected {
	byProduct, terms := rel.productOf(a.Ecosystem)
	affected := vulnrecord.Affected{Package: cmp.Or(rel.unit, a.Package), Ecosystem: a.Ecosystem, Marked: a.Marked, Source: a.Source,
		ByProduct: byProduct, Terms: terms, Needs: a.Availability}
	if a.Marked != "" {
		affected.MarkedBy = rel.marking.By
	}
	for _, events := range a.Ranges {
		var bounds []vulnrecord.Bound
		for _, e := range events {
			for kind, version := range e {
				bounds = append(bounds, vulnrecord.Bound{Kind: boundOf[kind], Version: version})
			}
		}
		affected.Ranges = append(affected.Ranges, bounds)
	}
	return affected
}

// maxEcosystemsSeen bounds how many of a dump's ecosystems are remembered to
// name in a refusal. Red Hat's dump of 2026-11-24 named 1,041.
const maxEcosystemsSeen = 4096

// record is the part of an OSV record that is read. A field it does not name
// is passed over, since OSV adds fields to the schema and its records.
type record struct {
	ID         string      `json:"id"`
	Modified   string      `json:"modified"`
	Published  string      `json:"published"`
	Withdrawn  string      `json:"withdrawn"`
	Summary    string      `json:"summary"`
	Details    string      `json:"details"`
	Aliases    []string    `json:"aliases"`
	Upstream   []string    `json:"upstream"`
	Severity   []Severity  `json:"severity"`
	Affected   []affected  `json:"affected"`
	References []reference `json:"references"`
}

// affected is one package a record names, in one ecosystem, with every
// version of it there the record lists as affected.
type affected struct {
	Package struct {
		Name      string `json:"name"`
		Ecosystem string `json:"ecosystem"`
	} `json:"package"`
	Ranges []struct {
		Type   string  `json:"type"`
		Events []Event `json:"events"`
	} `json:"ranges"`
	Versions []string        `json:"versions"`
	Specific json.RawMessage `json:"ecosystem_specific"`
}

// Event is one event of a range: one of introduced, fixed, last_affected, or
// limit, and the version it is at.
type Event map[string]string

// Severity is a score a record carries, of the type it names, as CVSS_V3 or
// Ubuntu.
type Severity struct {
	Type  string `json:"type"`
	Score string `json:"score"`
}

// reference is an address a record gives, of the type it names.
type reference struct {
	Type string `json:"type"`
	URL  string `json:"url"`
}

// Record is a record as owatch keeps it: its identifier, the CVEs it names,
// when it was published and last modified, its advisory's address, the
// rating its title opens with where it has one, what it states of itself
// where it states anything, what its details state of each CVE it names
// where its release's are kept, its scores, and the packages of the release
// it affects with their ranges.
type Record struct {
	ID          string                     `json:"id"`
	CVEs        []string                   `json:"cves"`
	Published   string                     `json:"published,omitempty"`
	Modified    string                     `json:"modified"`
	Advisory    string                     `json:"advisory,omitempty"`
	Rating      string                     `json:"rating,omitempty"`
	Description vulnrecord.Text            `json:"description,omitzero"`
	Stated      map[string]vulnrecord.Text `json:"stated,omitempty"`
	Severity    []Severity                 `json:"severity,omitempty"`
	Affected    []Affected                 `json:"affected"`
}

// Affected is a package of the release a kept record affects, the ranges of
// its versions that are affected, the word its distribution marks it with,
// where it is one kept, whether it names a source package, each installed
// package built from it affected, where a record that lists binaries lists
// none, and, in an ecosystem whose fixes the release's repositories do not
// carry, what its record states a fix there needs. Binaries are, of a source
// package kept with the binaries it builds, those whose version at the fix
// is not the fix's, each with that version.
type Affected struct {
	Package      string            `json:"package"`
	Ecosystem    string            `json:"ecosystem"`
	Ranges       [][]Event         `json:"ranges"`
	Marked       string            `json:"marked,omitempty"`
	Source       bool              `json:"source,omitempty"`
	Availability string            `json:"availability,omitempty"`
	Binaries     map[string]string `json:"binaries,omitempty"`
}

// taken is what one record gives the keeping of a release's records: every
// ecosystem it names, what is kept of it, none where it affects nothing of
// the release or is withdrawn, whether a text of it could not be kept,
// whether its identifier is not one a record may have, which keeps none of
// it, and the binaries it lists as built from each source, where the
// release's records are kept with them.
type taken struct {
	ecosystems  []string
	kept        *Record
	undescribed bool
	misnamed    bool
	lists       []listed
}

// keptFor returns what r gives the keeping of rel's records, reading r
// alone, so the records of a dump are read on several goroutines. A score
// with no type, or no score, is left out: it cannot be shown as its source's,
// and one Ubuntu record of 2026-11-24 carried one beside a CVSS score. A
// text that cannot be kept is left out, and r said to have one however many
// of its texts are. What is kept is held to the form valid judges.
func (r record) keptFor(rel release) (taken, error) {
	if r.Withdrawn != "" || (rel.leaves != "" && strings.HasPrefix(r.ID, rel.leaves)) {
		return taken{}, nil
	}
	var t taken
	affected, err := r.affectedIn(rel, &t.ecosystems, &t.lists)
	if err != nil {
		return taken{}, fmt.Errorf("record %s: %w", dataset.Printable(r.ID), err)
	}
	if len(affected) == 0 {
		return taken{ecosystems: t.ecosystems}, nil
	}
	var lost dataset.Undescribed
	k := Record{ID: r.ID, CVEs: r.cves(), Published: r.Published, Modified: r.Modified, Advisory: r.advisory(), Rating: r.rating(),
		Description: r.description(rel, &lost), Affected: affected}
	k.Stated = r.stated(rel, k, &lost)
	t.undescribed = lost > 0
	for _, s := range r.Severity {
		if s.Type != "" && s.Score != "" {
			k.Severity = append(k.Severity, s)
		}
	}
	switch err := k.valid(rel); {
	case errors.Is(err, errMisnamed):
		return taken{ecosystems: t.ecosystems, undescribed: t.undescribed, misnamed: true}, nil
	case err != nil:
		return taken{}, fmt.Errorf("record %s: %w", dataset.Printable(r.ID), err)
	}
	t.kept = &k
	return t, nil
}

// affectedIn returns the packages r affects in rel, the one package rel
// keeps alone where it keeps one, noting in seen every ecosystem r names,
// once each, and in lists the binaries each lists as built from it,
// where rel's records are kept with them. A range of rel's that is not in the
// distribution's own order refuses r.
func (r record) affectedIn(rel release, seen *[]string, lists *[]listed) ([]Affected, error) {
	var affected []Affected
	for _, a := range r.Affected {
		eco := a.Package.Ecosystem
		if !slices.Contains(*seen, eco) {
			*seen = append(*seen, eco)
		}
		if !rel.accepts(eco) || (rel.only != "" && a.Package.Name != rel.only) {
			continue
		}
		if rel.binaries {
			binaries, err := binariesOf(a, eco)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", dataset.Printable(a.Package.Name), err)
			}
			if affected, err = withBinaries(affected, binaries); err != nil {
				return nil, err
			}
			continue
		}
		ka, err := keptAs(a, rel, eco)
		if err == nil && rel.builds {
			ka, err = withListed(a, ka, lists)
		}
		if err != nil {
			return nil, err
		}
		affected = append(affected, ka)
	}
	return affected, nil
}

// keptAs is a, a package of a record of rel in eco whose record names it
// alone, as it is kept: with the word its distribution marks it with, what
// its record states a fix there needs, and its ranges, each of which must be
// in the distribution's own order, at the versions of rel's own builds.
func keptAs(a affected, rel release, eco string) (Affected, error) {
	marked, err := markedOf(a.Specific, rel.marking)
	if err != nil {
		return Affected{}, fmt.Errorf("%s: %w", dataset.Printable(a.Package.Name), err)
	}
	availability, err := availabilityOf(a.Specific, rel, eco)
	if err != nil {
		return Affected{}, fmt.Errorf("%s: %w", dataset.Printable(a.Package.Name), err)
	}
	ka := Affected{Package: a.Package.Name, Ecosystem: eco, Marked: marked, Availability: availability}
	for _, rg := range a.Ranges {
		if rg.Type != rangeEcosystem {
			return Affected{}, fmt.Errorf("a range of %s is of type %q, not %s", dataset.Printable(a.Package.Name), dataset.Printable(rg.Type), rangeEcosystem)
		}
		ka.Ranges = append(ka.Ranges, rel.built(rg.Events))
	}
	return ka, nil
}

// binariesOf is each binary package a lists in its ecosystem-specific
// part, kept in ecosystem eco at the version its fix reaches there, for a
// distribution whose records name a source package and list the binaries
// built from it. An entry that lists none, as 34 of openSUSE Leap 15.6's did
// on 2026-12-01, states its source package's fix alone, so it is kept as
// that source package at that fix, each installed package built from it
// affected. a must hold one range, from its introduction to its fix, the one
// form such records were read in; any other form, and a version that is not
// text, refuse the record.
func binariesOf(a affected, eco string) ([]Affected, error) {
	if len(a.Ranges) != 1 || a.Ranges[0].Type != rangeEcosystem || len(a.Ranges[0].Events) != 2 ||
		a.Ranges[0].Events[0][eventIntroduced] == "" || a.Ranges[0].Events[1][eventFixed] == "" {
		return nil, errors.New("its binary packages are listed with a range that is not one from its introduction to its fix")
	}
	introduced, fixed := a.Ranges[0].Events[0][eventIntroduced], a.Ranges[0].Events[1][eventFixed]
	var part struct {
		Binaries []map[string]string `json:"binaries"`
	}
	if err := json.Unmarshal(a.Specific, &part); err != nil {
		return nil, fmt.Errorf("its binary packages are not named with versions as text: %w", err)
	}
	var kept []Affected
	for _, listed := range part.Binaries {
		for _, name := range slices.Sorted(maps.Keys(listed)) {
			kept = append(kept, Affected{Package: name, Ecosystem: eco,
				Ranges: [][]Event{{{eventIntroduced: introduced}, {eventFixed: listed[name]}}}})
		}
	}
	if len(kept) == 0 {
		return []Affected{{Package: a.Package.Name, Ecosystem: eco, Source: true,
			Ranges: [][]Event{{{eventIntroduced: introduced}, {eventFixed: fixed}}}}}, nil
	}
	return kept, nil
}

// withBinaries is affected with each of binaries it does not hold, kept in
// each product of the release that lists it, a binary and a source package of
// one name being two. A record lists every binary of its update in each of
// its entries, so one a product already holds is the same, and one a product
// holds at another version refuses the record. Two products may list one
// binary at versions of their own, as SUSE's Manager Client Tools 15 and
// Package Hub 15 SP7 each ship a build of one package, so each keeps its own.
func withBinaries(affected, binaries []Affected) ([]Affected, error) {
	for _, b := range binaries {
		at := slices.IndexFunc(affected, func(k Affected) bool {
			return k.Package == b.Package && k.Source == b.Source && k.Ecosystem == b.Ecosystem
		})
		switch {
		case at < 0:
			affected = append(affected, b)
		case !slices.EqualFunc(affected[at].Ranges[0], b.Ranges[0], maps.Equal[Event, Event]):
			return nil, fmt.Errorf("%s is listed at two versions in %s", dataset.Printable(b.Package), dataset.Printable(b.Ecosystem))
		}
	}
	return affected, nil
}

// markedOf is the word marking keeps that an affected package's
// ecosystem-specific part states as its urgency, or none. A distribution
// that keeps no words has the part left unread, so its form refuses nothing
// of theirs.
func markedOf(specific json.RawMessage, marking *dataset.Marking) (string, error) {
	if marking == nil || len(specific) == 0 {
		return "", nil
	}
	var part struct {
		Urgency string `json:"urgency"`
	}
	if err := json.Unmarshal(specific, &part); err != nil {
		return "", fmt.Errorf("its ecosystem_specific part does not state an urgency as text: %w", err)
	}
	if marking.Kept(part.Urgency) {
		return part.Urgency, nil
	}
	return "", nil
}

// availabilityOf is what an affected package's ecosystem-specific part states
// a fix in eco needs, as Ubuntu states "Available with Ubuntu Pro", where
// rel's repositories do not carry eco's fixes, or none. A part of a release
// that carries them is left unread, so its form refuses nothing.
func availabilityOf(specific json.RawMessage, rel release, eco string) (string, error) {
	if _, terms := rel.productOf(eco); terms == vulnrecord.Carried || len(specific) == 0 {
		return "", nil
	}
	var part struct {
		Availability string `json:"availability"`
	}
	if err := json.Unmarshal(specific, &part); err != nil {
		return "", fmt.Errorf("its ecosystem_specific part does not state an availability as text: %w", err)
	}
	return part.Availability, nil
}

// cves lists the CVEs r names, in its identifier, its upstream, and its
// aliases, once each and in order. A name that begins as a CVE's does is
// listed, so one that is not written as a CVE is refused by valid.
func (r record) cves() []string {
	cves := []string{}
	for _, name := range append(slices.Clone(r.Upstream), r.Aliases...) {
		if strings.HasPrefix(name, "CVE-") {
			cves = append(cves, name)
		}
	}
	if dataset.ValidCVE(r.ID) {
		cves = append(cves, r.ID)
	}
	slices.Sort(cves)
	return slices.Compact(cves)
}

// ratings are the words an advisory's title opens with, before a colon, to
// rate it, as Red Hat rates its advisories and AlmaLinux and Rocky Linux
// write theirs: "Important: kernel security update".
var ratings = []string{"Critical", "Important", "Moderate", "Low"}

// rating is the rating r's title opens with, as written, or none.
func (r record) rating() string {
	word, _, found := strings.Cut(r.Summary, ": ")
	if found && slices.Contains(ratings, word) {
		return word
	}
	return ""
}

// description is what r states of itself, as it is kept: its title, or its
// details where it has no title, as Alpine's records and a distribution's
// record of one CVE have none, read at the page of rel's that r lists as a
// report, where it lists one. One that cannot be kept is none, and counted
// in left.
func (r record) description(rel release, left *dataset.Undescribed) vulnrecord.Text {
	stated := r.Summary
	if strings.TrimSpace(stated) == "" {
		stated = r.Details
	}
	text, cut := left.Keep(stated)
	if text == "" {
		return vulnrecord.Text{}
	}
	kept := vulnrecord.Text{Text: text, Cut: cut}
	if at := slices.IndexFunc(r.References, func(ref reference) bool { return ref.Type == "REPORT" && rel.page(r.ID, ref.URL) }); at >= 0 {
		kept.Address = r.References[at].URL
	}
	return kept
}

// stated is what r's details state of each CVE k, what is kept of r, names,
// as rel's distribution has them kept, beside the title k is described by:
// a record with no title is described by its details already, and a text
// that says what its description does is not kept twice. One that cannot be
// kept is left out and counted in left.
func (r record) stated(rel release, k Record, left *dataset.Undescribed) map[string]vulnrecord.Text {
	if rel.details == nil || strings.TrimSpace(r.Summary) == "" {
		return nil
	}
	var stated map[string]vulnrecord.Text
	for cve, of := range rel.details(r.Summary, r.Details, k.CVEs) {
		text, cut := left.Keep(of)
		if text == "" || text == k.Description.Text {
			continue
		}
		if stated == nil {
			stated = map[string]vulnrecord.Text{}
		}
		stated[cve] = vulnrecord.Text{Text: text, Cut: cut}
	}
	return stated
}

// advisory is the address of the first advisory r lists at an HTTPS address
// of a host, which a report may state: a record may list one at another
// address before it, as the Linux kernel's records list Xen's. A record that
// lists advisories and none at such an address gives its first, which valid
// refuses, and one that lists none gives none.
func (r record) advisory() string {
	first := ""
	for _, ref := range r.References {
		if ref.Type != "ADVISORY" {
			continue
		}
		if validAdvisory(ref.URL) == nil {
			return ref.URL
		}
		first = cmp.Or(first, ref.URL)
	}
	return first
}

// described refuses k unless its description is as description keeps one
// for rel: text CheckOwnPage does not refuse, read nowhere of its own or at
// k's page; and unless what its details state is as stated keeps it for rel:
// of a CVE k names, text CheckOwnPage does not refuse, and none where rel's
// details are not kept.
func (k Record) described(rel release) error {
	own := k.Description
	own.Address = ""
	if err := dataset.CheckOwnPage("its description", own); err != nil {
		return err
	}
	if at := k.Description.Address; at != "" && (k.Description.Text == "" || !rel.page(k.ID, at)) {
		return fmt.Errorf("its description is said to be read at %q, which is not its page", dataset.Printable(at))
	}
	for _, cve := range slices.Sorted(maps.Keys(k.Stated)) {
		text := k.Stated[cve]
		switch {
		case rel.details == nil:
			return fmt.Errorf("it is kept with what its details state, which the records of %s are not kept with", rel.name)
		case !slices.Contains(k.CVEs, cve):
			return fmt.Errorf("its details are said to state %q, which it does not name", dataset.Printable(cve))
		case text.Text == "":
			return fmt.Errorf("what its details state of %s holds no text", cve)
		}
		if err := dataset.CheckOwnPage("what its details state of "+cve, text); err != nil {
			return err
		}
	}
	return nil
}

// errMisnamed is a record whose identifier is not one a record may have.
var errMisnamed = errors.New("is not a record's identifier")

// valid refuses k unless it is in the form the OSV schema gives a record, for
// rel: an identifier, the times it was modified and published, CVEs written
// as CVEs are, an HTTPS advisory, a description as described holds one,
// scores of text, and at least one package of rel, each with ranges that
// open with an introduced event and do not hold both a fixed and a last
// affected event; and not one of the records rel's data holds that are not
// kept.
func (k Record) valid(rel release) error {
	switch {
	case !identifier.MatchString(k.ID):
		return fmt.Errorf("%q %w", dataset.Printable(k.ID), errMisnamed)
	case !validTime(k.Modified):
		return fmt.Errorf("the time it was modified, %q, is not an RFC 3339 time", dataset.Printable(k.Modified))
	case k.Published != "" && !validTime(k.Published):
		return fmt.Errorf("the time it was published, %q, is not an RFC 3339 time", dataset.Printable(k.Published))
	case k.CVEs == nil || !slices.IsSorted(k.CVEs) || len(slices.Compact(slices.Clone(k.CVEs))) != len(k.CVEs):
		return errors.New("its CVEs are not listed once each, in order")
	case len(k.Affected) == 0:
		return errors.New("it affects no package")
	case rel.leaves != "" && strings.HasPrefix(k.ID, rel.leaves):
		return fmt.Errorf("it is a record %s's data holds that is not kept", rel.name)
	}
	for _, cve := range k.CVEs {
		if !dataset.ValidCVE(cve) {
			return fmt.Errorf("%q is not a CVE identifier", dataset.Printable(cve))
		}
	}
	if err := validAdvisory(k.Advisory); err != nil {
		return err
	}
	if k.Rating != "" && !slices.Contains(ratings, k.Rating) {
		return fmt.Errorf("%q is not an advisory's rating", dataset.Printable(k.Rating))
	}
	if err := k.described(rel); err != nil {
		return err
	}
	for _, s := range k.Severity {
		if err := dataset.CheckText("a score's type", s.Type); err != nil {
			return err
		}
		if err := dataset.CheckText("a score", s.Score); err != nil {
			return err
		}
	}
	for _, a := range k.Affected {
		if err := a.valid(rel); err != nil {
			return err
		}
	}
	return nil
}

// valid refuses a package that is not named, is not of rel, is not the one
// package rel keeps alone, is marked with a
// word rel's records are not kept with, is kept as a source package where
// rel's records list no binaries, states what a fix needs in an ecosystem
// whose fixes rel carries or as anything but text, has a range that is not
// in the schema's form, or holds versions of its binaries as ownVersions does
// not keep them.
func (a Affected) valid(rel release) error {
	if err := dataset.CheckText("a package's name", a.Package); err != nil {
		return err
	}
	if !rel.accepts(a.Ecosystem) {
		return fmt.Errorf("%s is in %s, not %s", dataset.Printable(a.Package), dataset.Printable(a.Ecosystem), rel.name)
	}
	if rel.only != "" && a.Package != rel.only {
		return fmt.Errorf("%s is kept where the records are of %s alone", dataset.Printable(a.Package), dataset.Printable(rel.only))
	}
	if a.Marked != "" && !rel.marking.Kept(a.Marked) {
		return fmt.Errorf("%s is marked %q, which is not a word %s's records are kept with", dataset.Printable(a.Package), dataset.Printable(a.Marked), rel.name)
	}
	if a.Source && !rel.binaries {
		return fmt.Errorf("%s is kept as a source package, which only a release whose records list binaries keeps", dataset.Printable(a.Package))
	}
	if a.Availability != "" {
		if _, terms := rel.productOf(a.Ecosystem); terms == vulnrecord.Carried {
			return fmt.Errorf("%s is kept with what a fix needs in %s, whose fixes the release carries", dataset.Printable(a.Package), dataset.Printable(a.Ecosystem))
		}
		if err := dataset.CheckText("what a fix needs", a.Availability); err != nil {
			return err
		}
	}
	if len(a.Ranges) == 0 {
		return fmt.Errorf("%s has no range of versions", dataset.Printable(a.Package))
	}
	for _, events := range a.Ranges {
		if err := validRange(events); err != nil {
			return fmt.Errorf("%s: %w", dataset.Printable(a.Package), err)
		}
	}
	return a.validBinaries(rel)
}

// validBinaries refuses versions of a's binaries that ownVersions does not
// keep: of a release whose records are not kept with their sources'
// binaries, beside ranges that state no one fix, of a binary or at a version
// that is not text, or at the fix itself.
func (a Affected) validBinaries(rel release) error {
	if len(a.Binaries) == 0 {
		return nil
	}
	fixed, _ := fixOf(a.Ranges)
	switch {
	case !rel.builds:
		return fmt.Errorf("%s is kept with versions of its binaries, which the records of %s are not kept with", dataset.Printable(a.Package), rel.name)
	case fixed == "":
		return fmt.Errorf("%s is kept with versions of its binaries where its ranges state no one fix", dataset.Printable(a.Package))
	}
	for _, name := range slices.Sorted(maps.Keys(a.Binaries)) {
		if err := dataset.CheckText("a binary package's name", name); err != nil {
			return err
		}
		if err := dataset.CheckText("a binary package's version", a.Binaries[name]); err != nil {
			return err
		}
		if a.Binaries[name] == fixed {
			return fmt.Errorf("%s, of %s, is kept at the fix's own version", dataset.Printable(name), dataset.Printable(a.Package))
		}
	}
	return nil
}

// validRange refuses a range that is not in the schema's form: every event
// one of those it names with a version, at least one introduced event, and
// not both a fixed and a last affected event.
func validRange(events []Event) error {
	count := map[string]int{}
	for _, e := range events {
		if len(e) != 1 {
			return fmt.Errorf("an event names %d versions, not one", len(e))
		}
		for kind, version := range e {
			switch kind {
			case eventIntroduced, eventFixed, eventLastAffected, eventLimit:
			default:
				return fmt.Errorf("%q is not an event of a range", dataset.Printable(kind))
			}
			if err := dataset.CheckText("a version", version); err != nil {
				return err
			}
			count[kind]++
		}
	}
	switch {
	case count[eventIntroduced] == 0:
		return errors.New("a range has no introduced event")
	case count[eventFixed] > 0 && count[eventLastAffected] > 0:
		return errors.New("a range has both fixed and last affected events")
	}
	return nil
}

// validAdvisory refuses an advisory address that is not HTTPS to a host. An
// empty one is a record that gives none.
func validAdvisory(address string) error {
	if address == "" {
		return nil
	}
	if err := dataset.CheckText("an advisory's address", address); err != nil {
		return err
	}
	u, err := url.Parse(address)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil {
		return fmt.Errorf("the advisory %q is not an HTTPS address of a host", dataset.Printable(address))
	}
	return nil
}

// validTime reports whether value is a time as RFC 3339 writes it.
func validTime(value string) bool {
	_, err := time.Parse(time.RFC3339Nano, value)
	return err == nil
}
