// internal/vulnrecord/vulnrecord.go

// Package vulnrecord is what a source of vulnerability records gives the
// matcher of installed packages: a record, the packages it affects, and the
// ranges of their versions, in one form whatever the source. Each source
// converts its own records to it, so the matcher, and the commands that give
// it a source's records, name no source. It holds the types and what is
// read of them, and imports nothing of owatch, so every source and the
// matcher can import it.
package vulnrecord

import (
	"slices"
	"strings"
)

type (
	// Record is one record of vulnerabilities: its identifier, the
	// vulnerabilities it covers, when it was published and last modified, the
	// advisory it names, the source's own rating of it, its scores, and the
	// packages it affects, and what it claims of them. Vulnerabilities names
	// each by its CVE, or by the identifier its source gives one that has
	// none, as Microsoft names an advisory; a record that names none is the
	// vulnerability itself, named by its ID.
	Record struct {
		ID              string
		Vulnerabilities []string
		Published       string
		Modified        string
		Advisory        string
		Rating          string
		Scores          []Score
		Affected        []Affected
		Claim           Claim

		// References are the advisories the record refers to beside its
		// own, each by its publisher's name, as a VuXML entry names the
		// FreeBSD security advisories it records. A source that states none
		// leaves it empty, and a view of the match then writes nothing of
		// them; an OSV record's references beyond its first advisory are
		// such advisories, which OSV's reading does not keep today.
		References []Reference

		// Description is what the record's source states of it, empty for
		// a source that states nothing, and Described what it states of
		// each vulnerability it names, by that vulnerability, where it
		// states them of each, as a Fedora update's references do, each
		// text once. A vulnerability Described names has those texts, and
		// any other the record's.
		Description Text
		Described   map[string][]Text

		// Detail is what the record's source states of each vulnerability
		// the record names beyond what a match rests on, empty for a source
		// that states none.
		Detail Detail

		// ExploitedPer is who states that the vulnerabilities the record
		// names are exploited, as Microsoft states it of its own, and empty
		// for a record whose source does not. It is the publisher's own
		// statement, apart from any catalog of exploited vulnerabilities.
		ExploitedPer string
	}

	// Text is what a source states of a vulnerability, or of the advisory
	// that names it, as its dataset keeps it, whether it was cut to be
	// kept, and where its record lists that it is read, empty where that
	// is the record's advisory. By is who states it and of what, where a
	// reader could take it for another's, as what Red Hat states of a
	// release is shown on a host built from that release; a dataset sets
	// it as it is read and keeps none. Its keys are those a dataset keeps
	// it with.
	Text struct {
		Text    string `json:"text" yaml:"text"`
		Cut     bool   `json:"cut,omitempty" yaml:"cut,omitempty"`
		By      string `json:"by,omitempty" yaml:"by,omitempty"`
		Address string `json:"address,omitempty" yaml:"address,omitempty"`
	}

	// Detail is what a source states of a vulnerability beyond what a match
	// rests on: the files, components, and routines of the affected
	// software it names, the weaknesses and attack patterns it classes it
	// by, the configurations the software is vulnerable in, what is known
	// of exploits of it, and the mitigations, workarounds, and solutions it
	// gives. A mitigation is a state the software is in that lessens the
	// vulnerability, and a workaround a change its user makes, as Microsoft
	// tells them apart. Each is empty where the source states none. Its
	// keys are those a dataset keeps it with.
	Detail struct {
		Files          []string `json:"files,omitempty" yaml:"files,omitempty"`
		Components     []string `json:"components,omitempty" yaml:"components,omitempty"`
		Routines       []string `json:"routines,omitempty" yaml:"routines,omitempty"`
		CWE            []string `json:"cwe,omitempty" yaml:"cwe,omitempty"`
		CAPEC          []string `json:"capec,omitempty" yaml:"capec,omitempty"`
		Configurations []Text   `json:"configurations,omitempty" yaml:"configurations,omitempty"`
		Exploits       []Text   `json:"exploits,omitempty" yaml:"exploits,omitempty"`
		Mitigations    []Text   `json:"mitigations,omitempty" yaml:"mitigations,omitempty"`
		Workarounds    []Text   `json:"workarounds,omitempty" yaml:"workarounds,omitempty"`
		Solutions      []Text   `json:"solutions,omitempty" yaml:"solutions,omitempty"`
	}

	// Reference is an advisory a record refers to: the name its publisher
	// gives it, and where it publishes it, where that is known. Its keys are
	// those a view of a match serializes it with.
	Reference struct {
		ID      string `json:"id" yaml:"id"`
		Address string `json:"address,omitempty" yaml:"address,omitempty"`
	}

	// Affected is a package a record affects, the ecosystem it names the
	// package in, and the ranges of its versions that are affected. A version
	// in any one range is affected. Source says Package names a source
	// package, as a tracker files against, where the manager's records name
	// binary packages: each installed package built from it is affected.
	// Marked is the source's own word on the package in that ecosystem, as
	// Debian's security tracker marks one unimportant or end-of-life, or none,
	// and MarkedBy who marked it, so the words of two sources that use the
	// same words are never read as one's.
	// ByProduct says Ecosystem is a product of the release a host may not
	// have, as SUSE publishes each fix for a module or a support stream such
	// as LTSS, so the fix is shown with the products it is published for.
	// Terms is what a fix published in Ecosystem takes beyond the release's
	// own repositories, and Needs the source's own words on it, where its
	// records give them.
	// Vendor is whose product Package is, for a source that names products
	// by their vendor and not packages, as NVD does: an installed
	// application is such a product where what its host states of it
	// confirms the vendor.
	// Module and ReleaseHolds are what the source states of the installed
	// package beyond its version, each empty where it states none: the
	// module and stream the package is built for, as nodejs:20, and text the
	// release of its version holds, what follows the version's last hyphen,
	// as Oracle marks a build Ksplice updates in place. The entry says
	// nothing of an installed package that is not so.
	Affected struct {
		Package      string
		Vendor       string
		Ecosystem    string
		Ranges       [][]Bound
		Source       bool
		Marked       string
		MarkedBy     string
		ByProduct    bool
		Terms        Terms
		Needs        string
		Module       string
		ReleaseHolds string
	}

	// Terms is what a fix published in an ecosystem takes, as its vendor
	// states it, so a fix only a subscription gives is never shown as one
	// the host's repositories carry.
	Terms int

	// Bound is one bound of a range: what it says of versions, and the
	// version it says it of.
	Bound struct {
		Kind    Kind
		Version string
	}

	// Kind is what a bound says of the versions of its range.
	Kind string

	// Claim is what a record says of the packages it names.
	Claim int

	// Score is a score a record carries, of the type it names, as a CVSS
	// vector or a distribution's own word. Its keys are those a view of a
	// match serializes a score with.
	Score struct {
		Type  string `json:"type"`
		Score string `json:"score"`
	}
)

// Empty reports whether d states nothing.
func (d Detail) Empty() bool {
	return len(d.Files)+len(d.Components)+len(d.Routines)+len(d.CWE)+len(d.CAPEC)+
		len(d.Configurations)+len(d.Exploits)+len(d.Mitigations)+len(d.Workarounds)+len(d.Solutions) == 0
}

// Add adds to d what other states that d does not hold, after what d holds,
// so what two sources state of one vulnerability is held together, each
// thing once. A text is one d holds where d holds its words, however their
// white space is written and wherever each is read, so a statement two
// sources carry is shown once, as the first states it. It shares nothing
// with other.
func (d *Detail) Add(other Detail) {
	d.Files = withNew(d.Files, other.Files)
	d.Components = withNew(d.Components, other.Components)
	d.Routines = withNew(d.Routines, other.Routines)
	d.CWE = withNew(d.CWE, other.CWE)
	d.CAPEC = withNew(d.CAPEC, other.CAPEC)
	d.Configurations = withNewTexts(d.Configurations, other.Configurations)
	d.Exploits = withNewTexts(d.Exploits, other.Exploits)
	d.Mitigations = withNewTexts(d.Mitigations, other.Mitigations)
	d.Workarounds = withNewTexts(d.Workarounds, other.Workarounds)
	d.Solutions = withNewTexts(d.Solutions, other.Solutions)
}

// withNew is held and then each of more it does not hold, in a list of its
// own.
func withNew[T comparable](held, more []T) []T {
	out := slices.Clone(held)
	for _, m := range more {
		if !slices.Contains(out, m) {
			out = append(out, m)
		}
	}
	return out
}

// withNewTexts is held and then each of more whose words it does not hold,
// in a list of its own.
func withNewTexts(held, more []Text) []Text {
	out := slices.Clone(held)
	stated := make(map[string]bool, len(held)+len(more))
	for _, t := range held {
		stated[wordsOf(t.Text)] = true
	}
	for _, m := range more {
		if words := wordsOf(m.Text); !stated[words] {
			stated[words] = true
			out = append(out, m)
		}
	}
	return out
}

// wordsOf is the words of text a space apart.
func wordsOf(text string) string { return strings.Join(strings.Fields(text), " ") }

// The types of a score that is a CVSS vector, as OSV names them. A v2.0
// vector states no version of its own, so only its type says what it is.
const (
	ScoreCVSS2 = "CVSS_V2"
	ScoreCVSS3 = "CVSS_V3"
	ScoreCVSS4 = "CVSS_V4"
)

// The openings of the vectors that state their version.
const (
	cvss3 = "CVSS:3."
	cvss4 = "CVSS:4."
)

// CVSS is vector as a score of the type its opening states, v3 or v4, or
// false for a vector that opens as neither.
func CVSS(vector string) (Score, bool) {
	switch {
	case strings.HasPrefix(vector, cvss3):
		return Score{Type: ScoreCVSS3, Score: vector}, true
	case strings.HasPrefix(vector, cvss4):
		return Score{Type: ScoreCVSS4, Score: vector}, true
	}
	return Score{}, false
}

// The bounds a range is made of. A range is judged by walking its bounds in
// the order of their versions: From and After enter it, Before and UpTo leave
// it, Exactly is inside at its version alone, and a version at or past a
// Limit is in no part of the range. A range with no bound that enters it
// affects no version, so a source whose range names no lower bound gives From
// First.
const (
	// From is at or after Version.
	From Kind = "from"

	// After is strictly after Version.
	After Kind = "after"

	// Before is strictly before Version, which is the version that fixes
	// the range.
	Before Kind = "before"

	// UpTo is at or before Version, the last version affected, with no fix
	// stated.
	UpTo Kind = "up to"

	// Exactly is Version alone.
	Exactly Kind = "exactly"

	// Limit ends the range: no version at or past Version is in it.
	Limit Kind = "limit"
)

// The claims a record makes. A record that does not say its packages are
// affected says nothing of a version a fix another record gives has reached:
// that fix clears it, and with none it is shown for what it claims.
const (
	// Affects says the versions in the record's ranges are affected.
	Affects Claim = iota

	// Tracks says a vulnerability is tracked against the packages, as a
	// tracking bug does, and not that their versions are affected.
	Tracks

	// FixUnversioned says the source names a fix for the packages and no
	// version that carries it, as Microsoft names an update with no build.
	FixUnversioned

	// NoVersion says the source names the packages and states no version
	// of them, as NVD names a product at no version or at every one, which
	// does not say whether the version installed is affected.
	NoVersion
)

// The terms a fix is published under. Carried is the zero value, so a source
// that states no terms states the release's own fix.
const (
	// Carried is a fix the release's own repositories carry.
	Carried Terms = iota

	// Subscription is a fix only a subscription of its own gives, as
	// Ubuntu Pro or Red Hat's Extended Update Support does.
	Subscription

	// Unstated is a fix published for a product whose vendor does not
	// state what it takes.
	Unstated

	// Upstream is a fix the software's own project has published in a
	// version of its own, which reaches the host once whoever builds the
	// host's copy ships one built on that version, as a fix of the Linux
	// kernel reaches a WSL host in a kernel Microsoft builds.
	Upstream

	// NotReleased is a fix published only for editions or products the
	// host is not, which its own updates never give it, as Microsoft goes on
	// publishing fixes of a Windows 11 version for Enterprise and Education
	// after Home and Pro's servicing of it ends.
	NotReleased
)

// Combining is how the records of one source that name one vulnerability
// combine for an installed version: a source's records may overlap, and
// sources overlap differently, so each states its own.
type Combining int

const (
	// FixClears settles a version a record's range has passed as not
	// affected, whatever another record says: a distribution's data can
	// hold one record with the fix beside a stale one that still states
	// none, and the fix is what holds.
	FixClears Combining = iota

	// AnyRange settles a version any record's range holds as affected, as
	// pkg audit judges VuXML: a later entry widens what an earlier one
	// covered rather than being cleared by it.
	AnyRange
)

// The two versions a bound gives a meaning of its own, as OSV gives them: the
// version that sorts before any other, and the one that sorts after any
// other.
const (
	First    = "0"
	Infinity = "*"
)
