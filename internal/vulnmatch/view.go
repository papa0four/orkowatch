// internal/vulnmatch/view.go

package vulnmatch

import (
	"cmp"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"

	"github.com/papa0four/orkowatch/internal/apptie"
	"github.com/papa0four/orkowatch/internal/dataset"
	"github.com/papa0four/orkowatch/internal/dataset/epss"
	"github.com/papa0four/orkowatch/internal/dataset/kev"
	"github.com/papa0four/orkowatch/internal/render"
	"github.com/papa0four/orkowatch/internal/security/registry"
	"github.com/papa0four/orkowatch/internal/softwarelist"
	"github.com/papa0four/orkowatch/internal/vulnrecord"
)

// The status of a match.
const (
	// StatusFixAvailable is a package below the version that fixes the
	// vulnerability.
	StatusFixAvailable = "fix available"

	// StatusFixSubscription is a package below a version that fixes the
	// vulnerability where only a subscription of its own gives that fix,
	// and the release's repositories carry none.
	StatusFixSubscription = "fix needs a subscription"

	// StatusFixUnstated is a package below a version that fixes the
	// vulnerability where that fix is published only for a product whose
	// vendor does not state what it takes.
	StatusFixUnstated = "fix whose terms are not stated"

	// StatusFixUpstream is a unit below a version that fixes the
	// vulnerability where that version is the software's own project's,
	// which the host has once whoever builds its copy ships one built on
	// it.
	StatusFixUpstream = "fixed upstream"

	// StatusFixNotReleased is a package below a version that fixes the
	// vulnerability where that fix is published only for editions or
	// products the host is not, so its own updates never give it.
	StatusFixNotReleased = "fix not released for this edition"

	// StatusUnfixed is a package in a range no record gives a fixed version
	// for.
	StatusUnfixed = "unfixed"

	// StatusTracked is a package a record only tracks the vulnerability
	// against, as an open tracking bug does, which no other record affects
	// or clears: it says the vulnerability is tracked, not that the package
	// is affected.
	StatusTracked = "tracking bug open"

	// StatusUnversioned is a package whose records name a fix for the
	// vulnerability and no version that carries it, which no other record
	// affects or clears: it says a fix exists, not whether it is installed.
	StatusUnversioned = "no fixed version stated"

	// StatusUnconfirmed is a package its records name for the vulnerability
	// with no version of it stated, which no other record affects or
	// clears: it says the source names the package, not that the version
	// installed is affected.
	StatusUnconfirmed = "unconfirmed"
)

// unconfirmedMeans is what every view states of the unconfirmed.
const unconfirmedMeans = "the source names the product and gives no version range, which does not say whether the version installed is affected; see the vendor's advisory for the versions"

// Certainty is what a vulnerability's status says of the version installed,
// the surest first, which is the order every view lists them in.
type Certainty int

const (
	// Confirmed is a version a record's range holds.
	Confirmed Certainty = iota

	// Unconfirmed is a product named at no version.
	Unconfirmed

	// Undetermined is a pair whose records do not settle whether the
	// version is affected: one with a tracking bug alone, one with a fix of
	// no stated version, and one that could not be matched.
	Undetermined
)

// Heading names c as every view heads the vulnerabilities of it.
func (c Certainty) Heading() string {
	switch c {
	case Confirmed:
		return "confirmed"
	case Unconfirmed:
		return StatusUnconfirmed + ": product named, no version given"
	}
	return "undetermined"
}

// Certainty is what found's status says of the version installed. A status
// not known to say the version is affected is not taken to.
func (found Vulnerability) Certainty() Certainty {
	switch found.Status {
	case StatusFixAvailable, StatusFixSubscription, StatusFixUnstated, StatusFixUpstream, StatusFixNotReleased, StatusUnfixed:
		return Confirmed
	case StatusUnconfirmed:
		return Unconfirmed
	}
	return Undetermined
}

// StatusText is found's status as its record states it, with what it means
// where its word alone does not say.
func (found Vulnerability) StatusText() string {
	if c := found.Certainty(); c == Unconfirmed {
		return c.Heading() + "\n" + unconfirmedMeans
	}
	return found.Status
}

// View is the serializable projection of a match of a host's packages: the
// dataset it was made against, or why none was made, then every affected
// package with its vulnerabilities under it, every vulnerability and package
// that could not be judged, and the counts. This is the one shape the
// vulnerabilities section has in every report.
type View struct {
	// Use is the dataset matched against, whose version is the release its
	// records are of, or why no match was made and what to do; a view that
	// was not done has nothing else of a match.
	dataset.Use `yaml:",inline"`

	// Order is the version order the packages were compared in.
	Order string `json:"version_order,omitempty" yaml:"version_order,omitempty"`

	// Also is each further dataset the match read records from beside the
	// one it is of, such as a release's tracking bugs, or why it read
	// nothing from one.
	Also []dataset.Use `json:"also_matched_against,omitempty" yaml:"also_matched_against,omitempty"`

	// KnownExploited is the catalog of known-exploited vulnerabilities the
	// match was marked from, or why it was not, for a match that was made.
	KnownExploited *dataset.Use `json:"known_exploited_data,omitempty" yaml:"known_exploited_data,omitempty"`

	// ExploitPrediction is the EPSS scores file the match was scored from, or
	// why it was not, for a match that was made.
	ExploitPrediction *dataset.Use `json:"exploit_prediction_data,omitempty" yaml:"exploit_prediction_data,omitempty"`

	// Detail is each dataset the match's vulnerabilities were given detail
	// from beside what their own records state, as the CVE list, or why
	// nothing was read of one, for a match that was made.
	Detail []dataset.Use `json:"detail_data,omitempty" yaml:"detail_data,omitempty"`

	// Systems are the units of the host's system the match judged, whether
	// or not any vulnerability was found in them, so a report says the
	// system was judged when nothing was found in it.
	Systems []System `json:"systems,omitempty" yaml:"systems,omitempty"`

	// NotJudged are the installed packages the match did not judge because
	// the dataset of their manager was not read, by manager.
	NotJudged []Unjudged `json:"packages_not_judged,omitempty" yaml:"packages_not_judged,omitempty"`

	// NotMapped are the applications matched that no record's vendor and
	// product was tied to, which a view of a match of applications names as
	// not mapped.
	NotMapped []Unmapped `json:"applications_not_mapped,omitempty" yaml:"applications_not_mapped,omitempty"`

	Counts     Counts           `json:"counts" yaml:"counts"`
	Packages   []PackageMatches `json:"packages" yaml:"packages"`
	NotMatched []NotMatched     `json:"not_matched,omitempty" yaml:"not_matched,omitempty"`

	// UnconfirmedMeans is what the status of the unconfirmed says, stated
	// once for all of them where there are any.
	UnconfirmedMeans string `json:"unconfirmed_means,omitempty" yaml:"unconfirmed_means,omitempty"`

	// Snaps is each installed revision of a snap with what was judged of
	// the packages inside it, or why nothing was, and Carried the match of
	// those packages, one for each release they are of. Neither is counted
	// in Counts or listed in Packages, which are the host's own, and both
	// are stated of a host whose own match was not made.
	Snaps   []SnapJudged   `json:"snaps,omitempty" yaml:"snaps,omitempty"`
	Carried []CarriedMatch `json:"snap_packages,omitempty" yaml:"snap_packages,omitempty"`

	// SnapFiles is each file inside a snap that an audit condition rests on,
	// with the package inside the snap that installs it or why that is not
	// known, and SnapFileData the file lists they were named from, or why
	// those were not read; it is nil where no condition rests on such a
	// file. Neither is serialized: each condition states its own package,
	// and the audit associated with the match states the data.
	SnapFiles    []SnapFile   `json:"-" yaml:"-"`
	SnapFileData *dataset.Use `json:"-" yaml:"-"`

	// Installed is how many packages, as the records name them, were
	// matched, NotCovered how many of those no record names, and OfSystem
	// how many applications inventoried are the system's own, which is
	// judged as the system and not as they are.
	Installed  int `json:"-" yaml:"-"`
	NotCovered int `json:"-" yaml:"-"`
	OfSystem   int `json:"-" yaml:"-"`
}

// Unjudged is the installed packages of one manager a match did not judge:
// the order of their versions, how many the inventory lists, and why.
type Unjudged struct {
	Order  string `json:"version_order" yaml:"version_order"`
	Count  int    `json:"count" yaml:"count"`
	Reason string `json:"reason" yaml:"reason"`
}

// Unmapped is an application no record's vendor and product was tied to, at
// the version it would be compared by.
type Unmapped struct {
	Package   string `json:"package" yaml:"package"`
	Installed string `json:"installed" yaml:"installed"`
}

// nounOf is what a view calls an installed unit whose versions order orders
// and that is no unit of the system: an application, or a package.
func nounOf(order string) string {
	if order == softwarelist.ManagerApplication {
		return "application"
	}
	return "package"
}

// Noun is what every view of v calls an installed unit that is no unit of
// the system.
func (v View) Noun() string { return nounOf(v.Order) }

// units is n of v's installed units, counted and named.
func (v View) units(n int) string { return render.Count(n, v.Noun(), v.Noun()+"s") }

// MatchedAs is how an application was matched, as every view states it: by
// the version its vendor releases, as each vendor and product of the records
// it is tied to, with what on the host confirmed the vendor. It is empty for
// a package, which its records name.
func (p PackageMatches) MatchedAs() string {
	if len(p.Tied) == 0 {
		return ""
	}
	tied := make([]string, len(p.Tied))
	for i, tie := range p.Tied {
		tied[i] = fmt.Sprintf("%s %s, vendor confirmed by its %s", tie.Vendor, tie.Product, tie.By)
	}
	return "upstream version match, as " + strings.Join(tied, "; ")
}

// Counts sums a match: the packages matched and those no record covers, the
// vulnerabilities with a fix available and unfixed and the packages each is
// in, those known to be exploited among them, those a publisher of their
// records states are exploited, counted apart, and the pairs not matched.
type Counts struct {
	Packages            int `json:"packages" yaml:"packages"`
	NotCovered          int `json:"packages_not_covered" yaml:"packages_not_covered"`
	FixAvailable        int `json:"fix_available" yaml:"fix_available"`
	PackagesWithFix     int `json:"packages_with_fix_available" yaml:"packages_with_fix_available"`
	Unfixed             int `json:"unfixed" yaml:"unfixed"`
	PackagesWithUnfixed int `json:"packages_with_unfixed" yaml:"packages_with_unfixed"`
	Tracked             int `json:"tracking_bugs_open,omitempty" yaml:"tracking_bugs_open,omitempty"`
	PackagesWithTracked int `json:"packages_with_tracking_bugs_open,omitempty" yaml:"packages_with_tracking_bugs_open,omitempty"`
	KnownExploited      int `json:"known_exploited" yaml:"known_exploited"`
	StatedExploited     int `json:"stated_exploited,omitempty" yaml:"stated_exploited,omitempty"`
	NotMatched          int `json:"not_matched" yaml:"not_matched"`

	Unversioned             int `json:"no_fixed_version_stated,omitempty" yaml:"no_fixed_version_stated,omitempty"`
	PackagesWithUnversioned int `json:"packages_with_no_fixed_version_stated,omitempty" yaml:"packages_with_no_fixed_version_stated,omitempty"`

	FixSubscription             int `json:"fix_needs_subscription,omitempty" yaml:"fix_needs_subscription,omitempty"`
	PackagesWithFixSubscription int `json:"packages_with_fix_needs_subscription,omitempty" yaml:"packages_with_fix_needs_subscription,omitempty"`
	FixUnstated                 int `json:"fix_terms_not_stated,omitempty" yaml:"fix_terms_not_stated,omitempty"`
	PackagesWithFixUnstated     int `json:"packages_with_fix_terms_not_stated,omitempty" yaml:"packages_with_fix_terms_not_stated,omitempty"`
	FixUpstream                 int `json:"fix_upstream,omitempty" yaml:"fix_upstream,omitempty"`
	PackagesWithFixUpstream     int `json:"packages_with_fix_upstream,omitempty" yaml:"packages_with_fix_upstream,omitempty"`
	FixNotReleased              int `json:"fix_not_released,omitempty" yaml:"fix_not_released,omitempty"`
	PackagesWithFixNotReleased  int `json:"packages_with_fix_not_released,omitempty" yaml:"packages_with_fix_not_released,omitempty"`

	Unconfirmed             int `json:"unconfirmed,omitempty" yaml:"unconfirmed,omitempty"`
	PackagesWithUnconfirmed int `json:"packages_with_unconfirmed,omitempty" yaml:"packages_with_unconfirmed,omitempty"`

	OfSystem int `json:"applications_of_system,omitempty" yaml:"applications_of_system,omitempty"`
}

// PackageMatches is one affected package: the package as the records name it,
// its installed version, and the installed packages built from it, given
// once, with each of its vulnerabilities under it in the order every view
// lists them. System is set for a unit of the host's system, such as Windows
// at its build or a kernel, which is not counted among the installed packages.
// An application is named as its entry names it. Installed is the version it
// was compared by, and Stated its entry's own where that is another, as the
// version an application's name states is compared where its entry's is of
// another numbering. Order is the version order it was compared in where
// that is not the match's, Tied each vendor and product of the records
// it is, with what confirmed the vendor, and CarriedBy each revision of a
// snap that carries it, for a package inside snaps.
type PackageMatches struct {
	Package         string          `json:"package" yaml:"package"`
	Installed       string          `json:"installed" yaml:"installed"`
	Stated          string          `json:"version_stated,omitempty" yaml:"version_stated,omitempty"`
	Order           string          `json:"version_order,omitempty" yaml:"version_order,omitempty"`
	System          bool            `json:"system,omitempty" yaml:"system,omitempty"`
	Binaries        []string        `json:"binaries,omitempty" yaml:"binaries,omitempty"`
	Tied            []Tie           `json:"tied,omitempty" yaml:"tied,omitempty"`
	CarriedBy       []Carrier       `json:"carried_by,omitempty" yaml:"carried_by,omitempty"`
	Vulnerabilities []Vulnerability `json:"vulnerabilities" yaml:"vulnerabilities"`
}

// Tie is a vendor and product, as records name them, that an installed
// application is, and what on the host stated the vendor.
type Tie struct {
	Vendor  string          `json:"vendor" yaml:"vendor"`
	Product string          `json:"product" yaml:"product"`
	By      apptie.Evidence `json:"confirmed_by" yaml:"confirmed_by"`
}

// System is a unit of the host's system a match judged, such as Windows at
// its build, named as the records name it. NotJudged is why a unit was not
// judged, when it was not: no record names it, or, for a Linux host's running
// kernel, no installed package of the manager matched installs it.
type System struct {
	Name      string `json:"name" yaml:"name"`
	Installed string `json:"installed" yaml:"installed"`
	NotJudged string `json:"not_judged,omitempty" yaml:"not_judged,omitempty"`

	// Kernel is the release, as uname -r names it, of the kernel the unit
	// is, when it is one, and Running whether the host runs it.
	Kernel  string `json:"kernel,omitempty" yaml:"kernel,omitempty"`
	Running bool   `json:"running,omitempty" yaml:"running,omitempty"`

	// Order is the version order the unit was compared in, when it is not
	// the packages', as a kernel no package installs is ordered as its own
	// versions are.
	Order string `json:"version_order,omitempty" yaml:"version_order,omitempty"`

	// Newer is the newest kernel installed beside the running one, under
	// the same records' name and above its version, when one is.
	Newer *NewerKernel `json:"newer_installed,omitempty" yaml:"newer_installed,omitempty"`
}

// The states of a kernel that is a unit of the host's system.
const (
	KernelRunning    = "running"
	kernelNotRunning = "installed, not running"
)

// KernelState is whether the kernel s is runs, as every view states it, or
// empty when s is no kernel a package installs.
func (s System) KernelState() string {
	switch {
	case s.Kernel == "":
		return ""
	case s.Running:
		return KernelRunning
	}
	return kernelNotRunning
}

// NewerKernel is a kernel installed above the running one and not running:
// its version, as the records name it, and the running kernel's
// vulnerabilities it does not have, which a restart into it clears.
type NewerKernel struct {
	Installed string   `json:"installed" yaml:"installed"`
	Fixed     []string `json:"fixed" yaml:"fixed"`
}

// Label is s as every view names it: its name, and the version installed
// where one is known.
func (s System) Label() string {
	return strings.TrimSpace(s.Name + " " + s.Installed)
}

// Vulnerability is one vulnerability of a package: its identifier, a CVE or,
// for a record that names none, the record's own; whether a fix is available,
// and the version that fixes it; the severity it is placed by and what that
// rests on, of the first scale its records give one on, and its severities
// on the other scales; its scores as the records give them; what
// its records state of it, each text once; the records that name it, and
// each with what it states of it; when CISA's catalog lists it as known to be
// exploited, the catalog's entry; each publisher of its records that states
// it is exploited, which is that publisher's statement and not the
// catalog's; when EPSS scores it, its score and
// percentile; and its detail, what its records and each dataset read for
// detail state of it together, each thing once, where any states something.
type Vulnerability struct {
	ID                string             `json:"id" yaml:"id"`
	Status            string             `json:"status" yaml:"status"`
	Fixed             string             `json:"fixed,omitempty" yaml:"fixed,omitempty"`
	Severity          Severity           `json:"severity" yaml:"severity"`
	OtherSeverities   []Severity         `json:"other_severities,omitempty" yaml:"other_severities,omitempty"`
	Scores            []vulnrecord.Score `json:"scores,omitempty" yaml:"scores,omitempty"`
	Descriptions      []Description      `json:"descriptions,omitempty" yaml:"descriptions,omitempty"`
	Records           []string           `json:"records" yaml:"records"`
	Advisories        []Advisory         `json:"advisories" yaml:"advisories"`
	KnownExploited    *kev.Entry         `json:"known_exploited,omitempty" yaml:"known_exploited,omitempty"`
	StatedExploitedBy []string           `json:"stated_exploited_by,omitempty" yaml:"stated_exploited_by,omitempty"`
	ExploitPrediction *epss.Prediction   `json:"exploit_prediction,omitempty" yaml:"exploit_prediction,omitempty"`
	Detail            *vulnrecord.Detail `json:"detail,omitempty" yaml:"detail,omitempty"`

	// Conditions are the audit conditions the vulnerability bears on, when
	// the match was associated with an audit.
	Conditions []Condition `json:"conditions,omitempty" yaml:"conditions,omitempty"`
}

// Description is a text records state of a vulnerability, or of the advisory
// that names it: the text as its dataset keeps it, whether it was cut to be
// kept, the records that state it, and where to read it, the address of the
// first of those records that gives one or, where none does, the address
// their dataset was fetched from. Records that state the same text are named
// by one Description, and records that state different texts each by their
// own, so no text is shown twice and none is taken for another's.
type Description struct {
	Text    string   `json:"text" yaml:"text"`
	Cut     bool     `json:"cut,omitempty" yaml:"cut,omitempty"`
	Records []string `json:"records" yaml:"records"`
	Address string   `json:"address,omitempty" yaml:"address,omitempty"`

	// of is the dataset the first of Records is of while the match is made,
	// which ReadFrom reads its address from.
	of string
}

// CutNote is what every view says of d when it was cut: that it was, and
// where the whole text is read, so a cut text is never taken for the whole.
// It is empty for a text that was not cut.
func (d Description) CutNote() string { return cutNote(d.Cut, d.Address) }

// cutNote is what every view says of a text that was cut and is read whole
// at address, where one is known; it is empty for a text that was not cut.
func cutNote(cut bool, address string) string {
	switch {
	case !cut:
		return ""
	case address == "":
		return "cut"
	}
	return "cut; full text at " + address
}

// statedBy is the line every view leads t with where t names who states
// it: who, and where it is read, where that is known. It is empty for a
// text that names no one, which is its record's own.
func statedBy(t vulnrecord.Text) string {
	switch {
	case t.By == "":
		return ""
	case t.Address == "":
		return "stated by " + t.By + "\n"
	}
	return "stated by " + t.By + "; read at " + t.Address + "\n"
}

// DetailLine is one kind of detail of a vulnerability as every view states
// it: what the view calls it and each thing stated. Apart says each is a
// text of its own, as a workaround is, which a view sets apart from the
// next, where the others are names it lists together.
type DetailLine struct {
	Label  string
	Values []string
	Apart  bool
}

// DetailLines is found's detail as every view states it, each kind only
// where something is stated: the files, components, and routines named, the
// weaknesses by identifier and the name MITRE's catalog gives each, the
// attack patterns by identifier, and each configuration, exploit,
// mitigation, workaround, and solution, one that was cut saying so and
// where the whole text is, and one that names who states it led by a line
// that says who and where it is read.
func (found Vulnerability) DetailLines() []DetailLine {
	d := found.Detail
	if d == nil {
		return nil
	}
	weaknesses := make([]string, 0, len(d.CWE))
	for _, id := range d.CWE {
		weaknesses = append(weaknesses, registry.WeaknessTitle(id))
	}
	texts := func(stated []vulnrecord.Text) []string {
		out := make([]string, 0, len(stated))
		for _, t := range stated {
			line := t.Text
			if note := cutNote(t.Cut, t.Address); note != "" {
				line += " ... (" + note + ")"
			}
			out = append(out, statedBy(t)+line)
		}
		return out
	}
	lines := []DetailLine{
		{Label: "files", Values: d.Files},
		{Label: "components", Values: d.Components},
		{Label: "routines", Values: d.Routines},
		{Label: "weaknesses", Values: weaknesses},
		{Label: "attack patterns", Values: d.CAPEC},
		{Label: "configuration", Values: texts(d.Configurations), Apart: true},
		{Label: "exploit", Values: texts(d.Exploits), Apart: true},
		{Label: "mitigation", Values: texts(d.Mitigations), Apart: true},
		{Label: "workaround", Values: texts(d.Workarounds), Apart: true},
		{Label: "solution", Values: texts(d.Solutions), Apart: true},
	}
	return slices.DeleteFunc(lines, func(l DetailLine) bool { return len(l.Values) == 0 })
}

// StatedBy names the records that state d of found, as every view leads a
// description with them where found's descriptions are of different records,
// so no text is taken for another record's. It is empty where every
// description is stated by the records that state d, as where d is the only
// one, or one record states several.
func (found Vulnerability) StatedBy(d Description) string {
	if !slices.ContainsFunc(found.Descriptions, func(other Description) bool { return !slices.Equal(other.Records, d.Records) }) {
		return ""
	}
	return strings.Join(d.Records, ", ")
}

// hung is text as the lines a text report writes it on: its first led by
// lead, and each line after it set in under the first, so a text of several
// lines reads as one text and none of its lines as the next thing stated.
func hung(lead, text string) []string {
	lines := strings.Split(text, "\n")
	lines[0] = lead + lines[0]
	for i := 1; i < len(lines); i++ {
		if lines[i] != "" {
			lines[i] = hangIndent + lines[i]
		}
	}
	return lines
}

// hangIndent sets each line of a text after its first in under it.
const hangIndent = "  "

// descriptionLines is what found's records state of it as the text report
// writes them under it, each as hung lays it out: one description alone, and
// several each led by the records that state it; a text that was cut ends
// by saying so.
func descriptionLines(found Vulnerability) []string {
	lines := make([]string, 0, len(found.Descriptions))
	for _, d := range found.Descriptions {
		lead, text := "", d.Text
		if by := found.StatedBy(d); by != "" {
			lead = by + ": "
		}
		if note := d.CutNote(); note != "" {
			text += " ... (" + note + ")"
		}
		lines = append(lines, hung(lead, text)...)
	}
	return lines
}

// writeHostLine writes line, text of a source, under indent as one line of
// a text report, and an empty one as an empty line.
func writeHostLine(ew *render.ErrWriter, indent, line string) {
	if line == "" {
		ew.Printf("\n")
		return
	}
	ew.Printf("%s%s\n", indent, line)
}

// writeDescribed writes what found's records state of it, then its detail,
// and then the audit conditions it bears on, under its line of a list of the
// text report: the names of a kind on one line, and each mitigation,
// workaround, and solution on its own lines.
func writeDescribed(ew *render.ErrWriter, found Vulnerability) {
	const indent = "      "
	for _, line := range descriptionLines(found) {
		writeHostLine(ew, indent, line)
	}
	for _, l := range found.DetailLines() {
		stated := []string{strings.Join(l.Values, "; ")}
		if l.Apart {
			stated = l.Values
		}
		for _, s := range stated {
			for _, line := range hung(l.Label+": ", s) {
				writeHostLine(ew, indent, line)
			}
		}
	}
	if len(found.Conditions) > 0 {
		bears := make([]string, len(found.Conditions))
		for i, c := range found.Conditions {
			bears[i] = c.Text()
		}
		ew.Printf("      bears on: %s\n", strings.Join(bears, ", "))
	}
}

// Advisory is one record that names a vulnerability, as its source states
// it: its identifier, the address of its advisory, its severity from its own
// rating or scores, the fixed versions its own ranges give, its own scores,
// the word its source marks the package with, as Debian's tracker marks one
// unimportant, and who marked it, and, where its source publishes each fix for a product a host
// may not have, as SUSE does for its modules and LTSS, each product with the
// fixed versions it is published with, and beside them the release's own
// stream for a version a product publishes as well. A source that gives no
// address, rating, fixed version, score, word, or product leaves that empty,
// so where sources disagree each is shown with its own.
type Advisory struct {
	ID       string             `json:"id" yaml:"id"`
	Address  string             `json:"address,omitempty" yaml:"address,omitempty"`
	Severity Severity           `json:"severity" yaml:"severity"`
	Fixed    []string           `json:"fixed,omitempty" yaml:"fixed,omitempty"`
	Scores   []vulnrecord.Score `json:"scores,omitempty" yaml:"scores,omitempty"`
	Marked   string             `json:"marked,omitempty" yaml:"marked,omitempty"`
	MarkedBy string             `json:"marked_by,omitempty" yaml:"marked_by,omitempty"`
	Products []ProductFix       `json:"products,omitempty" yaml:"products,omitempty"`

	// References are the advisories the record refers to beside its own,
	// none for a source that states none.
	References []vulnrecord.Reference `json:"references,omitempty" yaml:"references,omitempty"`

	// releaseOwn names the release's own streams among Products while the
	// match is made, which shown keeps only where a product publishes the
	// same version.
	releaseOwn []string
}

// ProductFix is a product of the release a record publishes a fix for, the
// fixed versions it publishes there, and what a fix there needs beyond the
// release's own repositories, empty where they carry it.
type ProductFix struct {
	Product string   `json:"product" yaml:"product"`
	Fixed   []string `json:"fixed" yaml:"fixed"`
	Needs   string   `json:"needs,omitempty" yaml:"needs,omitempty"`
}

// FixedText is what a names as fixed, as every view states it: each fixed
// version, with the products it is published for where a names them.
func (a Advisory) FixedText() string {
	parts := make([]string, 0, len(a.Fixed))
	for _, version := range a.Fixed {
		part := version
		if products := namesByNeed(productsFixedIn(a, version)); len(products) > 0 {
			part += " for " + strings.Join(products, ", ")
		}
		parts = append(parts, part)
	}
	return "fixed in " + strings.Join(parts, "; ")
}

// FixedFor is the products found's fix is published for, each once, those
// the release's repositories carry first, or none where no record names a
// product, so a view never states a fix as the host's to install that only a
// product it may not have carries.
func (found Vulnerability) FixedFor() []string {
	var products []ProductFix
	for _, a := range found.Advisories {
		products = append(products, productsFixedIn(a, found.Fixed)...)
	}
	return namesByNeed(products)
}

// productsFixedIn is the products a publishes version for, in its order.
func productsFixedIn(a Advisory, version string) []ProductFix {
	var products []ProductFix
	for _, p := range a.Products {
		if slices.Contains(p.Fixed, version) {
			products = append(products, p)
		}
	}
	return products
}

// namesByNeed names products, each once, those whose fix needs nothing
// first, then those whose fix needs a subscription, then those whose terms
// are not stated, each group in the order given, so a fix the release
// carries is named ahead of the products a host may not have.
func namesByNeed(products []ProductFix) []string {
	slices.SortStableFunc(products, func(a, b ProductFix) int { return a.needRank() - b.needRank() })
	var names []string
	for _, p := range products {
		names = appendNew(names, p.named())
	}
	return names
}

// needRank is where namesByNeed places p: by what a fix there needs, read
// from Needs so a report read back is ordered as it was written.
func (p ProductFix) needRank() int {
	switch p.Needs {
	case "":
		return 0
	case needsUnstated:
		return 2
	case needsUpstream:
		return 3
	case needsNotReleased:
		return 4
	}
	return 1
}

// named is p's product as every view names it, with what a fix there needs
// after it where it needs anything.
func (p ProductFix) named() string {
	if p.Needs == "" {
		return p.Product
	}
	return p.Product + " (" + p.Needs + ")"
}

// FixText is what every view states of found's fix: the version, with the
// products it is published for where its records name them.
func (found Vulnerability) FixText() string {
	part := "fixed in " + found.Fixed
	if products := found.FixedFor(); len(products) > 0 {
		part += " for " + strings.Join(products, ", ")
	}
	return part
}

// needText is what found's fix needs, as a line of the text report's count of
// such fixes states it: the source's own words where its records give them,
// and otherwise the products the fix is published for, after "a subscription
// to" for one a subscription gives, with any product publishing it whose
// terms are not stated named apart, so it is never read as a subscription.
// A fix published upstream names the products that publish it, where its
// records name any, which is where upstream is.
func needText(found Vulnerability) string {
	var words, subscribed, unstated, upstream []string
	for _, a := range found.Advisories {
		for _, p := range a.Products {
			if !slices.Contains(p.Fixed, found.Fixed) {
				continue
			}
			switch p.Needs {
			case needsSubscription:
				subscribed = appendNew(subscribed, p.Product)
			case needsUnstated:
				unstated = appendNew(unstated, p.Product)
			case needsUpstream:
				upstream = appendNew(upstream, p.Product)
			case needsNotReleased:
			default:
				words = appendNew(words, p.Needs)
			}
		}
	}
	switch {
	case len(words) > 0:
		return strings.Join(words, "; ")
	case found.Status == StatusFixUnstated:
		return strings.Join(unstated, ", ")
	case found.Status == StatusFixUpstream && len(upstream) > 0:
		return "fixed in " + strings.Join(upstream, ", ")
	case found.Status == StatusFixUpstream, found.Status == StatusFixNotReleased:
		return ""
	}
	text := needsSubscription + " to " + strings.Join(subscribed, " or ")
	if len(unstated) > 0 {
		text += ", or " + strings.Join(unstated, " or ") + ", whose terms are not stated"
	}
	return text
}

// Mark is a word a source marks a package with, and the source that marked
// it, so the same word from two sources is never read as one's.
type Mark struct{ Word, By string }

// String is the mark as every view writes it: the word, then who marked it.
func (m Mark) String() string { return m.Word + " by " + m.By }

// Mark is the mark a's source gives the package, and whether it gives one.
func (a Advisory) Mark() (Mark, bool) {
	return Mark{Word: a.Marked, By: a.MarkedBy}, a.Marked != ""
}

// Marks is the marks found's records give its package, each once, in the
// order of its records.
func (found Vulnerability) Marks() []Mark {
	var marks []Mark
	for _, a := range found.Advisories {
		if mark, ok := a.Mark(); ok && !slices.Contains(marks, mark) {
			marks = append(marks, mark)
		}
	}
	return marks
}

// Exploited is a catalog of vulnerabilities known to be exploited, as a
// match is marked from it: the entry of each vulnerability it lists.
type Exploited interface {
	Entry(id string) (kev.Entry, bool)
}

// Predictions is a file of exploit prediction scores, as a match is scored
// from it: the prediction of each vulnerability it scores.
type Predictions interface {
	Prediction(id string) (epss.Prediction, bool)
}

// Details is a dataset that states detail of vulnerabilities, as a match is
// given it: the detail of each vulnerability it states any of.
type Details interface {
	Detail(id string) (vulnrecord.Detail, bool)
}

// ReadFrom states the data v was matched against: use, the dataset the match
// is of, and also, each further dataset it read records from or why it read
// none from one. A description none of whose records gives an address is
// given the address their dataset was fetched from, which is never one made
// up from an identifier.
func (v *View) ReadFrom(use dataset.Use, also []dataset.Use) {
	v.Use, v.Also = use, also
	sources := map[string]string{ownDataset: use.Source}
	for _, a := range also {
		sources[a.ID] = a.Source
	}
	for _, pkg := range v.Packages {
		for _, found := range pkg.Vulnerabilities {
			for i := range found.Descriptions {
				d := &found.Descriptions[i]
				d.Address = cmp.Or(d.Address, sources[d.of])
			}
		}
	}
}

// MarkExploited marks each vulnerability catalog lists with its entry. use is
// the catalog's data, or why it was not read, in which case catalog lists
// nothing and the view says so.
func (v *View) MarkExploited(catalog Exploited, use dataset.Use) {
	v.KnownExploited = &use
	v.each(func(found *Vulnerability) {
		if entry, ok := catalog.Entry(found.ID); ok {
			found.KnownExploited = &entry
		}
	})
	v.arrange()
}

// MarkPredicted gives each vulnerability scores holds its prediction. use is
// the file's data, or why it was not read, in which case scores holds nothing
// and the view says so.
func (v *View) MarkPredicted(scores Predictions, use dataset.Use) {
	v.ExploitPrediction = &use
	v.each(func(found *Vulnerability) {
		if p, ok := scores.Prediction(found.ID); ok {
			found.ExploitPrediction = &p
		}
	})
	v.arrange()
}

// MarkDetailed adds what details states of each vulnerability to the detail
// it has, what its records and any dataset read before state, each thing
// once. use is the dataset's data, or why it was not read, in which case
// details states nothing and the view says so. Detail neither orders nor
// counts a vulnerability, so the view is not arranged again.
func (v *View) MarkDetailed(details Details, use dataset.Use) {
	v.Detail = append(v.Detail, use)
	v.each(func(found *Vulnerability) {
		d, ok := details.Detail(found.ID)
		if !ok || d.Empty() {
			return
		}
		var all vulnrecord.Detail
		if found.Detail != nil {
			all.Add(*found.Detail)
		}
		all.Add(d)
		found.Detail = &all
	})
}

// each calls mark with every vulnerability of every package, to change.
func (v *View) each(mark func(*Vulnerability)) {
	for i := range v.Packages {
		vulns := v.Packages[i].Vulnerabilities
		for j := range vulns {
			mark(&vulns[j])
		}
	}
}

// arrange puts each package's vulnerabilities in the order every view lists
// them and fills the counts, after a mark that changes either.
func (v *View) arrange() {
	for i := range v.Packages {
		slices.SortFunc(v.Packages[i].Vulnerabilities, vulnerabilityOrder)
	}
	v.count()
}

// NotMatched is a vulnerability of an installed package that could not be
// judged, and why. System is set for a unit of the host's system, such as
// Windows at its build, which is not an installed package, and CarriedBy
// each revision of a snap that carries the package, for one inside snaps.
type NotMatched struct {
	ID        string    `json:"id" yaml:"id"`
	Package   string    `json:"package" yaml:"package"`
	Installed string    `json:"installed" yaml:"installed"`
	System    bool      `json:"system,omitempty" yaml:"system,omitempty"`
	CarriedBy []Carrier `json:"carried_by,omitempty" yaml:"carried_by,omitempty"`
	Reason    string    `json:"reason" yaml:"reason"`
}

// count fills the counts from what the view holds, and what the unconfirmed
// are where it holds any. The vulnerability totals
// count the host's system's; the package counts do not.
func (v *View) count() {
	v.Counts = Counts{Packages: v.Installed, NotCovered: v.NotCovered, NotMatched: len(v.NotMatched), OfSystem: v.OfSystem}
	for _, pkg := range v.Packages {
		c := pkg.Tally()
		v.Counts.FixAvailable += c.Fixable
		v.Counts.FixSubscription += c.Subscription
		v.Counts.FixUnstated += c.Unstated
		v.Counts.FixUpstream += c.Upstream
		v.Counts.FixNotReleased += c.NotReleased
		v.Counts.Unfixed += c.Unfixed
		v.Counts.Tracked += c.Tracked
		v.Counts.Unversioned += c.Unversioned
		v.Counts.Unconfirmed += c.Unconfirmed
		v.Counts.KnownExploited += c.Known
		v.Counts.StatedExploited += c.Stated
		if pkg.System {
			continue
		}
		for _, with := range []struct {
			count    int
			packages *int
		}{
			{c.Fixable, &v.Counts.PackagesWithFix},
			{c.Subscription, &v.Counts.PackagesWithFixSubscription},
			{c.Unstated, &v.Counts.PackagesWithFixUnstated},
			{c.Upstream, &v.Counts.PackagesWithFixUpstream},
			{c.NotReleased, &v.Counts.PackagesWithFixNotReleased},
			{c.Unfixed, &v.Counts.PackagesWithUnfixed},
			{c.Tracked, &v.Counts.PackagesWithTracked},
			{c.Unversioned, &v.Counts.PackagesWithUnversioned},
			{c.Unconfirmed, &v.Counts.PackagesWithUnconfirmed},
		} {
			if with.count > 0 {
				*with.packages++
			}
		}
	}
	v.UnconfirmedMeans = ""
	if v.Counts.Unconfirmed > 0 {
		v.UnconfirmedMeans = unconfirmedMeans
	}
}

// Tally is how many of a package's vulnerabilities have a fix available, a
// fix that needs a subscription, a fix whose terms are not stated, a fix
// published upstream, or a fix not released for the host's edition, are
// unfixed, have a tracking bug open, have a fix with no version stated, or
// are unconfirmed,
// how many are known to be exploited, and how many a publisher of their
// records states are exploited. Every view that counts a package's
// vulnerabilities reads it, so a status is counted in one place.
type Tally struct {
	Fixable, Subscription, Unstated, Upstream, NotReleased, Unfixed, Tracked, Unversioned, Unconfirmed, Known, Stated int
}

// Tally counts the package's vulnerabilities by their status.
func (p PackageMatches) Tally() Tally {
	var c Tally
	for _, found := range p.Vulnerabilities {
		if found.KnownExploited != nil {
			c.Known++
		}
		if len(found.StatedExploitedBy) > 0 {
			c.Stated++
		}
		switch found.Status {
		case StatusFixAvailable:
			c.Fixable++
		case StatusFixSubscription:
			c.Subscription++
		case StatusFixUnstated:
			c.Unstated++
		case StatusFixUpstream:
			c.Upstream++
		case StatusFixNotReleased:
			c.NotReleased++
		case StatusTracked:
			c.Tracked++
		case StatusUnversioned:
			c.Unversioned++
		case StatusUnconfirmed:
			c.Unconfirmed++
		case StatusUnfixed:
			c.Unfixed++
		}
	}
	return c
}

// WriteText writes v as the vulnerabilities section of a text report: the
// dataset, or why no match was made; each unit of the host's system on its own
// line, which is all the text states of a kernel installed and not running,
// its vulnerabilities counted there and listed nowhere beneath; the packages
// not judged because their dataset was not read, and why; the packages'
// counts, and how each application found affected was matched, left out when the match judged the system
// alone; the EPSS scores file, or why
// it was not read; every vulnerability known to be exploited, fixed or not, or
// why that was not read; apart from them, every vulnerability a publisher of
// its records states is exploited, with who states it; the rest of those with a fix available, one a line
// led by its severity and, when the scores were read, its EPSS score; under
// each vulnerability it lists, what its records state of it; for
// those whose fix needs a subscription, and those whose fix's terms are not
// stated, a count for each package and what the fix needs; and for the
// unfixed, a count for each package. Both lists are in the order every view
// lists vulnerabilities.
// Every match is in the JSON and YAML reports and the results browser; the
// counted are counted here, since a release can carry thousands. After the
// host's match, or the reason none was made, come the host's snaps, each
// with what was judged of the packages inside it or why nothing was, and the
// match of those packages for each release they are of, written as the
// host's is, each line that counts a package's vulnerabilities ending with
// the snaps that carry it. This is the one text renderer of a match.
func WriteText(w io.Writer, v View) error {
	ew := render.NewErrWriter(w)
	if v.NotDone != "" {
		ew.Printf("Matching was not done: %s\n", v.NotDone)
	} else {
		writeMatch(ew, v, true)
	}
	writeCarried(ew, v)
	if v.Made() {
		ew.Printf("\nEvery match, the unfixed included, is in the JSON and YAML reports and the results browser.\n")
	}
	return ew.Err()
}

// writeMatch writes a match that was made, the host's own or that of the
// packages inside its snaps of one release, as WriteText states. The scores
// file and the datasets of detail are stated where data is set, so a report
// of several matches marked from the same data states each once.
func writeMatch(ew *render.ErrWriter, v View, data bool) {
	ew.Printf("Matched against %s\n", v.About())
	for _, line := range alsoLines(v.Also) {
		ew.Printf("%s\n", line)
	}
	for _, s := range v.Systems {
		ew.Printf("%s\n", s.said(v.SystemFound(s)+v.knownBeside(s)))
		if newer := NewerFound(s); newer != "" {
			ew.Printf("  %s\n", newer)
		}
	}
	for _, n := range v.NotJudged {
		ew.Printf("%s\n", n.said())
	}
	if v.Counts.Packages > 0 || !slices.ContainsFunc(v.Systems, func(s System) bool { return s.NotJudged == "" }) {
		ew.Printf("%s\n", countsLine(v))
	}
	writeMatchedAs(ew, v)
	writeMarked(ew, v)

	if data {
		writePredicted(ew, v)
		writeDetailed(ew, v)
	}
	lists := v.inLists()
	writeKnownExploited(ew, lists)
	writeStatedExploited(ew, lists)
	writeFixAvailable(ew, lists)
	writeByNeed(ew, lists, StatusFixSubscription, "Fix needs a subscription", lists.Counts.FixSubscription)
	writeByNeed(ew, lists, StatusFixUnstated, "Fix whose terms are not stated", lists.Counts.FixUnstated)
	writeByNeed(ew, lists, StatusFixUpstream, "Fixed upstream", lists.Counts.FixUpstream)
	writeByNeed(ew, lists, StatusFixNotReleased, "Fix not released for this edition", lists.Counts.FixNotReleased)
	writeUnfixed(ew, lists)
	writeListed(ew, lists, StatusTracked, "Tracking bugs open", "a bug says a vulnerability is tracked against a package, not that the package is affected", lists.Counts.Tracked)
	writeListed(ew, lists, StatusUnversioned, "No fixed version stated", "the source names a fix and no version that carries it, which does not say whether it is installed", lists.Counts.Unversioned)
	writeUnconfirmed(ew, lists)
	if len(v.NotMatched) > 0 {
		ew.Printf("\nNot matched:\n")
		for _, n := range v.NotMatched {
			ew.Printf("  %-20s %s %s: %s%s\n", n.ID, n.Package, n.Installed, n.Reason, inSnaps(n.CarriedBy))
		}
	}
}

// writeMatchedAs writes how each application of v found affected was
// matched, with the version its entry states where it was compared by
// another.
func writeMatchedAs(ew *render.ErrWriter, v View) {
	for _, pkg := range v.Packages {
		as := pkg.MatchedAs()
		if as == "" {
			continue
		}
		if pkg.Stated != "" {
			as += "; its entry states version " + pkg.Stated
		}
		ew.Printf("  %s %s: %s\n", pkg.Package, pkg.Installed, as)
	}
}

// countsLine is the text report's line of v's counts: the packages matched,
// the vulnerabilities with a fix available, with a fix that needs a
// subscription, whose terms are not stated, published upstream, or not
// released for the host's edition where there are any, and unfixed, each with
// the units it is in, the pairs not matched, and the packages no record
// covers, which for applications are those tied to no product of a record,
// with those that are the system's own. The totals count the system's vulnerabilities with the packages',
// so each names the units as unitsOf does: the packages, the system, or both.
func countsLine(v View) string {
	c := v.Counts
	parts := []string{fmt.Sprintf("%s with a fix available in %s",
		render.Count(c.FixAvailable, "vulnerability", "vulnerabilities"), unitsOf(v, StatusFixAvailable))}
	for _, f := range []struct {
		count        int
		status, says string
	}{
		{c.FixSubscription, StatusFixSubscription, "with a fix that needs a subscription"},
		{c.FixUnstated, StatusFixUnstated, "with a fix whose terms are not stated"},
		{c.FixUpstream, StatusFixUpstream, "fixed upstream"},
		{c.FixNotReleased, StatusFixNotReleased, "with a fix not released for this edition"},
	} {
		if f.count > 0 {
			parts = append(parts, fmt.Sprintf("%d %s in %s", f.count, f.says, unitsOf(v, f.status)))
		}
	}
	parts = append(parts,
		fmt.Sprintf("%s in %s", render.Count(c.Unfixed, "unfixed", "unfixed"), unitsOf(v, StatusUnfixed)),
		render.Count(c.NotMatched, "pair", "pairs")+" not matched")
	if v.Order == softwarelist.ManagerApplication {
		parts = append(parts, v.units(c.NotCovered)+" not mapped to a product a record names")
	} else {
		parts = append(parts, v.units(c.NotCovered)+" no record covers")
	}
	if c.OfSystem > 0 {
		parts = append(parts, v.units(c.OfSystem)+" the system's own, judged as the system")
	}
	return v.units(c.Packages) + " matched: " + strings.Join(parts, ", ")
}

// writeByNeed writes, under title, for each package of v with count
// vulnerabilities of status between them, how many of its vulnerabilities
// have that status for each thing their fix needs, as the text report counts
// them rather than listing them, since a release past its standard support
// can carry thousands.
func writeByNeed(ew *render.ErrWriter, v View, status, title string, count int) {
	if count == 0 {
		return
	}
	ew.Printf("\n%s, by %s:\n", title, v.Noun())
	for _, pkg := range v.Packages {
		var needs []string
		counts := map[string]int{}
		for _, found := range pkg.Vulnerabilities {
			if found.Status == status {
				need := needText(found)
				needs = appendNew(needs, need)
				counts[need]++
			}
		}
		for _, need := range needs {
			line := fmt.Sprintf("%s %s: %d", pkg.Package, pkg.Installed, counts[need])
			if need != "" {
				line += ", " + need
			}
			ew.Printf("  %s\n", line+inSnaps(pkg.CarriedBy))
		}
	}
}

// fixParts are the counts of vulnerabilities whose fix needs a subscription,
// states no terms, is published upstream, or is not released for the host's
// edition, as a line of what was found states them, each where there are any.
func fixParts(subscription, unstated, upstream, notReleased int) []string {
	var parts []string
	if subscription > 0 {
		parts = append(parts, fmt.Sprintf("%d with a fix that needs a subscription", subscription))
	}
	if unstated > 0 {
		parts = append(parts, fmt.Sprintf("%d with a fix whose terms are not stated", unstated))
	}
	if upstream > 0 {
		parts = append(parts, fmt.Sprintf("%d fixed upstream", upstream))
	}
	if notReleased > 0 {
		parts = append(parts, fmt.Sprintf("%d with a fix not released for this edition", notReleased))
	}
	return parts
}

// SystemFound is what the match found in s, a unit of the host's system, as
// every view states it: the count of each status found, or that nothing was,
// which does not say it has nothing, or, for a unit not judged, why.
func (v View) SystemFound(s System) string {
	if s.NotJudged != "" {
		return "not judged: " + s.NotJudged
	}
	if pkg, ok := v.foundIn(s); ok {
		c := pkg.Tally()
		found := append([]string{render.Count(c.Fixable, "vulnerability", "vulnerabilities") + " with a fix available"}, fixParts(c.Subscription, c.Unstated, c.Upstream, c.NotReleased)...)
		found = append(append(found, render.Count(c.Unfixed, "unfixed", "unfixed")), claimedParts(c.Tracked, c.Unversioned, c.Unconfirmed)...)
		return strings.Join(found, ", ")
	}
	return "no vulnerability matched; this does not say it has none"
}

// foundIn is the vulnerabilities v holds of s, a unit of the host's system,
// and false when it holds none.
func (v View) foundIn(s System) (PackageMatches, bool) {
	for _, pkg := range v.Packages {
		if pkg.System && pkg.Package == s.Name && pkg.Installed == s.Installed {
			return pkg, true
		}
	}
	return PackageMatches{}, false
}

// knownBeside is how many vulnerabilities of s, a kernel installed and not
// running, are known to be exploited, and how many a publisher states are,
// as its line of the text report ends when there are any, since the text
// lists none of its vulnerabilities; it is empty for any other unit, whose
// own are listed.
func (v View) knownBeside(s System) string {
	beside := ""
	if pkg, ok := v.foundIn(s); ok && s.KernelState() == kernelNotRunning {
		c := pkg.Tally()
		if c.Known > 0 {
			beside += ", " + render.Count(c.Known, "known exploited", "known exploited")
		}
		if c.Stated > 0 {
			beside += ", " + statedCount(c.Stated)
		}
	}
	return beside
}

// statedCount is n vulnerabilities a publisher of their records states are
// exploited, as every line that counts them says it, in words no line says
// of those a catalog lists.
func statedCount(n int) string {
	return render.Count(n, "stated as exploited by its publisher", "stated as exploited by their publishers")
}

// inLists is v as the lists of the text report hold it: without the kernels
// installed and not running, each stated on its own line above them, and with
// the counts the lists' headings state those of what is left. Every other
// view lists every vulnerability.
func (v View) inLists() View {
	lists := v
	lists.Packages = make([]PackageMatches, 0, len(v.Packages))
	for _, pkg := range v.Packages {
		if s, ok := v.SystemOf(pkg); ok && s.KernelState() == kernelNotRunning {
			c := pkg.Tally()
			lists.Counts.Unfixed -= c.Unfixed
			lists.Counts.FixSubscription -= c.Subscription
			lists.Counts.FixUnstated -= c.Unstated
			lists.Counts.FixUpstream -= c.Upstream
			lists.Counts.FixNotReleased -= c.NotReleased
			lists.Counts.Tracked -= c.Tracked
			lists.Counts.Unversioned -= c.Unversioned
			lists.Counts.Unconfirmed -= c.Unconfirmed
			lists.Counts.KnownExploited -= c.Known
			lists.Counts.StatedExploited -= c.Stated
			continue
		}
		lists.Packages = append(lists.Packages, pkg)
	}
	return lists
}

// Unmatched is why v holds no match of e, an installed package, as a view of
// e states it, and empty where it may hold one: the dataset of e's manager
// was not read, e is an application that is the system's own, or no record's
// vendor and product was tied to it.
func (v View) Unmatched(e softwarelist.SoftwareEntry) string {
	if s, ok := v.SnapOf(e); ok && s.NotJudged != "" {
		return "not judged: " + s.NotJudged
	}
	for _, n := range v.NotJudged {
		if n.Order == e.Manager {
			return "not judged: " + n.Reason
		}
	}
	if e.Manager != softwarelist.ManagerApplication || v.Order != e.Manager {
		return ""
	}
	if apptie.Of(e).System {
		return "the system's own, which is judged as the system"
	}
	name, version, _ := v.UnitOf(e)
	if slices.Contains(v.NotMapped, Unmapped{Package: name, Installed: version}) {
		return "not mapped: no record names a vendor and product it is tied to"
	}
	return ""
}

// NewerFound is what every view states of the kernel installed above s, the
// running kernel, or nothing when none is: that it is installed and not
// running, and, for a running kernel that was judged, which of its
// vulnerabilities the newer one fixes.
func NewerFound(s System) string {
	if s.Newer == nil {
		return ""
	}
	said := s.Name + " " + s.Newer.Installed + " is installed and not running"
	switch {
	case s.NotJudged != "":
		return said
	case len(s.Newer.Fixed) == 0:
		return said + ", and fixes none of the running kernel's vulnerabilities"
	}
	return fmt.Sprintf("%s, and fixes %d of the running kernel's vulnerabilities: %s", said, len(s.Newer.Fixed), strings.Join(s.Newer.Fixed, ", "))
}

// SystemOf is the unit of the host's system pkg is the match of, and false
// when pkg is an installed package.
func (v View) SystemOf(pkg PackageMatches) (System, bool) {
	for _, s := range v.Systems {
		if pkg.System && s.Name == pkg.Package && s.Installed == pkg.Installed {
			return s, true
		}
	}
	return System{}, false
}

// FixedByNewer is the unit of the host's system whose running kernel pkg is,
// when a kernel installed above it fixes the vulnerability id.
func (v View) FixedByNewer(pkg PackageMatches, id string) (System, bool) {
	if s, ok := v.SystemOf(pkg); ok && s.Newer != nil && slices.Contains(s.Newer.Fixed, id) {
		return s, true
	}
	return System{}, false
}

// SystemPointer is where a view of the host's system sends its reader for
// what the match found in it, or empty when it found nothing there, judged
// no system, or was not made. A view of the system states no count and no
// vulnerability of its own.
func (v View) SystemPointer() string {
	if slices.ContainsFunc(v.Packages, func(p PackageMatches) bool { return p.System && len(p.Vulnerabilities) > 0 }) {
		return "found in this system; see the Vulnerabilities section"
	}
	return ""
}

// UnitOf is the unit of v that e, an installed package, is part of: the name
// and version its records name it by, and the unit of the host's system it is
// part of, nil when the match holds it as a package of its own. An
// application is named as its entry names it, at the version it is compared
// by.
func (v View) UnitOf(e softwarelist.SoftwareEntry) (name, version string, system *System) {
	if e.Manager == softwarelist.ManagerApplication {
		return e.Name, comparedVersion(apptie.Of(e).Version, e.Version), nil
	}
	name, version = e.Named()
	if at := slices.IndexFunc(v.Systems, func(s System) bool { return s.Name == name && s.Installed == version }); at >= 0 {
		return name, version, &v.Systems[at]
	}
	return name, version, nil
}

// Summary is the match on one line, as a run's account of its modules states
// it: the dataset matched against and what was found, the known exploited
// counted only when the catalog was read, and those a publisher states are
// exploited where there are any; or why no match was made.
func (v View) Summary() string {
	if v.NotDone != "" {
		return "matching was not done: " + v.NotDone
	}
	c := v.Counts
	found := append([]string{render.Count(c.FixAvailable, "vulnerability", "vulnerabilities") + " with a fix available"}, fixParts(c.FixSubscription, c.FixUnstated, c.FixUpstream, c.FixNotReleased)...)
	found = append(append(found, render.Count(c.Unfixed, "unfixed", "unfixed")), claimedParts(c.Tracked, c.Unversioned, c.Unconfirmed)...)
	if v.KnownExploited != nil && v.KnownExploited.NotDone == "" {
		found = append(found, render.Count(c.KnownExploited, "known exploited", "known exploited"))
	}
	if c.StatedExploited > 0 {
		found = append(found, statedCount(c.StatedExploited))
	}
	return "matched against " + v.ID + ": " + strings.Join(found, ", ")
}

// claimedParts are the counts of vulnerabilities only records that do not
// say a version is affected name, as a line of what was found states them:
// those a tracking bug is open for, those with a fix and no version stated,
// and those that name the unit at no version, each where there are any.
func claimedParts(tracked, unversioned, unconfirmed int) []string {
	var parts []string
	if tracked > 0 {
		parts = append(parts, render.Count(tracked, "tracking bug open", "tracking bugs open"))
	}
	if unversioned > 0 {
		parts = append(parts, render.Count(unversioned, "with no fixed version stated", "with no fixed version stated"))
	}
	if unconfirmed > 0 {
		parts = append(parts, fmt.Sprintf("%d %s", unconfirmed, StatusUnconfirmed))
	}
	return parts
}

// writeUnconfirmed writes, for each package of v its records name for a
// vulnerability at no version, how many such vulnerabilities it has, as the
// text report counts them and does not list them, since a source can name one
// product so for hundreds.
func writeUnconfirmed(ew *render.ErrWriter, v View) {
	if v.Counts.Unconfirmed == 0 {
		return
	}
	ew.Printf("\nUnconfirmed, by %s; %s:\n", v.Noun(), unconfirmedMeans)
	for _, pkg := range v.Packages {
		if named := pkg.Tally().Unconfirmed; named > 0 {
			ew.Printf("  %s %s: %d%s\n", pkg.Package, pkg.Installed, named, inSnaps(pkg.CarriedBy))
		}
	}
}

// writeListed writes each vulnerability of v with status, count of them,
// under its title, the units they are in, and what the status says, with the
// records that name it and what they state of it.
func writeListed(ew *render.ErrWriter, v View, status, title, says string, count int) {
	if count == 0 {
		return
	}
	ew.Printf("\n%s, %s in %s; %s:\n",
		title, render.Count(count, "vulnerability", "vulnerabilities"), unitsOf(v, status), says)
	for _, l := range v.InOrder() {
		if found := l.Vulnerability; found.Status == status {
			ew.Printf("  %-20s %s %s, %s\n", found.ID, l.Package.Package, l.Package.Installed, recordsOf(found))
			writeDescribed(ew, found)
		}
	}
}

// unitsOf names the units v has vulnerabilities of status in: the packages,
// counted, the host's system, or both.
func unitsOf(v View, status string) string {
	packages, system := 0, false
	for _, pkg := range v.Packages {
		if !slices.ContainsFunc(pkg.Vulnerabilities, func(found Vulnerability) bool { return found.Status == status }) {
			continue
		}
		if pkg.System {
			system = true
		} else {
			packages++
		}
	}
	switch {
	case system && packages == 0:
		return "the system"
	case system:
		return v.units(packages) + " and the system"
	}
	return v.units(packages)
}

// Listed is one vulnerability of an affected package. Release is the release
// the package is of when it is one inside the host's snaps, and empty for
// one of the host's own match.
type Listed struct {
	Package       PackageMatches
	Vulnerability Vulnerability
	Release       string
}

// InOrder is every vulnerability of v's affected packages across packages,
// in the order a package lists its own; one named in several packages keeps
// the order of its packages.
func (v View) InOrder() []Listed {
	return inOrder(v.listed(""))
}

// listed is every vulnerability of v's affected packages, as of release.
func (v View) listed(release string) []Listed {
	var all []Listed
	for _, pkg := range v.Packages {
		for _, found := range pkg.Vulnerabilities {
			all = append(all, Listed{pkg, found, release})
		}
	}
	return all
}

// inOrder is all in the order every view lists vulnerabilities, those that
// order alike left as they were given.
func inOrder(all []Listed) []Listed {
	slices.SortStableFunc(all, func(a, b Listed) int { return vulnerabilityOrder(a.Vulnerability, b.Vulnerability) })
	return all
}

// writeFixAvailable writes the vulnerabilities of v with a fix available that
// are not known to be exploited, which are listed before them, one a line led
// by its severity and ending with the records that name it, with what they
// state of it under it.
func writeFixAvailable(ew *render.ErrWriter, v View) {
	listed := slices.DeleteFunc(v.InOrder(), func(l Listed) bool {
		return l.Vulnerability.Status != StatusFixAvailable || l.Vulnerability.KnownExploited != nil
	})
	if len(listed) == 0 {
		return
	}
	ew.Printf("\nFix available:\n")
	for _, l := range listed {
		found := l.Vulnerability
		ew.Printf("  %s%s%-20s %s %s, %s%s\n", severityColumn(found.Severity), predictionColumn(v, found), found.ID, l.Package.Package, l.Package.Installed, found.FixText(), namedBy(found))
		writeDescribed(ew, found)
	}
}

// namedBy is the part of a line of the text report that names the records
// that name found, as the update or advisory an operator installs from, or
// nothing for a vulnerability no record names.
func namedBy(found Vulnerability) string {
	if len(found.Records) == 0 {
		return ""
	}
	return "; named by " + recordsOf(found)
}

// recordsOf is the records that name found, each with its rating beside it
// where two of them rate it differently, so a report never reads sources
// that disagree as one, with the word it marks the package with where it
// marks it, and with the advisories it refers to where it refers to any; as
// a plain list where they agree and none marks it or refers to one.
func recordsOf(found Vulnerability) string {
	labels := map[string]bool{}
	for _, a := range found.Advisories {
		if word := a.Severity.Word(); word != "" {
			labels[word] = true
		}
	}
	rated := len(labels) >= 2
	refers := slices.ContainsFunc(found.Advisories, func(a Advisory) bool { return len(a.References) > 0 })
	if !rated && len(found.Marks()) == 0 && !refers {
		return strings.Join(found.Records, ", ")
	}
	parts := make([]string, 0, len(found.Advisories))
	for _, a := range found.Advisories {
		part := a.ID
		if word := a.Severity.Word(); rated && word != "" {
			part += " (" + word + ")"
		}
		if mark, ok := a.Mark(); ok {
			part += " marked " + mark.String()
		}
		if names := a.ReferenceNames(); len(names) > 0 {
			part += " refers to " + strings.Join(names, ", ")
		}
		parts = append(parts, part)
	}
	return strings.Join(parts, ", ")
}

// ReferenceNames are the names of the advisories a refers to, in the order
// its source gives them.
func (a Advisory) ReferenceNames() []string {
	names := make([]string, len(a.References))
	for i, r := range a.References {
		names[i] = r.ID
	}
	return names
}

// writeMarked writes how many of v's vulnerabilities each source marks with
// each of its words, source by source, when any marks one; what a source
// states each word means is in the note of its data, on the line naming it.
func writeMarked(ew *render.ErrWriter, v View) {
	counts := markCounts(v.InOrder(), "")
	if len(counts) == 0 {
		return
	}
	var bySource []string
	var by string
	for _, mark := range sortedMarks(counts) {
		part := fmt.Sprintf("%d %s", counts[mark], mark.Word)
		if len(bySource) > 0 && mark.By == by {
			bySource[len(bySource)-1] += ", " + part
			continue
		}
		by = mark.By
		bySource = append(bySource, by+" marks "+part)
	}
	ew.Printf("Of these, %s\n", strings.Join(bySource, "; "))
}

// writeUnfixed writes, for each package of v with unfixed vulnerabilities,
// how many, and how many of them each word the source marks the package
// with marks.
func writeUnfixed(ew *render.ErrWriter, v View) {
	if v.Counts.Unfixed == 0 {
		return
	}
	ew.Printf("\nUnfixed, by %s:\n", v.Noun())
	for _, pkg := range v.Packages {
		unfixed := pkg.Tally().Unfixed
		if unfixed == 0 {
			continue
		}
		line := fmt.Sprintf("%s %s: %s", pkg.Package, pkg.Installed, render.Count(unfixed, "unfixed", "unfixed"))
		counts := markCounts(listedOf(pkg), StatusUnfixed)
		var marked []string
		for _, mark := range sortedMarks(counts) {
			marked = append(marked, fmt.Sprintf("%d marked %s", counts[mark], mark))
		}
		if len(marked) > 0 {
			line += ", of them " + strings.Join(marked, ", ")
		}
		ew.Printf("  %s\n", line+inSnaps(pkg.CarriedBy))
	}
}

// listedOf is each vulnerability of pkg, with pkg.
func listedOf(pkg PackageMatches) []Listed {
	listed := make([]Listed, 0, len(pkg.Vulnerabilities))
	for _, found := range pkg.Vulnerabilities {
		listed = append(listed, Listed{Package: pkg, Vulnerability: found})
	}
	return listed
}

// markCounts counts the vulnerabilities of listed with status, or of any
// status when it is empty, that each mark marks. A vulnerability is counted
// once under each mark its records give its package.
func markCounts(listed []Listed, status string) map[Mark]int {
	counts := map[Mark]int{}
	for _, l := range listed {
		if status != "" && l.Vulnerability.Status != status {
			continue
		}
		for _, mark := range l.Vulnerability.Marks() {
			counts[mark]++
		}
	}
	return counts
}

// sortedMarks is the marks counted, by who marked and then by word, as every
// line that counts them states them.
func sortedMarks(counts map[Mark]int) []Mark {
	return slices.SortedFunc(maps.Keys(counts), func(a, b Mark) int {
		return cmp.Or(strings.Compare(a.By, b.By), strings.Compare(a.Word, b.Word))
	})
}

// writeKnownExploited writes the vulnerabilities of v the catalog of
// known-exploited vulnerabilities lists, fixed or not, with the records that
// name each and what they state of it, those of each certainty under its
// heading, under the catalog's data and attribution; that none is listed; or
// why the catalog was not read.
func writeKnownExploited(ew *render.ErrWriter, v View) {
	catalog := v.KnownExploited
	switch {
	case catalog == nil:
		return
	case catalog.NotDone != "":
		ew.Printf("\nKnown exploitation was not read: %s\n", catalog.NotDone)
		return
	case v.Counts.KnownExploited == 0:
		ew.Printf("\nNone is known to be exploited, by %s.\n", catalog.About())
		return
	}

	ew.Printf("\n%s, by %s:\n",
		render.Count(v.Counts.KnownExploited, "vulnerability known to be exploited", "vulnerabilities known to be exploited"), catalog.About())
	heading := ""
	for _, l := range v.InOrder() {
		found := l.Vulnerability
		if found.KnownExploited == nil {
			break
		}
		if h := found.Certainty().Heading(); h != heading {
			heading = h
			ew.Printf("  %s:\n", heading)
		}
		state := found.Status
		if found.Fixed != "" {
			state = found.FixText()
		}
		state += namedBy(found)
		ew.Printf("  %s%s%-20s %s %s, %s; added %s, ransomware use %s\n",
			severityColumn(found.Severity), predictionColumn(v, found), found.ID, l.Package.Package, l.Package.Installed, state, found.KnownExploited.Added, found.KnownExploited.Ransomware)
		writeDescribed(ew, found)
	}
	if catalog.Attribution != "" {
		ew.Printf("  %s\n", catalog.Attribution)
	}
}

// writeStatedExploited writes the vulnerabilities of v a publisher of their
// records states are exploited, fixed or not, one a line that ends with who
// states it, under a heading of its own, so none is read as the catalog's:
// the catalog lists what it lists whatever a publisher states, and one that
// both name is in both lists.
func writeStatedExploited(ew *render.ErrWriter, v View) {
	if v.Counts.StatedExploited == 0 {
		return
	}
	ew.Printf("\n%s, which is the publisher's own statement and not a catalog's:\n",
		render.Count(v.Counts.StatedExploited, "vulnerability stated as exploited by its publisher", "vulnerabilities stated as exploited by their publishers"))
	for _, l := range v.InOrder() {
		found := l.Vulnerability
		if len(found.StatedExploitedBy) == 0 {
			continue
		}
		state := found.Status
		if found.Fixed != "" {
			state = found.FixText()
		}
		ew.Printf("  %s%s%-20s %s %s, %s; stated by %s\n",
			severityColumn(found.Severity), predictionColumn(v, found), found.ID, l.Package.Package, l.Package.Installed, state, strings.Join(found.StatedExploitedBy, ", "))
	}
}

// writePredicted writes the EPSS scores file v was scored from, with the
// attribution FIRST asks for, or why it was not read.
func writePredicted(ew *render.ErrWriter, v View) {
	scores := v.ExploitPrediction
	switch {
	case scores == nil:
		return
	case scores.NotDone != "":
		ew.Printf("\nExploit prediction was not read: %s\n", scores.NotDone)
		return
	}
	ew.Printf("\nExploit prediction scored by %s.\n", scores.About())
	if scores.Attribution != "" {
		ew.Printf("  %s\n", scores.Attribution)
	}
}

// writeDetailed writes each dataset v's vulnerabilities were given their
// detail from, with the attribution its source asks for, or why it was not
// read.
func writeDetailed(ew *render.ErrWriter, v View) {
	for _, from := range v.Detail {
		if from.NotDone != "" {
			ew.Printf("\nDetail was not read: %s\n", from.NotDone)
			continue
		}
		ew.Printf("\nDetail from %s.\n", from.About())
		if from.Attribution != "" {
			ew.Printf("  %s\n", from.Attribution)
		}
	}
}

// PredictionWord is the EPSS score of found as every view puts it beside the
// severity, or a dash where the file gives none. It is empty when no scores
// were read, so that a file not read is not taken for one that scores
// nothing.
func (v View) PredictionWord(found Vulnerability) string {
	if v.ExploitPrediction == nil || v.ExploitPrediction.NotDone != "" {
		return ""
	}
	if found.ExploitPrediction == nil {
		return "EPSS -"
	}
	return "EPSS " + epss.Percent(found.ExploitPrediction.Score)
}

// predictionColumn is the EPSS column of a line of the text report, with its
// trailing space, or nothing when no scores were read.
func predictionColumn(v View, found Vulnerability) string {
	word := v.PredictionWord(found)
	if word == "" {
		return ""
	}
	return fmt.Sprintf("%-12s ", word)
}

// severityColumn is the severity column of a line of the text report, with
// its trailing space: the severity as its scale words it, or a dash where
// none is stated, as wide as the longest place a severity can have.
func severityColumn(s Severity) string {
	width := 0
	for _, place := range Places() {
		width = max(width, len(place.Place()))
	}
	word := s.Word()
	if word == "" {
		word = "-"
	}
	return fmt.Sprintf("%-*s ", width, word)
}
