// internal/vulnmatch/associated.go

package vulnmatch

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"github.com/papa0four/orkowatch/internal/cvss"
	"github.com/papa0four/orkowatch/internal/dataset"
	"github.com/papa0four/orkowatch/internal/render"
	"github.com/papa0four/orkowatch/internal/security/finding"
	"github.com/papa0four/orkowatch/internal/vulnrecord"
)

// The ways a vulnerability bears on an audit condition.
const (
	// TiePackage is a vulnerability in a package the condition rests on.
	TiePackage ConditionTieKind = "package"

	// TieSourcePath is a vulnerability in the host's system whose records
	// name a source file of a component the condition rests on.
	TieSourcePath ConditionTieKind = "source path"

	// TieComponentName is a vulnerability in the host's system whose records
	// name a component the condition rests on as its vendor names it.
	TieComponentName ConditionTieKind = "component name"

	// TieAdvisory is a vulnerability in the host's system whose advisory is
	// named for a component the condition rests on.
	TieAdvisory ConditionTieKind = "advisory"

	// TieRecord is a vulnerability in the host's system whose record places it
	// in a component the condition rests on in words alone.
	TieRecord ConditionTieKind = "record"
)

type (
	// ConditionTieKind is a way a vulnerability bears on an audit condition.
	ConditionTieKind string

	// ConditionTie is why a vulnerability bears on a condition: On is what the
	// condition rests on, the package or the component as the condition
	// names it, and By the source files, the vendor's names, or the advisories the
	// vulnerability's records give that identify it. A package is its own
	// identification, so its tie has none.
	ConditionTie struct {
		Kind ConditionTieKind `json:"kind" yaml:"kind"`
		On   string           `json:"on" yaml:"on"`
		By   []string         `json:"by,omitempty" yaml:"by,omitempty"`
	}

	// Condition is an audit condition a vulnerability bears on, as the
	// vulnerability lists it: its check and rule, what the rule concluded,
	// the title and severity of its finding where it has one, and each tie.
	Condition struct {
		Check    string         `json:"check" yaml:"check"`
		Key      string         `json:"key" yaml:"key"`
		Result   finding.Result `json:"result" yaml:"result"`
		Title    string         `json:"title,omitempty" yaml:"title,omitempty"`
		Severity string         `json:"severity,omitempty" yaml:"severity,omitempty"`
		Ties     []ConditionTie `json:"ties" yaml:"ties"`
	}

	// Part is a part of a component a vulnerability is in or needs, a kernel
	// module or the word of a rule, and whether the host had it in use when it
	// was checked, empty where that is not known.
	Part struct {
		Name  string `json:"name" yaml:"name"`
		State string `json:"state,omitempty" yaml:"state,omitempty"`
	}

	// Associated is a vulnerability as an audit condition it bears on lists
	// it: the unit it is in, with whether a kernel runs, each tie, and what
	// an operator acts on, its status, fix, severity, and what its sources
	// state of a mitigation or a workaround. A package inside snaps states
	// the release it is of and each revision that carries it, which tell it
	// from one of the host's own name and version. Parts are those of the
	// component it is in or needs, Reached where it is exploited from by its
	// CVSS vector, Weakens whether a source says it lets by what a firewall is
	// to block, and Says what a source states of that, or of who is affected.
	// The match holds the rest
	// of it under the same identifier and unit.
	Associated struct {
		ID          string            `json:"id" yaml:"id"`
		Package     string            `json:"package" yaml:"package"`
		Installed   string            `json:"installed" yaml:"installed"`
		System      bool              `json:"system,omitempty" yaml:"system,omitempty"`
		Kernel      string            `json:"kernel_state,omitempty" yaml:"kernel_state,omitempty"`
		Release     string            `json:"release,omitempty" yaml:"release,omitempty"`
		CarriedBy   []Carrier         `json:"carried_by,omitempty" yaml:"carried_by,omitempty"`
		Ties        []ConditionTie    `json:"ties" yaml:"ties"`
		Status      string            `json:"status" yaml:"status"`
		Fixed       string            `json:"fixed,omitempty" yaml:"fixed,omitempty"`
		Severity    Severity          `json:"severity" yaml:"severity"`
		Mitigations []vulnrecord.Text `json:"mitigations,omitempty" yaml:"mitigations,omitempty"`
		Workarounds []vulnrecord.Text `json:"workarounds,omitempty" yaml:"workarounds,omitempty"`
		Parts       []Part            `json:"parts,omitempty" yaml:"parts,omitempty"`
		Reached     string            `json:"reached,omitempty" yaml:"reached,omitempty"`
		Weakens     bool              `json:"weakens_firewall,omitempty" yaml:"weakens_firewall,omitempty"`
		Says        *vulnrecord.Text  `json:"source_says,omitempty" yaml:"source_says,omitempty"`
	}
)

// The states of a part. One that is not in use now can be later: a user of the
// host may be able to have a module loaded.
const (
	PartLoaded    = "loaded"
	PartBuiltIn   = "built into the kernel"
	PartNotLoaded = "not loaded now"
	PartInRules   = "used by a rule"
	PartNoRule    = "used by no rule now"
)

// reaches is where a vulnerability is exploited from by the letter its CVSS
// vector states, farthest first.
var reaches = []struct {
	letter byte
	from   string
}{{'N', "over the network"}, {'A', "from an adjacent network"}, {'L', "by a local user"}, {'P', "by one at the machine"}}

// reached is where found is exploited from, the farthest any vector its records
// give states, or empty where none does.
func (found Vulnerability) reached() string {
	scores := slices.Clone(found.Scores)
	for _, a := range found.Advisories {
		scores = append(scores, a.Scores...)
	}
	for _, r := range reaches {
		if slices.ContainsFunc(scores, func(s vulnrecord.Score) bool { return cvss.AttackVector(s.Score) == r.letter }) {
			return r.from
		}
	}
	return ""
}

// Installs reports whether name, a package of manager, is one of the
// installed packages pkg is built into. A unit of the host's system is none,
// though a kernel's unit names the packages it is built into: the match does
// not say which of them a vulnerability of the system is in.
func (v View) Installs(pkg PackageMatches, manager, name string) bool {
	return !pkg.System && cmp.Or(pkg.Order, v.Order) == manager && slices.Contains(pkg.Binaries, name)
}

// Associated is found, a vulnerability of pkg, as a condition it bears on by
// ties lists it.
func (v View) Associated(pkg PackageMatches, found Vulnerability, ties []ConditionTie) Associated {
	system, _ := v.SystemOf(pkg)
	a := Associated{
		ID:        found.ID,
		Package:   pkg.Package,
		Installed: pkg.Installed,
		System:    pkg.System,
		Kernel:    system.KernelState(),
		CarriedBy: pkg.CarriedBy,
		Ties:      ties,
		Status:    found.Status,
		Fixed:     found.Fixed,
		Severity:  found.Severity,
		Reached:   found.reached(),
	}
	if found.Detail != nil {
		a.Mitigations, a.Workarounds = found.Detail.Mitigations, found.Detail.Workarounds
	}
	return a
}

// String is t as every view states it: the package, or the source files,
// vendor's names, or advisories that identify the vulnerability as in the
// component.
func (t ConditionTie) String() string {
	if len(t.By) == 0 {
		return string(t.Kind) + " " + t.On
	}
	return fmt.Sprintf("%s %s (%s)", t.Kind, strings.Join(t.By, ", "), t.On)
}

// tiesText is ties as every view states them on one line.
func tiesText(ties []ConditionTie) string {
	parts := make([]string, len(ties))
	for i, t := range ties {
		parts[i] = t.String()
	}
	return strings.Join(parts, "; ")
}

// Unit is the unit a is in as every view names it, a kernel with whether it
// runs, and a package inside snaps with its release and the revisions that
// carry it.
func (a Associated) Unit() string {
	unit := a.Package + " " + a.Installed
	if a.Kernel != "" {
		unit += ", kernel " + a.Kernel
	}
	if a.Release != "" {
		unit += ", of " + a.Release + inSnaps(a.CarriedBy)
	}
	return unit
}

// Text is a on one line as every view states it under a condition: its
// severity, its identifier, its status, its ties, the parts it is in, and where
// it is exploited from. A fix the host's own
// updates give is stated as the version it is fixed in, and any other with
// the version beside its status, so one the host cannot install is never
// read as one it can.
func (a Associated) Text() string {
	state := a.Status
	switch {
	case a.Fixed != "" && a.Status == StatusFixAvailable:
		state = "fixed in " + a.Fixed
	case a.Fixed != "":
		state += " in " + a.Fixed
	}
	text := fmt.Sprintf("%s%-20s %s; %s", severityColumn(a.Severity), a.ID, state, tiesText(a.Ties))
	for _, p := range a.Parts {
		text += "; " + p.String()
	}
	if a.Reached != "" {
		text += "; can be used " + a.Reached
	}
	return text
}

// String is the part with its state, as every view states it.
func (p Part) String() string {
	if p.State == "" {
		return "in " + p.Name
	}
	return p.Name + " " + p.State
}

// Stated is what a's sources state of what it does to the firewall or of who is
// affected, and of a mitigation and of a workaround, as a vulnerability's
// detail states them, each on the lines hung lays it out on.
func (a Associated) Stated() []string {
	var lines []string
	if a.Says != nil {
		label := "Its source says: "
		if a.Weakens {
			label = "Weakens the firewall: "
		}
		lines = append(lines, hung(label, a.Says.Text+" ("+a.Says.Address+")")...)
	}
	detail := Vulnerability{Detail: &vulnrecord.Detail{Mitigations: a.Mitigations, Workarounds: a.Workarounds}}
	for _, l := range detail.DetailLines() {
		for _, text := range l.Values {
			lines = append(lines, hung(l.Label+": ", text)...)
		}
	}
	return lines
}

// Text is c on one line as every view states it under a vulnerability: its
// rule, what the rule concluded, and the severity of its finding where it has
// one.
func (c Condition) Text() string {
	concluded := strings.ToUpper(string(c.Result))
	if c.Severity != "" {
		concluded += ", " + c.Severity
	}
	return fmt.Sprintf("%s (%s)", c.Key, concluded)
}

// AssociatedUnit is the vulnerabilities a condition lists that are in one
// unit: the unit as every view names it, how many there are, and those a
// view lists. A kernel installed and not running is counted and none of its
// vulnerabilities is listed, as the text of a match states one.
type AssociatedUnit struct {
	Unit   string
	Count  int
	Listed []Associated
}

// ByUnit is listed, the vulnerabilities a condition lists, by the unit each
// is in, in their order.
func ByUnit(listed []Associated) []AssociatedUnit {
	var units []AssociatedUnit
	for len(listed) > 0 {
		unit := AssociatedUnit{Unit: listed[0].Unit()}
		unit.Count = slices.IndexFunc(listed, func(a Associated) bool { return a.Unit() != unit.Unit })
		if unit.Count < 0 {
			unit.Count = len(listed)
		}
		if listed[0].Kernel != kernelNotRunning {
			unit.Listed = listed[:unit.Count]
		}
		units = append(units, unit)
		listed = listed[unit.Count:]
	}
	return units
}

// Text is the unit with how many of a condition's vulnerabilities are in it,
// as every view heads them.
func (u AssociatedUnit) Text() string {
	return fmt.Sprintf("%s: %d", u.Unit, u.Count)
}

// AssociatedHeading heads the vulnerabilities a condition lists in every
// view.
const AssociatedHeading = "Vulnerabilities in what it rests on"

// Tied is each way the vulnerability that lists c bears on it, on one line as
// every view states them.
func (c Condition) Tied() string {
	return tiesText(c.Ties)
}

// WriteAssociated writes listed, the vulnerabilities a condition lists, under
// indent in a text report: how many there are, then each unit with how many
// are in it and each of them on a line with what its sources state of a
// mitigation or a workaround beneath. It writes nothing for a condition that
// lists none.
func WriteAssociated(ew *render.ErrWriter, indent string, listed []Associated) {
	if len(listed) == 0 {
		return
	}
	ew.Printf("%s%s (%d):\n", indent, AssociatedHeading, len(listed))
	for _, unit := range ByUnit(listed) {
		ew.Printf("%s  %s\n", indent, unit.Text())
		for _, a := range unit.Listed {
			ew.Printf("%s    %s\n", indent, a.Text())
			for _, line := range a.Stated() {
				writeHostLine(ew, indent+"      ", line)
			}
		}
	}
}

// Against is what a match was made against and what it left out, as an audit
// associated with it states it where no view of the match is beside it: the
// dataset, or why no match was made; each further dataset read, or why it
// was not; the units of the host's system that were not judged; the
// packages that were not; the dataset the packages inside snaps of each
// release were matched against; and each snap a condition rests on a known
// package of whose packages were not judged, so a condition that lists none
// there is not read as resting on a package that has none.
type Against struct {
	dataset.Use `yaml:",inline"`

	Also      []dataset.Use `json:"also_matched_against,omitempty" yaml:"also_matched_against,omitempty"`
	Systems   []System      `json:"systems_not_judged,omitempty" yaml:"systems_not_judged,omitempty"`
	NotJudged []Unjudged    `json:"packages_not_judged,omitempty" yaml:"packages_not_judged,omitempty"`
	Carried   []CarriedUse  `json:"snap_packages_matched_against,omitempty" yaml:"snap_packages_matched_against,omitempty"`
	Snaps     []SnapJudged  `json:"snaps_not_judged,omitempty" yaml:"snaps_not_judged,omitempty"`

	// SnapFileData is the file lists the packages inside snaps that install
	// what conditions rest on were named from, or why they were not read.
	SnapFileData *dataset.Use `json:"snap_file_data,omitempty" yaml:"snap_file_data,omitempty"`

	// PackagesNotRead is why the run read no inventory for the match to
	// judge. It is the run's fact, so the command that read the inventory
	// sets it and a view of a match never does: under all, the software
	// module's row states it.
	PackagesNotRead string `json:"packages_not_read,omitempty" yaml:"packages_not_read,omitempty"`
}

// Against is what v was matched against and what it left out.
func (v View) Against() Against {
	against := Against{Use: v.Use, Also: slices.Clone(v.Also), NotJudged: slices.Clone(v.NotJudged), SnapFileData: v.SnapFileData}
	for _, s := range v.Systems {
		if s.NotJudged != "" {
			against.Systems = append(against.Systems, s)
		}
	}
	for _, c := range v.Carried {
		against.Carried = append(against.Carried, CarriedUse{Release: c.Release, Use: c.Use})
	}
	for _, s := range v.Snaps {
		if s.NotJudged != "" && slices.ContainsFunc(v.SnapFiles, func(f SnapFile) bool { return f.heldBy(s) }) {
			against.Snaps = append(against.Snaps, s)
		}
	}
	return against
}

// Lines are what a report says of a: the dataset on the first line, as
// dataset.Use states it, then each further dataset, each unit not judged,
// and the packages not judged, worded as the text of a match words them,
// then the dataset the packages inside snaps of each release were matched
// against, each snap whose packages were not judged, the file lists those
// packages were named from, and why no inventory was read.
func (a Against) Lines() []string {
	lines := append(a.Use.Lines(), alsoLines(a.Also)...)
	for _, s := range a.Systems {
		lines = append(lines, s.said("not judged: "+s.NotJudged))
	}
	for _, n := range a.NotJudged {
		lines = append(lines, n.said())
	}
	lines = append(lines, carriedLines(a.Carried)...)
	for _, s := range a.Snaps {
		lines = append(lines, "The packages inside the snap "+s.said())
	}
	lines = append(lines, snapFileLines(a.SnapFileData)...)
	if a.PackagesNotRead != "" {
		lines = append(lines, "The installed software was not judged: its inventory was not read: "+a.PackagesNotRead)
	}
	return lines
}

// alsoLines are what a text says of each further dataset a match read, with
// its attribution under it, or why it was not read.
func alsoLines(also []dataset.Use) []string {
	var lines []string
	for _, use := range also {
		if use.NotDone != "" {
			lines = append(lines, "Also not read: "+use.NotDone)
			continue
		}
		lines = append(lines, "Also matched against "+use.About())
		if use.Attribution != "" {
			lines = append(lines, "  "+use.Attribution)
		}
	}
	return lines
}

// said is the line a text gives s, a unit of the host's system, named with
// its kernel's state when it is one, saying found of it.
func (s System) said(found string) string {
	named := s.Label()
	if state := s.KernelState(); state != "" {
		named += ", kernel " + state
	}
	return "The system, " + named + ": " + found
}

// said is the line a text gives the packages n counts.
func (n Unjudged) said() string {
	return fmt.Sprintf("The %s installed were not judged: %s", render.Count(n.Count, nounOf(n.Order), nounOf(n.Order)+"s"), n.Reason)
}
