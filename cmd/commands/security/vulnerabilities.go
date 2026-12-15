// cmd/commands/security/vulnerabilities.go

package security

import (
	"fmt"
	"strings"

	"github.com/papa0four/orkowatch/internal/dataset"
	"github.com/papa0four/orkowatch/internal/dataset/epss"
	"github.com/papa0four/orkowatch/internal/tone"
	"github.com/papa0four/orkowatch/internal/tui"
	"github.com/papa0four/orkowatch/internal/vulnmatch"
)

// The status filter's option for a pair that could not be judged, beside
// those a match states, the options of the known exploitation filter, which
// are also the bands the list is in when the catalog was read, and the
// options of the stated exploitation filter, in words the catalog's do not
// use, so a publisher's statement is never read as the catalog's.
const (
	statusNotMatched   = "not matched"
	knownExploited     = "known exploited"
	notKnownExploited  = "not in the catalog"
	statedExploited    = "stated by its publisher"
	notStatedExploited = "not stated"
)

// vulnerabilitiesTab is the software's match against its dataset: one record
// per vulnerability of each affected package, then those that could not be
// judged, in the order every view lists vulnerabilities. When the catalog of
// known-exploited vulnerabilities was read, those it lists come first, under
// their own heading and in the critical color, listed whichever status is
// chosen, and the tab filters by it; the rest follow under theirs, then those
// not judged. When a publisher of a vulnerability's records states it is
// exploited, the tab filters by that as well. It opens on those with a
// fix available, or on all when none has one, and filters by the severity
// the match gives each. With no match made it says why.
func vulnerabilitiesTab(v vulnmatch.View) tui.Tab {
	tab := tui.Tab{ID: tui.TabVulnerabilities, Name: "Vulnerabilities", Noun: "vulnerabilities"}
	if v.NotDone != "" {
		tab.Note = safeLines("Matching was not done: " + v.NotDone)
		return tab
	}
	against := matchedAgainst(v)
	banded := v.KnownExploited != nil && v.KnownExploited.NotDone == ""
	data := matchData{view: v, against: against, also: usesText(v.Also), exploitation: useText(v.KnownExploited), prediction: useText(v.ExploitPrediction), detail: usesText(v.Detail),
		banded: banded, stated: v.Counts.StatedExploited > 0}

	present := map[string]bool{}
	for _, l := range v.InOrder() {
		present[l.Vulnerability.Severity.Place()] = true
		tab.Records = append(tab.Records, vulnerabilityRecord(l.Package, l.Vulnerability, data))
	}
	for _, n := range v.NotMatched {
		present[vulnmatch.LevelNone] = true
		record := tui.Record{
			Title:    safeLines(n.ID + "  " + n.Package),
			Subtitle: tui.Plain(statusNotMatched),
			Fields: []tui.SummaryLine{
				{Label: unitLabel(v, n.System), Value: safeLines(n.Package)},
				{Label: "installed", Value: safeLines(n.Installed)},
				{Label: "not matched", Value: safeLines(n.Reason)},
				{Label: "matched against", Value: against},
			},
			Filters: [][]string{{statusNotMatched}, {vulnmatch.LevelNone}},
		}
		if banded {
			record.Band = notKnownExploited
			record.Filters = append(record.Filters, []string{notKnownExploited})
		}
		if data.stated {
			record.Filters = append(record.Filters, []string{notStatedExploited})
		}
		tab.Records = append(tab.Records, record)
	}

	start := vulnmatch.StatusFixAvailable
	if v.Counts.FixAvailable == 0 {
		start = tui.All
	}
	severities := []string{tui.All}
	tones := map[string]tone.Tone{}
	for _, place := range vulnmatch.Places() {
		if name := place.Place(); present[name] {
			severities = append(severities, name)
			tones[name] = tone.ForSeverity(place.Level)
		}
	}
	tab.Filters = []tui.Filter{
		{Name: "status", Options: statusOptions(v), Start: start},
		{Name: "severity", Options: severities, Start: tui.All, Tones: tones},
	}
	if banded {
		tab.Alert = knownExploited
		tab.Filters[0].Spares = knownExploited
		tab.Filters = append(tab.Filters, tui.Filter{Name: "known exploitation", Options: []string{tui.All, knownExploited, notKnownExploited}, Start: tui.All})
	}
	if data.stated {
		tab.Filters = append(tab.Filters, tui.Filter{Name: "stated exploitation", Options: []string{tui.All, statedExploited, notStatedExploited}, Start: tui.All})
	}
	return tab
}

// statusOptions are the statuses the tab filters by: those every match has,
// and a fix that needs a subscription, a fix whose terms are not stated, a
// fix published upstream, a fix not released for the host's edition, an open tracking bug, a fix
// with no version stated, or no affected version stated when the match holds
// one, which only some sources give.
func statusOptions(v vulnmatch.View) []string {
	options := []string{tui.All, vulnmatch.StatusFixAvailable}
	options = withHeld(options, v.Counts.FixSubscription, vulnmatch.StatusFixSubscription)
	options = withHeld(options, v.Counts.FixUnstated, vulnmatch.StatusFixUnstated)
	options = withHeld(options, v.Counts.FixUpstream, vulnmatch.StatusFixUpstream)
	options = withHeld(options, v.Counts.FixNotReleased, vulnmatch.StatusFixNotReleased)
	options = append(options, vulnmatch.StatusUnfixed)
	options = withHeld(options, v.Counts.Tracked, vulnmatch.StatusTracked)
	options = withHeld(options, v.Counts.Unversioned, vulnmatch.StatusUnversioned)
	options = withHeld(options, v.Counts.NoVersion, vulnmatch.StatusNoVersion)
	return append(options, statusNotMatched)
}

// withHeld is options with status after them when the match holds count of
// it.
func withHeld(options []string, count int, status string) []string {
	if count > 0 {
		return append(options, status)
	}
	return options
}

// fixSpans are the words a row of the tab ends a fix with when the host's
// repositories do not carry it, so it is never read as one the host can
// install.
var fixSpans = map[string]string{
	vulnmatch.StatusFixSubscription: ", needs a subscription",
	vulnmatch.StatusFixUnstated:     ", terms not stated",
	vulnmatch.StatusFixUpstream:     ", upstream",
	vulnmatch.StatusFixNotReleased:  ", not released for this edition",
}

// useText names the dataset a match was marked or scored from and its
// attribution, or says why it was not read; it is empty for a match that
// predates the dataset.
func useText(use *dataset.Use) string {
	if use == nil {
		return ""
	}
	return safeLines(strings.Join(use.Lines(), "\n"))
}

// usesText names each of uses, the further datasets a match read records
// from or those it read detail from, with its attribution, or why nothing
// was read from one; it is empty where there are none.
func usesText(uses []dataset.Use) string {
	var lines []string
	for i := range uses {
		lines = append(lines, uses[i].Lines()...)
	}
	return safeLines(strings.Join(lines, "\n"))
}

// advisoryLines is each record that names found on a line of its own, with
// what it states: its rating, the fixed versions it gives with the products
// each is published for, its address, and each advisory it refers to with
// that advisory's address.
func advisoryLines(found vulnmatch.Vulnerability) string {
	lines := make([]string, 0, len(found.Advisories))
	for _, a := range found.Advisories {
		parts := []string{a.ID}
		if word := a.Severity.Word(); word != "" {
			parts = append(parts, word)
		}
		if len(a.Fixed) > 0 {
			parts = append(parts, a.FixedText())
		}
		if mark, ok := a.Mark(); ok {
			parts = append(parts, "marked "+mark.String())
		}
		if a.Address != "" {
			parts = append(parts, a.Address)
		}
		for _, r := range a.References {
			parts = append(parts, strings.TrimSpace("refers to "+r.ID+" "+r.Address))
		}
		lines = append(lines, strings.Join(parts, "  "))
	}
	return safeLines(strings.Join(lines, "\n"))
}

// descriptionText is what found's records state of it, as its record shows
// it: the text, and under it that it was cut and where the whole text is
// read, when it was. Several are set apart by an empty line, each under the
// records that state it. It is empty for a vulnerability no record
// describes.
func descriptionText(found vulnmatch.Vulnerability) string {
	stated := make([]string, 0, len(found.Descriptions))
	for _, d := range found.Descriptions {
		var lines []string
		if by := found.StatedBy(d); by != "" {
			lines = append(lines, by+":")
		}
		lines = append(lines, d.Text)
		if note := d.CutNote(); note != "" {
			lines = append(lines, note)
		}
		stated = append(stated, strings.Join(lines, "\n"))
	}
	return safeLines(strings.Join(stated, "\n\n"))
}

// matchedAgainst names the dataset a match was made against, its release, its
// date, and its state, on one line.
func matchedAgainst(v vulnmatch.View) string {
	return safeLines(v.About())
}

// matchData is what every record of the tab shows of the match as a whole:
// the match, the dataset it was made against, the catalog of known-exploited
// vulnerabilities, the EPSS scores file, and the datasets read for detail as
// a record describes them, whether the records are banded by the catalog,
// and whether any is stated as exploited by a publisher of its records.
type matchData struct {
	view                                            vulnmatch.View
	against, also, exploitation, prediction, detail string
	banded, stated                                  bool
}

// fields are what a record of found shows of the match as a whole: what
// found's records state of it, where they state anything, the records that
// name found, each with what it states, the datasets it was matched against,
// the catalog and scores it was marked and scored from, and the datasets its
// detail is from.
func (data matchData) fields(found vulnmatch.Vulnerability) []tui.SummaryLine {
	var fields []tui.SummaryLine
	if text := descriptionText(found); text != "" {
		fields = append(fields, tui.SummaryLine{Label: "description", Value: text, Folds: true})
	}
	fields = append(fields,
		tui.SummaryLine{Label: "records", Value: advisoryLines(found)},
		tui.SummaryLine{Label: "matched against", Value: data.against})
	for _, f := range []tui.SummaryLine{
		{Label: "also matched against", Value: data.also},
		{Label: "known exploitation", Value: data.exploitation},
		{Label: "exploit prediction data", Value: data.prediction},
		{Label: "detail data", Value: data.detail},
	} {
		if f.Value != "" {
			fields = append(fields, f)
		}
	}
	return fields
}

// vulnerabilityRecord is one vulnerability of an affected package as the tab
// shows it, with data's description of the match, and in its band when the
// records are banded. Its subtitle is in the order the tab lists by: known
// exploitation, severity, the EPSS score, then the status, with the known
// exploitation and the severity in their tones, and ends by saying so when
// the vulnerability is of a kernel installed and not running, so the list
// shows which of its rows are not of what the host runs. Its detail ends
// with the audit conditions it bears on.
func vulnerabilityRecord(pkg vulnmatch.PackageMatches, found vulnmatch.Vulnerability, data matchData) tui.Record {
	var parts []tui.Span
	if found.KnownExploited != nil {
		parts = append(parts, tui.Span{Text: "exploited", Tone: tone.KnownExploited})
	}
	if word := found.Severity.Word(); word != "" {
		parts = append(parts, tui.Span{Text: safeLines(word), Tone: tone.ForSeverity(found.Severity.Level)})
	}
	if word := data.view.PredictionWord(found); word != "" {
		parts = append(parts, tui.Span{Text: word})
	}
	if found.Fixed != "" {
		parts = append(parts, tui.Span{Text: safeLines("fix " + found.Fixed + fixSpans[found.Status])})
	} else {
		parts = append(parts, tui.Span{Text: found.Status})
	}
	system, _ := data.view.SystemOf(pkg)
	state := system.KernelState()
	if state != "" && !system.Running {
		parts = append(parts, tui.Span{Text: "kernel " + state})
	}
	var subtitle tui.Line
	for i, part := range parts {
		if i > 0 {
			subtitle = append(subtitle, tui.Span{Text: "  "})
		}
		subtitle = append(subtitle, part)
	}
	fields := []tui.SummaryLine{{Label: unitLabel(data.view, pkg.System), Value: safeLines(pkg.Package)}}
	if state != "" {
		fields = append(fields, tui.SummaryLine{Label: "kernel", Value: state})
	}
	if len(pkg.Binaries) > 0 {
		fields = append(fields, tui.SummaryLine{Label: "installed packages built from it", Value: safeLines(strings.Join(pkg.Binaries, ", "))})
	}
	fields = append(append(fields, tui.SummaryLine{Label: "installed", Value: safeLines(pkg.Installed)}), matchedAsFields(pkg)...)
	fields = append(fields, tui.SummaryLine{Label: "status", Value: found.Status})
	fields = append(fields, fixFields(pkg, found, data.view)...)
	fields = append(fields, severityFields(found)...)
	if len(found.Scores) > 0 {
		scores := make([]string, 0, len(found.Scores))
		for _, s := range found.Scores {
			scores = append(scores, s.Type+": "+s.Score)
		}
		fields = append(fields, tui.SummaryLine{Label: "scores, as the records give them", Value: safeLines(strings.Join(scores, "\n"))})
	}
	fields = append(fields, exploitationFields(found)...)
	if p := found.ExploitPrediction; p != nil {
		fields = append(fields, tui.SummaryLine{Label: "exploit prediction", Value: fmt.Sprintf(
			"score %s, the probability that it will be exploited in the wild in the next 30 days\n"+
				"percentile %s, the proportion of all scored vulnerabilities with the same score or lower",
			epss.Percent(p.Score), epss.Percent(p.Percentile))})
	}
	fields = append(append(fields, detailFields(found)...), data.fields(found)...)
	band, filters := data.placed(found)
	return tui.Record{Title: safeLines(found.ID + "  " + pkg.Package), Subtitle: subtitle, Key: vulnerabilityKey(found.ID, pkg.Package, pkg.Installed, pkg.System), Fields: fields, Band: band, Filters: filters,
		References: conditionReferences(found)}
}

// conditionReferences are the audit conditions found bears on, each a
// reference to its rule's record of the Findings tab, worded as the text
// report words it and ending with its ties. A vulnerability that bears on
// none has no group.
func conditionReferences(found vulnmatch.Vulnerability) []tui.ReferenceGroup {
	if len(found.Conditions) == 0 {
		return nil
	}
	group := tui.ReferenceGroup{Label: "bears on"}
	for _, c := range found.Conditions {
		group.References = append(group.References, tui.Reference{Text: safeLines(c.Text() + "; " + c.Tied()), Tab: tui.TabFindings, Key: safeLines(c.Key)})
	}
	return []tui.ReferenceGroup{group}
}

// vulnerabilityKey names the record of the vulnerability id of the unit pkg
// at installed within the tab: no two of a match share the vulnerability,
// the unit's name and version, and whether the unit is of the host's system.
func vulnerabilityKey(id, pkg, installed string, system bool) string {
	return fmt.Sprintf("%q of %q at %q, of the system: %t", id, pkg, installed, system)
}

// vulnerabilityReferences lists a unit's vulnerabilities in the match's
// order, those with a fix first, then by severity, each a reference to its
// record of the tab that states its fix or status, its severity, its
// weaknesses, and the records that name it.
func vulnerabilityReferences(found vulnmatch.PackageMatches) []tui.Reference {
	references := make([]tui.Reference, 0, len(found.Vulnerabilities))
	for _, v := range found.Vulnerabilities {
		line := v.ID + "  " + v.Status
		if v.Fixed != "" {
			line = v.ID + "  " + v.FixText()
		}
		if word := v.Severity.Word(); word != "" {
			line += "  " + word
		}
		if v.Detail != nil && len(v.Detail.CWE) > 0 {
			line += "  " + strings.Join(v.Detail.CWE, ", ")
		}
		if len(v.Records) > 0 {
			line += "  " + strings.Join(v.Records, ", ")
		}
		if marks := v.Marks(); len(marks) > 0 {
			named := make([]string, len(marks))
			for i, mark := range marks {
				named[i] = mark.String()
			}
			line += "  marked " + strings.Join(named, ", ")
		}
		references = append(references, tui.Reference{Text: safeLines(line), Tab: tui.TabVulnerabilities, Key: vulnerabilityKey(v.ID, found.Package, found.Installed, found.System)})
	}
	return references
}

// placed is the band found's record is in, the catalog's when the records
// are banded, and what it falls under of each of the tab's filters, in their
// order: its status, its severity, whether the catalog lists it when the
// catalog was read, and whether a publisher states it is exploited when one
// states that of any.
func (data matchData) placed(found vulnmatch.Vulnerability) (band string, filters [][]string) {
	filters = [][]string{{found.Status}, {found.Severity.Place()}}
	if data.banded {
		band = notKnownExploited
		if found.KnownExploited != nil {
			band = knownExploited
		}
		filters = append(filters, []string{band})
	}
	if data.stated {
		stated := notStatedExploited
		if len(found.StatedExploitedBy) > 0 {
			stated = statedExploited
		}
		filters = append(filters, []string{stated})
	}
	return band, filters
}

// exploitationFields are what a record says of found's exploitation, each
// under a label of its own so neither is read as the other's: the catalog's
// entry where it lists found, and who states found is exploited where a
// publisher of its records does.
func exploitationFields(found vulnmatch.Vulnerability) []tui.SummaryLine {
	var fields []tui.SummaryLine
	if e := found.KnownExploited; e != nil {
		fields = append(fields, tui.SummaryLine{Label: "known to be exploited",
			Value: safeLines(fmt.Sprintf("added to the catalog %s\ndue date %s\nransomware use %s", e.Added, e.Due, e.Ransomware))})
	}
	if by := found.StatedExploitedBy; len(by) > 0 {
		fields = append(fields, tui.SummaryLine{Label: "stated as exploited by", Value: safeLines(strings.Join(by, "\n"))})
	}
	return fields
}

// detailFields is found's detail as its record shows it, a field of each
// kind stated: names a line each, and mitigations, workarounds, and
// solutions set apart by an empty line under a label that says whether there
// is one or several, each such field one that folds.
func detailFields(found vulnmatch.Vulnerability) []tui.SummaryLine {
	var fields []tui.SummaryLine
	for _, l := range found.DetailLines() {
		label, between := l.Label, "\n"
		if l.Apart {
			between = "\n\n"
			if len(l.Values) > 1 {
				label += "s"
			}
		}
		fields = append(fields, tui.SummaryLine{Label: label, Value: safeLines(strings.Join(l.Values, between)), Folds: l.Apart})
	}
	return fields
}

// unitLabel is what a record of v calls the unit a vulnerability is of: the
// host's system, or what v calls an installed unit, a package or an
// application.
func unitLabel(v vulnmatch.View, system bool) string {
	if system {
		return "system"
	}
	return v.Noun()
}

// matchedAsFields are the fields that say how pkg, an application, was
// matched: the version its entry states where it was compared by another,
// and the vendor and product it was tied to. A package has none.
func matchedAsFields(pkg vulnmatch.PackageMatches) []tui.SummaryLine {
	var fields []tui.SummaryLine
	if pkg.Stated != "" {
		fields = append(fields, tui.SummaryLine{Label: "version its entry states", Value: safeLines(pkg.Stated)})
	}
	if as := pkg.MatchedAs(); as != "" {
		fields = append(fields, tui.SummaryLine{Label: "matched by", Value: safeLines(as)})
	}
	return fields
}

// fixFields are the fields that say where found, a vulnerability of pkg, is
// fixed: the version, the products the fix is published for, and the kernel
// installed above the running one that fixes it, each where there is one.
func fixFields(pkg vulnmatch.PackageMatches, found vulnmatch.Vulnerability, v vulnmatch.View) []tui.SummaryLine {
	var fields []tui.SummaryLine
	if found.Fixed != "" {
		fields = append(fields, tui.SummaryLine{Label: "fixed in", Value: safeLines(found.Fixed)})
	}
	if products := found.FixedFor(); len(products) > 0 {
		fields = append(fields, tui.SummaryLine{Label: "fix published for", Value: safeLines(strings.Join(products, "\n"))})
	}
	if s, ok := v.FixedByNewer(pkg, found.ID); ok {
		fields = append(fields, tui.SummaryLine{Label: "fixed in the kernel installed", Value: safeLines(s.Name + " " + s.Newer.Installed + ", not running")})
	}
	return fields
}

// severityFields is found's severity on each scale, a line a scale: the
// general scale's first, which states that none is stated where found has
// none on it, then each other scale's, named.
func severityFields(found vulnmatch.Vulnerability) []tui.SummaryLine {
	general := vulnmatch.Severity{Level: vulnmatch.LevelNone}
	var named []vulnmatch.Severity
	for _, s := range append([]vulnmatch.Severity{found.Severity}, found.OtherSeverities...) {
		switch {
		case s.Scale != "":
			named = append(named, s)
		case s.Label != "":
			general = s
		}
	}
	fields := []tui.SummaryLine{{Label: "severity", Value: safeLines(severityText(general)), Tone: tone.ForSeverity(general.Level)}}
	for _, s := range named {
		fields = append(fields, tui.SummaryLine{Label: "severity, " + s.Scale + " scale", Value: safeLines(severityText(s)), Tone: tone.ForSeverity(s.Level)})
	}
	return fields
}

// severityText is a severity with what it rests on: the source's label and
// its basis, the level it is placed at when the label is another word, or
// that none is stated.
func severityText(s vulnmatch.Severity) string {
	if s.Label == "" {
		return vulnmatch.LevelNone
	}
	text := s.Label
	if !strings.EqualFold(s.Label, s.Level) {
		text += ", placed with " + s.Level
	}
	return text + " (" + s.Basis + ")"
}
