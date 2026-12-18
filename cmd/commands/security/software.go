// cmd/commands/security/software.go

package security

import (
	"fmt"
	"strings"

	"github.com/papa0four/orkowatch/internal/render"
	"github.com/papa0four/orkowatch/internal/softwarelist"
	"github.com/papa0four/orkowatch/internal/tone"
	"github.com/papa0four/orkowatch/internal/tui"
	"github.com/papa0four/orkowatch/internal/vulnmatch"
)

// The Software tab's filter by what was matched to each package, its options
// beyond all, and the key that switches between all and the affected.
const (
	matchedFilter  = "vulnerabilities"
	optionAffected = "affected"
	optionFixable  = "fix available"

	affectedSwitchKey = "a"
)

// softwareTab is the installed packages, one record each. When packages
// were matched, each package of the manager matched shows how many
// vulnerabilities it has with a fix available and unfixed and the worst
// severity among them, lists them in its detail, and the tab filters to the
// affected packages or those with a fix available; a switches between all
// and the affected. A package is joined to its match by the name and version
// the records use, so the binaries of one source share its vulnerabilities,
// and a package that is part of a unit of the host's system shows that
// unit's. A snap shows the distribution packages it records it was built
// from, and, where a match states it, how many were judged and what was
// found in them, each affected package a reference to its first
// vulnerability, or why they were not judged, whether or not the host's own
// match was made. A unit of the system has no record here: the System tab states it
// and the Vulnerabilities tab what was found in it. An application is joined
// by its name and the version it was compared by, and shows how it was
// matched. A package the match holds no match of says why: its dataset was
// not read, it is the system's own, or no record was tied to it. With no
// match made, the tab is the inventory, and each package says why.
func softwareTab(software softwarelist.SoftwareView, vulns *vulnmatch.View) tui.Tab {
	tab := tui.Tab{ID: tui.TabSoftware, Name: "Software"}
	matches := map[unitKey]vulnmatch.PackageMatches{}
	matched := vulns != nil && vulns.NotDone == ""
	if matched {
		for _, pkg := range vulns.Packages {
			matches[unitKey{pkg.Package, pkg.Installed, pkg.System}] = pkg
		}
	}
	own := matched && vulns.Counts.Packages > 0
	filtered := own || (vulns != nil && len(vulns.Carried) > 0)
	if filtered {
		tab.Filters = []tui.Filter{{Name: matchedFilter, Options: []string{tui.All, optionAffected, optionFixable}, Start: tui.All}}
		tab.Switch = tui.Switch{Key: affectedSwitchKey, Filter: matchedFilter, A: tui.All, B: optionAffected, Hint: "affected or all"}
	}

	tab.Records = make([]tui.Record, 0, len(software.Packages))
	for _, pkg := range software.Packages {
		fields := statedFields(pkg)
		record := tui.Record{Title: safeLines(pkg.Name), Subtitle: tui.Plain(safeLines(pkg.Versioned()))}
		if filtered {
			record.Filters = [][]string{nil}
		}
		switch {
		case vulns != nil && pkg.Manager == softwarelist.ManagerSnap && len(vulns.Snaps) > 0:
			fields = snapMatch(&record, fields, pkg, *vulns)
		case matched && vulns.Unmatched(pkg) != "":
			fields = append(fields, tui.SummaryLine{Label: "vulnerabilities", Value: safeLines(vulns.Unmatched(pkg))})
		case own && pkg.Manager == vulns.Order:
			fields = packageMatch(&record, fields, pkg, matches, *vulns)
		case vulns != nil && !matched:
			fields = append(fields, tui.SummaryLine{Label: "vulnerabilities", Value: safeLines("Matching was not done: " + vulns.NotDone)})
		}
		record.Fields = fields
		tab.Records = append(tab.Records, record)
	}
	return tab
}

// statedFields are the fields of what the inventory states of pkg, each
// where it states one, ending with what a snap records of the packages it
// was built from.
func statedFields(pkg softwarelist.SoftwareEntry) []tui.SummaryLine {
	fields := []tui.SummaryLine{{Label: "name", Value: safeLines(pkg.Name)}}
	for _, field := range []tui.SummaryLine{
		{Label: "version", Value: pkg.Version},
		{Label: "revision", Value: pkg.Revision},
		{Label: "disabled", Value: yes(pkg.Disabled)},
		{Label: "architecture", Value: pkg.Architecture},
		{Label: "package manager", Value: packageManager(pkg)},
		{Label: "source package", Value: pkg.Source},
		{Label: "source version", Value: pkg.SourceVersion},
		{Label: "module", Value: pkg.Module},
		{Label: "publisher", Value: pkg.Publisher},
		{Label: "publisher identifier", Value: pkg.PublisherID},
		{Label: "addresses", Value: strings.Join(pkg.Addresses, "\n")},
		{Label: "obtained from", Value: pkg.Origin},
		{Label: "path", Value: pkg.Path},
		{Label: "part of other software", Value: yes(pkg.Component)},
	} {
		if field.Value != "" {
			fields = append(fields, tui.SummaryLine{Label: field.Label, Value: safeLines(field.Value)})
		}
	}
	return append(fields, carriedFields(pkg.Carries)...)
}

// The labels of what a snap records of the packages it was built from, and
// what stands for a release it does not name.
const (
	carriedLabel   = "packages inside"
	carriedOfLabel = "packages inside are of"
	carriedUnnamed = "a release it does not name"
)

// carriedFields are the fields of what a snap records of the distribution
// packages it was built from: the release they are of and each of them, with
// its architecture where the snap states it, or why none is listed. An
// entry that is no snap has none.
func carriedFields(c *softwarelist.Carried) []tui.SummaryLine {
	switch {
	case c == nil:
		return nil
	case c.NotListed != "":
		return []tui.SummaryLine{{Label: carriedLabel, Value: safeLines("none listed: " + c.NotListed)}}
	}
	of := carriedUnnamed
	if c.Release != "" {
		of = softwarelist.Release{Distribution: c.Distribution, Release: c.Release}.String()
	}
	lines := make([]string, 0, len(c.Packages))
	for _, pkg := range c.Packages {
		name := pkg.Name
		if pkg.Architecture != "" {
			name += ":" + pkg.Architecture
		}
		lines = append(lines, safeLines(name+" "+pkg.Version))
	}
	return []tui.SummaryLine{{Label: carriedOfLabel, Value: safeLines(of)}, {Label: carriedLabel, Lines: lines}}
}

// packageManager is the package manager that installed pkg, and none for an
// application, which none did.
func packageManager(pkg softwarelist.SoftwareEntry) string {
	if pkg.Manager == softwarelist.ManagerApplication {
		return ""
	}
	return pkg.Manager
}

// yes is the word the tab shows for what an entry states is so, and none
// for what it does not.
func yes(stated bool) string {
	if stated {
		return "yes"
	}
	return ""
}

// unitKey joins a record of the Software tab to its match: the unit's name
// and version as the records name them, and whether it is a unit of the
// host's system, so a package is joined to the system's match only when the
// match holds it as part of the system.
type unitKey struct {
	name, version string
	system        bool
}

// withMatch is fields with what vulns found in a unit at version, noun naming
// it: how many vulnerabilities and the worst severity, which record's subtitle
// also states after the version, and each of them as a reference to its
// record of the Vulnerabilities tab; or that none was found, which does not
// say it has none. It puts record under the filter's options the unit falls
// under.
func withMatch(record *tui.Record, fields []tui.SummaryLine, version string, found vulnmatch.PackageMatches, affected bool, vulns vulnmatch.View, noun string) []tui.SummaryLine {
	record.Filters = [][]string{matchedOptions(found, affected)}
	if !affected {
		return append(fields, tui.SummaryLine{Label: "vulnerabilities", Value: "none matched; this does not say " + noun + " has none"})
	}
	summary := packageSummary(found)
	record.Subtitle = append(tui.Plain(safeLines(version+"  ")), summary...)
	record.References = []tui.ReferenceGroup{{Label: "matched against " + matchedAgainst(vulns), References: vulnerabilityReferences(found)}}
	return append(append(fields, tui.SummaryLine{Label: "vulnerabilities", Value: summary.String()}), matchedAsFields(found)...)
}

// snapMatch is fields with what vulns judged of pkg, a snap, through the
// packages it records inside it: how many of which release were judged, the
// tally and worst severity across those found affected, which record's
// subtitle also states, and each affected package as a reference to the
// first of its vulnerabilities in the Vulnerabilities tab, whose filter by
// what carries a package lists them all; or why the snap was not judged. It
// puts record under the filter's options the snap falls under.
func snapMatch(record *tui.Record, fields []tui.SummaryLine, pkg softwarelist.SoftwareEntry, vulns vulnmatch.View) []tui.SummaryLine {
	snap, _ := vulns.SnapOf(pkg)
	match, affected, judged := vulns.Inside(snap)
	if !judged {
		if why := vulns.Unmatched(pkg); why != "" {
			fields = append(fields, tui.SummaryLine{Label: "vulnerabilities", Value: safeLines(why)})
		}
		return fields
	}
	said := fmt.Sprintf("%s of %s judged: ", render.Count(snap.Packages, "package", "packages"), snap.Release)
	if len(affected) == 0 {
		return append(fields, tui.SummaryLine{Label: "vulnerabilities", Value: safeLines(said + "none matched; this does not say the snap has none")})
	}
	var all vulnmatch.PackageMatches
	group := tui.ReferenceGroup{Label: "affected packages inside, matched against " + matchedAgainst(match.View)}
	for _, inside := range affected {
		all.Vulnerabilities = append(all.Vulnerabilities, inside.Vulnerabilities...)
		group.References = append(group.References, tui.Reference{
			Text: safeLines(inside.Package + " " + inside.Installed + ": " + packageSummary(inside).String()),
			Tab:  tui.TabVulnerabilities, Key: carriedKey(match.Release, inside.Vulnerabilities[0].ID, inside.Package, inside.Installed),
		})
	}
	summary := packageSummary(all)
	record.Filters = [][]string{matchedOptions(all, true)}
	record.Subtitle = append(tui.Plain(safeLines(pkg.Versioned()+"  ")), summary...)
	record.References = []tui.ReferenceGroup{group}
	return append(fields, tui.SummaryLine{Label: "vulnerabilities", Value: safeLines(said + summary.String())})
}

// packageMatch is fields with what vulns found in the unit pkg is part of,
// matches holding each unit's match: the system's, or why it was not judged,
// when pkg is part of the system, and its own otherwise.
func packageMatch(record *tui.Record, fields []tui.SummaryLine, pkg softwarelist.SoftwareEntry, matches map[unitKey]vulnmatch.PackageMatches, vulns vulnmatch.View) []tui.SummaryLine {
	name, version, system := vulns.UnitOf(pkg)
	if system != nil && system.NotJudged != "" {
		return notJudged(record, fields, vulns, *system)
	}
	found, affected := matches[unitKey{name, version, system != nil}]
	return withMatch(record, fields, pkg.Version, found, affected, vulns, "the "+unitLabel(vulns, system != nil))
}

// notJudged is fields with why s, a unit of the host's system, was not
// judged, as every view states it, and puts record under no option of the
// filter, since nothing was found in it or cleared.
func notJudged(record *tui.Record, fields []tui.SummaryLine, vulns vulnmatch.View, s vulnmatch.System) []tui.SummaryLine {
	record.Filters = [][]string{nil}
	return append(fields, tui.SummaryLine{Label: "vulnerabilities", Value: safeLines(vulns.SystemFound(s))})
}

// matchedOptions are the options of the Software tab's filter a package
// falls under: affected when it has any vulnerability, and fix available
// when one of them has a fix.
func matchedOptions(found vulnmatch.PackageMatches, affected bool) []string {
	if !affected {
		return nil
	}
	options := []string{optionAffected}
	for _, v := range found.Vulnerabilities {
		if v.Status == vulnmatch.StatusFixAvailable {
			return append(options, optionFixable)
		}
	}
	return options
}

// packageSummary states a package's tally, those with a fix, by what it
// needs or that it is not released for the host's edition, those unfixed,
// those with a tracking bug open, those with a fix and no version stated, and
// those with no affected version stated, and names the worst severity among
// them, in its tone.
func packageSummary(found vulnmatch.PackageMatches) tui.Line {
	worst := vulnmatch.Severity{Level: vulnmatch.LevelNone}
	for _, v := range found.Vulnerabilities {
		if v.Severity.Worse(worst) {
			worst = v.Severity
		}
	}
	c := found.Tally()
	var parts []string
	for _, part := range []struct {
		count int
		word  string
	}{
		{c.Fixable, "fixable"},
		{c.Subscription, "need a subscription"},
		{c.Unstated, "with terms not stated"},
		{c.Upstream, "fixed upstream"},
		{c.NotReleased, "not released for this edition"},
		{c.Unfixed, "unfixed"},
		{c.Tracked, "with a tracking bug open"},
		{c.Unversioned, "with no fixed version stated"},
		{c.NoVersion, "with no affected version stated"},
	} {
		if part.count > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", part.count, part.word))
		}
	}
	summary := tui.Plain(strings.Join(parts, ", "))
	if worst.Level != vulnmatch.LevelNone {
		summary = append(summary, tui.Span{Text: "; worst "}, tui.Span{Text: safeLines(worst.Word()), Tone: tone.ForSeverity(worst.Level)})
	}
	return summary
}
