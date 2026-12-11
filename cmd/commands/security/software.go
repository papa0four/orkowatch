// cmd/commands/security/software.go

package security

import (
	"fmt"
	"strings"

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
// unit's. A unit of the system has no record here: the System tab states it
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
	filtered := matched && vulns.Counts.Packages > 0
	if filtered {
		tab.Filters = []tui.Filter{{Name: matchedFilter, Options: []string{tui.All, optionAffected, optionFixable}, Start: tui.All}}
		tab.Switch = tui.Switch{Key: affectedSwitchKey, Filter: matchedFilter, A: tui.All, B: optionAffected, Hint: "affected or all"}
	}

	tab.Records = make([]tui.Record, 0, len(software.Packages))
	for _, pkg := range software.Packages {
		fields := []tui.SummaryLine{{Label: "name", Value: safeLines(pkg.Name)}}
		for _, field := range []tui.SummaryLine{
			{Label: "version", Value: pkg.Version},
			{Label: "architecture", Value: pkg.Architecture},
			{Label: "package manager", Value: packageManager(pkg)},
			{Label: "source package", Value: pkg.Source},
			{Label: "source version", Value: pkg.SourceVersion},
			{Label: "publisher", Value: pkg.Publisher},
			{Label: "publisher identifier", Value: pkg.PublisherID},
			{Label: "addresses", Value: strings.Join(pkg.Addresses, "\n")},
			{Label: "obtained from", Value: pkg.Origin},
			{Label: "path", Value: pkg.Path},
			{Label: "part of other software", Value: partOf(pkg)},
		} {
			if field.Value != "" {
				fields = append(fields, tui.SummaryLine{Label: field.Label, Value: safeLines(field.Value)})
			}
		}
		record := tui.Record{Title: safeLines(pkg.Name), Subtitle: tui.Plain(safeLines(pkg.Version))}
		if filtered {
			record.Filters = [][]string{nil}
		}
		switch {
		case matched && vulns.Unmatched(pkg) != "":
			fields = append(fields, tui.SummaryLine{Label: "vulnerabilities", Value: safeLines(vulns.Unmatched(pkg))})
		case filtered && pkg.Manager == vulns.Order:
			fields = packageMatch(&record, fields, pkg, matches, *vulns)
		case vulns != nil && !matched:
			fields = append(fields, tui.SummaryLine{Label: "vulnerabilities", Value: safeLines("Matching was not done: " + vulns.NotDone)})
		}
		record.Fields = fields
		tab.Records = append(tab.Records, record)
	}
	return tab
}

// packageManager is the package manager that installed pkg, and none for an
// application, which none did.
func packageManager(pkg softwarelist.SoftwareEntry) string {
	if pkg.Manager == softwarelist.ManagerApplication {
		return ""
	}
	return pkg.Manager
}

// partOf is the word the tab shows for an entry that is a part of other
// software, and none for one that is not.
func partOf(pkg softwarelist.SoftwareEntry) string {
	if pkg.Component {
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
// also states after the version, and each of them; or that none was found,
// which does not say it has none. It puts record under the filter's options
// the unit falls under.
func withMatch(record *tui.Record, fields []tui.SummaryLine, version string, found vulnmatch.PackageMatches, affected bool, vulns vulnmatch.View, noun string) []tui.SummaryLine {
	record.Filters = [][]string{matchedOptions(found, affected)}
	if !affected {
		return append(fields, tui.SummaryLine{Label: "vulnerabilities", Value: "none matched; this does not say " + noun + " has none"})
	}
	summary := packageSummary(found)
	record.Subtitle = append(tui.Plain(safeLines(version+"  ")), summary...)
	fields = append(append(fields, tui.SummaryLine{Label: "vulnerabilities", Value: summary.String()}), matchedAsFields(found)...)
	return append(fields, tui.SummaryLine{Label: "matched against " + matchedAgainst(vulns), Value: safeLines(vulnerabilityLines(found))})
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

// vulnerabilityLines lists a package's vulnerabilities, one a line, in the
// match's order: those with a fix first, then by severity, each with the
// records that name it.
func vulnerabilityLines(found vulnmatch.PackageMatches) string {
	lines := make([]string, 0, len(found.Vulnerabilities))
	for _, v := range found.Vulnerabilities {
		line := v.ID + "  " + v.Status
		if v.Fixed != "" {
			line = v.ID + "  " + v.FixText()
		}
		if word := v.Severity.Word(); word != "" {
			line += "  " + word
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
		lines = append(lines, line)
	}
	return strings.Join(lines, "\n")
}
