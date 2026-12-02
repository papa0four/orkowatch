// cmd/commands/security/software.go

package security

import (
	"fmt"
	"slices"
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

	// kernelNotRunning is how every tab states a kernel installed beside
	// the running one.
	kernelNotRunning  = "installed, not running"
	affectedSwitchKey = "a"
)

// softwareTab is the installed packages, one record each, after a record for
// each unit of the host's system a match judged, such as Windows at its
// build, which is shown as a package is. When the software
// was matched, each package of the manager matched shows how many
// vulnerabilities it has with a fix available and unfixed and the worst
// severity among them, lists them in its detail, and the tab filters to the
// affected packages or those with a fix available; a switches between all
// and the affected. A package is joined to its match by the name and version
// the records use, so the binaries of one source share its vulnerabilities.
// With no match made, the tab is the inventory, and each package says why.
func softwareTab(software softwarelist.SoftwareView, vulns *vulnmatch.View) tui.Tab {
	tab := tui.Tab{ID: tui.TabSoftware, Name: "Software"}
	matches := map[unitKey]vulnmatch.PackageMatches{}
	matched := vulns != nil && vulns.NotDone == ""
	if matched {
		for _, pkg := range vulns.Packages {
			matches[unitKey{pkg.Package, pkg.Installed, pkg.System}] = pkg
		}
		tab.Filters = []tui.Filter{{Name: matchedFilter, Options: []string{tui.All, optionAffected, optionFixable}, Start: tui.All}}
		tab.Switch = tui.Switch{Key: affectedSwitchKey, Filter: matchedFilter, A: tui.All, B: optionAffected, Hint: "affected or all"}
	}

	tab.Records = make([]tui.Record, 0, len(software.Packages))
	if matched {
		for _, s := range vulns.Systems {
			tab.Records = append(tab.Records, systemRecord(s, matches, *vulns))
		}
	}
	for _, pkg := range software.Packages {
		fields := []tui.SummaryLine{{Label: "name", Value: safeLines(pkg.Name)}}
		for _, field := range []tui.SummaryLine{
			{Label: "version", Value: pkg.Version},
			{Label: "architecture", Value: pkg.Architecture},
			{Label: "package manager", Value: pkg.Manager},
			{Label: "source package", Value: pkg.Source},
			{Label: "source version", Value: pkg.SourceVersion},
		} {
			if field.Value != "" {
				fields = append(fields, tui.SummaryLine{Label: field.Label, Value: safeLines(field.Value)})
			}
		}
		record := tui.Record{Title: safeLines(pkg.Name), Subtitle: tui.Plain(safeLines(pkg.Version))}
		switch {
		case matched && pkg.Manager == vulns.Order:
			fields = packageMatch(&record, fields, pkg, matches, *vulns)
		case matched:
			record.Filters = [][]string{nil}
		case vulns != nil:
			fields = append(fields, tui.SummaryLine{Label: "vulnerabilities", Value: safeLines("Matching was not done: " + vulns.NotDone)})
		}
		record.Fields = fields
		tab.Records = append(tab.Records, record)
	}
	return tab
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
	return append(fields,
		tui.SummaryLine{Label: "vulnerabilities", Value: summary.String()},
		tui.SummaryLine{Label: "matched against " + matchedAgainst(vulns), Value: safeLines(vulnerabilityLines(found))})
}

// systemRecord is the record of s, a unit of the host's system, with what
// vulns found in it, matches holding each unit's match, or why it was not
// judged.
func systemRecord(s vulnmatch.System, matches map[unitKey]vulnmatch.PackageMatches, vulns vulnmatch.View) tui.Record {
	record := tui.Record{Title: safeLines(s.Name), Subtitle: tui.Plain(safeLines(s.Installed))}
	fields := []tui.SummaryLine{{Label: "system", Value: safeLines(s.Name)}, {Label: "installed", Value: safeLines(s.Installed)}}
	if s.NotJudged != "" {
		record.Fields = notJudged(&record, fields, vulns, s)
		return record
	}
	found, affected := matches[unitKey{s.Name, s.Installed, true}]
	record.Fields = withMatch(&record, fields, s.Installed, found, affected, vulns, "the system")
	return record
}

// packageMatch is fields with what vulns found in the unit pkg is part of,
// matches holding each unit's match: the system's, or why it was not judged,
// when pkg is part of the system, and its own otherwise.
func packageMatch(record *tui.Record, fields []tui.SummaryLine, pkg softwarelist.SoftwareEntry, matches map[unitKey]vulnmatch.PackageMatches, vulns vulnmatch.View) []tui.SummaryLine {
	name, version, system := vulns.UnitOf(pkg)
	if pkg.Kernel != "" {
		fields = append(fields, kernelField(pkg, system, vulns))
	}
	if system != nil && system.NotJudged != "" {
		return notJudged(record, fields, vulns, *system)
	}
	found, affected := matches[unitKey{name, version, system != nil}]
	return withMatch(record, fields, pkg.Version, found, affected, vulns, "the "+unitLabel(system != nil))
}

// kernelField is the kernel pkg installs as the Software tab states it: its
// release, and whether it runs, which the match knows when it holds the
// running kernel as a unit of the system, system the unit pkg is part of.
func kernelField(pkg softwarelist.SoftwareEntry, system *vulnmatch.System, vulns vulnmatch.View) tui.SummaryLine {
	state := pkg.Kernel
	switch {
	case system != nil && system.Kernel != "":
		state += ", running"
	case slices.ContainsFunc(vulns.Systems, func(s vulnmatch.System) bool { return s.Kernel != "" }):
		state += ", " + kernelNotRunning
	}
	return tui.SummaryLine{Label: "kernel", Value: safeLines(state)}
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

// packageSummary states a package's tally, those with a fix, those unfixed,
// those with a tracking bug open, and those with a fix and no version stated,
// and names the worst severity among them, in its tone.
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
		{c.Unfixed, "unfixed"},
		{c.Tracked, "with a tracking bug open"},
		{c.Unversioned, "with no fixed version stated"},
	} {
		if part.count > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", part.count, part.word))
		}
	}
	summary := tui.Plain(strings.Join(parts, ", "))
	if worst.Level != vulnmatch.LevelNone {
		summary = append(summary, tui.Span{Text: "; worst "}, tui.Span{Text: safeLines(worst.Label), Tone: tone.ForSeverity(worst.Level)})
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
			line = v.ID + "  fix " + v.Fixed
			if products := v.FixedFor(); len(products) > 0 {
				line += " for " + strings.Join(products, ", ")
			}
		}
		if v.Severity.Label != "" {
			line += "  " + v.Severity.Label
		}
		if len(v.Records) > 0 {
			line += "  " + strings.Join(v.Records, ", ")
		}
		if marked := v.Marked(); len(marked) > 0 {
			line += "  marked " + strings.Join(marked, ", ")
		}
		lines = append(lines, line)
	}
	return strings.Join(lines, "\n")
}
