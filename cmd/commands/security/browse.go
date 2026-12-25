// cmd/commands/security/browse.go

package security

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/papa0four/orkowatch/internal/dataset"
	"github.com/papa0four/orkowatch/internal/osfingerprint"
	"github.com/papa0four/orkowatch/internal/render"
	"github.com/papa0four/orkowatch/internal/security/audit"
	"github.com/papa0four/orkowatch/internal/security/finding"
	"github.com/papa0four/orkowatch/internal/selection"
	"github.com/papa0four/orkowatch/internal/sockets"
	"github.com/papa0four/orkowatch/internal/softwarelist"
	"github.com/papa0four/orkowatch/internal/tui"
	"github.com/papa0four/orkowatch/internal/vulnmatch"
)

// BrowserSource is what a finished run holds for the browser to show. Audit,
// System, Software, Vulns, Sockets, and Datasets are the projections a saved
// report carries, so a live run and a saved file are shown from the same data.
// When is when the run began, as its report states it, which every command's
// report holds whichever modules ran. Modules says how each module of an all run ended, which is what a tab with
// no data explains itself with; the audit command has none. Notice is what the
// report says of itself as a whole, as that its run was not elevated.
type BrowserSource struct {
	Title    string
	When     string
	Audit    *audit.View
	System   *osfingerprint.SystemView
	Software *softwarelist.SoftwareView
	Vulns    *vulnmatch.View
	Sockets  *sockets.View
	Datasets *dataset.View
	Operator *dataset.Operator
	Notice   string
	Modules  []ModuleNote
	Text     string
}

// AuditSource is what the browser shows for an audit report: the projection
// a saved report carries and its full-report text. A live run and a saved
// report both build their source here, so the two cannot differ in what they
// take from the projection.
func AuditSource(title string, view audit.View, text string) BrowserSource {
	return BrowserSource{Title: title, When: view.Timestamp, Audit: &view, System: view.SystemInfo, Operator: view.Operator, Notice: view.Unelevated.Text(), Text: text}
}

// ModuleNote is how one module of an all run ended.
type ModuleNote struct {
	Name   string
	Result finding.Result
	Reason string
}

// BrowserReport builds what the results browser shows. System, Software, and
// Sockets are always offered, and Findings wherever the audit has a check to
// show or did not run, so every command opens the same layout: a source that was not
// collected has its tab with the reason, so the operator sees that nothing
// was collected rather than wondering whether the tab is missing.
// Every string is given as the run or the report file holds it: the browser
// makes what it is given safe for the terminal.
func BrowserReport(src BrowserSource) tui.Report {
	report := tui.Report{Title: src.Title, When: src.When, Notice: src.Notice, Text: src.Text, Start: landingTab(src.Modules)}
	if src.System != nil {
		report.Host = src.System.Hostname
	}

	if src.Audit != nil {
		report.Summary = summaryLines(src.Audit)
	}
	report.Tabs = sourceTabs(src)
	return report
}

// sourceTabs are the tabs, in the order they are offered: the findings
// first, with why there are none when the audit did not run, and not at all
// for an audit that evaluated nothing. A rule's vulnerabilities lead to
// their records where the report holds a match, the host's own or that of
// the packages inside its snaps.
func sourceTabs(src BrowserSource) []tui.Tab {
	var tabs []tui.Tab
	if src.Audit == nil {
		tabs = append(tabs, tui.Tab{ID: tui.TabFindings, Name: findingsName, Note: notRun(src.Modules, selection.NameAudit)})
	} else if tab, ok := findingsTab(src.Audit, src.Vulns != nil && src.Vulns.Made()); ok {
		tabs = append(tabs, tab)
	}
	if src.System != nil {
		tabs = append(tabs, systemTab(*src.System, src.Vulns))
	} else {
		tabs = append(tabs, tui.Tab{ID: tui.TabSystem, Name: "System", Note: notRun(src.Modules, selection.NameOS)})
	}

	if src.Software != nil {
		tabs = append(tabs, softwareTab(*src.Software, src.Vulns))
	} else {
		tabs = append(tabs, tui.Tab{ID: tui.TabSoftware, Name: "Software", Note: notRun(src.Modules, selection.NameSoftware)})
	}

	// The vulnerabilities are offered by a report whose system or software
	// was matched, which says why when no match was made.
	if src.Vulns != nil {
		tabs = append(tabs, vulnerabilitiesTab(*src.Vulns))
	}

	if src.Sockets != nil {
		tabs = append(tabs, socketsTab(*src.Sockets))
	} else {
		tabs = append(tabs, tui.Tab{ID: tui.TabSockets, Name: "Sockets", Note: notRun(src.Modules, selection.NameListeners)})
	}

	// Only owatch data status reports the datasets, and only an elevated run
	// that did something with the operator's has that to say, so their tab
	// is offered only by a report that holds one or the other and every
	// other report opens as it did.
	if src.Datasets != nil || src.Operator != nil {
		tabs = append(tabs, datasetsTab(src.Datasets, src.Operator))
	}

	if src.Audit != nil {
		if tab, ok := attackTab(src.Audit); ok {
			tabs = append(tabs, tab)
		}
	}
	return tabs
}

// attackTab groups the run's findings by the ATT&CK technique each makes
// available, one record per technique in identifier order. It reports false
// when no finding carries one, so a run with none has no tab to be empty.
func attackTab(view *audit.View) (tui.Tab, bool) {
	type group struct {
		technique finding.Technique
		findings  []string
	}
	groups := make(map[string]*group)
	for _, check := range view.Results {
		for _, condition := range check.Conditions {
			def := condition.Finding
			if def == nil || condition.Result != finding.ResultFail {
				continue
			}
			for _, technique := range def.Attack {
				line := triggerBlock(condition, def, technique)
				g := groups[technique.ID]
				if g == nil {
					g = &group{technique: technique}
					groups[technique.ID] = g
				}
				g.findings = append(g.findings, line)
			}
		}
	}
	if len(groups) == 0 {
		return tui.Tab{}, false
	}

	ids := make([]string, 0, len(groups))
	for id := range groups {
		ids = append(ids, id)
	}
	slices.Sort(ids)

	records := make([]tui.Record, 0, len(ids))
	for _, id := range ids {
		g := groups[id]
		tactics := strings.Join(g.technique.Tactics, ", ")
		records = append(records, tui.Record{
			Title:    id + "  " + g.technique.Name,
			Subtitle: tui.Plain(tactics),
			Fields: []tui.SummaryLine{
				{Label: "tactics", Value: tactics},
				{Label: "page", Value: g.technique.URL},
				{Label: "mitigations", Value: mitigationLines(g.technique.Mitigations)},
				{Label: "triggered by (" + render.Count(len(g.findings), "finding", "findings") + ")", Value: strings.Join(g.findings, "\n\n")},
			},
		})
	}
	return tui.Tab{ID: tui.TabAttack, Name: "MITRE ATT&CK", Noun: "techniques", Records: records}, true
}

// landingTab is the tab the browser opens on. The findings, when the audit
// ran, since they are what a run is for. Otherwise the first module that did
// run, so a run of one module alone, or of several with the audit left out,
// opens on something it produced rather than on a tab that says nothing was
// collected. A module counts as run unless it was excluded; one that ran and
// failed still counts, and its tab says what went wrong.
func landingTab(modules []ModuleNote) string {
	tabs := map[string]string{
		selection.NameOS:        tui.TabSystem,
		selection.NameSoftware:  tui.TabSoftware,
		selection.NameListeners: tui.TabSockets,
		selection.NameDatasets:  tui.TabDatasets,
	}
	first := tui.TabFindings
	for _, m := range modules {
		switch tab, inventory := tabs[m.Name]; {
		case m.Result == finding.ResultNotSelected:
		case m.Name == selection.NameAudit:
			return tui.TabFindings
		case inventory && first == tui.TabFindings:
			first = tab
		}
	}
	return first
}

// notRun says why a source has no data: the run's own account of the module
// when it recorded one, as an all run does, and otherwise that the command
// never included it, with the command that collects it, which carries the
// module's name.
func notRun(modules []ModuleNote, name string) string {
	if note, ok := moduleNote(modules, name); ok {
		return note
	}
	return "not collected: this command does not run the " + name + " module. owatch all collects every source; owatch " +
		name + " collects only this one"
}

// triggerBlock describes one finding that made a technique available: its
// severity and title, the rule that failed, what that rule found, and the first
// of the evidence recorded for it, so the technique can be traced to the host
// observation behind it.
func triggerBlock(condition audit.ConditionView, def *audit.FindingView, technique finding.Technique) string {
	const shown = 3
	lines := []string{strings.ToUpper(def.Severity) + "  " + def.Title, "  rule: " + condition.Key}
	if condition.Reason != "" {
		lines = append(lines, "  found: "+condition.Reason)
	}
	for _, basis := range technique.Basis {
		lines = append(lines, "  associated because: "+basis)
	}
	for i, entry := range condition.Evidence {
		if i == shown {
			lines = append(lines, "  and "+render.Count(len(condition.Evidence)-shown, "more evidence entry", "more evidence entries")+", listed under Findings")
			break
		}
		lines = append(lines, "  evidence: "+render.EvidenceText(entry))
	}
	return strings.Join(lines, "\n")
}

// moduleNote says why a module has no data: its result and reason as the run
// recorded them. It reports false when the run recorded nothing for the
// module, which is every module of an audit run.
func moduleNote(modules []ModuleNote, name string) (string, bool) {
	for _, m := range modules {
		if m.Name != name {
			continue
		}
		note := string(m.Result)
		if m.Reason != "" {
			note += ": " + m.Reason
		}
		return note + "; nothing was collected", true
	}
	return "", false
}

// valuesOf is the values of lines, one a line, as one field of the System
// tab states what the text states on a line each.
func valuesOf(lines []osfingerprint.Line) string {
	values := make([]string, len(lines))
	for i, l := range lines {
		values[i] = l.Value
	}
	return strings.Join(values, "\n")
}

// basePackagesField is the System tab's field of the packages FreeBSD's base
// system is installed as, which lists each after their count.
const basePackagesField = "base system packages"

// systemTab is the host's fingerprint as one record, shown whole, with what
// the match vulns found in each unit of the system, each vulnerability a
// reference to its record of the Vulnerabilities tab.
func systemTab(system osfingerprint.SystemView, vulns *vulnmatch.View) tui.Tab {
	fields := []tui.SummaryLine{{Label: "os", Value: system.OS}}
	add := func(label, value string) {
		if value != "" {
			fields = append(fields, tui.SummaryLine{Label: label, Value: value})
		}
	}
	add("hostname", system.Hostname)
	add("platform", system.Platform)
	add("version", system.PlatformVersion)
	add("kernel", system.KernelVersion)
	add("kernel package", system.KernelPackage())
	if system.Kernels != nil && system.Kernels.NotRead == "" {
		kernels := system.KernelsNotRunning()
		add("kernels installed, not running", strings.Join(append([]string{strconv.Itoa(len(kernels))}, kernels...), "\n"))
	}
	add("kernel awaiting a restart", system.KernelAwaitingRestart())
	add("architecture", system.Architecture)
	add("target", system.Target)
	extra := make([]string, 0, len(system.AdditionalInfo))
	for name := range system.AdditionalInfo {
		extra = append(extra, name)
	}
	slices.Sort(extra)
	for _, name := range extra {
		add(name, system.AdditionalInfo[name])
	}
	for _, l := range system.FreeBSD.Lines("userland", "kernel running", "kernel installed", basePackagesField, "freebsd base system") {
		if l.Label == basePackagesField && system.FreeBSD.PackagesNotRead == "" {
			l.Value = strings.Join(append([]string{l.Value}, system.FreeBSD.PackageLines()...), "\n")
		}
		add(l.Label, l.Value)
	}
	for _, l := range system.Container.Lines("container") {
		add(l.Label, l.Value)
	}
	for _, l := range system.KernelBuild.Lines("kernel build") {
		add(l.Label, l.Value)
	}
	for _, l := range system.WSL.Lines("wsl", "wsl package") {
		add(l.Label, l.Value)
	}
	add("package repositories", valuesOf(system.Repositories.Lines("package repository", "package repositories")))
	add("snap packages of", valuesOf(system.Snaps.Lines("snap packages of")))
	for _, l := range system.ESU.Lines("extended security updates") {
		add(l.Label, l.Value)
	}
	for _, l := range system.Support.Lines("release", "release support", "vendor's lifecycle page") {
		add(l.Label, l.Value)
	}
	return tui.Tab{ID: tui.TabSystem, Name: "System", Records: []tui.Record{{
		Title:      system.Hostname,
		Subtitle:   tui.Plain(system.OS + " " + system.PlatformVersion),
		Fields:     fields,
		References: systemReferences(vulns),
	}}}
}

// systemReferences are the vulnerabilities vulns found in the host's
// system, a group for each unit it found any in, and none when no match was
// made or it found none there.
func systemReferences(vulns *vulnmatch.View) []tui.ReferenceGroup {
	if vulns == nil {
		return nil
	}
	var groups []tui.ReferenceGroup
	for _, unit := range vulns.Packages {
		if unit.System && len(unit.Vulnerabilities) > 0 {
			groups = append(groups, tui.ReferenceGroup{Label: "vulnerabilities of " + unit.Package + " " + unit.Installed, References: vulnerabilityReferences(unit)})
		}
	}
	return groups
}

// datasetsTab is what the run did with the operator's datasets, when it did
// anything, as the first record, then the store's datasets when the report
// holds them, one record each in the order status lists them. The tab needs
// attention when the operator has something to do. A store that holds
// nothing and has nothing that applies says so in place of the list.
func datasetsTab(v *dataset.View, operator *dataset.Operator) tui.Tab {
	tab := tui.Tab{ID: tui.TabDatasets, Name: "Datasets"}
	if operator != nil {
		var fields []tui.SummaryLine
		for _, line := range operator.Lines() {
			fields = append(fields, tui.SummaryLine{Value: line})
		}
		tab.Records = append(tab.Records, tui.Record{Title: "from the operator", Subtitle: tui.Plain("what this elevated run installed"), Fields: fields})
		tab.Attention = operator.NeedsAction()
	}
	if v == nil {
		return tab
	}
	for _, r := range v.Datasets {
		var fields []tui.SummaryLine
		add := func(label, value string) {
			if value != "" {
				fields = append(fields, tui.SummaryLine{Label: label, Value: value})
			}
		}
		add("state", string(r.State))
		add("needs attention", r.Attention)
		add("reason", r.Reason)
		add("date of the data", r.DataDated())
		add("newest record published", r.NewestPublished)
		add("version", r.Version)
		add("fetched", r.Fetched)
		if r.Size > 0 {
			add("size", dataset.Size(r.Size))
		}
		add("source", r.Source)
		add("standing", r.Standing)
		add("note", r.Note)
		add("license", r.License)
		add("attribution", r.Attribution)
		add("store", v.Store)
		tab.Records = append(tab.Records, tui.Record{Title: r.ID, Subtitle: tui.Plain(string(r.State)), Fields: fields})
	}
	if len(tab.Records) == 0 {
		tab.Note = "No dataset applies to this host, and the store at " + v.Store + " holds none."
	}
	return tab
}

// socketsTab is why sockets are missing from the list, where the host kept some
// from the run or part was not read, and the kinds this platform does not read,
// each as a record of its own, then the host's sockets, one record each, in
// the categories and order the text report lists them. A socket whose
// processes are missing or incomplete says why in its own record.
func socketsTab(v sockets.View) tui.Tab {
	var records []tui.Record
	for _, partial := range []string{v.Hidden, v.Incomplete} {
		if partial != "" {
			records = append(records, tui.Record{Title: "not every socket is listed", Subtitle: tui.Plain(partial),
				Fields: []tui.SummaryLine{{Label: "why", Value: partial}}})
		}
	}
	if len(v.NotRead) > 0 {
		kinds := render.List(v.NotRead) + " sockets"
		records = append(records, tui.Record{Title: "not read on this platform", Subtitle: tui.Plain(kinds),
			Fields: []tui.SummaryLine{{Label: "not read", Value: kinds}}})
	}
	for _, group := range [][]sockets.Socket{v.Internet, v.Raw, v.Unix, v.Packet} {
		for _, s := range group {
			records = append(records, socketRecord(s))
		}
	}
	tab := tui.Tab{ID: tui.TabSockets, Name: "Sockets", Records: records}
	if len(records) == 0 {
		tab.Note = "no sockets were found"
	}
	return tab
}

// socketRecord is one socket: its local end as the title, its protocol and
// state beside it, and every fact the reader recorded, in order.
func socketRecord(s sockets.Socket) tui.Record {
	fields := []tui.SummaryLine{{Label: "protocol", Value: s.Protocol}}
	add := func(label, value string) {
		if value != "" {
			fields = append(fields, tui.SummaryLine{Label: label, Value: value})
		}
	}
	add("type", s.Type)
	add("state", s.State)
	add("local", s.Local)
	add("remote", s.Remote)
	add("scope", s.Scope)
	add("owner", s.Owner)
	for _, p := range s.Processes {
		line := strconv.Itoa(p.PID)
		for _, part := range []string{p.Name, p.Path, p.User} {
			if part != "" {
				line += "  " + part
			}
		}
		add("process", line)
	}
	add("not attributed", s.Gap)
	add("note", s.Note)
	add("inode", s.Inode)
	title := s.Local
	switch {
	case title != "":
	case s.Inode != "":
		title = "unnamed, inode " + s.Inode
	default:
		title = "unnamed"
	}
	return tui.Record{
		Title:    title,
		Subtitle: tui.Plain(strings.TrimSpace(s.Protocol + " " + s.State)),
		Fields:   fields,
	}
}

// mitigationLines lists mitigations one to a line, as the technique's page
// lists them.
func mitigationLines(mitigations []finding.Mitigation) string {
	lines := make([]string, 0, len(mitigations))
	for _, m := range mitigations {
		lines = append(lines, audit.MitigationText(m))
	}
	return strings.Join(lines, "\n")
}

// summaryLines lists the run's figures as the audit already counted them:
// why the host was not identified, where it was not, the rules applied,
// checks by result, conditions, findings by severity, the data the counts of
// known-exploited vulnerabilities by weakness class were read from, the data
// each condition's vulnerabilities were matched against, and duration.
func summaryLines(view *audit.View) []tui.SummaryLine {
	summary := view.Summary
	var lines []tui.SummaryLine
	if view.SystemInfoError != "" {
		lines = append(lines, tui.SummaryLine{Label: "system", Value: "not identified: " + view.SystemInfoError})
	}
	if view.Rules != nil {
		lines = append(lines, tui.SummaryLine{Label: "rules", Value: view.Rules.Text()})
	}
	lines = append(lines, tui.SummaryLine{Label: "checks", Value: strconv.Itoa(summary.TotalChecks)})
	for _, result := range finding.Results() {
		if count := summary.Checks[result]; count > 0 {
			lines = append(lines, tui.SummaryLine{Label: "  " + string(result), Value: strconv.Itoa(count)})
		}
	}
	lines = append(lines,
		tui.SummaryLine{Label: "conditions", Value: strconv.Itoa(summary.TotalConditions)},
		tui.SummaryLine{Label: "findings", Value: strconv.Itoa(summary.TotalFindings)},
	)

	severities := finding.Severities()
	for i := len(severities) - 1; i >= 0; i-- {
		if count := summary.Findings[severities[i]]; count > 0 {
			lines = append(lines, tui.SummaryLine{Label: "  " + strings.ToLower(severities[i]), Value: strconv.Itoa(count)})
		}
	}
	if view.FindingsSuppressed > 0 {
		lines = append(lines, tui.SummaryLine{Label: "suppressed", Value: fmt.Sprintf("%d below %s", view.FindingsSuppressed, view.MinSeverityApplied)})
	}
	if view.KnownExploited != nil {
		lines = append(lines, tui.SummaryLine{Label: "known exploited", Value: view.KnownExploited.Lines()[0]})
	}
	if view.Associated != nil {
		lines = append(lines, tui.SummaryLine{Label: "vulnerability data", Value: view.Associated.Lines()[0]})
	}
	return append(lines, tui.SummaryLine{Label: "duration", Value: shortDuration(view.Duration)})
}

// shortDuration rounds a duration the report spelled to the nanosecond, which
// is more than the summary column has room for. A value that does not parse,
// as one from a hand-edited report file might not, is shown as written.
func shortDuration(spelled string) string {
	d, err := time.ParseDuration(spelled)
	if err != nil {
		return spelled
	}
	return d.Round(time.Millisecond).String()
}
