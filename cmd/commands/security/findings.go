// cmd/commands/security/findings.go

package security

import (
	"fmt"
	"strings"

	"github.com/papa0four/orkowatch/internal/render"
	"github.com/papa0four/orkowatch/internal/security/audit"
	"github.com/papa0four/orkowatch/internal/security/finding"
	"github.com/papa0four/orkowatch/internal/tone"
	"github.com/papa0four/orkowatch/internal/tui"
	"github.com/papa0four/orkowatch/internal/vulnmatch"
)

const (
	// findingsName is the Findings tab's name, and findingsNoun what its
	// records are called: every rule the audit evaluated is one, a finding
	// or not.
	findingsName = "Findings"
	findingsNoun = "rules"

	// The Findings tab's filters, in the order the left pane shows them,
	// and the two options of the last, which a key switches between: the
	// findings with the rules that could not be evaluated, and every rule.
	severityFilter = "severity"
	checkFilter    = "check"
	showFilter     = "show"
	showAttention  = "needs attention"
	showEvery      = "every rule"
	showSwitchKey  = "a"

	// resultColumn is the width the severity or result word is padded to in
	// a row of the list.
	resultColumn = 14

	// evidenceField labels the field of a rule's evidence, which the
	// browser folds past its preview.
	evidenceField = "evidence"
)

// associatedField labels the vulnerabilities a rule lists, as the text
// report heads them.
var associatedField = strings.ToLower(vulnmatch.AssociatedHeading)

// rule is one evaluated rule as the Findings tab shows it, whichever of a
// condition or a check with none it came from: its check's short name, its
// key, its result and reason, for a finding, its severity and title, and how
// many vulnerabilities it lists in what it rests on with the worst severity
// among them.
type rule struct {
	check           string
	key             string
	result          finding.Result
	reason          string
	severity        string
	title           string
	vulnerabilities int
	worst           vulnmatch.Severity
}

// isFinding reports whether the rule failed with a finding to show for it.
func (r rule) isFinding() bool {
	return r.result == finding.ResultFail && r.title != ""
}

// needsAttention reports whether the operator has something to act on or to
// know: a finding, a rule that could not be evaluated, or a rule that lists
// vulnerabilities in what it rests on, whatever it concluded. A rule that
// errored says nothing about the host either way, so a view limited to
// findings would hide that a check, say one that needs elevated privileges,
// never got an answer.
func (r rule) needsAttention() bool {
	return r.isFinding() || r.result == finding.ResultError || r.result == finding.ResultUnknown || r.vulnerabilities > 0
}

// word is what a row and a detail's heading state of the rule in one word,
// with its tone: its severity when it is a finding, its result otherwise.
func (r rule) word() (string, tone.Tone) {
	if r.isFinding() {
		return r.severity, tone.ForSeverity(r.severity)
	}
	return string(r.result), tone.ForResult(r.result)
}

// record is the rule as a record of the Findings tab, with fields as its
// detail's and keyed by key, empty for a rule no reference leads to. Its row
// is the report's mark, the word padded to its column in its tone, and the
// finding's title or the rule's key with its check and, for a rule that is no
// finding, its reason, ending with how many vulnerabilities it lists in the
// tone of the worst. It falls under its severity when it is a finding, under
// its check, and under every rule, and under what needs attention when it
// does.
func (r rule) record(key string, fields []tui.SummaryLine) tui.Record {
	word, toned := r.word()
	mark, rest := finding.ResultMark(r.result), r.key+"  ("+r.check+")"
	if r.reason != "" {
		rest += "  " + r.reason
	}
	var severity []string
	if r.isFinding() {
		mark, _ = finding.SeverityFormat(r.severity)
		rest = r.title + "  (" + r.check + ")"
		severity = []string{strings.ToLower(r.severity)}
	}
	show := []string{showEvery}
	if r.needsAttention() {
		show = append(show, showAttention)
	}
	row := tui.Line{{Text: mark + " "}, {Text: fmt.Sprintf("%-*s", resultColumn, strings.ToLower(word)), Tone: toned}, {Text: rest}}
	if r.vulnerabilities > 0 {
		row = append(row, tui.Span{Text: "  "}, tui.Span{Text: render.Count(r.vulnerabilities, "vulnerability", "vulnerabilities"), Tone: tone.ForSeverity(r.worst.Level)})
	}
	return tui.Record{
		Title:   r.title,
		Row:     row,
		Heading: tui.Line{{Text: strings.ToUpper(word), Tone: toned}, {Text: "  " + r.check + "  " + r.key}},
		Fields:  fields,
		Filters: [][]string{severity, {r.check}, show},
		Key:     key,
	}
}

// findingsTab lists every rule the audit evaluated, a check with no
// conditions among them, narrowed by severity, by check, and to what needs
// attention until the switch shows every rule. Each vulnerability a rule
// lists leads to its record of the Vulnerabilities tab when matched says the
// report holds one. It reports false for an audit that evaluated nothing,
// which has no tab to be empty.
func findingsTab(view *audit.View, matched bool) (tui.Tab, bool) {
	severity := tui.Filter{Name: severityFilter, Options: []string{tui.All}, Tones: map[string]tone.Tone{}}
	levels := finding.Severities()
	for i := len(levels) - 1; i >= 0; i-- {
		option := strings.ToLower(levels[i])
		severity.Options = append(severity.Options, option)
		severity.Tones[option] = tone.ForSeverity(levels[i])
	}
	check := tui.Filter{Name: checkFilter, Options: []string{tui.All}}
	seen := make(map[string]bool)
	var records []tui.Record
	add := func(record tui.Record) {
		if name := record.Filters[1][0]; !seen[name] {
			seen[name] = true
			check.Options = append(check.Options, name)
		}
		records = append(records, record)
	}
	for _, result := range view.Results {
		if len(result.Conditions) == 0 {
			add(checkRecord(result))
		}
		for _, condition := range result.Conditions {
			add(conditionRecord(condition, matched))
		}
	}
	if len(records) == 0 {
		return tui.Tab{}, false
	}
	return tui.Tab{
		ID:      tui.TabFindings,
		Name:    findingsName,
		Noun:    findingsNoun,
		Records: records,
		Filters: []tui.Filter{severity, check, {Name: showFilter, Options: []string{showAttention, showEvery}, Start: showAttention}},
		Switch:  tui.Switch{Key: showSwitchKey, Filter: showFilter, A: showAttention, B: showEvery, Hint: "all rules"},
	}, true
}

// fieldsOf are the fields of a detail from label and value pairs in order,
// without those that have no value, so a rule states only what it has.
func fieldsOf(pairs ...string) []tui.SummaryLine {
	var fields []tui.SummaryLine
	for i := 0; i+1 < len(pairs); i += 2 {
		if value := strings.TrimSpace(pairs[i+1]); value != "" {
			fields = append(fields, tui.SummaryLine{Label: pairs[i], Value: value})
		}
	}
	return fields
}

// checkRecord is the record for a check that has no conditions to list, one
// that was excluded or could not evaluate any rule, so it does not vanish
// from the list. It carries the check's long name where the list has room for
// it and its short key in the filter column. A report written before checks
// had a key falls back to the long name there.
func checkRecord(check audit.CheckView) tui.Record {
	short := check.Key
	if short == "" {
		short = check.Name
	}
	r := rule{check: safeLines(short), key: safeLines(check.Name), result: check.Result, reason: safeLines(check.Reason)}
	return r.record("", fieldsOf("found", r.reason))
}

// conditionRecord converts one condition, keyed by its rule. Its check is
// named by the rule key's prefix, the short form the browser's filter column
// has room for. Its detail states what the rule found, then, for a finding,
// what raised it, its weakness and scores, the registry's text, the ATT&CK
// techniques it makes available with their mitigations, what its control
// rests on, and its evidence, each piece already one line, and then the
// vulnerabilities in what it rests on: references to their records of the
// Vulnerabilities tab when matched says the report holds one, and a field
// that states them otherwise.
func conditionRecord(condition audit.ConditionView, matched bool) tui.Record {
	check, _, _ := strings.Cut(condition.Key, ".")
	r := rule{check: safeLines(check), key: safeLines(condition.Key), result: condition.Result, reason: safeLines(condition.Reason),
		vulnerabilities: len(condition.Vulnerabilities), worst: vulnmatch.Severity{Level: vulnmatch.LevelNone}}
	for _, a := range condition.Vulnerabilities {
		if a.Severity.Worse(r.worst) {
			r.worst = a.Severity
		}
	}

	var restsOn, evidence []string
	for _, on := range condition.RestsOn {
		restsOn = append(restsOn, safeLines(audit.RestsOnText(on)))
	}
	for _, entry := range condition.Evidence {
		evidence = append(evidence, render.EvidenceText(entry))
	}

	pairs := []string{"found", r.reason}
	if def := condition.Finding; def != nil {
		r.severity = strings.ToUpper(def.Severity)
		r.title = safeLines(def.Title)

		var categories, references []string
		for _, category := range def.Categories {
			categories = append(categories, safeLines(category))
		}
		for _, ref := range def.References {
			references = append(references, safeLines(audit.ReferenceText(ref)))
		}
		techniques, ids, mitigations := attackText(def.Attack)
		if def.NoTechnique != "" {
			techniques = []string{safeLines("none\n" + def.NoTechnique)}
		}
		weakness, exploited, baseline, host := weaknessAndCVSS(def)
		if r.isFinding() {
			pairs = append(pairs, "triggered by", triggerText(r, audit.SeverityBasis(def), ids, len(evidence)))
		}
		pairs = append(pairs,
			"weakness", weakness,
			"known exploited in its class", exploited,
			"CVSS baseline", baseline,
			"CVSS on this host", host,
			"categories", strings.Join(categories, ", "),
			"description", safeLines(def.Description),
			"impact", safeLines(def.Impact),
			"resolution", safeLines(def.Resolution),
			"references", strings.Join(references, "\n"),
			"MITRE ATT&CK, made available by this finding", strings.Join(techniques, "\n"),
			"mitigations", strings.Join(mitigations, "\n"),
		)
	}
	fields := fieldsOf(append(pairs, "rests on", strings.Join(restsOn, "\n"))...)
	if len(evidence) > 0 {
		fields = append(fields, tui.SummaryLine{Label: evidenceField, Lines: evidence})
	}
	units := vulnmatch.ByUnit(condition.Vulnerabilities)
	if !matched {
		if lines := associatedLines(units); len(lines) > 0 {
			fields = append(fields, tui.SummaryLine{Label: associatedField, Lines: lines})
		}
		return r.record(r.key, fields)
	}
	record := r.record(r.key, fields)
	record.References = associatedReferences(units)
	return record
}

// associatedReferences are the vulnerabilities a rule lists, a group for
// each unit, each a reference to its record of the Vulnerabilities tab,
// which states the rest of it. One of a package inside snaps leads to that
// package's record, which is keyed with its release.
func associatedReferences(units []vulnmatch.AssociatedUnit) []tui.ReferenceGroup {
	var groups []tui.ReferenceGroup
	for _, unit := range units {
		group := tui.ReferenceGroup{Label: safeLines(associatedField + ", " + unit.Text())}
		for _, a := range unit.Listed {
			group.References = append(group.References, tui.Reference{Text: safeLines(a.Text()), Tab: tui.TabVulnerabilities, Key: recordKey(a.Release, a.ID, a.Package, a.Installed, a.System)})
		}
		groups = append(groups, group)
	}
	return groups
}

// associatedLines are the vulnerabilities a rule lists as a report with no
// Vulnerabilities tab states them: each unit, and under it each
// vulnerability with what its sources state of a mitigation or a workaround.
func associatedLines(units []vulnmatch.AssociatedUnit) []string {
	var lines []string
	for _, unit := range units {
		lines = append(lines, safeLines(unit.Text()))
		for _, a := range unit.Listed {
			lines = append(lines, safeLines("  "+a.Text()))
			for _, stated := range a.Stated() {
				lines = append(lines, safeLines("    "+stated))
			}
		}
	}
	return lines
}

// attackText are the ATT&CK techniques a finding makes available as a detail
// states them: each technique with its basis, the techniques' IDs, and each
// mitigation once however many techniques name it.
func attackText(attack []finding.Technique) (techniques, ids, mitigations []string) {
	seen := make(map[string]bool)
	for _, technique := range attack {
		entry := audit.TechniqueText(technique)
		if fields := strings.Fields(entry); len(fields) > 0 {
			ids = append(ids, safeLines(fields[0]))
		}
		for _, basis := range technique.Basis {
			entry += "\n  basis: " + basis
		}
		techniques = append(techniques, safeLines(entry))
		for _, m := range technique.Mitigations {
			if !seen[m.ID] {
				seen[m.ID] = true
				mitigations = append(mitigations, safeLines(audit.MitigationText(m)))
			}
		}
	}
	return techniques, ids, mitigations
}

// weaknessAndCVSS are the parts of a finding's detail that state what kind of
// weakness it is and how it is scored: the CWE entry with MITRE's
// description, or the reason none fits, how many vulnerabilities known to be
// exploited are of that class, the registry's baseline, and the score on
// this host with what it rests on. The scores are rendered as the text report
// renders them.
func weaknessAndCVSS(def *audit.FindingView) (weakness, exploited, baseline, host string) {
	switch {
	case def.Weakness != nil:
		weakness = safeLines(strings.Join(audit.WeaknessLines(*def.Weakness), "\n") + "\n" + def.Weakness.Description + "\n" + def.Weakness.URL)
	case def.NoWeakness != "":
		weakness = safeLines("none\n" + def.NoWeakness)
	}
	exploited = safeLines(audit.ClassExploitedText(*def))
	if def.CVSS != nil {
		baseline = safeLines(strings.Join(audit.ScoreLines(*def.CVSS), "\n"))
		host = safeLines(strings.Join(audit.HostScoreLines(def.Host), "\n"))
	}
	return weakness, exploited, baseline, host
}

// triggerText says what raised a finding: the rule that failed and what it
// found, how much evidence was recorded for it, the severity and what it
// rests on, and the ATT&CK techniques the rule is mapped to, so each of those
// can be traced back to the host observation it came from.
func triggerText(r rule, basis string, techniques []string, evidence int) string {
	lines := []string{"rule      " + r.key + "  (" + r.check + " check failed)"}
	if r.reason != "" {
		lines = append(lines, "found     "+r.reason)
	}
	switch evidence {
	case 0:
		lines = append(lines, "evidence  none recorded; the rule's result alone raised it")
	case 1:
		lines = append(lines, "evidence  1 entry, listed below")
	default:
		lines = append(lines, fmt.Sprintf("evidence  %d entries, listed below", evidence))
	}
	severity := "severity  " + r.severity
	if basis != "" {
		severity += ", " + basis
	}
	lines = append(lines, severity)
	if len(techniques) > 0 {
		lines = append(lines, "attack    "+strings.Join(techniques, ", ")+", because this rule failed")
	}
	return strings.Join(lines, "\n")
}
