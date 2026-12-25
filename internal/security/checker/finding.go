// internal/security/checker/finding.go

package checker

import (
	"context"
	"fmt"
	"slices"

	"github.com/papa0four/orkowatch/internal/security/finding"
	"github.com/papa0four/orkowatch/internal/security/registry"
	"github.com/papa0four/orkowatch/internal/softwarelist"
)

// report accumulates one check's outcome: a condition per rule the check
// evaluated, and the narration that belongs to none of them. It is the single
// path by which a checker records a result, so a rule is concluded once
// however many subjects tripped it, and a check's own result is always the
// aggregate of its conditions.
type report struct {
	osCtx  registry.OSContext
	result finding.AuditResult
	index  map[registry.FindingKey]int
	rests  map[registry.FindingKey][]finding.RestsOn

	// uses is the parts of each component the host has in use, by its name.
	uses map[string]*finding.InUse
}

func newReport(id checkIdentity) *report {
	return &report{
		osCtx: id.osCtx,
		result: finding.AuditResult{
			Name:        id.Name(),
			Description: id.Description(),
		},
		index: make(map[registry.FindingKey]int),
		rests: make(map[registry.FindingKey][]finding.RestsOn),
		uses:  make(map[string]*finding.InUse),
	}
}

// note appends one line of narration: what the check did or saw that is not
// the outcome of any rule.
func (r *report) note(symbol, format string, args ...any) {
	r.result.Details = append(r.result.Details, symbol+" "+fmt.Sprintf(format, args...))
}

// section starts a titled block of narration.
func (r *report) section(title string) {
	r.result.Details = append(r.result.Details, "", title)
}

// lines appends narration a tool produced, verbatim.
func (r *report) lines(lines ...string) {
	r.result.Details = append(r.result.Details, lines...)
}

// definition returns the platform's definition of key. A key with none is a
// defect in the checker or the data file, not a host condition, so it panics
// rather than letting a detected condition report clean or a rule that does
// not exist be reported as evaluated.
func (r *report) definition(key registry.FindingKey) registry.FindingDefinition {
	def, ok := registry.Lookup(r.osCtx, key)
	if !ok {
		panic("checker: no registry definition for finding key " + string(key) + " on platform " + string(r.osCtx.Platform))
	}
	return def
}

// observed records that the condition key defines was seen on the subjects
// in evidence. The definition decides what that means: fail for most,
// notapplicable for one describing a state the rule does not cover, and
// informational for one that only states what was seen. A condition already
// observed takes the evidence alone, so its finding is built once however
// many subjects trip the rule. The empty key is ignored, as pass ignores it:
// the platform defines no rule for the condition.
func (r *report) observed(key registry.FindingKey, evidence ...finding.Evidence) {
	if key == "" {
		return
	}
	def := r.definition(key)
	condition := finding.Condition{Key: string(key), Result: def.Result, Evidence: evidence}
	if i, ok := r.index[key]; !ok || r.result.Conditions[i].Finding == nil {
		condition.Finding = def.Finding()
		if def.Result.NeedsReason() {
			condition.Reason = def.Title
		}
	}
	r.record(key, condition)
}

// pass records that each rule was evaluated and holds. A rule already
// concluded otherwise keeps that conclusion. The empty key is ignored, which
// is how a platform that defines no rule for a condition opts out of it.
func (r *report) pass(keys ...registry.FindingKey) {
	r.passOn(nil, keys...)
}

// passOn is pass with what the check saw that bears on the rules, for a fact
// of the host worth stating where a rule holds as where it does not.
func (r *report) passOn(evidence []finding.Evidence, keys ...registry.FindingKey) {
	for _, key := range keys {
		r.record(key, finding.Condition{Key: string(key), Result: finding.ResultPass, Evidence: evidence})
	}
}

// inconclusive records that each rule produced no judgment, and why. The
// reason is mandatory: a result that is neither pass nor fail tells the
// operator nothing without it, so omitting one is a defect in the checker.
func (r *report) inconclusive(result finding.Result, reason string, keys ...registry.FindingKey) {
	r.inconclusiveOn(result, reason, nil, keys...)
}

// inconclusiveOn is inconclusive with what the checker did see that bears on
// the rules, for a reader that saw part of what it could not judge.
func (r *report) inconclusiveOn(result finding.Result, reason string, evidence []finding.Evidence, keys ...registry.FindingKey) {
	if !result.NeedsReason() || reason == "" {
		panic("checker: inconclusive result " + string(result) + " recorded without a reason")
	}
	for _, key := range keys {
		r.record(key, finding.Condition{Key: string(key), Result: result, Reason: reason, Evidence: evidence})
	}
}

// restsOnProgram records that the rule's control rests on the program at
// path, whatever the rule concludes. finish names the packages that install
// it. Stating what the definition does not declare panics, as evidence it
// does not declare does. The empty key is ignored, as pass ignores it, and
// so is the empty path: a program that was not found is none to rest on.
func (r *report) restsOnProgram(key registry.FindingKey, path string) {
	if path == "" {
		return
	}
	r.restsOn(key, finding.RestsOn{Kind: finding.RestProgram, Name: path})
}

// restsOnComponent records that the rule's control rests on the registry's
// component name, with the registry's title for it.
func (r *report) restsOnComponent(key registry.FindingKey, name string) {
	c, _ := registry.ComponentOf(name)
	r.restsOn(key, finding.RestsOn{Kind: finding.RestComponent, Name: name, Title: c.Title})
}

func (r *report) restsOn(key registry.FindingKey, on finding.RestsOn) {
	if key == "" {
		return
	}
	if err := r.definition(key).CheckRest(on.Kind, on.Name); err != nil {
		panic("checker: finding key " + string(key) + ": " + err.Error())
	}
	if !slices.Contains(r.rests[key], on) {
		r.rests[key] = append(r.rests[key], on)
	}
}

// resolve gives each condition what its rule was recorded as resting on,
// with each program as the packages the host's package managers say install
// it, asked for once for the whole check, or as itself where none does. A
// package names the file its program's path leads to, the one its manager
// was asked about, so what reads the rest later reads the path the package
// was decided by, and is stated once however many of a condition's programs
// lead to that file. Where they cannot be asked, the programs are left
// unstated and the check says why: a program is not then known to be no
// package's.
func (r *report) resolve(ctx context.Context) {
	owners, err := softwarelist.Owners(ctx, r.programs()...)
	if err != nil {
		r.note(finding.SymbolInfo, "The packages its conditions rest on could not be asked for: %v", err)
	}
	for i := range r.result.Conditions {
		condition := &r.result.Conditions[i]
		for _, on := range r.rests[registry.FindingKey(condition.Key)] {
			if on.Kind == finding.RestProgram && err != nil {
				continue
			}
			if on.Kind == finding.RestComponent {
				on.InUse = r.uses[on.Name]
			}
			for _, rest := range resolved(on, owners) {
				if !slices.Contains(condition.RestsOn, rest) {
					condition.RestsOn = append(condition.RestsOn, rest)
				}
			}
		}
	}
}

// programs is each program a rule was recorded as resting on, once, in
// order.
func (r *report) programs() []string {
	var programs []string
	for _, rests := range r.rests {
		for _, on := range rests {
			if on.Kind == finding.RestProgram && !slices.Contains(programs, on.Name) {
				programs = append(programs, on.Name)
			}
		}
	}
	slices.Sort(programs)
	return programs
}

// resolved is on as a condition states it: a program as each package that
// installs the file its path leads to, naming that file, or as itself where
// none does, and anything else as it was recorded.
func resolved(on finding.RestsOn, owners map[string]softwarelist.Owned) []finding.RestsOn {
	owned := owners[on.Name]
	if on.Kind != finding.RestProgram || len(owned.Packages) == 0 {
		return []finding.RestsOn{on}
	}
	rests := make([]finding.RestsOn, len(owned.Packages))
	for i, owner := range owned.Packages {
		rests[i] = finding.RestsOn{Kind: finding.RestPackage, Name: owner.Name, Manager: owner.Manager, File: owned.File}
	}
	return rests
}

// record merges condition into the rule's standing conclusion. The result
// higher in precedence wins, so the order in which a checker reaches its
// conclusions does not change what it reports. Every conclusion passes
// through here, so this is where a key the platform does not define is
// refused whatever result it was given, and where evidence carrying a kind or
// fact the definition does not declare is: the rules that read the evidence
// would no longer match what the checker records.
func (r *report) record(key registry.FindingKey, condition finding.Condition) {
	if key == "" {
		return
	}
	def := r.definition(key)
	for _, subject := range condition.Evidence {
		if err := def.CheckEvidence(subject); err != nil {
			panic("checker: finding key " + string(key) + ": " + err.Error())
		}
	}

	i, ok := r.index[key]
	if !ok {
		r.index[key] = len(r.result.Conditions)
		r.result.Conditions = append(r.result.Conditions, condition)
		return
	}

	standing := &r.result.Conditions[i]
	switch {
	case condition.Result.Outranks(standing.Result):
		*standing = condition
	case condition.Result == standing.Result:
		standing.Evidence = append(standing.Evidence, condition.Evidence...)
	}
}

// finish scores each finding on this host, states what each condition rests
// on, and derives the check's result from its conditions. Scoring waits
// until here because a condition's evidence is complete only once the
// checker stops recording: a finding scored when first observed would be
// scored on part of its subjects.
func (r *report) finish(ctx context.Context) finding.AuditResult {
	r.resolve(ctx)
	for i := range r.result.Conditions {
		condition := &r.result.Conditions[i]
		if condition.Finding == nil {
			continue
		}
		def := r.definition(registry.FindingKey(condition.Key))
		condition.Finding.Host = def.Environmental(condition.Evidence)
	}
	r.result.Conclude()
	return r.result
}

// fact is one observation. evidence leaves out one with an empty value, so a
// caller can pass an observation that may not apply without branching.
func fact(name finding.FactName, value string) finding.Fact {
	return finding.Fact{Name: name, Value: value}
}

// evidence builds one evidence entry from a subject and the facts observed on
// it, in the order given. A fact with an empty value is omitted.
func evidence(kind finding.EvidenceKind, subject string, facts ...finding.Fact) finding.Evidence {
	entry := finding.Evidence{Kind: kind, Subject: subject}
	for _, f := range facts {
		if f.Value != "" {
			entry.Facts = append(entry.Facts, f)
		}
	}
	return entry
}
