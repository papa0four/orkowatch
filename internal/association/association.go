// internal/association/association.go

// Package association ties the conditions of an audit to the vulnerabilities
// a match found in what their controls rest on, so each view states the
// other's part in it. It makes the association and owns nothing else: the
// audit and the match each hold and render their own side.
package association

import (
	"slices"

	"github.com/papa0four/orkowatch/internal/security/audit"
	"github.com/papa0four/orkowatch/internal/security/finding"
	"github.com/papa0four/orkowatch/internal/security/registry"
	"github.com/papa0four/orkowatch/internal/vulnmatch"
	"github.com/papa0four/orkowatch/internal/vulnrecord"
)

// Associate returns a and m with each condition of a listing the
// vulnerabilities of m in what it rests on, and each of those listing the
// condition, whatever the condition concluded. a states what m was matched
// against and left out, or why no match was made, in which case nothing of
// the host's own is listed. Neither view given is changed, and what an
// earlier association listed is replaced, so a view is associated again
// with a later match. A condition that rests on a file inside a snap states
// the package inside the snap that installs it, or why it is not known, as
// m states it, and lists the vulnerabilities m's match of the packages
// inside snaps holds of that package in that revision, whether or not m's
// own match was made. One whose package is not known lists none.
func Associate(a audit.View, m vulnmatch.View) (audit.View, vulnmatch.View) {
	against := m.Against()
	a.Associated = &against
	m.Packages = unlisted(m.Packages)
	m.Carried = slices.Clone(m.Carried)
	for i := range m.Carried {
		m.Carried[i].Packages = unlisted(m.Carried[i].Packages)
	}

	results := make([]audit.CheckView, len(a.Results))
	for i, check := range a.Results {
		check.Conditions = slices.Clone(check.Conditions)
		for j := range check.Conditions {
			condition := &check.Conditions[j]
			condition.RestsOn = inside(condition.RestsOn, m)
			condition.Vulnerabilities = list(check.Key, *condition, m)
		}
		results[i] = check
	}
	a.Results = results
	return a, m
}

// inside is rests with each file inside a snap stating what m states of the
// package inside the snap that installs it. A rest m states nothing of is
// left as it is, as a saved report's is until it is matched again, and
// rests itself is not changed.
func inside(rests []finding.RestsOn, m vulnmatch.View) []finding.RestsOn {
	copied := false
	for i, on := range rests {
		named, ok := m.SnapFileOf(on)
		if !ok {
			continue
		}
		if !copied {
			rests, copied = slices.Clone(rests), true
		}
		rests[i].Inside = &named.Inside
	}
	return rests
}

// unlisted is a copy of packages whose vulnerabilities list no condition.
func unlisted(packages []vulnmatch.PackageMatches) []vulnmatch.PackageMatches {
	packages = slices.Clone(packages)
	for i := range packages {
		packages[i].Vulnerabilities = slices.Clone(packages[i].Vulnerabilities)
		for j := range packages[i].Vulnerabilities {
			packages[i].Vulnerabilities[j].Conditions = nil
		}
	}
	return packages
}

// list is the vulnerabilities of m that bear on condition, a condition of
// check, in the order m holds them, and lists the condition on each: those
// of the host's own match, where it was made, then those of the packages
// inside its snaps, release by release.
func list(check string, condition audit.ConditionView, m vulnmatch.View) []vulnmatch.Associated {
	var listed []vulnmatch.Associated
	if m.NotDone == "" {
		for _, pkg := range m.Packages {
			for i := range pkg.Vulnerabilities {
				found := &pkg.Vulnerabilities[i]
				if ties := tiesOf(condition.RestsOn, m, pkg, *found); len(ties) > 0 {
					listed = append(listed, bearing(m.Associated(pkg, *found, ties), condition.RestsOn))
					found.Conditions = append(found.Conditions, conditionOf(check, condition, ties))
				}
			}
		}
	}
	for _, c := range m.Carried {
		for _, pkg := range c.Packages {
			ties := carriedTies(condition.RestsOn, m, c, pkg)
			if len(ties) == 0 {
				continue
			}
			for i := range pkg.Vulnerabilities {
				listed = append(listed, c.Associated(pkg, pkg.Vulnerabilities[i], ties))
				pkg.Vulnerabilities[i].Conditions = append(pkg.Vulnerabilities[i].Conditions, conditionOf(check, condition, ties))
			}
		}
	}
	return listed
}

// conditionOf is condition, a condition of check, as a vulnerability it is
// tied to by ties lists it.
func conditionOf(check string, condition audit.ConditionView, ties []vulnmatch.ConditionTie) vulnmatch.Condition {
	c := vulnmatch.Condition{Check: check, Key: condition.Key, Result: condition.Result, Ties: ties}
	if condition.Finding != nil {
		c.Title, c.Severity = condition.Finding.Title, condition.Finding.Severity
	}
	return c
}

// tiesOf is each way found, a vulnerability of pkg in m, is in something of
// rests: a package pkg is, or a component found's records identify. A
// component is a part of the system, so only a vulnerability of a unit of
// the system is tied to one. A program no package is known to install is in
// no unit.
func tiesOf(rests []finding.RestsOn, m vulnmatch.View, pkg vulnmatch.PackageMatches, found vulnmatch.Vulnerability) []vulnmatch.ConditionTie {
	var ties []vulnmatch.ConditionTie
	for _, on := range rests {
		switch {
		case on.Kind == finding.RestPackage && m.Installs(pkg, on.Manager, on.Name):
			ties = packageTied(ties, on.Name)
		case on.Kind == finding.RestComponent && pkg.System:
			ties = append(ties, componentTies(on.Name, found)...)
			if known, ok := registry.KnownOf(on.Name, found.ID); ok && known.Names && !slices.ContainsFunc(ties, func(t vulnmatch.ConditionTie) bool { return t.On == on.Name }) {
				ties = append(ties, vulnmatch.ConditionTie{Kind: vulnmatch.TieRecord, On: on.Name, By: []string{known.Source}})
			}
		}
	}
	return ties
}

// carriedTies is each package inside a snap that rests names a file of, as
// m names it, that pkg, an affected package of c, m's match of the packages
// inside snaps of one release, is. Every vulnerability of pkg is in it, so
// the ties are those of each.
func carriedTies(rests []finding.RestsOn, m vulnmatch.View, c vulnmatch.CarriedMatch, pkg vulnmatch.PackageMatches) []vulnmatch.ConditionTie {
	var ties []vulnmatch.ConditionTie
	for _, on := range rests {
		if f, ok := m.SnapFileOf(on); ok && f.InstalledBy(c, pkg) {
			ties = packageTied(ties, f.Inside.Package)
		}
	}
	return ties
}

// packageTied is ties with the package name tied. A condition names a
// package once for each file of it the check judged, and the package is
// tied once.
func packageTied(ties []vulnmatch.ConditionTie, name string) []vulnmatch.ConditionTie {
	if slices.ContainsFunc(ties, func(t vulnmatch.ConditionTie) bool { return t.Kind == vulnmatch.TiePackage && t.On == name }) {
		return ties
	}
	return append(ties, vulnmatch.ConditionTie{Kind: vulnmatch.TiePackage, On: name})
}

// componentTies is each way found's records identify it as being in the
// registry's component name: by an advisory named for it, by the source files
// they name that are its code, and by the components they name as its vendor
// names it. A name the registry does not bundle identifies nothing.
func componentTies(name string, found vulnmatch.Vulnerability) []vulnmatch.ConditionTie {
	c, _ := registry.ComponentOf(name)
	var ties []vulnmatch.ConditionTie
	var advisories []string
	for _, a := range found.Advisories {
		for _, ref := range a.References {
			if c.HasAdvisory(ref.ID) && !slices.Contains(advisories, ref.ID) {
				advisories = append(advisories, ref.ID)
			}
		}
	}
	if len(advisories) > 0 {
		ties = append(ties, vulnmatch.ConditionTie{Kind: vulnmatch.TieAdvisory, On: name, By: advisories})
	}
	if found.Detail == nil {
		return ties
	}
	if files := keep(found.Detail.Files, c.HasFile); len(files) > 0 {
		ties = append(ties, vulnmatch.ConditionTie{Kind: vulnmatch.TieSourcePath, On: name, By: files})
	}
	if names := keep(found.Detail.Components, c.HasName); len(names) > 0 {
		ties = append(ties, vulnmatch.ConditionTie{Kind: vulnmatch.TieComponentName, On: name, By: names})
	}
	return ties
}

// bearing is a with what the registry and the host say of its part in each
// component it is tied to: the parts it is in or needs, with whether the host
// has each in use, and the words of a source. A kernel that does not run has
// none of its parts in use, so theirs are not stated.
func bearing(a vulnmatch.Associated, rests []finding.RestsOn) vulnmatch.Associated {
	for _, on := range rests {
		at := slices.IndexFunc(a.Ties, func(t vulnmatch.ConditionTie) bool { return t.On == on.Name })
		if on.Kind != finding.RestComponent || at < 0 {
			continue
		}
		component, _ := registry.ComponentOf(on.Name)
		known, stated := registry.KnownOf(on.Name, a.ID)
		if stated {
			a.Weakens, a.Says = known.Weakens, &vulnrecord.Text{Text: known.Says, Address: known.Source}
		}
		if a.Kernel == "" || a.Kernel == vulnmatch.KernelRunning {
			a.Parts = append(a.Parts, partsOf(component, known, a.Ties[at], on.InUse)...)
		}
	}
	return a
}

// partsOf is the parts of a component a vulnerability is in, by the files that
// tie it, and those the registry says it needs.
func partsOf(component registry.Component, known registry.Known, tie vulnmatch.ConditionTie, use *finding.InUse) []vulnmatch.Part {
	modules := []string{known.Module}
	if tie.Kind == vulnmatch.TieSourcePath {
		for _, file := range tie.By {
			modules = append(modules, component.Module(file))
		}
	}
	slices.Sort(modules)
	var parts []vulnmatch.Part
	for _, module := range slices.Compact(modules) {
		if module != "" {
			parts = append(parts, vulnmatch.Part{Name: module, State: moduleState(module, use)})
		}
	}
	if known.Rule != "" {
		parts = append(parts, vulnmatch.Part{Name: known.Rule, State: ruleState(known.Rule, use)})
	}
	return parts
}

// moduleState is whether the host has a kernel module in use, empty where that
// was not read.
func moduleState(module string, use *finding.InUse) string {
	switch {
	case module == registry.KernelModule:
		return vulnmatch.PartBuiltIn
	case use == nil:
		return ""
	case slices.Contains(use.Loaded, module):
		return vulnmatch.PartLoaded
	case slices.Contains(use.BuiltIn, module):
		return vulnmatch.PartBuiltIn
	case use.NotRead != "":
		return ""
	}
	return vulnmatch.PartNotLoaded
}

// ruleState is whether a rule of the host's uses a word, empty where the rules
// were not read.
func ruleState(word string, use *finding.InUse) string {
	switch {
	case use == nil:
		return ""
	case slices.Contains(use.Rules, word):
		return vulnmatch.PartInRules
	}
	return vulnmatch.PartNoRule
}

// keep is the values has holds, in their order.
func keep(values []string, has func(string) bool) []string {
	var kept []string
	for _, v := range values {
		if has(v) {
			kept = append(kept, v)
		}
	}
	return kept
}
