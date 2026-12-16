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
)

// Associate returns a and m with each condition of a listing the
// vulnerabilities of m in what it rests on, and each of those listing the
// condition, whatever the condition concluded. a states what m was matched
// against and left out, or why no match was made, in which case nothing is
// listed. Neither view given is changed, and what an earlier association
// listed is replaced, so a view is associated again with a later match. A
// condition that rests on a file inside a snap states the package inside
// the snap that installs it, or why it is not known, as m states it,
// whether or not m's own match was made.
func Associate(a audit.View, m vulnmatch.View) (audit.View, vulnmatch.View) {
	against := m.Against()
	a.Associated = &against
	m.Packages = unlisted(m.Packages)

	results := make([]audit.CheckView, len(a.Results))
	for i, check := range a.Results {
		check.Conditions = slices.Clone(check.Conditions)
		for j := range check.Conditions {
			condition := &check.Conditions[j]
			condition.RestsOn = inside(condition.RestsOn, m)
			condition.Vulnerabilities = nil
			if m.NotDone == "" {
				condition.Vulnerabilities = list(check.Key, *condition, m)
			}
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
		named, ok := m.PackageInside(on)
		if !ok {
			continue
		}
		if !copied {
			rests, copied = slices.Clone(rests), true
		}
		rests[i].Inside = &named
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
// check, in the order m holds them, and lists the condition on each.
func list(check string, condition audit.ConditionView, m vulnmatch.View) []vulnmatch.Associated {
	var listed []vulnmatch.Associated
	for _, pkg := range m.Packages {
		for i := range pkg.Vulnerabilities {
			found := &pkg.Vulnerabilities[i]
			ties := tiesOf(condition.RestsOn, m, pkg, *found)
			if len(ties) == 0 {
				continue
			}
			listed = append(listed, m.Associated(pkg, *found, ties))
			found.Conditions = append(found.Conditions, conditionOf(check, condition, ties))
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
// the system is tied to one. A program no package installs is in no unit.
func tiesOf(rests []finding.RestsOn, m vulnmatch.View, pkg vulnmatch.PackageMatches, found vulnmatch.Vulnerability) []vulnmatch.ConditionTie {
	var ties []vulnmatch.ConditionTie
	for _, on := range rests {
		switch {
		case on.Kind == finding.RestPackage && m.Installs(pkg, on.Manager, on.Name):
			// A condition names a package once for each file of it the
			// check judged, and the package is tied once.
			if !slices.ContainsFunc(ties, func(t vulnmatch.ConditionTie) bool { return t.Kind == vulnmatch.TiePackage && t.On == on.Name }) {
				ties = append(ties, vulnmatch.ConditionTie{Kind: vulnmatch.TiePackage, On: on.Name})
			}
		case on.Kind == finding.RestComponent && pkg.System && found.Detail != nil:
			ties = append(ties, componentTies(on.Name, found)...)
		}
	}
	return ties
}

// componentTies is each way found's records identify it as being in the
// registry's component name: by the source files they name that are its
// code, and by the components they name as its vendor names it. A name the
// registry does not bundle identifies nothing.
func componentTies(name string, found vulnmatch.Vulnerability) []vulnmatch.ConditionTie {
	c, _ := registry.ComponentOf(name)
	var ties []vulnmatch.ConditionTie
	if files := keep(found.Detail.Files, c.HasFile); len(files) > 0 {
		ties = append(ties, vulnmatch.ConditionTie{Kind: vulnmatch.TieSourcePath, On: name, By: files})
	}
	if names := keep(found.Detail.Components, c.HasName); len(names) > 0 {
		ties = append(ties, vulnmatch.ConditionTie{Kind: vulnmatch.TieComponentName, On: name, By: names})
	}
	return ties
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
