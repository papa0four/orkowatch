// internal/security/registry/cwe_test.go

package registry

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/papa0four/orkowatch/internal/security/finding"
)

// A definition names a weakness MITRE allows, or says why none fits, never both
// and never neither when it can fail.
func TestDefinitionStatesItsWeakness(t *testing.T) {
	cases := map[string]struct {
		def     FindingDefinition
		wantErr string
	}{
		"a weakness MITRE allows":    {def: FindingDefinition{Result: finding.ResultFail, CWE: "CWE-732"}},
		"no weakness, with a reason": {def: FindingDefinition{Result: finding.ResultFail, NoWeakness: "No entry describes this."}},
		"cannot fail, names neither": {def: FindingDefinition{Result: finding.ResultNotApplicable}},
		"names both":                 {def: FindingDefinition{Result: finding.ResultFail, CWE: "CWE-732", NoWeakness: "x"}, wantErr: "also says no weakness"},
		"can fail, names neither":    {def: FindingDefinition{Result: finding.ResultFail}, wantErr: "does not say why"},
		"a blank reason":             {def: FindingDefinition{Result: finding.ResultFail, NoWeakness: "  "}, wantErr: "does not say why"},
		"malformed identifier":       {def: FindingDefinition{Result: finding.ResultFail, CWE: "284"}, wantErr: "invalid CWE identifier"},
		"not in the catalog":         {def: FindingDefinition{Result: finding.ResultFail, CWE: "CWE-9999999"}, wantErr: "not a weakness in the bundled CWE catalog"},
		"MITRE discourages it":       {def: FindingDefinition{Result: finding.ResultFail, CWE: "CWE-284"}, wantErr: "Discouraged for mapping"},
		"allowed but not described":  {def: FindingDefinition{Result: finding.ResultFail, CWE: "CWE-79"}, wantErr: "no description"},
	}
	for name, c := range cases {
		_, err := c.def.validateWeakness()
		switch {
		case c.wantErr == "" && err != nil:
			t.Errorf("%s: refused: %v", name, err)
		case c.wantErr != "" && (err == nil || !strings.Contains(err.Error(), c.wantErr)):
			t.Errorf("%s: error %v, want one containing %q", name, err, c.wantErr)
		}
	}
}

// Every weakness MITRE marks Discouraged or Prohibited is refused when a
// definition names it, whichever it is.
func TestEveryUnusableWeaknessIsRefused(t *testing.T) {
	var refused int
	for id, rec := range weaknesses {
		if cweUsable[rec.usage] {
			continue
		}
		refused++
		if _, err := (FindingDefinition{Result: finding.ResultFail, CWE: id}).validateWeakness(); err == nil {
			t.Errorf("%s, which MITRE marks %s, was accepted", id, rec.usage)
		}
	}
	if refused == 0 {
		t.Fatal("the catalog holds no weakness MITRE marks unusable")
	}
}

// The catalog holds MITRE's weaknesses with their usage, including the ones
// MITRE discourages or prohibits, so a mapping to one is recognized and refused
// and not mistaken for a typo. Groupings such as CWE-16 are not weaknesses and
// are absent.
func TestCatalogCarriesMITREsUsage(t *testing.T) {
	if len(weaknesses) < 900 {
		t.Fatalf("the bundled catalog holds %d weaknesses", len(weaknesses))
	}
	for id, want := range map[finding.CWE]string{"CWE-284": "Discouraged", "CWE-269": "Discouraged", "CWE-287": "Discouraged", "CWE-732": "Allowed-with-Review", "CWE-266": "Allowed"} {
		if got := weaknesses[id].usage; got != want {
			t.Errorf("%s has usage %q, want %q", id, got, want)
		}
	}
	if _, ok := weaknesses["CWE-16"]; ok {
		t.Error("CWE-16, a grouping, is in the catalog of weaknesses")
	}
	// A weakness with several parents in MITRE's view keeps the one MITRE marks
	// primary, so it has one path to its Pillar.
	for id, want := range map[finding.CWE]finding.CWE{"CWE-266": "CWE-269", "CWE-250": "CWE-269", "CWE-732": "CWE-285", "CWE-1188": "CWE-1419", "CWE-284": ""} {
		if got := weaknesses[id].parent; got != want {
			t.Errorf("%s has parent %q, want %q", id, got, want)
		}
	}
}

// A damaged catalog stops startup: an unknown usage, a parent the catalog lacks,
// a cycle and a list of parents in place of one are each refused.
func TestCatalogLoaderRefusesDamage(t *testing.T) {
	const head = "version: \"5.0\"\nverified: \"2026-11-15\"\nweaknesses:\n"
	entry := func(id, usage, parent string) string {
		return "  \"" + id + "\":\n    name: \"n\"\n    abstraction: \"Base\"\n    usage: \"" + usage + "\"\n    parent: \"" + parent + "\"\n"
	}
	cases := map[string]string{
		"an unknown usage":   head + entry("CWE-1", "Maybe", ""),
		"a missing parent":   head + entry("CWE-1", "Allowed", "CWE-2"),
		"a cycle":            head + entry("CWE-1", "Allowed", "CWE-2") + entry("CWE-2", "Allowed", "CWE-1"),
		"a longer cycle":     head + entry("CWE-1", "Allowed", "CWE-2") + entry("CWE-2", "Allowed", "CWE-3") + entry("CWE-3", "Allowed", "CWE-1"),
		"an unknown field":   head + entry("CWE-1", "Allowed", "") + "    color: red\n",
		"no version":         "weaknesses:\n" + entry("CWE-1", "Allowed", ""),
		"a malformed id":     head + entry("1", "Allowed", ""),
		"a malformed parent": head + entry("CWE-1", "Allowed", "2"),
		"an unknown kind":    strings.Replace(head+entry("CWE-1", "Allowed", ""), `"Base"`, `"Galaxy"`, 1),
		"a parent of itself": head + entry("CWE-1", "Allowed", "CWE-1"),
		"a list of parents":  head + "  \"CWE-1\":\n    name: \"n\"\n    abstraction: \"Base\"\n    usage: \"Allowed\"\n    parents: []\n",
	}
	for name, data := range cases {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("%s was accepted", name)
				}
			}()
			mustLoadWeaknesses([]byte(data))
		}()
	}
}

// Every shipped finding carries its weakness's name and MITRE's description
// from the catalog, or the reason none applies, and a CVSS score labeled as
// the baseline it is.
func TestShippedFindingsCarryWeaknessAndLabeledCVSS(t *testing.T) {
	for label, d := range allDefinitions() {
		f := d.Finding()
		switch {
		case d.Result != finding.ResultFail:
		case d.CWE != "" && (f.Weakness == nil || f.Weakness.Name == "" || f.Weakness.Description == ""):
			t.Errorf("%s: names %s but carries no weakness", label, d.CWE)
		case d.CWE == "" && f.NoWeakness == "":
			t.Errorf("%s: carries neither a weakness nor a reason", label)
		}
		if f.CVSS == nil || f.CVSS.Nomenclature != "CVSS-B" || f.CVSS.Version != "4.0" || f.CVSS.Source != "registry" || f.CVSS.Score != d.CVSSScore || f.CVSS.Vector != d.CVSSVector {
			t.Errorf("%s: CVSS %+v is not the registry's labeled baseline", label, f.CVSS)
		}
	}
}

// A finding's weakness carries the path down to it from its Pillar, through
// the parents MITRE marks primary.
func TestWeaknessCarriesItsLineage(t *testing.T) {
	w := FindingDefinition{Result: finding.ResultFail, CWE: "CWE-521"}.weakness()
	var got []string
	for _, a := range w.Lineage {
		got = append(got, string(a.ID)+" "+a.Abstraction)
	}
	want := []string{"CWE-284 Pillar", "CWE-287 Class", "CWE-1390 Class", "CWE-1391 Class"}
	if !slices.Equal(got, want) {
		t.Errorf("CWE-521 has lineage %v, want %v", got, want)
	}
	if w.Lineage[0].Name != "Improper Access Control" {
		t.Errorf("the Pillar is named %q", w.Lineage[0].Name)
	}
	asJSON, err := json.Marshal(w)
	if err != nil {
		t.Fatal(err)
	}
	asYAML, err := yaml.Marshal(w)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(asJSON), `"lineage":[{"id":"CWE-284","name":"Improper Access Control","abstraction":"Pillar"}`) {
		t.Errorf("JSON does not carry the lineage: %s", asJSON)
	}
	if !strings.Contains(string(asYAML), "lineage:\n    - id: CWE-284\n      name: Improper Access Control\n      abstraction: Pillar\n") {
		t.Errorf("YAML does not carry the lineage:\n%s", asYAML)
	}
}

// Every shipped finding's lineage starts at a Pillar and each entry is the
// parent of the next, ending at the parent of the finding's own weakness.
func TestShippedLineagesDescendFromAPillar(t *testing.T) {
	for label, d := range allDefinitions() {
		w := d.weakness()
		if w == nil {
			continue
		}
		if len(w.Lineage) == 0 || w.Lineage[0].Abstraction != "Pillar" || weaknesses[w.Lineage[0].ID].parent != "" {
			t.Errorf("%s: %s has lineage %v, which does not start at a Pillar", label, w.ID, w.Lineage)
			continue
		}
		next := append(slices.Clone(w.Lineage[1:]), finding.WeaknessAncestor{ID: w.ID})
		for i, a := range w.Lineage {
			if weaknesses[next[i].ID].parent != a.ID {
				t.Errorf("%s: %s in the lineage of %s is not the parent of %s", label, a.ID, w.ID, next[i].ID)
			}
		}
	}
}

// A weakness MITRE discourages is not one a definition maps to.
func TestNoDefinitionMapsToADiscouragedWeakness(t *testing.T) {
	for label, d := range allDefinitions() {
		if w := d.weakness(); w != nil && !cweUsable[w.Usage] {
			t.Errorf("%s maps to %s, which MITRE marks %s", label, w.ID, w.Usage)
		}
	}
}

// A weakness is titled by its identifier and the name the catalog gives it,
// and by its identifier alone where the catalog holds none of that name, as
// a category, so no view shows a name it does not have.
func TestWeaknessTitle(t *testing.T) {
	for id, want := range map[string]string{
		"CWE-125":  "CWE-125 Out-of-bounds Read",
		"CWE-416":  "CWE-416 Use After Free",
		"CWE-264":  "CWE-264",
		"CWE-0":    "CWE-0",
		"CAPEC-94": "CAPEC-94",
	} {
		if got := WeaknessTitle(id); got != want {
			t.Errorf("WeaknessTitle(%q) = %q, want %q", id, got, want)
		}
	}
}
