// internal/security/registry/attack_test.go

package registry

import (
	"slices"
	"strings"
	"testing"

	"github.com/papa0four/orkowatch/internal/security/finding"
)

// A bundled technique no definition cites is refused.
func TestTechniqueUse(t *testing.T) {
	citing := map[FindingKey]FindingDefinition{"x.cites": {AttackTechniques: []AttackLink{{ID: "T1000", Basis: []string{"b"}}}}}

	if err := techniqueUse(map[string]finding.Technique{"T1000": {ID: "T1000"}}, citing); err != nil {
		t.Errorf("every technique cited: refused: %v", err)
	}
	err := techniqueUse(map[string]finding.Technique{"T1000": {ID: "T1000"}, "T2000": {ID: "T2000"}}, citing)
	if err == nil || !strings.Contains(err.Error(), "no definition references: T2000") {
		t.Errorf("one technique uncited: got %v", err)
	}
}

// A definition carries techniques the bundled data holds, each once with a
// basis, or says why none applies, never both and never neither when it can
// fail.
func TestDefinitionStatesItsTechniques(t *testing.T) {
	link := func(id string, basis ...string) []AttackLink { return []AttackLink{{ID: id, Basis: basis}} }
	cases := map[string]struct {
		def     FindingDefinition
		wantErr string
	}{
		"a technique with a basis":    {def: FindingDefinition{Result: finding.ResultFail, AttackTechniques: link("T1021.004", "b")}},
		"no technique, with a reason": {def: FindingDefinition{Result: finding.ResultFail, NoTechnique: "None describes this."}},
		"cannot fail, states neither": {def: FindingDefinition{Result: finding.ResultInformational}},
		"cannot fail, a technique":    {def: FindingDefinition{Result: finding.ResultNotApplicable, AttackTechniques: link("T1021.004", "b")}},
		"states both":                 {def: FindingDefinition{Result: finding.ResultFail, AttackTechniques: link("T1021.004", "b"), NoTechnique: "x"}, wantErr: "also says none applies"},
		"can fail, states neither":    {def: FindingDefinition{Result: finding.ResultFail}, wantErr: "does not say why none applies"},
		"a blank reason":              {def: FindingDefinition{Result: finding.ResultFail, NoTechnique: " \t"}, wantErr: "does not say why none applies"},
		"not in the bundled data":     {def: FindingDefinition{Result: finding.ResultFail, AttackTechniques: link("T9999", "b")}, wantErr: `"T9999" is not in the bundled dataset`},
		"listed twice":                {def: FindingDefinition{Result: finding.ResultFail, AttackTechniques: append(link("T1021.004", "b"), link("T1021.004", "b")...)}, wantErr: "listed twice"},
		"no basis":                    {def: FindingDefinition{Result: finding.ResultFail, AttackTechniques: link("T1021.004")}, wantErr: "states no basis"},
		"an empty basis":              {def: FindingDefinition{Result: finding.ResultFail, AttackTechniques: link("T1021.004", " ")}, wantErr: "has an empty basis"},
	}
	for name, c := range cases {
		err := c.def.validateTechniques()
		switch {
		case c.wantErr == "" && err != nil:
			t.Errorf("%s: refused: %v", name, err)
		case c.wantErr != "" && (err == nil || !strings.Contains(err.Error(), c.wantErr)):
			t.Errorf("%s: error %v, want one containing %q", name, err, c.wantErr)
		}
	}
}

// A definition that does not state its techniques does not load, one whose
// result is left to its default among them, since that default is fail.
func TestDefinitionWithoutTechniquesDoesNotLoad(t *testing.T) {
	base, ok := Lookup(OSContext{Platform: PlatformLinux, Families: []Distro{DistroGeneric}}, "firewall.ufw_inactive")
	if !ok || len(base.AttackTechniques) == 0 {
		t.Fatalf("firewall.ufw_inactive carries %v", base.AttackTechniques)
	}
	for want, change := range map[string]func(*FindingDefinition){
		"does not say why none applies":                    func(d *FindingDefinition) { d.AttackTechniques = nil },
		"does not say why none applies (attack_techniques": func(d *FindingDefinition) { d.AttackTechniques, d.Result = nil, "" },
		"also says none applies":                           func(d *FindingDefinition) { d.NoTechnique = "why" },
	} {
		d := base
		change(&d)
		if _, err := d.validated(); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("want a refusal holding %q, got %v", want, err)
		}
	}
	reasoned := base
	reasoned.AttackTechniques, reasoned.NoTechnique = nil, "None describes this."
	if _, err := reasoned.validated(); err != nil {
		t.Errorf("a definition that says why no technique applies was refused: %v", err)
	}
}

// Every bundled definition that can fail carries techniques or the reason
// none applies, which its finding carries in their place; the two that state
// a reason are the ones known to.
func TestEveryFailingDefinitionStatesItsTechniques(t *testing.T) {
	var reasoned []string
	for label, d := range allDefinitions() {
		f := d.Finding()
		switch {
		case d.Result != finding.ResultFail:
		case (len(f.Techniques) == 0) == (f.NoTechnique == ""):
			t.Errorf("%s: carries %d techniques and the reason %q", label, len(f.Techniques), f.NoTechnique)
		case f.NoTechnique != "":
			reasoned = append(reasoned, label)
		}
	}
	slices.Sort(reasoned)
	if want := []string{"linux/generic/users.nslcd_ignorecase", "windows/ssh.server_not_running"}; !slices.Equal(reasoned, want) {
		t.Errorf("the definitions that say no technique applies are %v, want %v", reasoned, want)
	}
}

// A technique cannot be kept without a definition citing it: the loader has no
// mark for one, and refuses a field it does not know.
func TestNoTechniqueIsReserved(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Error("a technique marked reserved was loaded")
		}
	}()
	mustLoadTechniques([]byte("version: \"20.1\"\nmitigations:\n  M1000: \"m\"\ntechniques:\n  T1000:\n    name: \"t\"\n    tactics: [\"x\"]\n    mitigations: [\"M1000\"]\n    reserved: true\n"))
}
