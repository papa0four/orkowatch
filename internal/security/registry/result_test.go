// internal/security/registry/result_test.go

package registry

import (
	"strings"
	"testing"

	"github.com/papa0four/orkowatch/internal/security/finding"
)

// A definition declares fail, notapplicable or informational, and no result
// that only an evaluation can reach.
func TestDeclaredResults(t *testing.T) {
	linux := OSContext{Platform: PlatformLinux, Families: []Distro{DistroGeneric}}
	base, ok := Lookup(linux, "users.ldap_configured")
	if !ok {
		t.Fatal("no definition for users.ldap_configured")
	}
	for _, result := range []finding.Result{finding.ResultNotApplicable, finding.ResultInformational} {
		d := base
		d.Result = result
		if _, err := d.validated(); err != nil {
			t.Errorf("%s was refused: %v", result, err)
		}
	}
	for _, result := range []finding.Result{finding.ResultPass, finding.ResultError, finding.ResultUnknown, finding.ResultNotChecked, finding.ResultNotSelected} {
		d := base
		d.Result = result
		if _, err := d.validated(); err == nil || !strings.Contains(err.Error(), "not one a definition can declare") {
			t.Errorf("%s was not refused: %v", result, err)
		}
	}
}

// A finding is shown by its title, description, impact, and resolution, so a
// definition that leaves one empty, states only spaces for it, or states it
// on more than one line does not load; the line break a folded block ends
// with is dropped.
func TestDefinitionStatesItsText(t *testing.T) {
	linux := OSContext{Platform: PlatformLinux, Families: []Distro{DistroGeneric}}
	base, ok := Lookup(linux, "users.ldap_configured")
	if !ok {
		t.Fatal("no definition for users.ldap_configured")
	}
	if _, err := base.validated(); err != nil {
		t.Fatalf("a shipped definition was refused: %v", err)
	}
	for field, clear := range map[string]func(d *FindingDefinition, text string){
		"title":       func(d *FindingDefinition, text string) { d.Title = text },
		"description": func(d *FindingDefinition, text string) { d.Description = text },
		"impact":      func(d *FindingDefinition, text string) { d.Impact = text },
		"resolution":  func(d *FindingDefinition, text string) { d.Resolution = text },
	} {
		for _, text := range []string{"", " \n"} {
			d := base
			clear(&d, text)
			if _, err := d.validated(); err == nil || err.Error() != field+" is empty" {
				t.Errorf("%s of %q: error %v, want %q", field, text, err, field+" is empty")
			}
		}
		d := base
		clear(&d, "two\nlines")
		if _, err := d.validated(); err == nil || err.Error() != field+" is not one line of printable text, as every report states it" {
			t.Errorf("%s of two lines: error %v", field, err)
		}
		d = base
		clear(&d, "folded text\n")
		got, err := d.validated()
		kept := map[string]string{"title": got.Title, "description": got.Description, "impact": got.Impact, "resolution": got.Resolution}[field]
		if err != nil || kept != "folded text" {
			t.Errorf("%s of a folded block is kept as %q, %v; want it without its line break", field, kept, err)
		}
	}
}

// A directory client's configuration file being present is a fact, scored
// 0.0 with severity NONE, and makes no ATT&CK technique available.
func TestClientConfigDefinitionsRecordAFact(t *testing.T) {
	linux := OSContext{Platform: PlatformLinux, Families: []Distro{DistroGeneric}}
	for _, key := range []FindingKey{"users.ldap_configured", "users.nslcd_configured", "users.kerberos_configured", "users.sssd_configured"} {
		d, ok := Lookup(linux, key)
		if !ok {
			t.Errorf("%s: no definition", key)
			continue
		}
		if d.Result != finding.ResultInformational || d.Severity != finding.SeverityNone || d.CVSSScore != 0 || len(d.AttackTechniques) != 0 {
			t.Errorf("%s: result %s, severity %s, score %.1f, techniques %v", key, d.Result, d.Severity, d.CVSSScore, d.AttackTechniques)
		}
	}
}
