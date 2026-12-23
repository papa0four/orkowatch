// internal/selection/checks_test.go

package selection

import (
	"strings"
	"testing"
)

// The datasets module is named and coded as a status report file needs, and
// a mask of the modules all runs is coded as it always was.
func TestDatasetsModule(t *testing.T) {
	if got := Codes(ModuleDatasets); got != "m.d" {
		t.Errorf("Codes(ModuleDatasets) = %q, want m.d", got)
	}
	if mask, err := MaskFromNames([]string{NameDatasets}, CategoryModule); err != nil || mask != ModuleDatasets {
		t.Errorf("datasets resolves to %b, %v", mask, err)
	}
	if got := Codes(ModuleOS | ModuleSoftware | ModuleListeners | CheckFirewall | CheckSSH); got != "m.nos-c.fs" {
		t.Errorf("all's modules and two checks are coded %q, want m.nos-c.fs", got)
	}
}

// A check is named by its canonical name alone: a flag name that differs, a
// module's name, and a name in another case are not checks.
func TestIsCheck(t *testing.T) {
	for name, want := range map[string]bool{
		NameFirewall:    true,
		NamePermissions: true,
		NameSSH:         true,
		NameUsers:       true,
		"fwall":         false,
		"fperms":        false,
		NameAudit:       false,
		NameSoftware:    false,
		"SSH":           false,
		"":              false,
	} {
		if got := IsCheck(name); got != want {
			t.Errorf("IsCheck(%q) = %t, want %t", name, got, want)
		}
	}
}

// The names a category accepts are its canonical names and the flag names
// that differ, and every one resolves.
func TestAcceptedNames(t *testing.T) {
	want := []string{"firewall", "fwall", "permissions", "fperms", "ssh", "users"}
	got := AcceptedNames(CategoryCheck)
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("AcceptedNames(CategoryCheck) = %v, want %v", got, want)
	}
	for _, category := range []CheckCategory{CategoryCheck, CategoryModule} {
		if _, err := MaskFromNames(AcceptedNames(category), category); err != nil {
			t.Errorf("%s: %v", category, err)
		}
	}
}

// A name is read without the spaces around it, as a list quoted with a space
// after each comma gives it, and a name of only spaces is still refused.
func TestMaskFromNamesTrimsSpaces(t *testing.T) {
	if mask, err := MaskFromNames([]string{"firewall", " permissions"}, CategoryCheck); err != nil || mask != CheckFirewall|CheckPerms {
		t.Errorf("firewall and \" permissions\" resolve to %b, %v", mask, err)
	}
	if mask, err := MaskFromNames([]string{" audit ", "software"}, CategoryModule); err != nil || mask != ModuleAudit|ModuleSoftware {
		t.Errorf("\" audit \" and software resolve to %b, %v", mask, err)
	}
	if _, err := MaskFromNames([]string{"firewall", "  "}, CategoryCheck); err == nil {
		t.Error("a name of only spaces was accepted")
	}
}

// The registry is refused when an entry breaks a rule the lookup or a
// filename rests on, and the registry as it stands, and one with each rule
// kept, is indexed by every name and flag name.
func TestIndexRegistry(t *testing.T) {
	sound := func() []registryEntry {
		return []registryEntry{
			{bit: ModuleOS, code: 'o', name: "osinfo", flag: "osinfo", category: CategoryModule},
			{bit: ModuleSoftware, code: 's', name: "software", flag: "software", category: CategoryModule},
			{bit: CheckFirewall, code: 'f', name: "firewall", flag: "fwall", category: CategoryCheck},
			{bit: CheckSSH, code: 's', name: "ssh", flag: "ssh", category: CategoryCheck},
		}
	}
	byName, err := indexRegistry(sound())
	if err != nil || len(byName) != 5 || byName["fwall"].bit != CheckFirewall || byName["firewall"].bit != CheckFirewall {
		t.Fatalf("a sound registry is indexed as %v, %v", byName, err)
	}
	if byName, err := indexRegistry(registry); err != nil || len(byName) != len(checksByName) {
		t.Fatalf("the registry as it stands is indexed as %d names, %v", len(byName), err)
	}

	const check, module = 2, 1
	for name, c := range map[string]struct {
		wrong func(e []registryEntry)
		want  string
	}{
		"a bit of two bits":             {func(e []registryEntry) { e[check].bit = CheckFirewall | CheckPerms }, "is not one bit of the check range"},
		"no bit":                        {func(e []registryEntry) { e[check].bit = 0 }, "is not one bit of the check range"},
		"a check in the module range":   {func(e []registryEntry) { e[check].bit = ModuleRemote }, "is not one bit of the check range"},
		"a module in the check range":   {func(e []registryEntry) { e[module].bit = CheckUsers }, "is not one bit of the module range"},
		"an unassigned bit":             {func(e []registryEntry) { e[check].bit = 1 << firstUnassignedBit }, "is not one bit of the check range"},
		"a category that is none":       {func(e []registryEntry) { e[check].category = categoryCount }, "is not one bit of the unknown range"},
		"another entry's bit":           {func(e []registryEntry) { e[module].bit = ModuleOS }, "is another entry's"},
		"another entry's code":          {func(e []registryEntry) { e[module].code = 'o' }, "does not sort after"},
		"a code out of order":           {func(e []registryEntry) { e[module].code = 'a' }, "does not sort after"},
		"no name":                       {func(e []registryEntry) { e[check].name = "" }, "is empty or is not lowercase"},
		"no flag name":                  {func(e []registryEntry) { e[check].flag = "" }, "is empty or is not lowercase"},
		"a name in capitals":            {func(e []registryEntry) { e[check].name = "Firewall" }, "is empty or is not lowercase"},
		"a flag name with a space":      {func(e []registryEntry) { e[check].flag = "fwall " }, "is empty or is not lowercase"},
		"another entry's name":          {func(e []registryEntry) { e[module].name = "osinfo" }, `is also entry "osinfo"'s`},
		"a name of the other category":  {func(e []registryEntry) { e[check].name = "software" }, `is also entry "software"'s`},
		"a flag name that is a name":    {func(e []registryEntry) { e[3].flag = "firewall" }, `is also entry "firewall"'s`},
		"a flag name that is a flag's":  {func(e []registryEntry) { e[3].flag = "fwall" }, `is also entry "firewall"'s`},
		"a name that is another's flag": {func(e []registryEntry) { e[3].name = "fwall" }, `is also entry "firewall"'s`},
	} {
		entries := sound()
		c.wrong(entries)
		if byName, err := indexRegistry(entries); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: indexed as %d names, %v, want an error saying %q", name, len(byName), err, c.want)
		}
	}

	defer func() {
		if said, _ := recover().(string); !strings.HasPrefix(said, "selection: registry entry ") {
			t.Errorf("a registry that is wrong stopped the program with %q", said)
		}
	}()
	entries := sound()
	entries[check].name = ""
	mustIndexRegistry(entries)
}
