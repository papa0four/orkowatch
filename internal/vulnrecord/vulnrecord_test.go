// internal/vulnrecord/vulnrecord_test.go

package vulnrecord

import (
	"reflect"
	"testing"
)

// CVSS types a vector by the version it opens as, v3 for 3.1 and 3.0 and v4
// for 4.0, and gives none for one that opens as neither, as a v2.0 vector.
func TestCVSS(t *testing.T) {
	for vector, want := range map[string]string{
		"CVSS:3.1/AV:N": ScoreCVSS3,
		"CVSS:3.0/AV:N": ScoreCVSS3,
		"CVSS:4.0/AV:N": ScoreCVSS4,
		"CVSS:2.0/AV:N": "",
		"CVSS:3":        "",
		"AV:N/AC:L":     "",
		"":              "",
	} {
		got, ok := CVSS(vector)
		if ok != (want != "") || got.Type != want || ok && got.Score != vector {
			t.Errorf("%q: %+v, %t; want the type %q", vector, got, ok, want)
		}
	}
}

// Detail that states anything of any kind is not empty, a mitigation alone
// among them.
func TestDetailEmpty(t *testing.T) {
	if !(Detail{}).Empty() {
		t.Error("detail that states nothing is not empty")
	}
	for name, d := range map[string]Detail{
		"a file": {Files: []string{"a.c"}}, "a component": {Components: []string{"tls"}}, "a routine": {Routines: []string{"read"}},
		"a weakness": {CWE: []string{"CWE-79"}}, "an attack pattern": {CAPEC: []string{"CAPEC-1"}},
		"a mitigation": {Mitigations: []Text{{Text: "Off by default."}}}, "a workaround": {Workarounds: []Text{{Text: "Stop it."}}},
		"a solution": {Solutions: []Text{{Text: "Update."}}}, "a configuration": {Configurations: []Text{{Text: "Only with the proxy."}}},
		"an exploit": {Exploits: []Text{{Text: "Seen in attacks."}}},
	} {
		if d.Empty() {
			t.Errorf("detail that states %s is empty", name)
		}
	}
}

// Adding detail holds what both state together, what was held first, each
// thing once, a text whose words are held, however their white space is
// written, wherever it is read, and whoever states it, not again; adding
// nothing to nothing holds no list; and what was added is not shared with
// where it came from.
func TestDetailAdd(t *testing.T) {
	held := Detail{Components: []string{"Windows Kernel"}, CWE: []string{"CWE-416"},
		Configurations: []Text{{Text: "Only on\n64-bit hosts."}}, Exploits: []Text{{Text: "Seen in attacks."}},
		Mitigations: []Text{{Text: "Off by default.", By: "Red Hat", Address: "https://a.example/1"}}}
	other := Detail{Files: []string{"a.c", "b.c"}, Components: []string{"Windows Kernel", "ntoskrnl"}, Routines: []string{"read"},
		CWE: []string{"CWE-125", "CWE-416"}, CAPEC: []string{"CAPEC-1"},
		Configurations: []Text{{Text: "Only on 64-bit hosts."}, {Text: "Only with the proxy."}}, Exploits: []Text{{Text: "Seen in attacks."}, {Text: "Exploit code is public."}},
		Mitigations: []Text{{Text: "Off by default.", Address: "https://a.example/1"}, {Text: " Off  by\n\tdefault.\n", Address: "https://b.example/1"}, {Text: "Off by default", Cut: true}},
		Workarounds: []Text{{Text: "Stop it.", Cut: true}, {Text: "Stop\nit.", By: "Red Hat"}}, Solutions: []Text{{Text: "Update."}}}
	got := held
	got.Add(other)
	want := other
	want.CWE = []string{"CWE-416", "CWE-125"}
	want.Configurations = []Text{{Text: "Only on\n64-bit hosts."}, {Text: "Only with the proxy."}}
	want.Exploits = []Text{{Text: "Seen in attacks."}, {Text: "Exploit code is public."}}
	want.Mitigations = []Text{{Text: "Off by default.", By: "Red Hat", Address: "https://a.example/1"}, {Text: "Off by default", Cut: true}}
	want.Workarounds = []Text{{Text: "Stop it.", Cut: true}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("added to %+v,\nwant   %+v", got, want)
	}

	var none Detail
	none.Add(Detail{})
	if !reflect.DeepEqual(none, Detail{}) {
		t.Errorf("nothing added to nothing is %#v", none)
	}

	var copied Detail
	copied.Add(other)
	copied.Files[0], copied.Workarounds[0].Text = "changed", "changed"
	if other.Files[0] != "a.c" || other.Workarounds[0].Text != "Stop it." {
		t.Errorf("what was added is shared with where it came from: %+v", other)
	}
	first := Detail{Files: make([]string, 1, 4)}
	first.Files[0] = "a.c"
	second := first
	first.Add(Detail{Files: []string{"b.c"}})
	second.Add(Detail{Files: []string{"c.c"}})
	if !reflect.DeepEqual(first.Files, []string{"a.c", "b.c"}) || !reflect.DeepEqual(second.Files, []string{"a.c", "c.c"}) {
		t.Errorf("two details that held one list hold %q and %q", first.Files, second.Files)
	}
}
