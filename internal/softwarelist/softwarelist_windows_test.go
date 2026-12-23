//go:build windows

// internal/softwarelist/softwarelist_windows_test.go

package softwarelist

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/windows/registry"
)

// uninstallKey is an uninstall key's values as a test states them: its text
// values and its numbers. A value of the other type, or one it does not
// hold, is not there, as the registry answers.
type uninstallKey struct {
	text    map[string]string
	numbers map[string]uint64
}

func (k uninstallKey) GetStringValue(name string) (string, uint32, error) {
	if value, ok := k.text[name]; ok {
		return value, registry.SZ, nil
	}
	if _, ok := k.numbers[name]; ok {
		return "", registry.DWORD, registry.ErrUnexpectedType
	}
	return "", 0, registry.ErrNotExist
}

func (k uninstallKey) GetIntegerValue(name string) (uint64, uint32, error) {
	if value, ok := k.numbers[name]; ok {
		return value, registry.DWORD, nil
	}
	if _, ok := k.text[name]; ok {
		return 0, registry.SZ, registry.ErrUnexpectedType
	}
	return 0, 0, registry.ErrNotExist
}

// The registry's own key satisfies what an entry is read through.
var _ uninstallValues = registry.Key(0)

// An entry states what its key does beside its name and version: its
// publisher, that it is an application, each web address of the three the key may give, once and in
// their order, and whether the key marks it a system component. A key with no display name
// is no product.
func TestUninstallEntry(t *testing.T) {
	for name, tt := range map[string]struct {
		key  uninstallKey
		want SoftwareEntry
		ok   bool
	}{
		"every value": {uninstallKey{
			text: map[string]string{"DisplayName": "Example Editor", "DisplayVersion": "4.2.1", "Publisher": "Example Software Ltd",
				"URLInfoAbout": "https://editor.example/", "HelpLink": "https://help.example/", "URLUpdateInfo": "https://editor.example/"},
			numbers: map[string]uint64{"SystemComponent": 0}},
			SoftwareEntry{Name: "Example Editor", Version: "4.2.1", Manager: ManagerApplication, Publisher: "Example Software Ltd",
				Addresses: []string{"https://editor.example/", "https://help.example/"}}, true},
		"a name alone": {uninstallKey{text: map[string]string{"DisplayName": "Example Editor"}},
			SoftwareEntry{Name: "Example Editor", Manager: ManagerApplication}, true},
		"help where no about": {uninstallKey{text: map[string]string{"DisplayName": "Example Editor", "HelpLink": "https://help.example/", "URLUpdateInfo": "https://update.example/"}},
			SoftwareEntry{Name: "Example Editor", Manager: ManagerApplication, Addresses: []string{"https://help.example/", "https://update.example/"}}, true},
		"update where no other": {uninstallKey{text: map[string]string{"DisplayName": "Example Editor", "URLInfoAbout": "", "URLUpdateInfo": "https://update.example/"}},
			SoftwareEntry{Name: "Example Editor", Manager: ManagerApplication, Addresses: []string{"https://update.example/"}}, true},
		"a system component": {uninstallKey{text: map[string]string{"DisplayName": "Example Runtime Part"}, numbers: map[string]uint64{"SystemComponent": 1}},
			SoftwareEntry{Name: "Example Runtime Part", Manager: ManagerApplication, Component: true}, true},
		"a mark that is not one": {uninstallKey{text: map[string]string{"DisplayName": "Example Runtime Part"}, numbers: map[string]uint64{"SystemComponent": 2}},
			SoftwareEntry{Name: "Example Runtime Part", Manager: ManagerApplication}, true},
		"a mark that is text": {uninstallKey{text: map[string]string{"DisplayName": "Example Runtime Part", "SystemComponent": "1"}},
			SoftwareEntry{Name: "Example Runtime Part", Manager: ManagerApplication}, true},
		"a version that is a number": {uninstallKey{text: map[string]string{"DisplayName": "Example Editor"}, numbers: map[string]uint64{"DisplayVersion": 4}},
			SoftwareEntry{Name: "Example Editor", Manager: ManagerApplication}, true},
		"no name":       {uninstallKey{text: map[string]string{"DisplayVersion": "4.2.1", "Publisher": "Example Software Ltd"}}, SoftwareEntry{}, false},
		"an empty name": {uninstallKey{text: map[string]string{"DisplayName": ""}}, SoftwareEntry{}, false},
	} {
		if got, ok := uninstallEntry(tt.key); !got.Equal(tt.want) || ok != tt.ok {
			t.Errorf("%s: read as %+v, %t; want %+v, %t", name, got, ok, tt.want, tt.ok)
		}
	}
	if _, _, err := (uninstallKey{}).GetStringValue("DisplayName"); !errors.Is(err, registry.ErrNotExist) {
		t.Errorf("the test's key answers %v for a value it does not hold", err)
	}
}

// An entry of one name and version that several hives hold is listed once,
// as the first of them states it; entries of one name and different
// versions are each listed.
func TestListedOnce(t *testing.T) {
	machine := SoftwareEntry{Name: "Example Editor", Version: "4.2.1", Publisher: "Example Software Ltd"}
	got := listedOnce([]SoftwareEntry{
		machine,
		{Name: "Example Runtime", Version: "8.0.1"},
		{Name: "Example Editor", Version: "4.2.1"},
		{Name: "Example Runtime", Version: "9.0.0"},
		{Name: "Example Runtime"},
	})
	want := []SoftwareEntry{machine, {Name: "Example Runtime", Version: "8.0.1"}, {Name: "Example Runtime", Version: "9.0.0"}, {Name: "Example Runtime"}}
	if !slices.EqualFunc(got, want, SoftwareEntry.Equal) {
		t.Errorf("listed %+v, want %+v", got, want)
	}
}

// The host's own registry is read: entries of one name and version are
// listed once, every entry has a name, and every product of the 64-bit view
// of HKLM is listed, whichever build reads it.
func TestTheHostsUninstallKeysAreRead(t *testing.T) {
	entries, err := getPlatformSoftwareList(t.Context())
	if err != nil {
		t.Fatalf("the host's uninstall keys cannot be read: %v", err)
	}
	type listed struct{ name, version string }
	seen := map[listed]bool{}
	for _, e := range entries {
		if e.Name == "" || seen[listed{e.Name, e.Version}] {
			t.Errorf("%q at %q is listed with no name or twice", e.Name, e.Version)
		}
		seen[listed{e.Name, e.Version}] = true
	}

	k, err := registry.OpenKey(registry.LOCAL_MACHINE, uninstallPath, registry.ENUMERATE_SUB_KEYS|registry.WOW64_64KEY)
	if err != nil {
		t.Fatalf("the 64-bit view of HKLM cannot be opened: %v", err)
	}
	defer k.Close() //nolint:errcheck // read-only registry handle; close error does not affect the test
	subkeys, err := k.ReadSubKeyNames(-1)
	if err != nil {
		t.Fatalf("the 64-bit view of HKLM cannot be read: %v", err)
	}
	for _, sub := range subkeys {
		sk, err := registry.OpenKey(registry.LOCAL_MACHINE, uninstallPath+`\`+sub, registry.QUERY_VALUE|registry.WOW64_64KEY)
		if err != nil {
			t.Fatalf("%q of the 64-bit view of HKLM cannot be opened: %v", sub, err)
		}
		product, ok := uninstallEntry(sk)
		sk.Close() //nolint:errcheck // read-only registry handle; close error does not affect the test
		if ok && !seen[listed{product.Name, product.Version}] {
			t.Errorf("%q at %q of the 64-bit view of HKLM is not listed", product.Name, product.Version)
		}
	}
}

// A hive or subkey that exists and cannot be read fails with an error naming
// it, where one that does not exist holds nothing. Windows lets no
// Administrator open HKLM\SAM\SAM.
func TestUnreadableKeysFailTheInventory(t *testing.T) {
	denied := uninstallHive{registry.LOCAL_MACHINE, `SAM\SAM`, registry.WOW64_64KEY, "the test's hive"}
	if _, err := subkeyNames(denied); err == nil || !strings.Contains(err.Error(), "the test's hive") {
		t.Errorf("an unreadable hive gives %v, want an error naming it", err)
	}
	parent := uninstallHive{registry.LOCAL_MACHINE, "SAM", registry.WOW64_64KEY, "the test's hive"}
	if _, _, err := readUninstallEntry(parent, "SAM"); err == nil || !strings.Contains(err.Error(), `"SAM" in the test's hive`) {
		t.Errorf("an unreadable subkey gives %v, want an error naming it", err)
	}
	absent := uninstallHive{registry.LOCAL_MACHINE, `Software\owatch test hive that does not exist`, registry.WOW64_64KEY, "the absent hive"}
	if names, err := subkeyNames(absent); names != nil || err != nil {
		t.Errorf("a hive that does not exist gives %q, %v; want nothing", names, err)
	}
	if _, ok, err := readUninstallEntry(absent, "none"); ok || err != nil {
		t.Errorf("a subkey that does not exist gives %t, %v; want nothing", ok, err)
	}
}
