//go:build windows

// internal/softwarelist/softwarelist_windows.go

package softwarelist

import (
	"context"
	"fmt"
	"slices"

	"golang.org/x/sys/windows/registry"
)

const (
	uninstallPath   = `Software\Microsoft\Windows\CurrentVersion\Uninstall`
	uninstallPath32 = `Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Uninstall`
)

// The values of an uninstall key that are read. An entry's web addresses are
// those the three address values state, in this order.
const (
	valueName      = "DisplayName"
	valueVersion   = "DisplayVersion"
	valuePublisher = "Publisher"
	valueComponent = "SystemComponent"
)

var addressValues = []string{"URLInfoAbout", "HelpLink", "URLUpdateInfo"}

// uninstallHive names one registry location that records installed software.
type uninstallHive struct {
	root registry.Key
	path string
}

// uninstallValues reads the values of an uninstall key, as registry.Key does.
type uninstallValues interface {
	GetStringValue(name string) (string, uint32, error)
	GetIntegerValue(name string) (uint64, uint32, error)
}

// getPlatformSoftwareList reads installed software directly from the Windows
// registry. Four locations are checked for complete coverage:
//   - HKLM 64-bit uninstall path (system-wide 64-bit installs)
//   - HKLM 32-bit Wow6432Node path (system-wide 32-bit installs)
//   - HKCU 64-bit uninstall path (current user 64-bit installs)
//   - HKCU 32-bit Wow6432Node path (current user 32-bit installs)
//
// An entry of one name and version that appears in several of them is listed
// once; entries of one name and different versions are different software
// and are each listed.
// There is deliberately no exec fallback: the former wmic path queried
// Win32_Product, whose enumeration triggers MSI consistency checks that can
// reconfigure installed packages -- a read that mutates target state has no
// place in an auditing tool. All four hives yielding nothing means the token
// or host is broken, and the honest behavior is the error path. ctx is
// accepted for cross-platform signature parity; the registry API offers no
// cancellation point.
func getPlatformSoftwareList(ctx context.Context) ([]SoftwareEntry, error) {
	hives := []uninstallHive{
		{registry.LOCAL_MACHINE, uninstallPath},
		{registry.LOCAL_MACHINE, uninstallPath32},
		{registry.CURRENT_USER, uninstallPath},
		{registry.CURRENT_USER, uninstallPath32},
	}

	var entries []SoftwareEntry

	for _, hive := range hives {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		for _, sub := range subkeyNames(hive) {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			if entry, ok := readUninstallEntry(hive.root, hive.path+`\`+sub); ok {
				entries = append(entries, entry)
			}
		}
	}

	if len(entries) > 0 {
		return listedOnce(entries), nil
	}

	return nil, fmt.Errorf("no software entries readable from any registry uninstall hive; verify registry access or rerun as Administrator")
}

// listedOnce is entries with the first of each name and version, in their
// order.
func listedOnce(entries []SoftwareEntry) []SoftwareEntry {
	type listed struct{ name, version string }
	seen := make(map[listed]bool, len(entries))
	return slices.DeleteFunc(entries, func(e SoftwareEntry) bool {
		key := listed{e.Name, e.Version}
		dropped := seen[key]
		seen[key] = true
		return dropped
	})
}

// subkeyNames enumerates the subkeys of a hive, or nothing when it cannot be
// opened or read. A hive that does not exist is normal on a host that never
// installed software of that class.
func subkeyNames(hive uninstallHive) []string {
	k, err := registry.OpenKey(hive.root, hive.path, registry.ENUMERATE_SUB_KEYS|registry.QUERY_VALUE)
	if err != nil {
		return nil
	}
	defer k.Close() //nolint:errcheck // read-only registry handle; close error does not affect the inventory

	names, err := k.ReadSubKeyNames(-1)
	if err != nil {
		return nil
	}
	return names
}

// readUninstallEntry reads one uninstall subkey into a SoftwareEntry.
func readUninstallEntry(root registry.Key, path string) (SoftwareEntry, bool) {
	sk, err := registry.OpenKey(root, path, registry.QUERY_VALUE)
	if err != nil {
		return SoftwareEntry{}, false
	}
	defer sk.Close() //nolint:errcheck // read-only registry handle; close error does not affect the inventory
	return uninstallEntry(sk)
}

// uninstallEntry is the entry an uninstall key's values state. A key without
// a display name is not an installed product and reports false. Every other
// value is optional, and one that is missing or of another type is none.
func uninstallEntry(key uninstallValues) (SoftwareEntry, bool) {
	text := func(name string) string {
		value, _, _ := key.GetStringValue(name) //nolint:errcheck // an optional value that is missing or unreadable is empty
		return value
	}
	name := text(valueName)
	if name == "" {
		return SoftwareEntry{}, false
	}
	entry := SoftwareEntry{Name: name, Version: text(valueVersion), Manager: ManagerApplication, Publisher: text(valuePublisher)}
	for _, value := range addressValues {
		if address := text(value); address != "" && !slices.Contains(entry.Addresses, address) {
			entry.Addresses = append(entry.Addresses, address)
		}
	}
	marked, _, err := key.GetIntegerValue(valueComponent)
	entry.Component = err == nil && marked == 1
	return entry, true
}
