//go:build windows

// internal/softwarelist/softwarelist_windows.go

package softwarelist

import (
	"context"
	"errors"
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

// uninstallHive names one registry location that records installed software,
// the registry view it is read in, and how an error names it. Windows gives a
// 32-bit process that names no view the 32-bit view of HKLM\Software, so
// every read names one.
type uninstallHive struct {
	root registry.Key
	path string
	view uint32
	name string
}

// uninstallValues reads the values of an uninstall key, as registry.Key does.
type uninstallValues interface {
	GetStringValue(name string) (string, uint32, error)
	GetIntegerValue(name string) (uint64, uint32, error)
}

// getPlatformSoftwareList reads installed software directly from the Windows
// registry. Four locations are checked for complete coverage:
//   - the 64-bit view of HKLM (system-wide 64-bit installs)
//   - the 32-bit view of HKLM (system-wide 32-bit installs)
//   - HKCU's uninstall path (current user installs)
//   - HKCU's Wow6432Node path (current user 32-bit installs)
//
// HKLM is read in both views by every build, so a 32-bit owatch lists what a
// 64-bit one does. A location that does not exist holds nothing; one that
// exists and cannot be read fails the inventory, which would otherwise read
// as complete.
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
		{registry.LOCAL_MACHINE, uninstallPath, registry.WOW64_64KEY, "the 64-bit view of HKLM"},
		{registry.LOCAL_MACHINE, uninstallPath, registry.WOW64_32KEY, "the 32-bit view of HKLM"},
		{registry.CURRENT_USER, uninstallPath, registry.WOW64_64KEY, "HKCU"},
		{registry.CURRENT_USER, uninstallPath32, registry.WOW64_64KEY, "HKCU's Wow6432Node"},
	}

	var entries []SoftwareEntry

	for _, hive := range hives {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		subkeys, err := subkeyNames(hive)
		if err != nil {
			return nil, err
		}
		for _, sub := range subkeys {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			entry, ok, err := readUninstallEntry(hive, sub)
			if err != nil {
				return nil, err
			}
			if ok {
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

// subkeyNames enumerates the subkeys of a hive, in its view. A hive that does
// not exist holds nothing, as on a host that never installed software of that
// class.
func subkeyNames(hive uninstallHive) ([]string, error) {
	k, err := registry.OpenKey(hive.root, hive.path, registry.ENUMERATE_SUB_KEYS|registry.QUERY_VALUE|hive.view)
	if errors.Is(err, registry.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("the uninstall key in %s could not be opened: %w", hive.name, err)
	}
	defer k.Close() //nolint:errcheck // read-only registry handle; close error does not affect the inventory

	names, err := k.ReadSubKeyNames(-1)
	if err != nil {
		return nil, fmt.Errorf("the uninstall key in %s could not be read: %w", hive.name, err)
	}
	return names, nil
}

// readUninstallEntry reads one uninstall subkey of a hive, in its view, into
// a SoftwareEntry. A subkey removed since its hive was enumerated is no
// product.
func readUninstallEntry(hive uninstallHive, sub string) (SoftwareEntry, bool, error) {
	sk, err := registry.OpenKey(hive.root, hive.path+`\`+sub, registry.QUERY_VALUE|hive.view)
	if errors.Is(err, registry.ErrNotExist) {
		return SoftwareEntry{}, false, nil
	}
	if err != nil {
		return SoftwareEntry{}, false, fmt.Errorf("uninstall key %q in %s could not be opened: %w", sub, hive.name, err)
	}
	defer sk.Close() //nolint:errcheck // read-only registry handle; close error does not affect the inventory
	entry, ok := uninstallEntry(sk)
	return entry, ok, nil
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
