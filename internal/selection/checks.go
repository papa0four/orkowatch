// internal/selection/checks.go

// Package selection defines the CheckMask type, category taxonomy, and registry
// used to identify which audit checks and modules are enabled for a given
// scan. The bitmask representation keeps check composition O(1) and scales to
// 48 discrete entries across two fixed bit ranges, with bits 48 to 63
// unassigned, without structural changes.
package selection

import (
	"fmt"
	"math/bits"
	"strings"
)

type (
	// CheckMask is a bitmask of enabled audit checks and modules. Each bit
	// represents a single entry. Callers compose a mask by OR-ing the
	// constants defined in this package. The 64-bit space holds two fixed
	// ranges, with bits 48 to 63 unassigned; see CheckCategory for boundaries.
	CheckMask uint64

	// CheckCategory identifies which bit range a registry entry occupies.
	// The two categories map directly to the two fixed ranges in CheckMask.
	CheckCategory uint8

	// registryEntry is a single record in the canonical check registry. It binds
	// a CheckMask bit to its short filename code, canonical name, CLI flag name,
	// and category. Every derived lookup -- name resolution, Codes output,
	// EnabledChecks output -- reads this registry rather than maintaining
	// parallel data structures.
	//
	// name is the canonical registry identifier used in skip-* flags and internal
	// resolution. flag is the CLI flag name the analyst uses on the command line
	// (e.g. --fwall, --fperms). Where the two are identical, both fields carry
	// the same value. Neither field may be empty.
	registryEntry struct {
		bit      CheckMask
		code     byte
		name     string
		flag     string
		category CheckCategory
	}
)

const (
	// Module bits: 0-23.
	// One bit per independent output-producing module.

	// ModuleAudit identifies the security audit module. Skipping this module
	// disables all audit checks regardless of individual check flags. The
	// bit exists so "audit" resolves as a --skip-modules name, and only the
	// mask of the modules that flag names carries it. The mask of what a run
	// ran never does: a CategoryCheck bit there already says whether the
	// audit ran.
	ModuleAudit CheckMask = 1 << 0
	// ModuleHistory identifies the shell and terminal history module.
	// Reserved until history module lands.
	ModuleHistory CheckMask = 1 << 1
	// ModuleLogs identifies the system and application log capture module.
	// Reserved until log capture module lands.
	ModuleLogs CheckMask = 1 << 2
	// ModuleListeners identifies the module that lists the host's sockets
	// and the processes holding them, which owatch listeners and owatch all
	// run.
	ModuleListeners CheckMask = 1 << 3
	// ModuleOS identifies the OS fingerprint module.
	ModuleOS CheckMask = 1 << 4
	// ModuleRemote identifies the remote network scanning module.
	// Reserved until remote scan lands.
	ModuleRemote CheckMask = 1 << 5
	// ModuleSoftware identifies the software inventory module.
	ModuleSoftware CheckMask = 1 << 6
	// ModuleDatasets identifies the state of the vulnerability datasets
	// held on the host, which owatch data status reports. all does not run
	// it; it is a module so a status report is named and read back as the
	// report of one module is.
	ModuleDatasets CheckMask = 1 << 7
	// Bits 8-23 reserved for future modules.

	// Audit check bits: 24-47.
	// One bit per logical check regardless of platform implementation.

	// CheckFirewall identifies the firewall configuration audit check.
	CheckFirewall CheckMask = 1 << 24
	// CheckPerms identifies the file permissions audit check.
	CheckPerms CheckMask = 1 << 25
	// CheckSSH identifies the SSH configuration audit check.
	CheckSSH CheckMask = 1 << 26
	// CheckUsers identifies the user account audit check.
	CheckUsers CheckMask = 1 << 27
	// Bits 28-47 reserved for future audit checks.

	// Bits 48-63 are unassigned. Nothing a run selects lies outside the
	// modules and the checks: ATT&CK mapping is registry data shown without
	// a flag, and CVE matching happens whenever datasets are held.
)

const (
	// CategoryModule identifies a module bit (bits 0 - 23)
	CategoryModule CheckCategory = iota
	// CategoryCheck identifies an audit check bit (bits 24 - 47)
	CategoryCheck

	// categoryCount bounds the segments slice in Codes. It is derived from
	// iota, so it tracks the const block automatically: it must remain the
	// final entry, and every category above it must remain contiguous.
	categoryCount
)

// The bit at which each range of a CheckMask ends: the modules lie below
// firstCheckBit, the checks from it to below firstUnassignedBit.
const (
	firstCheckBit      = 24
	firstUnassignedBit = 48
)

// The canonical names of the modules that run, as --skip-modules and the
// module rows of a report spell them. They are declared here because the
// registry binds each to its bit, and the commands that run a module and the
// browser that shows what it collected name it by these and not by a string
// of their own.
const (
	NameAudit     = "audit"
	NameDatasets  = "datasets"
	NameListeners = "listeners"
	NameOS        = "osinfo"
	NameSoftware  = "software"
)

// The canonical names of the audit checks, as --skip-checks and the check
// rows of a report spell them and as a finding key begins. They are declared
// here for the reason the module names are: the audit names the checks it
// runs by these, and the finding registry refuses a definition whose key
// begins with none of them.
const (
	NameFirewall    = "firewall"
	NamePermissions = "permissions"
	NameSSH         = "ssh"
	NameUsers       = "users"
)

var (
	// registry is the canonical ordered list of all check and module
	// entries. Iteration order determines the
	// left-to-right code segment produced by Codes -- entries must remain ordered
	// alphabetically by code within each category. A new entry takes the next
	// free bit of its category's range and goes where its code sorts, which
	// indexRegistry requires. Existing entries must never be reordered or
	// renumbered; doing so silently changes generated filenames for existing
	// reports. Code characters are permanently bound to their bit within a
	// category -- a code assigned to one entry can never be reassigned to another,
	// even if the original entry is removed, as doing so breaks filename
	// compatibility with previously generated reports.
	registry = []registryEntry{
		// Modules -- alphabetical by code within category.
		// Modules have no individual CLI flags; name and flag are identical.
		// Reserved entries are wired now to lock in bit positions permanently;
		// implementation lands in a future branch.
		{bit: ModuleAudit, code: 'a', name: NameAudit, flag: NameAudit, category: CategoryModule},
		{bit: ModuleDatasets, code: 'd', name: NameDatasets, flag: NameDatasets, category: CategoryModule},
		{bit: ModuleHistory, code: 'h', name: "history", flag: "history", category: CategoryModule},
		{bit: ModuleLogs, code: 'l', name: "logs", flag: "logs", category: CategoryModule},
		{bit: ModuleListeners, code: 'n', name: NameListeners, flag: NameListeners, category: CategoryModule},
		{bit: ModuleOS, code: 'o', name: NameOS, flag: NameOS, category: CategoryModule},
		{bit: ModuleRemote, code: 'r', name: "remote", flag: "remote", category: CategoryModule},
		{bit: ModuleSoftware, code: 's', name: NameSoftware, flag: NameSoftware, category: CategoryModule},

		// Audit checks -- alphabetical by code within category.
		// flag is the CLI flag name the analyst passes (e.g. --fwall, --fperms).
		// name is the canonical registry identifier used in --skip-checks resolution.
		{bit: CheckFirewall, code: 'f', name: NameFirewall, flag: "fwall", category: CategoryCheck},
		{bit: CheckPerms, code: 'p', name: NamePermissions, flag: "fperms", category: CategoryCheck},
		{bit: CheckSSH, code: 's', name: NameSSH, flag: "ssh", category: CategoryCheck},
		{bit: CheckUsers, code: 'u', name: NameUsers, flag: "users", category: CategoryCheck},
	}

	// checksByName is a derived lookup map built from the registry.
	// It maps both the canonical name and the CLI flag name of each entry to its
	// registry entry for O(1) resolution by either form. Entries where name and
	// flag are identical occupy one slot. Callers must use MaskFromNames rather
	// than referencing this map directly.
	checksByName = mustIndexRegistry(registry)
)

// SkipHint returns the flag invocation that excludes names from a future run,
// or the empty string when names is empty or the category has no exclusion
// flag. Operator-facing messages embed it so the flag name has one definition.
func SkipHint(category CheckCategory, names []string) string {
	flag := category.skipFlag()
	if flag == "" || len(names) == 0 {
		return ""
	}
	return flag + " " + strings.Join(names, ",")
}

// Codes returns a filename-safe string encoding the enabled entries within
// mask. Entries are grouped into two segments, modules and checks,
// separated by a hyphen. Each segment carries a single-byte
// category label followed by a dot (e.g. "m.os", "c.fpsu"). Empty segments are
// omitted entirely. The resulting string is stable across runs for a given mask
// value.
func Codes(mask CheckMask) string {
	segments := make([][]byte, categoryCount)

	for _, e := range registry {
		if mask&e.bit != 0 {
			segments[e.category] = append(segments[e.category], e.code)
		}
	}

	var parts []string
	for i, seg := range segments {
		if len(seg) == 0 {
			continue
		}
		// <prefix>.<codes>
		const prefixLen = 2
		prefixed := make([]byte, 0, prefixLen+len(seg))
		prefixed = append(prefixed, CheckCategory(i).prefix(), '.')
		prefixed = append(prefixed, seg...)
		parts = append(parts, string(prefixed))
	}

	return strings.Join(parts, "-")
}

// EnabledChecks returns a slice of check names for the audit checks enabled
// in mask. Only CategoryCheck entries are considered; module bits are
// ignored. The returned slice is used by the audit runner to select
// which checks to execute.
func EnabledChecks(mask CheckMask) []string {
	var checks []string
	for _, e := range registry {
		if e.category == CategoryCheck && mask&e.bit != 0 {
			checks = append(checks, e.name)
		}
	}
	return checks
}

// IsCheck reports whether name is the canonical name of an audit check. A
// flag name that differs from its check's name is not one: a finding key is
// written with the canonical name alone.
func IsCheck(name string) bool {
	for _, e := range registry {
		if e.category == CategoryCheck && e.name == name {
			return true
		}
	}
	return false
}

// MaskFromNames resolves a slice of entry names into a single CheckMask by
// OR-ing the bits of all matching registry entries within category. Only
// entries whose category matches the supplied category are accepted; entries
// from other categories are rejected to prevent callers from accidentally
// setting bits outside the intended range. CLI flag aliases are deliberately
// accepted alongside canonical names (e.g. --skip-checks fwall resolves to
// firewall), so an analyst can skip a check by the same token used to enable
// it; error messages and help text advertise canonical names only. The valid
// name set is derived dynamically from the registry so the error message
// stays accurate as new entries are added. A name is read without the spaces
// around it, since a list quoted as "firewall, ssh" is one an operator means
// as two names. It returns an error naming the first unrecognized entry
// alongside the full valid set for that category.
func MaskFromNames(names []string, category CheckCategory) (CheckMask, error) {
	var mask CheckMask
	for _, name := range names {
		lower := strings.ToLower(strings.TrimSpace(name))
		e, ok := checksByName[lower]
		if !ok || e.category != category {
			return 0, fmt.Errorf("invalid name %q for category %s (valid: %s)",
				name, category, ValidNamesFor(category))
		}
		mask |= e.bit
	}
	return mask, nil
}

// String returns a human-readable label for the category, used in error
// messages produced by MaskFromNames.
func (c CheckCategory) String() string {
	switch c {
	case CategoryModule:
		return "module"
	case CategoryCheck:
		return "check"
	default:
		return "unknown"
	}
}

// prefix returns the single-byte segment label used in generated report
// filenames. The label precedes a dot and the category's code string
// (e.g. "m.os", "c.fpsu").
func (c CheckCategory) prefix() byte {
	switch c {
	case CategoryModule:
		return 'm'
	case CategoryCheck:
		return 'c'
	default:
		return 0
	}
}

// skipFlag returns the CLI flag that excludes entries in this category from a
// run, or the empty string for categories with no exclusion flag
func (c CheckCategory) skipFlag() string {
	switch c {
	case CategoryModule:
		return "--skip-modules"
	case CategoryCheck:
		return "--skip-checks"
	default:
		return ""
	}
}

// bits returns the range of a CheckMask the category's entries lie in, or
// none for a value that is no category.
func (c CheckCategory) bits() CheckMask {
	switch c {
	case CategoryModule:
		return 1<<firstCheckBit - 1
	case CategoryCheck:
		return 1<<firstUnassignedBit - 1<<firstCheckBit
	default:
		return 0
	}
}

// indexRegistry returns the lookup of entries by name and by flag name, or
// an error naming the first entry the lookup or a filename could not hold:
// a bit that is not one bit of its category's range or is another entry's, a
// code that does not sort after the one above it in its category, and a name
// or flag name that is empty, that MaskFromNames would not read as written,
// or that names another entry. Codes ascend so that Codes gives one string
// for a mask; the order is the slice's and says nothing of the bits, which
// are never moved to match.
func indexRegistry(entries []registryEntry) (map[string]registryEntry, error) {
	const maxKeysPerEntry = 2
	byName := make(map[string]registryEntry, len(entries)*maxKeysPerEntry)
	lastCode := make(map[CheckCategory]byte)
	var used CheckMask

	for _, e := range entries {
		switch {
		case bits.OnesCount64(uint64(e.bit)) != 1 || e.bit&e.category.bits() == 0:
			return nil, fmt.Errorf("entry %q: bit %#x is not one bit of the %s range", e.name, uint64(e.bit), e.category)
		case used&e.bit != 0:
			return nil, fmt.Errorf("entry %q: bit %#x is another entry's", e.name, uint64(e.bit))
		case e.code <= lastCode[e.category]:
			return nil, fmt.Errorf("entry %q: code %q does not sort after %q, the code of the %s above it; an entry goes where its code sorts and keeps its bit",
				e.name, e.code, lastCode[e.category], e.category)
		}
		used |= e.bit
		lastCode[e.category] = e.code

		for _, key := range []string{e.name, e.flag} {
			if key == "" || key != strings.ToLower(strings.TrimSpace(key)) {
				return nil, fmt.Errorf("entry %q: name %q is empty or is not lowercase without spaces around it, as a name is read", e.name, key)
			}
			if held, ok := byName[key]; ok && held.bit != e.bit {
				return nil, fmt.Errorf("entry %q: name %q is also entry %q's", e.name, key, held.name)
			}
			byName[key] = e
		}
	}
	return byName, nil
}

// mustIndexRegistry is indexRegistry for the registry the package declares.
// It panics on one that is wrong, which stops the program as it starts
// rather than resolving names against it.
func mustIndexRegistry(entries []registryEntry) map[string]registryEntry {
	byName, err := indexRegistry(entries)
	if err != nil {
		panic("selection: registry " + err.Error())
	}
	return byName
}

// CheckFlags returns the flag names of the checks enabled in mask, in registry
// order, as the audit's flags that select a check spell them.
func CheckFlags(mask CheckMask) []string {
	var flags []string
	for _, e := range registry {
		if e.category == CategoryCheck && mask&e.bit != 0 {
			flags = append(flags, e.flag)
		}
	}
	return flags
}

// AcceptedNames returns every name MaskFromNames resolves within category:
// each entry's canonical name, and its flag name where that differs. A
// command reads it to tell a name a shell split off a list from an argument.
func AcceptedNames(category CheckCategory) []string {
	var names []string
	for _, e := range registry {
		if e.category != category {
			continue
		}
		names = append(names, e.name)
		if e.flag != e.name {
			names = append(names, e.flag)
		}
	}
	return names
}

// ValidNamesFor returns a comma-separated string of all canonical names
// registered under category, in registry order. It is the single source for
// operator-facing name lists: MaskFromNames error messages and the help text
// of the flags that accept those names both derive from it, so neither can
// drift from the registry.
func ValidNamesFor(category CheckCategory) string {
	var names []string
	for _, e := range registry {
		if e.category == category {
			names = append(names, e.name)
		}
	}
	return strings.Join(names, ", ")
}
