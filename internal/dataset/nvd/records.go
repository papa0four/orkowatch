// internal/dataset/nvd/records.go

package nvd

import (
	"errors"
	"io"
	"math"
	"slices"
	"strconv"
	"strings"

	"github.com/papa0four/orkowatch/internal/dataset"
	"github.com/papa0four/orkowatch/internal/osfingerprint"
	"github.com/papa0four/orkowatch/internal/softwarelist"
	"github.com/papa0four/orkowatch/internal/vulnmatch"
	"github.com/papa0four/orkowatch/internal/vulnrecord"
)

const (
	// applicationsRelease is the one release of the data, the applications
	// of every host it applies to.
	applicationsRelease = "applications"

	// cpeNone is a field of a CPE name that states its product has none of
	// what the field names.
	cpeNone = "-"

	// elsewhere is the system of a name no host of the dataset runs.
	elsewhere = ""

	// The statuses a CVE's source gives versions, and the types of version
	// that are commits of a repository, which no installed version is
	// ordered with.
	statusUnaffected = "unaffected"
	typeGit          = "git"
	typeCommit       = "original_commit_for_fix"
)

// cpeSystems is the system each name of one in a CPE name's target and
// editions is of. An application of a target that is none of the host's, as
// a browser's extension or a site's plugin, or of an edition for another
// system, is not the application a host has installed.
var cpeSystems = map[string]string{
	"windows": osfingerprint.OSWindows, "win32": osfingerprint.OSWindows, "windows_nt": osfingerprint.OSWindows,
	"macos": osfingerprint.OSDarwin, "mac_os_x": osfingerprint.OSDarwin, "mac": osfingerprint.OSDarwin, "macintosh": osfingerprint.OSDarwin,
	"linux": elsewhere, "unix": elsewhere, "solaris": elsewhere, "aix": elsewhere, "hp-ux": elsewhere, "hp_ux": elsewhere,
	"android": elsewhere, "iphone_os": elsewhere,
}

// unstated are the words a CVE's source writes where it states no version,
// in lower case, and the version before every other, which states none
// alone.
var unstated = []string{"", "-", "*", vulnrecord.First, "n/a", "all", "all versions", "unspecified", "unknown", "various", "see references"}

// comparisons are the signs a source writes a comparison in a version with,
// a longer sign before the one that opens it, and the bound each is.
var comparisons = []struct {
	sign string
	kind vulnrecord.Kind
}{
	{"<=", vulnrecord.UpTo}, {">=", vulnrecord.From}, {"<", vulnrecord.Before}, {">", vulnrecord.After}, {"=", vulnrecord.Exactly},
}

// wildcards end a version that stands for every version of the part before
// them.
var wildcards = []string{".*", ".x", ".X"}

// Manager is the manager an installed application names.
func (Applications) Manager() string { return softwarelist.ManagerApplication }

// Combining is how records combine: a version any range holds is affected,
// since each range of a CVE is stated for itself and none corrects another.
func (Applications) Combining() vulnrecord.Combining { return vulnrecord.AnyRange }

// Release is the one release of the data, for every host it applies to.
func (d Applications) Release(host *osfingerprint.OSInfo) (string, error) {
	if !d.AppliesTo(host) {
		return "", errors.New(applicationHosts)
	}
	return applicationsRelease, nil
}

// Systems is none: the data names applications, and no unit of a system.
func (Applications) Systems(*osfingerprint.OSInfo) ([]softwarelist.SoftwareEntry, []vulnmatch.System) {
	return nil, nil
}

// Records reads what was kept as Check does and gives each CVE as the
// records of host's system it is, in the order it is kept. Given no
// function it is Check, which makes no record.
func (d Applications) Records(data io.Reader, host *osfingerprint.OSInfo, each func(vulnrecord.Record) error) (dataset.Facts, error) {
	if each == nil {
		return d.Check(data, host)
	}
	system := systemOf(host)
	return d.read(data, host, func(k kept) error {
		for _, r := range k.records(system) {
			if err := each(r); err != nil {
				return err
			}
		}
		return nil
	})
}

// records are k as the matcher reads it on host: a record of the products
// it names with the versions of them it affects, one of each product it names
// so on other releases of its system alone, which states those releases, and
// one of the products it names at no version, which claims only that. A
// product is of the vendor NVD or the CVE's source names, and one that runs
// on another system or with other software is in none. One named on other
// releases at no version is in none either: nothing then says that what the
// host has is affected. The matcher takes what a record states from the first
// that holds of a pair, so the releases are stated only where no record of
// the host's own release does.
func (k kept) records(host hostSystem) []vulnrecord.Record {
	var affected, unversioned, released products
	named := map[string][]namedSystem{}
	for _, a := range k.Applications {
		if !a.on(host.os) {
			continue
		}
		at, releases := host.toAll(a.RunsOn)
		for _, s := range a.Versions {
			bounds, stated := s.bounds()
			switch {
			case at == sameSystem && stated:
				affected.add(a.Vendor, a.Product, bounds)
			case at == sameSystem:
				unversioned.add(a.Vendor, a.Product, everyVersion)
			case at == otherRelease && stated:
				released.add(a.Vendor, a.Product, bounds)
				named[a.Vendor+":"+a.Product] = append(named[a.Vendor+":"+a.Product], releases...)
			}
		}
	}
	for _, s := range k.Stated {
		ranges, none := s.ranges()
		for _, bounds := range ranges {
			affected.add(s.Vendor, s.Product, bounds)
		}
		if none {
			unversioned.add(s.Vendor, s.Product, everyVersion)
		}
	}
	base := vulnrecord.Record{ID: k.ID, Published: k.Published, Modified: k.Modified, Advisory: Detail(k.ID), Description: k.Description, Scores: k.Scores}
	var out []vulnrecord.Record
	if len(affected) > 0 {
		r := base
		r.Affected = affected
		out = append(out, r)
	}
	for _, a := range released {
		r := base
		r.Affected = products{a}
		r.Detail.Configurations = []vulnrecord.Text{ofReleases(k.ID, named[a.Vendor+":"+a.Package])}
		out = append(out, r)
	}
	if len(unversioned) > 0 {
		r := base
		r.Affected, r.Claim = unversioned, vulnrecord.NoVersion
		out = append(out, r)
	}
	return out
}

// everyVersion is the range of every version, which a product named at no
// version is judged by.
var everyVersion = []vulnrecord.Bound{{Kind: vulnrecord.From, Version: vulnrecord.First}}

// products are the products a CVE names, each vendor and product once in
// the order first named, with each differing range of its versions.
type products []vulnrecord.Affected

// add notes bounds as a range of vendor's product.
func (p *products) add(vendor, product string, bounds []vulnrecord.Bound) {
	at := slices.IndexFunc(*p, func(a vulnrecord.Affected) bool { return a.Vendor == vendor && a.Package == product })
	if at < 0 {
		at = len(*p)
		*p = append(*p, vulnrecord.Affected{Package: product, Vendor: vendor, Ecosystem: applicationsRelease})
	}
	held := &(*p)[at]
	if !slices.ContainsFunc(held.Ranges, func(r []vulnrecord.Bound) bool { return slices.Equal(r, bounds) }) {
		held.Ranges = append(held.Ranges, bounds)
	}
}

// on reports whether a is an application a host of system may have
// installed: one whose name states no target or system's own, and no
// edition for another system.
func (a application) on(system string) bool {
	if a.Target != "" && a.Target != cpeNone && cpeSystems[a.Target] != system {
		return false
	}
	for _, edition := range []string{a.Edition, a.SWEdition} {
		if of, named := cpeSystems[edition]; named && of != system {
			return false
		}
	}
	return true
}

// bounds is the range s covers, or not ok where it states no version: its
// bounds, with no lower one read as the first version, or the version it
// names alone, which is every version of a wildcard's part where it ends in
// one, and otherwise itself with the update the name states, as rc1 or sp1,
// after it, which the order of applications reads as the pieces after its
// numbers.
func (s span) bounds() ([]vulnrecord.Bound, bool) {
	if s.From == "" && s.After == "" && s.To == "" && s.Before == "" {
		if s.Version == "" || s.Version == cpeNone {
			return nil, false
		}
		if s.Update != "" && s.Update != cpeNone {
			return []vulnrecord.Bound{{Kind: vulnrecord.Exactly, Version: s.Version + " " + s.Update}}, true
		}
		return named(s.Version), true
	}
	bounds := []vulnrecord.Bound{{Kind: vulnrecord.From, Version: vulnrecord.First}}
	opens := ""
	switch next, wild := past(s.After); {
	case s.From != "":
		bounds[0], opens = lower(s.From), s.From
	case wild:
		bounds[0].Version = next
	case s.After != "":
		bounds[0] = vulnrecord.Bound{Kind: vulnrecord.After, Version: s.After}
	}
	switch {
	case s.Before != "":
		bounds = append(bounds, upper(opens, s.Before, vulnrecord.Before))
	case s.To != "":
		bounds = append(bounds, upper(opens, s.To, vulnrecord.UpTo))
	}
	return bounds, true
}

// ranges are the ranges of versions s states are affected, and whether it
// names the product at no version, which it also does where it states no
// range. A version has the status of the entry that covers it, and the
// default otherwise: the affected entries are the ranges, unless every
// version outside the unaffected ones is affected, which the default says,
// or which a source that states unaffected versions alone means by them, as
// one that writes each fixed version so. Entries that are commits are not
// read. A source that states every version states none.
func (s statement) ranges() (ranges [][]vulnrecord.Bound, unversioned bool) {
	var affected, unaffected []stated
	for _, v := range s.Versions {
		switch {
		case v.Type == typeGit || v.Type == typeCommit:
		case v.Status == Affected:
			affected = append(affected, v)
		case v.Status == statusUnaffected:
			unaffected = append(unaffected, v)
		}
	}
	if len(unaffected) > 0 && (s.Default == Affected || len(affected) == 0 && s.Default != statusUnaffected) {
		if outside := except(unaffected); len(outside) > 0 {
			ranges = append(ranges, outside)
		}
	} else {
		for _, v := range affected {
			if bounds := v.affected(); bounds != nil {
				ranges = append(ranges, bounds)
			} else {
				unversioned = true
			}
		}
	}
	if len(ranges) == 0 || slices.ContainsFunc(ranges, func(r []vulnrecord.Bound) bool { return slices.Equal(r, everyVersion) }) {
		return nil, true
	}
	return ranges, unversioned
}

// affected is the range v, an affected entry, covers, or nil where it
// states no version: from its version to its bound, or what its version
// states alone.
func (v stated) affected() []vulnrecord.Bound {
	end, kind := v.Before, vulnrecord.Before
	if end == "" {
		end, kind = v.AtMost, vulnrecord.UpTo
	}
	if end == "" {
		return alone(v.Version)
	}
	// A fix written as a version "or later" is that version.
	if at, ok := sentence(end); ok && len(at) == 1 {
		end = at[0].Version
	}
	if end == vulnrecord.Infinity {
		return []vulnrecord.Bound{lower(v.Version)}
	}
	return []vulnrecord.Bound{lower(v.Version), upper(v.Version, end, kind)}
}

// upper is the bound that ends at version a range that opens at opens,
// written as kind. A wildcard stands for every version of its part, which
// ends the range past them with none of them said to fix it. One written as
// the version the range ends before does so only where the range opens in
// its part, as 4.0 before 4.* does: before 12.5.x of a range that opens
// elsewhere may end at 12.5 or past it, and is left as it is written, which
// orders every version outside 12.5 and none in it.
func upper(opens, version string, kind vulnrecord.Kind) vulnrecord.Bound {
	prefix, wild := wildcard(version)
	if !wild || kind == vulnrecord.Before && !partOf(opens, prefix) {
		return vulnrecord.Bound{Kind: kind, Version: version}
	}
	next, _ := next(prefix)
	return vulnrecord.Bound{Kind: vulnrecord.Limit, Version: next}
}

// partOf reports whether version is prefix or a version of its part.
func partOf(version, prefix string) bool {
	return version == prefix || strings.HasPrefix(version, prefix+".")
}

// lower is the bound a range that opens at version enters at: the first
// version where it states none, and the part before a wildcard.
func lower(version string) vulnrecord.Bound {
	if states(version) {
		if prefix, wild := wildcard(version); wild {
			version = prefix
		}
		return vulnrecord.Bound{Kind: vulnrecord.From, Version: version}
	}
	return vulnrecord.Bound{Kind: vulnrecord.From, Version: vulnrecord.First}
}

// states reports whether version states a version.
func states(version string) bool {
	return !slices.Contains(unstated, strings.ToLower(strings.TrimSpace(version)))
}

// alone is the range a version with no bound states: nil where it states
// none, the comparisons or the sentence it is written as, every version of
// a wildcard's part, or itself.
func alone(version string) []vulnrecord.Bound {
	if !states(version) {
		return nil
	}
	if bounds, ok := compared(version); ok {
		return bounds
	}
	if bounds, ok := sentence(version); ok {
		return bounds
	}
	return named(version)
}

// named is the range a version names alone: every version of a wildcard's
// part, or itself.
func named(version string) []vulnrecord.Bound {
	if prefix, wild := wildcard(version); wild {
		next, _ := past(version)
		return []vulnrecord.Bound{{Kind: vulnrecord.From, Version: prefix}, {Kind: vulnrecord.Limit, Version: next}}
	}
	return []vulnrecord.Bound{{Kind: vulnrecord.Exactly, Version: version}}
}

// compared is the range text states where it is comparisons joined by
// commas, as "< 2.43.7" and ">= 2.44.0, < 2.44.4" are, which enters at the
// first version where none of them enters it.
func compared(text string) ([]vulnrecord.Bound, bool) {
	var bounds []vulnrecord.Bound
	entered := false
	for part := range strings.SplitSeq(text, ",") {
		b, ok := comparison(strings.TrimSpace(part))
		if !ok {
			return nil, false
		}
		bounds = append(bounds, b)
		entered = entered || b.Kind == vulnrecord.From || b.Kind == vulnrecord.After || b.Kind == vulnrecord.Exactly
	}
	if !entered {
		bounds = append([]vulnrecord.Bound{{Kind: vulnrecord.From, Version: vulnrecord.First}}, bounds...)
	}
	return bounds, true
}

// The words a source writes a range as a sentence with: what comes before
// the version of one that ends below it or at it, the last word of what may
// stand before those, and what comes after the version, past and or or, of
// one that ends at it or opens at it.
var (
	sentenceEnds = []struct {
		phrase string
		kind   vulnrecord.Kind
	}{
		{"prior to", vulnrecord.Before}, {"before", vulnrecord.Before}, {"below", vulnrecord.Before},
		{"earlier than", vulnrecord.Before}, {"older than", vulnrecord.Before}, {"less than", vulnrecord.Before},
		{"up to and including", vulnrecord.UpTo}, {"through", vulnrecord.UpTo},
	}
	sentenceSubjects = []string{"version", "versions", "release", "releases"}
	sentenceBefore   = []string{"prior", "earlier", "below", "older", "lower"}
	sentenceAfter    = []string{"later", "newer", "above", "higher"}
)

// sentence is the range text states where it is a sentence about one
// version, the one word of it that holds a digit: every version below it,
// as "all driver versions prior to 610.57.04" says, with the words of a
// product's name before the version; every version to it, as "42.00 and
// prior" and "through 6.5.7" say; or every version from it, as "6.4.1 or
// later" says. What stands before is nothing or words that end by naming
// versions, so a sentence about a date or a serial number, and one of any
// other words, is not read: what it says of the version is not known.
func sentence(text string) ([]vulnrecord.Bound, bool) {
	written := strings.Fields(strings.TrimSuffix(strings.TrimSpace(text), "."))
	words := strings.Fields(strings.ToLower(strings.Join(written, " ")))
	at := -1
	for i, word := range words {
		if !strings.ContainsAny(word, "0123456789") {
			continue
		}
		if at >= 0 {
			return nil, false
		}
		at = i
	}
	if at < 0 {
		return nil, false
	}
	version := written[at]
	before, after := " "+strings.Join(words[:at], " ")+" ", strings.Join(words[at+1:], " ")
	first := vulnrecord.Bound{Kind: vulnrecord.From, Version: vulnrecord.First}
	if after == "" {
		for _, end := range sentenceEnds {
			if subject, _, found := strings.Cut(before, " "+end.phrase+" "); found && ofVersions(subject) {
				return []vulnrecord.Bound{first, {Kind: end.kind, Version: version}}, true
			}
		}
	}
	joined, direction, _ := strings.Cut(strings.TrimSuffix(strings.TrimSuffix(after, " versions"), " version"), " ")
	switch {
	case !ofVersions(before) || joined != "and" && joined != "or":
	case slices.Contains(sentenceBefore, direction):
		return []vulnrecord.Bound{first, {Kind: vulnrecord.UpTo, Version: version}}, true
	case slices.Contains(sentenceAfter, direction):
		return []vulnrecord.Bound{{Kind: vulnrecord.From, Version: version}}, true
	}
	return nil, false
}

// ofVersions reports whether subject, the words a sentence opens with, are
// none or end by naming versions.
func ofVersions(subject string) bool {
	words := strings.Fields(subject)
	return len(words) == 0 || slices.Contains(sentenceSubjects, words[len(words)-1])
}

// comparison is the bound part states, a sign and then one version.
func comparison(part string) (vulnrecord.Bound, bool) {
	for _, c := range comparisons {
		if rest, ok := strings.CutPrefix(part, c.sign); ok {
			version := strings.TrimSpace(rest)
			return vulnrecord.Bound{Kind: c.kind, Version: version}, version != "" && !strings.ContainsAny(version, " <>=")
		}
	}
	return vulnrecord.Bound{}, false
}

// wildcard is the part of version before the wildcard that ends it, where
// one does and the part is numbers joined by dots.
func wildcard(version string) (prefix string, ok bool) {
	for _, mark := range wildcards {
		if prefix, ok := strings.CutSuffix(version, mark); ok {
			_, numbered := next(prefix)
			return prefix, numbered
		}
	}
	return "", false
}

// past is the first version after every version the wildcard that ends
// version stands for, which bounds the part the wildcard is in: 154 for
// 153.* and 153.2 for 153.1.*.
func past(version string) (string, bool) {
	prefix, ok := wildcard(version)
	if !ok {
		return "", false
	}
	return next(prefix)
}

// next is prefix, numbers joined by dots, with its last number one more.
func next(prefix string) (string, bool) {
	for part := range strings.SplitSeq(prefix, ".") {
		if part == "" || strings.Trim(part, "0123456789") != "" {
			return "", false
		}
	}
	at := strings.LastIndexByte(prefix, '.') + 1
	last, err := strconv.ParseUint(prefix[at:], 10, 64)
	if err != nil || last == math.MaxUint64 {
		return "", false
	}
	return prefix[:at] + strconv.FormatUint(last+1, 10), true
}

// except is the one range of every version outside unaffected, the entries
// a source states are not affected: it leaves at each entry's version, which
// is then a version that fixes it, and enters again past the entry's bound.
// It is none where they cover every version, and where an entry names one
// version alone, since nothing then says whether the versions after it are
// affected.
func except(unaffected []stated) []vulnrecord.Bound {
	var bounds []vulnrecord.Bound
	fromFirst := true
	for _, v := range unaffected {
		switch at := lower(v.Version); {
		case v.Before == "" && v.AtMost == "":
			return nil
		case at.Version == vulnrecord.First:
			fromFirst = false
		default:
			bounds = append(bounds, vulnrecord.Bound{Kind: vulnrecord.Before, Version: at.Version})
		}
		upper, kind := v.Before, vulnrecord.From
		if upper == "" {
			upper, kind = v.AtMost, vulnrecord.After
		}
		switch next, wild := past(upper); {
		case upper == vulnrecord.Infinity:
		case wild:
			bounds = append(bounds, vulnrecord.Bound{Kind: vulnrecord.From, Version: next})
		default:
			bounds = append(bounds, vulnrecord.Bound{Kind: kind, Version: upper})
		}
	}
	if fromFirst {
		bounds = append([]vulnrecord.Bound{{Kind: vulnrecord.From, Version: vulnrecord.First}}, bounds...)
	}
	return bounds
}
