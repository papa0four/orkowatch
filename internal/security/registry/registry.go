// internal/security/registry/registry.go

// Package registry holds the finding definitions that checkers emit, indexed
// by platform and, on Linux and BSD hosts, by distribution family. Definitions
// are authored as YAML and embedded at build time, so a finding's title,
// severity, description, impact, resolution, and references live in one data
// file rather than spread through checker code.
package registry

import (
	"bytes"
	"context"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"math"
	"runtime"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"

	v4 "github.com/papa0four/orkowatch/internal/cvss/v4"
	"github.com/papa0four/orkowatch/internal/osfingerprint"
	"github.com/papa0four/orkowatch/internal/render"
	"github.com/papa0four/orkowatch/internal/security/finding"
	"github.com/papa0four/orkowatch/internal/selection"
)

type (
	// platformRegistry holds all indexed definitions
	platformRegistry map[Platform]map[FindingKey]FindingDefinition

	// familyRegistry holds finding definitions indexed by distro family,
	// used for platforms whose findings vary by family (Linux, Unix/BSD)
	familyRegistry map[Distro]map[FindingKey]FindingDefinition

	// Platform identifies the host OS family
	Platform string

	// Distro identifies a Unix or Linux distribution family. It is unused on
	// Windows and macOS, whose findings are indexed by platform alone.
	Distro string

	// FindingKey formatted <checker>.<finding_id> to join checker detection logic and registry data
	FindingKey string

	// OSContext is the host's platform and the families its rules are chosen
	// by. Fallback is why a Linux host is audited by the generic rules alone,
	// and is empty where its os-release names a family with rules.
	OSContext struct {
		Platform Platform
		Families []Distro
		Fallback string
	}

	// FindingDefinition is the authored form of a finding: everything the
	// registry knows about a condition, independent of the host it is found
	// on. Finding projects everything but CVSSScore and CVSSVector, which load
	// validates and every view shows as the CVSS-B baseline: the vector gives
	// the score, the score gives the severity, and a definition in which the
	// three disagree does not load.
	// They are the static baseline a live score overrides through
	// finding.EffectiveSeverity.
	//
	// Result is what the condition reports when a checker observes it. It
	// defaults to fail. A definition that describes a state the rule does
	// not apply to declares notapplicable instead, one that records a fact
	// about the host without judging it declares informational, and only a
	// definition that can fail must name the weakness it maps to in CWE.
	FindingDefinition struct {
		Title       string          `yaml:"title"`
		Severity    string          `yaml:"severity"`
		Result      finding.Result  `yaml:"result"`
		CVSSScore   float64         `yaml:"cvss_score"`
		CVSSVector  string          `yaml:"cvss_vector"`
		CWE         finding.CWE     `yaml:"cwe"`
		NoWeakness  string          `yaml:"no_weakness"`
		Description string          `yaml:"description"`
		Impact      string          `yaml:"impact"`
		Resolution  string          `yaml:"resolution"`
		References  []ReferenceSpec `yaml:"references"`

		// AttackTechniques lists the ATT&CK techniques an adversary can use
		// because of the condition, each with what supports the link. Every
		// identifier must be in the bundled dataset in data/attack.yaml.
		// NoTechnique says why none applies. A definition that can fail
		// states one of them.
		AttackTechniques []AttackLink `yaml:"attack_techniques"`
		NoTechnique      string       `yaml:"no_technique"`

		// Records declares what the condition's evidence carries, and
		// Environment the rules that derive Modified Base metrics from it.
		// A definition with no rules is scored by its baseline alone.
		Records     Records           `yaml:"records"`
		Environment []EnvironmentRule `yaml:"environment"`

		// RestsOn declares what the condition's control rests on, and
		// RestsOnNothing why it rests on nothing a vulnerability can be
		// in. A definition states one of them.
		RestsOn        *Rests `yaml:"rests_on"`
		RestsOnNothing string `yaml:"rests_on_nothing"`
	}
)

// Platform constants
const (
	PlatformWindows Platform = "windows"
	PlatformLinux   Platform = "linux"
	PlatformDarwin  Platform = "darwin"
	PlatformUnix    Platform = "unix"
	PlatformUnknown Platform = "unknown"

	// DistroDebian through DistroAlpine are the Linux families
	// osfingerprint.LinuxFamily resolves a distribution to, and DistroGeneric
	// the rules every Linux host is audited by.
	DistroDebian  Distro = osfingerprint.FamilyDebian
	DistroRHEL    Distro = osfingerprint.FamilyRHEL
	DistroFedora  Distro = osfingerprint.FamilyFedora
	DistroArch    Distro = osfingerprint.FamilyArch
	DistroSUSE    Distro = osfingerprint.FamilySUSE
	DistroAlpine  Distro = osfingerprint.FamilyAlpine
	DistroGeneric Distro = "generic"

	// DistroFreeBSD and the two after it, DistroOpenBSD and DistroNetBSD, are
	// the Unix families, each the system Go builds for.
	DistroFreeBSD Distro = osfingerprint.OSFreeBSD
	DistroOpenBSD Distro = osfingerprint.OSOpenBSD
	DistroNetBSD  Distro = osfingerprint.OSNetBSD
)

var (
	//go:embed data/windows.yaml
	windowsData []byte

	//go:embed data/linux_common.yaml
	linuxCommonData []byte

	//go:embed data/linux_debian.yaml
	linuxDebianData []byte

	//go:embed data/linux_rhel.yaml
	linuxRHELData []byte

	//go:embed data/linux_arch.yaml
	linuxArchData []byte

	//go:embed data/linux_fedora.yaml
	linuxFedoraData []byte

	//go:embed data/linux_suse.yaml
	linuxSUSEData []byte

	//go:embed data/linux_alpine.yaml
	linuxAlpineData []byte

	//go:embed data/darwin.yaml
	darwinData []byte

	//go:embed data/unix_freebsd.yaml
	unixFreeBSDData []byte

	//go:embed data/unix_openbsd.yaml
	unixOpenBSDData []byte

	// registry, linuxRegistry, and unixRegistry are the finding indexes built
	// from the embedded definition files. Lookup consults them in that order
	// of specificity; see loadRegistries for which file feeds which index.
	registry, linuxRegistry, unixRegistry = loadRegistries()
)

// Lookup retrieves a FindingDefinition for the given OSContext and key.
func Lookup(ctx OSContext, key FindingKey) (FindingDefinition, bool) {
	for _, defs := range definitionsFor(ctx) {
		if def, ok := defs[key]; ok {
			return def, true
		}
	}
	return FindingDefinition{}, false
}

// HasDefinitions reports whether any finding definitions are registered for
// ctx. A context with none makes every Lookup miss, so checkers would detect
// conditions and emit nothing, reporting clean because the registry is empty
// rather than because the host is. Callers must treat false as fatal.
func HasDefinitions(ctx OSContext) bool {
	for _, defs := range definitionsFor(ctx) {
		if len(defs) > 0 {
			return true
		}
	}
	return false
}

// Defines reports whether any definition for ctx belongs to check, which is
// what a finding key carries before its first dot. A check with none must not
// run: it would observe conditions it has no definition to report, and a
// platform gains its rules one check at a time.
func Defines(ctx OSContext, check string) bool {
	prefix := check + "."
	for _, defs := range definitionsFor(ctx) {
		for key := range defs {
			if strings.HasPrefix(string(key), prefix) {
				return true
			}
		}
	}
	return false
}

// definitionsFor returns the definition sets that apply to ctx, most specific
// first. Linux ends with the common set; other platforms have no fallback.
func definitionsFor(ctx OSContext) []map[FindingKey]FindingDefinition {
	index, ok := familyIndex(ctx.Platform)
	if !ok {
		if pm, ok := registry[ctx.Platform]; ok {
			return []map[FindingKey]FindingDefinition{pm}
		}
		return nil
	}
	var sets []map[FindingKey]FindingDefinition
	for _, family := range ctx.Rules() {
		sets = append(sets, index[family])
	}
	return sets
}

// Rules are the families whose rules apply to c, most specific first: those
// of its families the registry holds rules for and, on Linux, the generic
// rules last. A family whose file holds no definitions has no rules. A
// platform whose rules are not chosen by family has none.
func (c OSContext) Rules() []Distro {
	index, ok := familyIndex(c.Platform)
	if !ok {
		return nil
	}
	var rules []Distro
	for _, family := range c.Families {
		if index.hasRules(family) && !slices.Contains(rules, family) {
			rules = append(rules, family)
		}
	}
	if c.Platform == PlatformLinux && !slices.Contains(rules, DistroGeneric) {
		rules = append(rules, DistroGeneric)
	}
	return rules
}

// hasRules reports whether the index holds a definition for family. A
// family with a file and no definitions in it has none, as one with no file
// has none.
func (index familyRegistry) hasRules(family Distro) bool {
	return len(index[family]) > 0
}

// familyIndex is the index of the rules of platform's families, where its
// rules are chosen by family.
func familyIndex(platform Platform) (familyRegistry, bool) {
	switch platform {
	case PlatformLinux:
		return linuxRegistry, true
	case PlatformUnix:
		return unixRegistry, true
	}
	return nil, false
}

// DetectOS identifies the current platform and, for Linux, resolves the
// full distribution family chain from the host's os-release. The chain,
// from ID and ID_LIKE, chooses which registry files apply to the host,
// which the fingerprint's single family does not say, and where none but
// the generic rules apply the context says why.
func DetectOS(ctx context.Context) OSContext {
	switch platform := detectPlatform(); platform {
	case PlatformLinux:
		release, err := osfingerprint.OSRelease(ctx)
		families, fallback := linuxFamilies(release, err)
		return OSContext{
			Platform: PlatformLinux,
			Families: families,
			Fallback: fallback,
		}
	case PlatformUnix:
		return OSContext{
			Platform: PlatformUnix,
			Families: []Distro{Distro(runtime.GOOS)},
		}
	default:
		return OSContext{Platform: platform}
	}
}

// DisplayLabel returns the human-readable platform label used in check
// display names: the platform class for Windows, macOS, and Linux, and the
// specific BSD variant for Unix platforms
func (c OSContext) DisplayLabel() string {
	switch c.Platform {
	case PlatformWindows:
		return "Windows"
	case PlatformDarwin:
		return "macOS"
	case PlatformLinux:
		return "Linux"
	case PlatformUnix:
		if len(c.Families) > 0 {
			switch c.Families[0] {
			case DistroFreeBSD:
				return "FreeBSD"
			case DistroOpenBSD:
				return "OpenBSD"
			case DistroNetBSD:
				return "NetBSD"
			}
		}
		return "Unix"
	default:
		return "Host"
	}
}

// Finding returns the description of d a condition carries.
func (d FindingDefinition) Finding() *finding.Finding {
	return &finding.Finding{
		Title:       d.Title,
		Description: d.Description,
		Severity:    d.Severity,
		CWE:         d.CWE,
		Weakness:    d.weakness(),
		NoWeakness:  strings.TrimSpace(d.NoWeakness),
		NoTechnique: strings.TrimSpace(d.NoTechnique),
		CVSS:        d.cvssScore(),
		Categories:  d.ToCategories(),
		Impact:      d.Impact,
		Resolution:  d.Resolution,
		References:  d.ToReferences(),
		Techniques:  d.ToTechniques(),
	}
}

// ToTechniques returns the bundled ATT&CK technique for each link d lists, in
// the order listed, each carrying the basis its link states. Every identifier has already passed
// validateTechniques at registry load time, so a miss here would mean the data
// changed after loading, not that it was wrong.
func (d FindingDefinition) ToTechniques() []finding.Technique {
	if len(d.AttackTechniques) == 0 {
		return nil
	}
	out := make([]finding.Technique, 0, len(d.AttackTechniques))
	for _, link := range d.AttackTechniques {
		technique := techniques[link.ID]
		technique.Basis = slices.Clone(link.Basis)
		out = append(out, technique)
	}
	return out
}

// loadRegistries parses the embedded definition files into the platform and
// family indexes. It panics on malformed YAML, halting startup rather than
// leaving the checker to look up a finding that silently does not exist.
func loadRegistries() (platformRegistry, familyRegistry, familyRegistry) {
	platform := platformRegistry{
		PlatformWindows: mustLoad("windows.yaml", windowsData),
		PlatformDarwin:  mustLoad("darwin.yaml", darwinData),
	}
	linux := familyRegistry{
		DistroGeneric: mustLoad("linux_common.yaml", linuxCommonData),
		DistroDebian:  mustLoad("linux_debian.yaml", linuxDebianData),
		DistroRHEL:    mustLoad("linux_rhel.yaml", linuxRHELData),
		DistroArch:    mustLoad("linux_arch.yaml", linuxArchData),
		DistroFedora:  mustLoad("linux_fedora.yaml", linuxFedoraData),
		DistroSUSE:    mustLoad("linux_suse.yaml", linuxSUSEData),
		DistroAlpine:  mustLoad("linux_alpine.yaml", linuxAlpineData),
	}
	unix := familyRegistry{
		DistroFreeBSD: mustLoad("unix_freebsd.yaml", unixFreeBSDData),
		DistroOpenBSD: mustLoad("unix_openbsd.yaml", unixOpenBSDData),
	}

	var sets []map[FindingKey]FindingDefinition
	for _, defs := range platform {
		sets = append(sets, defs)
	}
	for _, defs := range linux {
		sets = append(sets, defs)
	}
	for _, defs := range unix {
		sets = append(sets, defs)
	}
	checkTechniqueUse(sets...)
	return platform, linux, unix
}

// mustLoad parses a byte slice into a finding map. name identifies the
// source YAML file in panic messages: //go:embed yields an unnamed []byte
// per file, so a bare parse or validation failure would give no indication
// which of the eleven embedded definition files is malformed. Decoding is
// strict: a key the definition does not declare is a misspelling whose value
// would otherwise be dropped without a word. A file holding no definitions
// yet decodes to an empty set.
func mustLoad(name string, data []byte) map[FindingKey]FindingDefinition {
	var raw map[string]FindingDefinition
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	if err := decoder.Decode(&raw); err != nil && !errors.Is(err, io.EOF) {
		panic("registry: failed to parse embedded YAML " + name + ": " + err.Error())
	}
	out := make(map[FindingKey]FindingDefinition, len(raw))
	for k, v := range raw {
		def, err := v.validated()
		if err == nil {
			err = FindingKey(k).validate()
		}
		if err != nil {
			panic("registry: " + name + ": finding \"" + k + "\": " + err.Error())
		}
		out[FindingKey(k)] = def
	}
	return out
}

// validate confirms k is <check>.<id> for an audit check. A check runs only
// where a definition's key begins with its name, and a condition is reported
// under the check its key names, so a key of any other shape is a definition
// no run can report.
func (k FindingKey) validate() error {
	check, id, ok := strings.Cut(string(k), ".")
	if !ok || id == "" {
		return errors.New("the key is not <check>.<id>")
	}
	if !selection.IsCheck(check) {
		return fmt.Errorf("the key names the check %q, which is not one of %s", check, selection.ValidNamesFor(selection.CategoryCheck))
	}
	return nil
}

// validated returns d with its defaults applied, or the reason it cannot be
// used. Every definition states its title, description, impact, and
// resolution, which a finding is shown by, each as one line of printable
// text, since every report states it as one; the line break a folded YAML
// block ends with is dropped. A definition that can report fail names a weakness in the bundled CWE
// dataset, because that identifier is the key a weakness class's count of
// known-exploited CVEs is looked up by, or says in no_weakness why none fits,
// and carries ATT&CK techniques or says in no_technique why none applies; one
// that cannot fail needs none of them.
func (d FindingDefinition) validated() (FindingDefinition, error) {
	for _, text := range []struct {
		field string
		value *string
	}{
		{"title", &d.Title},
		{"description", &d.Description},
		{"impact", &d.Impact},
		{"resolution", &d.Resolution},
	} {
		*text.value = strings.TrimSpace(*text.value)
		switch {
		case *text.value == "":
			return d, fmt.Errorf("%s is empty", text.field)
		case render.HostText(*text.value) != *text.value:
			return d, fmt.Errorf("%s is not one line of printable text, as every report states it", text.field)
		}
	}
	if err := d.validateReferences(); err != nil {
		return d, err
	}
	severity, ok := finding.NormalizeSeverity(d.Severity)
	if !ok {
		return d, fmt.Errorf("severity %q is not one of %s", d.Severity, finding.SeverityNames())
	}
	d.Severity = severity

	if err := d.validateCVSS(); err != nil {
		return d, err
	}
	if err := d.validateRecords(); err != nil {
		return d, err
	}
	if err := d.validateEnvironment(); err != nil {
		return d, err
	}
	if err := d.validateRests(); err != nil {
		return d, err
	}

	switch d.Result {
	case "":
		d.Result = finding.ResultFail
	case finding.ResultFail, finding.ResultNotApplicable, finding.ResultInformational:
	default:
		return d, fmt.Errorf("result %q is not one a definition can declare", d.Result)
	}

	if err := d.validateTechniques(); err != nil {
		return d, err
	}
	return d.validateWeakness()
}

// scoreTolerance is how far a stated score may sit from the one its vector
// computes. Scores are written to one decimal, so any real disagreement is a
// whole tenth or more.
const scoreTolerance = 0.05

// validateCVSS confirms the three values a definition states about severity
// agree: the vector is a CVSS v4.0 vector of Base metrics only, which is the
// baseline of the condition and not a score modified for a host, the score is the
// one that vector computes, and the severity is the band of that score. Severity is a
// property the registry authors, so a disagreement is a data defect and must
// halt startup, not surface later as a finding rated one way by its text and
// another by its numbers.
func (d FindingDefinition) validateCVSS() error {
	vector, err := v4.Parse(d.CVSSVector)
	if err != nil {
		return fmt.Errorf("cvss_vector: %w", err)
	}
	if !vector.BaseOnly() {
		return fmt.Errorf("cvss_vector %s states more than the Base metrics: a baseline states those only, and what a host modifies is computed for the host", vector)
	}
	if computed := vector.Score(); math.Abs(computed-d.CVSSScore) >= scoreTolerance {
		return fmt.Errorf("cvss_score %.1f is not the %.1f that its cvss_vector computes", d.CVSSScore, computed)
	}
	if band := v4.Severity(d.CVSSScore); band != d.Severity {
		return fmt.Errorf("severity %s is not the %s band of cvss_score %.1f", d.Severity, band, d.CVSSScore)
	}
	return nil
}

// detectPlatform returns the Platform from runtime.GOOS. Compile-time truth
// cannot misidentify the host the way filesystem probes can (a Linux system
// without /etc/os-release is still Linux); /etc/os-release is consulted only
// for distro family resolution, never for platform identity.
func detectPlatform() Platform {
	switch runtime.GOOS {
	case osfingerprint.OSLinux:
		return PlatformLinux
	case osfingerprint.OSDarwin:
		return PlatformDarwin
	case osfingerprint.OSWindows:
		return PlatformWindows
	case osfingerprint.OSFreeBSD, osfingerprint.OSOpenBSD, osfingerprint.OSNetBSD:
		return PlatformUnix
	default:
		return PlatformUnknown
	}
}

// linuxFamilies is the family chain of a host whose os-release assigns
// release, or could not be read for err, and why the host is audited by the
// generic rules alone where it is: its os-release states nothing, or names
// no distribution of a family with rules.
func linuxFamilies(release map[string]string, err error) ([]Distro, string) {
	if err != nil {
		return []Distro{DistroGeneric}, err.Error()
	}
	families := familiesOf(release)
	if slices.ContainsFunc(families, func(f Distro) bool { return f != DistroGeneric && linuxRegistry.hasRules(f) }) {
		return families, ""
	}
	names := strings.Fields(release["ID"] + " " + release["ID_LIKE"])
	if len(names) == 0 {
		return families, "os-release names no distribution"
	}
	return families, "os-release names " + strings.Join(names, ", ") + ", which no rule family covers"
}

// familiesOf is the family chain of a host whose os-release assigns release.
func familiesOf(release map[string]string) []Distro {
	var families []Distro
	for _, id := range append([]string{release["ID"]}, strings.Fields(release["ID_LIKE"])...) {
		if family := Distro(osfingerprint.LinuxFamily(id)); family != "" && !slices.Contains(families, family) {
			families = append(families, family)
		}
	}
	return append(families, DistroGeneric)
}
