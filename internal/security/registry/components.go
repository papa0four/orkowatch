// internal/security/registry/components.go

package registry

import (
	"bytes"
	_ "embed"
	"fmt"
	"maps"
	"path"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/papa0four/orkowatch/internal/security/finding"
)

type (
	// Component is a part of the system no package of its own provides, which
	// a rule's control can rest on, with what identifies a vulnerability as
	// being in it: the source paths that are its code, less those under them
	// that are another's, the names its vendor gives it, and the names its
	// vendor's advisories end in. The association of conditions with matched
	// vulnerabilities reads them.
	Component struct {
		Title          string   `yaml:"title"`
		SourcePaths    []string `yaml:"source_paths"`
		NotSourcePaths []string `yaml:"not_source_paths"`
		VendorNames    []string `yaml:"vendor_names"`
		Advisories     []string `yaml:"advisories"`

		// Modules is the source files built into a module of another name, by
		// that name, each without its directory and extension.
		Modules map[string][]string `yaml:"modules"`
	}

	// Known is what a source states of a vulnerability that bears on a
	// component and that no dataset keeps as a field: that it is in the
	// component (Names), the module or the word of a rule a host needs for it,
	// or that it weakens what a packet filter blocks. Says is the source's own
	// words, read at Source.
	Known struct {
		ID        string `yaml:"id"`
		Component string `yaml:"component"`
		Names     bool   `yaml:"names"`
		Module    string `yaml:"module"`
		Rule      string `yaml:"rule"`
		Weakens   bool   `yaml:"weakens"`
		Says      string `yaml:"says"`
		Source    string `yaml:"source"`
	}

	// componentFile is the bundled components, with the date what identifies
	// each was measured.
	componentFile struct {
		Verified   string               `yaml:"verified"`
		Components map[string]Component `yaml:"components"`

		Vulnerabilities []Known `yaml:"vulnerabilities"`
	}

	// Rests declares what a condition of a definition states its control
	// rests on: the packages of the programs its check names, and components.
	// A checker may state only what is declared.
	Rests struct {
		Packages   bool     `yaml:"packages"`
		Components []string `yaml:"components"`
	}
)

var (
	//go:embed data/components.yaml
	componentData []byte

	// components is the bundled set. Definitions are validated against it as
	// they load, so it is read first.
	components, knownVulnerabilities = mustLoadComponents(componentData)
)

// KernelModule is the module Component.Module gives a source file that is part
// of every kernel with the component, and so of none that can be loaded.
const KernelModule = "kernel"

// mustLoadComponents decodes the bundled components strictly and panics on
// one a rule could not rest on, on a vendor or advisory name two of them give, or on a
// source path of one that is code of another, the same path or one under a
// directory of the other's it does not exclude: a vulnerability identified by
// it would be in both.
func mustLoadComponents(data []byte) (map[string]Component, map[string]Known) {
	var file componentFile
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	if err := decoder.Decode(&file); err != nil {
		panic("registry: failed to parse embedded YAML components.yaml: " + err.Error())
	}
	if file.Verified == "" {
		panic("registry: components.yaml names no verification date")
	}
	names := slices.Sorted(maps.Keys(file.Components))
	claimed := make(map[string]string)
	for _, name := range names {
		if err := file.Components[name].check(); err != nil {
			panic(fmt.Sprintf("registry: components.yaml: %s: %v", name, err))
		}
		for _, id := range slices.Concat(file.Components[name].VendorNames, file.Components[name].Advisories) {
			if other, taken := claimed[id]; taken {
				panic(fmt.Sprintf("registry: components.yaml: %q identifies both %s and %s", id, other, name))
			}
			claimed[id] = name
		}
	}
	for i, name := range names {
		for _, other := range names[i+1:] {
			if p, shared := sharedPath(file.Components[name], file.Components[other]); shared {
				panic(fmt.Sprintf("registry: components.yaml: %q identifies both %s and %s", p, name, other))
			}
		}
	}
	known := make(map[string]Known, len(file.Vulnerabilities))
	for _, k := range file.Vulnerabilities {
		_, twice := known[k.ID]
		if err := k.check(file.Components); err != nil || twice {
			panic(fmt.Sprintf("registry: components.yaml: vulnerability %q: listed twice %t, %v", k.ID, twice, err))
		}
		known[k.ID] = k
	}
	return file.Components, known
}

// check reports why k cannot be used: it is of no component, states nothing,
// or quotes no source.
func (k Known) check(components map[string]Component) error {
	_, held := components[k.Component]
	switch {
	case k.ID == "" || !held:
		return fmt.Errorf("no identifier, or a component that is not listed")
	case !k.Names && !k.Weakens && k.Module == "" && k.Rule == "":
		return fmt.Errorf("nothing is said of it")
	case strings.TrimSpace(k.Says) == "" || !strings.HasPrefix(k.Source, "https://"):
		return fmt.Errorf("no words of a source, or no address of it")
	}
	return nil
}

// KnownOf is what the registry holds of a vulnerability that bears on a
// component.
func KnownOf(component, id string) (Known, bool) {
	k, ok := knownVulnerabilities[id]
	return k, ok && k.Component == component
}

// Asked is the modules and the words of rules that the registry asks a host
// about for a component, each of which a vulnerability needs.
func Asked(component string) (modules, rules []string) {
	for _, k := range knownVulnerabilities {
		if k.Component != component {
			continue
		}
		if k.Module != "" {
			modules = append(modules, k.Module)
		}
		if k.Rule != "" {
			rules = append(rules, k.Rule)
		}
	}
	slices.Sort(modules)
	slices.Sort(rules)
	return slices.Compact(modules), slices.Compact(rules)
}

// Module is the kernel module a source file of c is built into, and empty for
// one that is of no one module, as a header is, and for a component whose files
// are of none.
func (c Component) Module(file string) string {
	name, source := strings.CutSuffix(path.Base(file), ".c")
	if !source || len(c.Modules) == 0 {
		return ""
	}
	for module, files := range c.Modules {
		if slices.Contains(files, name) {
			return module
		}
	}
	return name
}

// sharedPath is a source path of a or b that the other holds as its code,
// by HasFile, which is how a record's path is identified.
func sharedPath(a, b Component) (string, bool) {
	for _, pair := range [][2]Component{{a, b}, {b, a}} {
		for _, p := range pair[0].SourcePaths {
			if pair[1].HasFile(p) {
				return p, true
			}
		}
	}
	return "", false
}

// check reports why c cannot be used: it has no title, a source path that is
// not a clean path within a source tree, a path excluded that is under none
// of its own, an empty vendor or advisory name, a path or a name listed
// twice, or modules checkModules refuses.
func (c Component) check() error {
	if strings.TrimSpace(c.Title) == "" {
		return fmt.Errorf("no title")
	}
	listed := slices.Concat(c.SourcePaths, c.NotSourcePaths)
	for i, p := range listed {
		if p == "" || path.IsAbs(p) || path.Clean(p) != strings.TrimSuffix(p, "/") {
			return fmt.Errorf("source path %q is not a clean path within a source tree", p)
		}
		if slices.Contains(listed[:i], p) {
			return fmt.Errorf("source path %q is listed twice", p)
		}
	}
	for _, p := range c.NotSourcePaths {
		if !slices.ContainsFunc(c.SourcePaths, func(own string) bool { return strings.HasSuffix(own, "/") && strings.HasPrefix(p, own) }) {
			return fmt.Errorf("excluded source path %q is under none of its source paths", p)
		}
	}
	names := slices.Concat(c.VendorNames, c.Advisories)
	for i, name := range names {
		if strings.TrimSpace(name) == "" {
			return fmt.Errorf("an empty vendor or advisory name")
		}
		if slices.Contains(names[:i], name) {
			return fmt.Errorf("vendor or advisory name %q is listed twice", name)
		}
	}
	return c.checkModules()
}

// checkModules reports why c's modules cannot be used: one has no name or no
// files, or a file of one is not a bare name or is listed twice. Module
// would give a file of two modules either.
func (c Component) checkModules() error {
	of := make(map[string]string)
	for _, module := range slices.Sorted(maps.Keys(c.Modules)) {
		switch {
		case strings.TrimSpace(module) == "":
			return fmt.Errorf("a module with no name")
		case len(c.Modules[module]) == 0:
			return fmt.Errorf("module %q lists no files", module)
		}
		for _, file := range c.Modules[module] {
			if path.Base(file) != file || strings.HasSuffix(file, ".c") {
				return fmt.Errorf("module %q: %q is not a file's name without its directory and extension", module, file)
			}
			if other, held := of[file]; held {
				return fmt.Errorf("file %q is listed twice, under modules %q and %q", file, other, module)
			}
			of[file] = module
		}
	}
	return nil
}

// ComponentOf is the bundled component name.
func ComponentOf(name string) (Component, bool) {
	c, ok := components[name]
	return c, ok
}

// HasFile reports whether file, a path within a source tree, is c's code:
// one of its source paths or under one, and under none it excludes.
func (c Component) HasFile(file string) bool {
	holds := func(p string) bool {
		if strings.HasSuffix(p, "/") {
			return strings.HasPrefix(file, p)
		}
		return file == p
	}
	return slices.ContainsFunc(c.SourcePaths, holds) && !slices.ContainsFunc(c.NotSourcePaths, holds)
}

// HasName reports whether name is one c's vendor gives it.
func (c Component) HasName(name string) bool {
	return slices.Contains(c.VendorNames, name)
}

// HasAdvisory reports whether an advisory is of c, by the name its own ends in,
// as SA-26:14.pf ends in that of pf.
func (c Component) HasAdvisory(id string) bool {
	_, name, named := strings.Cut(id, ".")
	return named && slices.Contains(c.Advisories, name)
}

// validateRests confirms d says what its control rests on or why it rests on
// nothing a vulnerability can be in, and not both, and names only bundled
// components.
func (d FindingDefinition) validateRests() error {
	nothing := strings.TrimSpace(d.RestsOnNothing) != ""
	switch {
	case d.RestsOn == nil && !nothing:
		return fmt.Errorf("neither rests_on nor rests_on_nothing: a definition says what its control rests on, or why nothing")
	case d.RestsOn != nil && nothing:
		return fmt.Errorf("both rests_on and rests_on_nothing")
	case d.RestsOn == nil:
		return nil
	}
	if !d.RestsOn.Packages && len(d.RestsOn.Components) == 0 {
		return fmt.Errorf("rests_on declares neither packages nor a component")
	}
	for i, name := range d.RestsOn.Components {
		if _, ok := components[name]; !ok {
			return fmt.Errorf("rests_on: %q is not a component in components.yaml", name)
		}
		if slices.Contains(d.RestsOn.Components[:i], name) {
			return fmt.Errorf("rests_on: component %q is listed twice", name)
		}
	}
	return nil
}

// CheckRest reports whether d declares that its control rests on a thing of
// kind, and for a component on the one named. A package and a program are
// both what a program the check names resolves to.
func (d FindingDefinition) CheckRest(kind finding.RestKind, name string) error {
	switch {
	case d.RestsOn == nil:
		return fmt.Errorf("the definition declares that it rests on nothing")
	case kind == finding.RestComponent && !slices.Contains(d.RestsOn.Components, name):
		return fmt.Errorf("the definition does not declare the component %q", name)
	case kind != finding.RestComponent && !d.RestsOn.Packages:
		return fmt.Errorf("the definition does not declare packages")
	}
	return nil
}
