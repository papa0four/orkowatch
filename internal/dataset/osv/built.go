// internal/dataset/osv/built.go

package osv

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"regexp"
	"slices"
	"strings"

	"github.com/papa0four/orkowatch/internal/dataset"
	"github.com/papa0four/orkowatch/internal/osfingerprint"
)

// A distribution's records name its kernel by its source package, of which
// it builds many of one version, and list that source in each of its
// releases. A container reads neither of its host: its kernel states the
// version of its package and its flavour, and no package of the container
// installs it. The records themselves say which they are of: each lists
// every version of the source it names in a release, and the binary packages
// built from it, whose names end with the flavour.

var (
	// ubuntuEcosystem is an ecosystem of an Ubuntu release or of its Ubuntu
	// Pro stream, as ubuntu's release accepts them, with the release's
	// version: Ubuntu:26.04:LTS, Ubuntu:25.10, and Ubuntu:Pro:22.04:LTS. The
	// FIPS, Realtime, and BlueField streams are other products.
	ubuntuEcosystem = regexp.MustCompile(`^Ubuntu:(?:Pro:)?([0-9]{2}\.[0-9]{2})(?::LTS)?$`)

	// kernelImage is the name of a binary package that installs a kernel's
	// image, as linux-image-7.0.0-44-generic and
	// linux-image-unsigned-6.8.0-1016-azure-fde, with its flavour.
	kernelImage = regexp.MustCompile(`^linux-image-(?:unsigned-)?[0-9]+\.[0-9]+\.[0-9]+-[0-9]+-([a-z][a-z0-9-]*)$`)

	// imageNamed is what the ecosystem-specific part of an entry that lists
	// a kernel's image holds, read before the part is, since most entries
	// list none.
	imageNamed = []byte("linux-image-")
)

// keptOf is what kept records of a kernel a container's host built are of,
// as the dump they were kept from told it: the distribution's release, the
// source package, and every version of that source the records list there,
// in order. A kernel of a version not among them is of another release or
// source, or newer than the data.
type keptOf struct {
	Release  string   `json:"release"`
	Source   string   `json:"source"`
	Versions []string `json:"versions"`
}

// builtName names the release of a kernel's kept records, which a host
// states of its kernel: its distribution and its flavour.
func builtName(build *osfingerprint.KernelBuild) string {
	return build.Distribution + " kernel, flavour " + build.Flavour
}

// builtUnit names the unit of the system the records of a kernel
// distribution built judge.
func builtUnit(distribution string) string { return distribution + " kernel" }

// kernelSource is what the dump's records say of one source package in one
// release: the versions they list of it, and the flavours of the kernel
// images they list as built from it.
type kernelSource struct {
	versions, flavours map[string]bool
}

// kernelOf names a kernel's source package in one release of its
// distribution.
type kernelOf struct{ release, source string }

// builtRelease reads the dump once for the release and source package the
// kernel build is of: the one whose records list build's version and a
// kernel image of build's flavour. It gives that release, keeping the one
// source alone and naming it as the unit, and what kept records of it are
// of. A version and flavour the records name in no release, or in more than
// one release or source, are refused, naming them.
func (d Dump) builtRelease(read func(io.ReaderAt, int64, func(record) error) error, fetched io.ReaderAt, size int64, build *osfingerprint.KernelBuild) (release, *keptOf, error) {
	found, err := kernelSources(read, fetched, size, build.Version)
	if err != nil {
		return release{}, nil, err
	}
	var of []kernelOf
	for k, s := range found {
		if s.versions[build.Version] && s.flavours[build.Flavour] {
			of = append(of, k)
		}
	}
	slices.SortFunc(of, func(a, b kernelOf) int { return strings.Compare(a.release+" "+a.source, b.release+" "+b.source) })
	switch len(of) {
	case 0:
		return release{}, nil, fmt.Errorf("the dump's records name no kernel package of version %s and flavour %s in a release of %s: the kernel is of a product they do not list, or newer than the dump",
			dataset.Printable(build.Version), dataset.Printable(build.Flavour), d.built)
	case 1:
	default:
		named := make([]string, len(of))
		for i, k := range of {
			named[i] = k.source + " of " + d.built + " " + k.release
		}
		return release{}, nil, fmt.Errorf("the dump's records name version %s and flavour %s as more than one kernel package, %s, and the kernel does not say which it is",
			dataset.Printable(build.Version), dataset.Printable(build.Flavour), strings.Join(named, " and "))
	}
	kept := &keptOf{Release: of[0].release, Source: of[0].source, Versions: slices.Sorted(maps.Keys(found[of[0]].versions))}
	rel, err := d.builtOf(kept, build)
	return rel, kept, err
}

// kernelSources reads the dump for what its records say of each source
// package, in each release, that they list a kernel image of or version of:
// the versions they list of it and the flavours of its images. A withdrawn
// record says nothing.
func kernelSources(read func(io.ReaderAt, int64, func(record) error) error, fetched io.ReaderAt, size int64, version string) (map[kernelOf]*kernelSource, error) {
	found := map[kernelOf]*kernelSource{}
	err := read(fetched, size, func(rec record) error {
		if rec.Withdrawn != "" {
			return nil
		}
		for _, a := range rec.Affected {
			if err := note(found, a, version); err != nil {
				return fmt.Errorf("record %s: %s: %w", dataset.Printable(rec.ID), dataset.Printable(a.Package.Name), err)
			}
		}
		return nil
	})
	return found, err
}

// note adds to found what a, one package a record names, says of a kernel's
// source: nothing when it is of no release, or of a package not yet found
// that lists neither a kernel image nor version.
func note(found map[kernelOf]*kernelSource, a affected, version string) error {
	m := ubuntuEcosystem.FindStringSubmatch(a.Package.Ecosystem)
	if m == nil {
		return nil
	}
	k := kernelOf{m[1], a.Package.Name}
	flavours, err := imageFlavours(a.Specific)
	if err != nil {
		return err
	}
	if found[k] == nil {
		if len(flavours) == 0 && !slices.Contains(a.Versions, version) {
			return nil
		}
		found[k] = &kernelSource{versions: map[string]bool{}, flavours: map[string]bool{}}
	}
	for _, v := range a.Versions {
		found[k].versions[v] = true
	}
	for _, f := range flavours {
		found[k].flavours[f] = true
	}
	return nil
}

// imageFlavours is the flavours of the kernel images an entry's
// ecosystem-specific part lists among its binary packages, none for a part
// that names no image.
func imageFlavours(specific json.RawMessage) ([]string, error) {
	if !bytes.Contains(specific, imageNamed) {
		return nil, nil
	}
	var part struct {
		Binaries []struct {
			Name string `json:"binary_name"`
		} `json:"binaries"`
	}
	if err := json.Unmarshal(specific, &part); err != nil {
		return nil, fmt.Errorf("its binary packages are not listed by name: %w", err)
	}
	var flavours []string
	for _, b := range part.Binaries {
		if m := kernelImage.FindStringSubmatch(b.Name); m != nil {
			flavours = append(flavours, m[1])
		}
	}
	return flavours, nil
}

// builtOf is the release kept records of of are read as, for a host whose
// kernel states build: the distribution's release, named as build names it,
// with the one source package kept and judged as the kernel's unit. It
// refuses what Keep does not write, and a build whose version the records do
// not list, since its kernel is then of another release or source than the
// records, or newer than they are.
func (d Dump) builtOf(of *keptOf, build *osfingerprint.KernelBuild) (release, error) {
	if of == nil {
		return release{}, errors.New("the records do not say which release and source package they are of")
	}
	if err := dataset.CheckText("the source package", of.Source); err != nil {
		return release{}, err
	}
	if len(of.Versions) == 0 || !slices.IsSorted(of.Versions) || len(slices.Compact(slices.Clone(of.Versions))) != len(of.Versions) {
		return release{}, errors.New("the versions of the source package are not listed once each, in order")
	}
	for _, v := range of.Versions {
		if err := dataset.CheckText("a version", v); err != nil {
			return release{}, err
		}
	}
	rel, err := d.release(of.Release)
	if err != nil {
		return release{}, err
	}
	if !slices.Contains(of.Versions, build.Version) {
		return release{}, fmt.Errorf("the records are of %s, which lists no version %s: the kernel is of another release or source package, or newer than the records",
			of.named(d.built), dataset.Printable(build.Version))
	}
	rel.name, rel.only, rel.unit = builtName(build), of.Source, builtUnit(d.built)
	return rel, nil
}

// named is what the records are of, as a note and a refusal name it: the
// distribution's release and the source package.
func (of *keptOf) named(distribution string) string {
	return distribution + " " + of.Release + ", source package " + dataset.Printable(of.Source)
}
