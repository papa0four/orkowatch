// internal/dataset/lifecycle/lifecycle.go

// Package lifecycle states endoflife.date's record of a product's releases
// as a dataset: where a host's product is published, the terms it comes
// under, how a file is told from anything that is not that product's record,
// and how a host's release is named in it.
package lifecycle

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/papa0four/orkowatch/internal/dataset"
	"github.com/papa0four/orkowatch/internal/osfingerprint"
	"github.com/papa0four/orkowatch/internal/pkgversion"
)

const (
	// id names the dataset in the store.
	id = "lifecycle"

	// products is the address endoflife.date publishes each product's
	// record under, by the product's name and a closing slash.
	products = "https://endoflife.date/api/v1/products/"

	// maxBytes is the most a product's record may hold. The twelve products
	// owatch reads held between 1.6 KiB and 19.4 KiB each on 2026-12-02, so
	// the bound leaves room for years of releases and still refuses a file
	// that is plainly something else.
	maxBytes = 1 << 20

	// license and attribution are what endoflife.date's description of its
	// API and the license file it names state: the license, and the
	// copyright notice the license asks to accompany a copy.
	license     = "MIT"
	attribution = "endoflife.date, https://endoflife.date. Copyright 2020 endoflife.date contributors."

	// schema is the major version of the API's schema a record is read in,
	// which the API keeps its clients working within.
	schema = "1."

	// day is the form the data writes a date in.
	day = "2006-01-02"

	// unnamed opens what is said of a record that names no release of the
	// host, before why.
	unnamed = "names no release of this host: "

	// editionID is the key of a Windows host's AdditionalInfo that holds
	// its edition, as the registry names it.
	editionID = "EditionID"
)

// Releases is endoflife.date's record of the releases of a host's product
// as a dataset.
type Releases struct{}

// product is how a host's system is named in the data: the product's name
// there, and how many leading numbers of the host's version name a release
// of it, none for a product whose releases the host's build names.
type product struct {
	name    string
	numbers int
}

// The numbers of a host's version that name a release.
const (
	major      = 1
	majorMinor = 2
)

// linux names the product of each Linux distribution owatch reads the
// releases of, by the platform its fingerprint states. openSUSE Tumbleweed
// has no release in the data and so no product here.
var linux = map[string]product{
	"almalinux":     {"almalinux", major},
	"alpine":        {"alpine-linux", majorMinor},
	"centos":        {"centos", major},
	"centos-stream": {"centos-stream", major},
	"debian":        {"debian", major},
	"fedora":        {"fedora", major},
	"opensuse-leap": {"opensuse", majorMinor},
	"oracle":        {"oracle-linux", major},
	"redhat":        {"rhel", major},
	"rocky":         {"rocky-linux", major},
	"sles":          {"sles", majorMinor},
	"ubuntu":        {"ubuntu", majorMinor},
}

// The products of the systems that are no Linux distribution. A Windows
// release is named by the build it carries, not by the host's version.
var (
	freebsd       = product{"freebsd", majorMinor}
	windows       = product{name: "windows"}
	windowsServer = product{name: "windows-server"}
)

// The classes endoflife.date files a Windows release's editions under, as
// the end of the release's name: Home and Pro editions, Enterprise and
// Education editions, and the Long-Term Servicing Channel of Enterprise.
const (
	classW   = "-w"
	classE   = "-e"
	classLTS = "-e-lts"
)

// classed are the ends of a Windows release's name that say its editions; a
// name with none of them is a release of every edition.
var classed = []string{classW, classE, classLTS, "-iot-lts"}

// editions is the class of each Windows edition, by the identifier
// Microsoft lists for it: endoflife.date files Home, Pro, Pro Education, and
// Pro for Workstations under W, and Enterprise, Education, and IoT
// Enterprise under E. An edition that is not here is one the data's classes
// do not name, and no release is taken for it.
var editions = map[string]string{
	"Core":                       classW,
	"CoreN":                      classW,
	"CoreSingleLanguage":         classW,
	"CoreCountrySpecific":        classW,
	"Professional":               classW,
	"ProfessionalN":              classW,
	"ProfessionalSingleLanguage": classW,
	"ProfessionalEducation":      classW,
	"ProfessionalEducationN":     classW,
	"ProfessionalWorkstation":    classW,
	"Education":                  classE,
	"EducationN":                 classE,
	"Enterprise":                 classE,
	"EnterpriseN":                classE,
	"IoTEnterprise":              classE,
	"EnterpriseS":                classLTS,
	"EnterpriseSN":               classLTS,
}

// channels are the ends of a Windows Server release's name that say it is
// of a channel that ended, the Semi-Annual and the Annual: a build such a
// release shares with a release named by its year is taken as that one's.
var channels = []string{"-sac", "-ac"}

// record is the part of a product's published record owatch takes: the
// product, what it calls each phase of a release's support, absent where
// its releases have no such phase, its vendor's page of its releases, and
// the releases. A field it does not name is passed over, since the API adds
// fields.
type record struct {
	SchemaVersion string `json:"schema_version"`
	LastModified  string `json:"last_modified"`
	Result        struct {
		Name   string `json:"name"`
		Label  string `json:"label"`
		Labels struct {
			Eoas *string `json:"eoas"`
			Eol  *string `json:"eol"`
			Eoes *string `json:"eoes"`
		} `json:"labels"`
		Links struct {
			ReleasePolicy *string `json:"releasePolicy"`
		} `json:"links"`
		Releases []release `json:"releases"`
	} `json:"result"`
}

// release is the part of a release a check takes: its name and label, each
// date the data gives it, absent where the product has no such date, and
// the latest version of it, which for Windows is the build it carries.
type release struct {
	Name        string  `json:"name"`
	Label       string  `json:"label"`
	ReleaseDate *string `json:"releaseDate"`
	EoasFrom    *string `json:"eoasFrom"`
	EolFrom     *string `json:"eolFrom"`
	EoesFrom    *string `json:"eoesFrom"`
	Latest      *struct {
		Name string `json:"name"`
	} `json:"latest"`
}

// ID names the dataset.
func (Releases) ID() string { return id }

// AppliesTo reports whether the data holds a product for host's system.
func (Releases) AppliesTo(host *osfingerprint.OSInfo) bool {
	_, ok := productOf(host)
	return ok
}

// Gives is what the record gives a run.
func (Releases) Gives() string { return "the support dates of the host's release" }

// MaxBytes is the most a product's record may hold.
func (Releases) MaxBytes() int64 { return maxBytes }

// Origin is the record of host's product at endoflife.date, and its terms.
// It is no address at all for a host the data holds no product for, which a
// fetch refuses.
func (Releases) Origin(host *osfingerprint.OSInfo) dataset.Origin {
	origin := dataset.Origin{License: license, Attribution: attribution}
	if p, ok := productOf(host); ok {
		origin.URL = products + p.name + "/"
	}
	return origin
}

// Check refuses data that is not the record of host's product: one JSON
// object and nothing after it, in the schema owatch reads, naming host's
// product, with the time it was last changed, at least one release, each
// named, and every date a date. It gives that time as the data's date, the
// schema as its version, and as its note host's release as the data names
// it, or that it names none.
func (Releases) Check(data io.Reader, host *osfingerprint.OSInfo) (dataset.Facts, error) {
	_, _, facts, err := checked(data, host)
	return facts, err
}

// checked is the record data holds, as Check judges it, with host's product
// and the facts Check gives.
func checked(data io.Reader, host *osfingerprint.OSInfo) (record, product, dataset.Facts, error) {
	p, ok := productOf(host)
	if !ok {
		return record{}, p, dataset.Facts{}, errors.New("the data holds no product for this host")
	}
	var r record
	if err := whole(data, &r); err != nil {
		return r, p, dataset.Facts{}, fmt.Errorf("not a product's JSON: %w", err)
	}
	switch {
	case !strings.HasPrefix(r.SchemaVersion, schema):
		return r, p, dataset.Facts{}, fmt.Errorf("its schema is %q, and owatch reads schema %sx", dataset.Printable(r.SchemaVersion), schema)
	case r.Result.Name != p.name:
		return r, p, dataset.Facts{}, fmt.Errorf("it is the product %q, and this host's is %q", dataset.Printable(r.Result.Name), p.name)
	case len(r.Result.Releases) == 0:
		return r, p, dataset.Facts{}, errors.New("it holds no releases")
	}
	changed, err := time.Parse(time.RFC3339, r.LastModified)
	if err != nil {
		return r, p, dataset.Facts{}, fmt.Errorf("the time it was last changed, %q, is not a date and time", dataset.Printable(r.LastModified))
	}
	for i, rel := range r.Result.Releases {
		if rel.Name == "" {
			return r, p, dataset.Facts{}, fmt.Errorf("release %d has no name", i+1)
		}
		if err := dated(rel.Name, rel.ReleaseDate, rel.EoasFrom, rel.EolFrom, rel.EoesFrom); err != nil {
			return r, p, dataset.Facts{}, err
		}
	}
	return r, p, dataset.Facts{Date: changed, Version: r.SchemaVersion, Note: r.named(p, host)}, nil
}

// whole reads data as one JSON value into v, and refuses text after it.
func whole(data io.Reader, v any) error {
	dec := json.NewDecoder(data)
	if err := dec.Decode(v); err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("text follows it")
	}
	return nil
}

// dated refuses a date of the release named name that is not written as a
// date is. A date that is nil is one the record does not give.
func dated(name string, dates ...*string) error {
	for _, date := range dates {
		if date == nil {
			continue
		}
		if _, err := time.Parse(day, *date); err != nil {
			return fmt.Errorf("release %s gives %q as a date", dataset.Printable(name), dataset.Printable(*date))
		}
	}
	return nil
}

// productOf is the product host's system is in the data, and false for a
// host the data holds none for. A Windows host is Windows Server when its
// installation type, or its platform where it states none, says so.
func productOf(host *osfingerprint.OSInfo) (product, bool) {
	if host == nil {
		return product{}, false
	}
	switch host.OS {
	case osfingerprint.OSLinux:
		p, ok := linux[host.Platform]
		return p, ok
	case osfingerprint.OSFreeBSD:
		return freebsd, true
	case osfingerprint.OSWindows:
		if strings.Contains(host.AdditionalInfo[osfingerprint.InstallationType]+host.Platform, "Server") {
			return windowsServer, true
		}
		return windows, true
	}
	return product{}, false
}

// named is what a report of the data says of host's release: the product
// and the release, each as the data labels it, since a release's label is
// the product's own wording and some repeat the product's name, with any
// other release that carries the same build; or that the data names no
// release of host and why.
func (r record) named(p product, host *osfingerprint.OSInfo) string {
	rel, shared, why := r.releaseOf(p, host)
	if why != "" {
		return unnamed + why
	}
	note := dataset.Printable(r.Result.Label + ": " + rel.Label)
	if len(shared) > 0 {
		note += ", taken for its build, which " + dataset.Printable(strings.Join(shared, ", ")) + " also carries"
	}
	return note
}

// releaseOf is host's release in r, the record of its product p, or why r
// names none. A release is named by the leading numbers of host's version,
// and a Windows release by the build it carries, which shared lists the
// other releases of when the build alone does not tell them apart.
func (r record) releaseOf(p product, host *osfingerprint.OSInfo) (rel release, shared []string, why string) {
	if p.numbers > 0 {
		name, ok := leading(host.PlatformVersion, p.numbers)
		if !ok {
			return release{}, nil, fmt.Sprintf("its version %q does not name one", dataset.Printable(host.PlatformVersion))
		}
		if at := slices.IndexFunc(r.Result.Releases, func(c release) bool { return c.Name == name }); at >= 0 {
			return r.Result.Releases[at], nil, ""
		}
		return release{}, nil, "the data holds no release " + name
	}
	base, err := pkgversion.WindowsBase(host.PlatformVersion)
	if err != nil {
		return release{}, nil, "its build does not name one: " + err.Error()
	}
	base = strings.TrimSuffix(base, ".0")
	var carrying []release
	for _, c := range r.Result.Releases {
		if c.Latest != nil && c.Latest.Name == base {
			carrying = append(carrying, c)
		}
	}
	if len(carrying) == 0 {
		return release{}, nil, "the data holds no release that carries build " + base
	}
	if p == windowsServer {
		return ofServer(carrying)
	}
	return ofEdition(carrying, host.AdditionalInfo[editionID], base)
}

// ofServer is the Windows Server release among carrying, those of one
// build: the one named by its year where one is, with the labels of the
// ended channels' releases that share its build, and the first otherwise.
func ofServer(carrying []release) (release, []string, string) {
	at := max(slices.IndexFunc(carrying, func(c release) bool { return !ended(c.Name) }), 0)
	var shared []string
	for i, c := range carrying {
		if i != at {
			shared = append(shared, c.Label)
		}
	}
	return carrying[at], shared, ""
}

// ended reports whether name is a Windows Server release of a channel that
// ended.
func ended(name string) bool {
	return slices.ContainsFunc(channels, func(end string) bool { return strings.HasSuffix(name, end) })
}

// ofEdition is the Windows release among carrying, those of the build base,
// for the edition a host states: the one of the edition's class, or one of
// every edition, which only an edition of the two classes of the general
// channel takes. An edition the classes do not name has no release.
func ofEdition(carrying []release, edition, base string) (release, []string, string) {
	class, ok := editions[edition]
	if !ok {
		return release{}, nil, fmt.Sprintf("its classes of editions do not name the edition %q", dataset.Printable(edition))
	}
	for _, c := range carrying {
		if end, has := classOf(c.Name); (has && end == class) || (!has && class != classLTS) {
			return c, nil, ""
		}
	}
	return release{}, nil, fmt.Sprintf("the data holds no release of build %s for the edition %s", base, edition)
}

// classOf is the end of a Windows release's name that says its editions,
// and false for a release of every edition.
func classOf(name string) (string, bool) {
	at := slices.IndexFunc(classed, func(end string) bool { return strings.HasSuffix(name, end) })
	if at < 0 {
		return "", false
	}
	return classed[at], true
}

// leading is the first n numbers of version, joined by the dots between
// them as version writes them, so 22.04 stays 22.04, and false when version
// does not open with n numbers.
func leading(version string, n int) (string, bool) {
	end, found := 0, 0
	for found < n {
		digits := 0
		for end+digits < len(version) && version[end+digits] >= '0' && version[end+digits] <= '9' {
			digits++
		}
		if digits == 0 {
			return "", false
		}
		end += digits
		found++
		if found < n {
			if end >= len(version) || version[end] != '.' {
				return "", false
			}
			end++
		}
	}
	return version[:end], true
}
