// internal/softwarelist/softwarelist.go

// Package softwarelist enumerates installed software packages on the host.
// It provides both a structured list for programmatic consumption and a
// text renderer for human-readable text output.
package softwarelist

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"reflect"
	"strings"

	"github.com/papa0four/orkowatch/internal/hostcmd"
	"github.com/papa0four/orkowatch/internal/render"
)

// The package managers an entry can come from, as an entry names its own,
// snapd, whose snaps no vulnerability data names,
// Windows, whose own servicing updates the system its builds name, the
// Linux kernel as kernel.org releases it, which names a kernel no package
// installs by the upstream version it is built on, the Windows Subsystem for
// Linux as Microsoft releases it, which names the WSL package a host runs
// under and Microsoft's WSL 2 kernel by Microsoft's own versions, and macOS
// as Apple releases it, which names the system by Apple's own versions, and
// an application, which no package manager installed and whose version is
// its own vendor's.
// Vulnerability data is published per manager and compared by each manager's
// own version order, so the matching of installed software to CVEs selects
// the data and the comparison by this value.
const (
	ManagerDpkg    = "dpkg"
	ManagerRPM     = "rpm"
	ManagerAPK     = "apk"
	ManagerPacman  = "pacman"
	ManagerPkg     = "pkg"
	ManagerSnap    = "snap"
	ManagerWindows = "windows"

	ManagerLinuxKernel = "linux-kernel"
	ManagerWSL         = "wsl"
	ManagerMacOS       = "macos"

	ManagerApplication = "application"
)

// SoftwareEntry is one installed package as its package manager states it.
// Version is the whole version in the manager's own form, with the epoch and
// the release where the manager has them. Source is the package the entry was
// built from, which is what a distribution's security data names, and
// SourceVersion is that package's version where the manager states one apart
// from the entry's own. Module is the module and stream an rpm package was
// built for, as nodejs:20, where rpm states one: a record of a fix for one
// stream says nothing of a package of another. A field a manager does not
// have is empty. A snap
// is an entry for each revision snapd has installed, each mounted and its
// files there to be run: Revision is snapd's number for it, Disabled says it
// is not the revision in use, Publisher is the account that published it,
// and Path is where it is mounted, and Carries is what it records of the
// distribution packages it was built from. An entry
// read from no package manager, an application on Windows or macOS, carries
// its name and version with what the host states of it beside them:
// Publisher is who the Windows registry says published it, or the developer
// whose signature macOS reports, with PublisherID that developer's team
// identifier; Addresses are the web addresses the registry gives for it,
// each once; Origin
// is where macOS says it was obtained from, in macOS's word; Path is where
// its bundle lies; and Component says it is a part of other software, as
// the registry marks a system component or as a bundle inside another
// application is. Kernel is the release, as uname -r
// names it, of the Linux kernel whose image the package installs, as the
// manager records the package's files; the entry whose Kernel is the host's
// kernel version is the running kernel, and another with one is a kernel
// installed beside it. A dpkg kernel image's Source and SourceVersion are the
// kernel's source as the image states it was built using, since the source
// dpkg names for it only signs the image.
type SoftwareEntry struct {
	Name          string `json:"name" yaml:"name"`
	Version       string `json:"version,omitempty" yaml:"version,omitempty"`
	Manager       string `json:"manager,omitempty" yaml:"manager,omitempty"`
	Architecture  string `json:"architecture,omitempty" yaml:"architecture,omitempty"`
	Source        string `json:"source,omitempty" yaml:"source,omitempty"`
	SourceVersion string `json:"source_version,omitempty" yaml:"source_version,omitempty"`
	Module        string `json:"module,omitempty" yaml:"module,omitempty"`
	Kernel        string `json:"kernel,omitempty" yaml:"kernel,omitempty"`
	Publisher     string `json:"publisher,omitempty" yaml:"publisher,omitempty"`
	PublisherID   string `json:"publisher_id,omitempty" yaml:"publisher_id,omitempty"`
	Origin        string `json:"origin,omitempty" yaml:"origin,omitempty"`
	Path          string `json:"path,omitempty" yaml:"path,omitempty"`
	Component     bool   `json:"component,omitempty" yaml:"component,omitempty"`
	Revision      string `json:"revision,omitempty" yaml:"revision,omitempty"`
	Disabled      bool   `json:"disabled,omitempty" yaml:"disabled,omitempty"`

	Addresses []string `json:"addresses,omitempty" yaml:"addresses,omitempty"`

	Carries *Carried `json:"carries,omitempty" yaml:"carries,omitempty"`
}

// Carried is what a snap records of the distribution packages it was built
// from: the distribution and release they are of, as os-release names them,
// and each package, or why none is listed. A snap states the release where
// the record of how it was built names one.
type Carried struct {
	Distribution string          `json:"distribution,omitempty" yaml:"distribution,omitempty"`
	Release      string          `json:"release,omitempty" yaml:"release,omitempty"`
	Packages     []SoftwareEntry `json:"packages,omitempty" yaml:"packages,omitempty"`
	NotListed    string          `json:"not_listed,omitempty" yaml:"not_listed,omitempty"`
}

// Equal reports whether e and other state the same of one entry. An entry
// holds a list, so the language's own comparison does not serve.
func (e SoftwareEntry) Equal(other SoftwareEntry) bool {
	return reflect.DeepEqual(e, other)
}

// SoftwareView is the serializable projection of a software inventory. This
// is the single structured shape for the software section across every
// command.
type SoftwareView struct {
	Count    int             `json:"count" yaml:"count"`
	Packages []SoftwareEntry `json:"packages" yaml:"packages"`
}

// View returns entries' serializable projection, whose packages are a list
// even when there are none, so a report states an empty inventory as one.
func View(entries []SoftwareEntry) SoftwareView {
	if entries == nil {
		entries = []SoftwareEntry{}
	}
	return SoftwareView{
		Count:    len(entries),
		Packages: entries,
	}
}

// freebsdBaseOrigin begins the origin pkg states for each package of
// FreeBSD's base system, as base/FreeBSD-runtime, on a host whose base system
// is installed as packages.
const freebsdBaseOrigin = "base/"

// OfFreeBSDBase reports whether e is a package of FreeBSD's base system: the
// system's, which the OS fingerprint states, and no package of the
// inventory.
func (e SoftwareEntry) OfFreeBSDBase() bool {
	return e.Manager == ManagerPkg && strings.HasPrefix(e.Source, freebsdBaseOrigin)
}

// Named is the name and version of e as its manager's records name it:
// the source package and its version where the manager states them, the
// entry's own otherwise. rpm's records name binary packages, and its entries
// state no source version; VuXML names pkg's packages by their package name,
// where pkg's entries state their port's origin as the source.
func (e SoftwareEntry) Named() (name, version string) {
	if e.Manager == ManagerRPM || e.Manager == ManagerPkg {
		return e.Name, e.Version
	}
	name, version = e.Name, e.Version
	if e.Source != "" {
		name = e.Source
	}
	if e.SourceVersion != "" {
		version = e.SourceVersion
	}
	return name, version
}

// Running is the entries that install the kernel the host runs, release as
// uname -r names it: one on a host whose kernel a package installs, and none
// on one whose kernel no package installs, as a container or WSL, or when
// release is not known.
func Running(entries []SoftwareEntry, release string) []SoftwareEntry {
	var running []SoftwareEntry
	for _, e := range entries {
		if release != "" && e.Kernel == release {
			running = append(running, e)
		}
	}
	return running
}

// GetInstalledSoftwareList returns the installed software packages as a
// structured slice. ctx bounds the platform package-manager invocations.
func GetInstalledSoftwareList(ctx context.Context) ([]SoftwareEntry, error) {
	entries, err := getPlatformSoftwareList(ctx)
	if err != nil {
		return nil, fmt.Errorf("software enumeration failed: %w", err)
	}
	return entries, nil
}

// Versioned is e's version as a list states it: with its revision, and that
// it is disabled, where its manager states them.
func (e SoftwareEntry) Versioned() string {
	stated := e.Version
	if e.Revision != "" {
		stated += " (revision " + e.Revision + ")"
	}
	if e.Disabled {
		stated += ", disabled"
	}
	return stated
}

// WriteText writes v to w as fixed-width name and version columns, one
// package per line, with a leading column header row, or a line saying the
// inventory lists none. This is the single software-section text renderer,
// called by both the standalone software command and all.
func WriteText(w io.Writer, v SoftwareView) error {
	ew := render.NewErrWriter(w)
	if len(v.Packages) == 0 {
		ew.Printf("No packages are listed.\n")
	} else {
		ew.Printf("%-60s %s\n", "Name", "Version")
	}
	for _, e := range v.Packages {
		ew.Printf("%-60s %s\n", e.Name, e.Versioned())
	}
	if err := ew.Err(); err != nil {
		return fmt.Errorf("softwarelist: write failed: %w", err)
	}
	return nil
}

// ask runs a package manager's query. It reports the manager absent when its
// program is in none of the system's directories.
func ask(ctx context.Context, program string, args ...string) (output []byte, present bool, err error) {
	path, err := hostcmd.Find(program)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil, false, nil
	case err != nil:
		return nil, false, err
	}
	printed, err := hostcmd.Run(ctx, path, args...)
	if err != nil {
		return nil, true, fmt.Errorf("%s: %w", program, err)
	}
	return []byte(printed), true, nil
}
