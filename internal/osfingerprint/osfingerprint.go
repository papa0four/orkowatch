// internal/osfingerprint/osfingerprint.go

// Package osfingerprint reports host operating system identity: OS, platform,
// version, kernel, hostname, architecture, and platform-specific details. It
// owns both the serializable projection of that data and its text rendering,
// so structured and text output cannot drift apart.
package osfingerprint

import (
	"cmp"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/papa0four/orkowatch/internal/pkgversion"
	"github.com/papa0four/orkowatch/internal/render"
	"github.com/papa0four/orkowatch/internal/softwarelist"
)

// The places of a target's parts, in the order Target writes them: an
// operating system, a platform, a platform version, an architecture, and the
// kind of host it is among those of its system: the installation type of a
// Windows host, which names the product its updates are published for, and
// the kernel's release of a Linux host under WSL, which WSL is told by; and
// on Linux the releases the host's snaps list packages of, whose records the
// host needs beside those of its own release. targetParts is the most parts
// a target holds.
const (
	targetOS = iota
	targetPlatform
	targetVersion
	targetArchitecture
	targetKind
	targetSnaps
	targetParts
)

// A target names the releases of a host's snaps apart by snapReleaseSeparator,
// each its distribution and its release either side of snapReleaseOf.
// snapRelease is one of them, in the characters os-release allows each.
const (
	snapReleaseSeparator = ","
	snapReleaseOf        = ":"
)

var snapRelease = regexp.MustCompile(`^([a-z0-9._-]+):([a-z0-9._-]+)$`)

// InstallationType is the key of AdditionalInfo a Windows host states its
// installation type under: Client, Server, or Server Core.
const InstallationType = "InstallationType"

// displayVersion is the key of AdditionalInfo a Windows host states its
// release under, as 22H2.
const displayVersion = "DisplayVersion"

// windows10 is the product of a Windows 10 host.
const windows10 = "Windows 10"

// firstWindows11Build is the first build of Windows 11, which states itself
// as version 10.0 as Windows 10 does.
const firstWindows11Build = 22000

// The installation types a Windows host is taken for where it states none.
const (
	InstallationClient = "Client"
	InstallationServer = "Server"
)

// BuildVersion is the key of AdditionalInfo a macOS host states its build
// under, as sw_vers names and gives it.
const BuildVersion = "BuildVersion"

// The ends a phase of a release's support can be, as endoflife.date's record
// dates every release's: the end of its first phase, the end of the updates
// it gives every host, and the end of the phase that follows for those who
// take it, as an extended or paid support.
const (
	PhaseActive   = "active"
	PhaseSecurity = "security"
	PhaseExtended = "extended"
)

// ESUYears are the years of the Windows 10 ESU program, each with the
// activation ID Microsoft publishes for its license, as its page on enabling
// ESU states them, https://learn.microsoft.com/en-us/windows/whats-new/enable-extended-security-updates,
// and the day the year ends, as its lifecycle FAQ's table states it,
// https://learn.microsoft.com/en-us/lifecycle/faq/extended-security-updates.
// A license licenses one year, so whether a fix is one a host's ESU gives
// it is read from the year the fix was released in.
var ESUYears = []ESUYear{
	{Year: 1, ActivationID: "f520e45e-7413-4a34-a497-d2765967d094", Ends: "2026-10-13"},
	{Year: 2, ActivationID: "1043add5-23b1-4afb-9a0f-64343c8f3f8d", Ends: "2027-10-12"},
	{Year: 3, ActivationID: "83d49986-add3-41d7-ba33-87c7bfb5c0fb", Ends: "2028-10-10"},
}

// The commands a FreeBSD host's base system is read with, by the paths the
// base system installs them at, so no other program of the same name runs.
const (
	freebsdVersionPath = "/bin/freebsd-version"
	sysctlPath         = "/sbin/sysctl"
)

// swVersPath is the command a macOS host states its release and build with,
// by the path macOS installs it at, so no other program of the same name runs.
const swVersPath = "/usr/bin/sw_vers"

// The kernels a host under WSL runs, as WSL.Kernel holds them: Microsoft's
// own WSL 2 kernel, another a user set WSL 2 to run, and none, on WSL 1,
// which translates a kernel's calls and runs no Linux kernel.
const (
	WSLKernelMicrosoft = "microsoft"
	WSLKernelCustom    = "custom"
	WSLKernelNone      = "none"
)

// The signs a host under WSL shows whatever kernel it runs: the handler WSL
// registers to run Windows programs, on WSL 1 and WSL 2 alike unless a
// distribution's settings turn it off, and the directory WSL 2 keeps its
// sockets in.
const (
	wslInterop = "/proc/sys/fs/binfmt_misc/WSLInterop"
	wslRun     = "/run/WSL"
)

// ContainerDocker is the runtime of a container Docker started, as
// Container.Runtime holds it, and dockerEnv the file Docker puts at the root
// of every container it starts and no host has.
const (
	ContainerDocker = "docker"
	dockerEnv       = "/.dockerenv"
)

// KernelUbuntu is the distribution of a kernel Ubuntu builds, as
// KernelBuild.Distribution holds it and Ubuntu's kernel states it.
const KernelUbuntu = "Ubuntu"

// containerNames name each runtime as a report of the system names it.
var containerNames = map[string]string{ContainerDocker: "Docker"}

// wslinfoPath is the command a host under WSL states the WSL package's
// version with, by the path WSL installs it at, so no other program of the
// same name runs. WSL 2.0.4 added the command and 2.2.3 the flag.
const (
	wslinfoPath    = "/usr/bin/wslinfo"
	wslinfoVersion = "--wsl-version"
)

var (
	// wslMicrosoft is the release of a kernel Microsoft builds for WSL 2,
	// as every release of its WSL2-Linux-Kernel names one:
	// 6.18.58.1-microsoft-standard-WSL2, the upstream stable version it is
	// built on and Microsoft's revision of it, the four together being the
	// release Microsoft numbers its kernel by.
	wslMicrosoft = regexp.MustCompile(`^(([0-9]+\.[0-9]+\.[0-9]+)\.[0-9]+)-microsoft-standard-WSL2$`)

	// wslTranslated is the release WSL 1 states, 4.4.0-19041-Microsoft: a
	// fixed version and the build of Windows, and no kernel's.
	wslTranslated = regexp.MustCompile(`^4\.4\.0-[0-9]+-Microsoft$`)

	// ubuntuSignature is what an Ubuntu kernel states of itself: Ubuntu, the
	// version of its package, as 7.0.0-44.44 or 6.8.0-45.45~22.04.1, a
	// hyphen and its flavour, as generic or azure-fde, and the upstream
	// version it is built on.
	ubuntuSignature = regexp.MustCompile(`^Ubuntu ([0-9]+\.[0-9]+\.[0-9]+-[0-9]+\.[0-9]+[0-9A-Za-z.~+]*)-([a-z][a-z0-9-]*) ([0-9]+\.[0-9]+(?:\.[0-9]+)?)$`)

	// wslPackage is a version of the WSL package: three numbers as its
	// releases name it, 2.7.10, and four as wslinfo prints it, 3.0.5.0.
	wslPackage = regexp.MustCompile(`^[0-9]+(\.[0-9]+){2,3}$`)
)

// licensedStatus is the LicenseStatus Windows' licensing gives a product
// that is licensed, which slmgr.vbs /dlv shows as Licensed.
const licensedStatus = 1

// ProductEndOfLife is the key of AdditionalInfo a SUSE host states the end of
// its product's life under, as its installed product's own file gives it.
const ProductEndOfLife = "ProductEndOfLife"

// maxProduct bounds the file of a host's installed product. Those of SUSE
// Linux Enterprise Server 15 and openSUSE Leap held 3 to 4 KiB.
const maxProduct = 1 << 20

// The operating systems owatch runs on, as OS holds them: Go's names, which
// runtime.GOOS gives.
const (
	OSDarwin  = "darwin"
	OSFreeBSD = "freebsd"
	OSLinux   = "linux"
	OSNetBSD  = "netbsd"
	OSOpenBSD = "openbsd"
	OSWindows = "windows"
)

// supportedOS are the operating systems a target can name, as OS holds them.
var supportedOS = []string{OSDarwin, OSFreeBSD, OSLinux, OSNetBSD, OSOpenBSD, OSWindows}

// supportedArch are the architectures a host is named by, in Go's names. Each
// system's reading of its machine gives one of them, so a target written on
// one system is read alike on every other.
var supportedArch = []string{"386", "amd64", "arm", "arm64"}

type (
	// OSInfo holds operating system fingerprint details retrieved from the host.
	OSInfo struct {
		OS              string
		Platform        string
		PlatformVersion string
		KernelVersion   string
		Hostname        string
		Architecture    string
		AdditionalInfo  map[string]string // store any additional OS-Specific details

		// Kernels is nil when the kernel packages were not collected.
		Kernels *Kernels

		// Repositories is nil on a host APT does not manage.
		Repositories *Repositories

		// Snaps is nil on a host whose snaps name no release.
		Snaps *SnapReleases

		// ESU is nil on a host that is not Windows 10 version 22H2, the
		// version the Windows 10 ESU program covers.
		ESU *ESULicense

		// FreeBSD is nil on a host that is not FreeBSD.
		FreeBSD *FreeBSDBase

		// WSL is nil on a host that does not run under WSL.
		WSL *WSL

		// Container is nil on a host that is not told as a container.
		Container *Container

		// KernelBuild is nil on a host that is no container, and in a
		// container whose kernel does not state the package it is built as.
		KernelBuild *KernelBuild

		// Support is nil when the support of the release was not asked of
		// the datasets that state it.
		Support *Support
	}

	// Support is what the datasets a run holds state of the support of the
	// host's release: the release as endoflife.date names it, what the
	// vendor's own record says of its state, the vendor's page of its
	// releases, each phase of support in order, and what was read to say so,
	// as each dataset's report lines; or why nothing is stated.
	Support struct {
		Release    string   `json:"release,omitempty" yaml:"release,omitempty"`
		State      string   `json:"state,omitempty" yaml:"state,omitempty"`
		VendorPage string   `json:"vendor_page,omitempty" yaml:"vendor_page,omitempty"`
		Phases     []Phase  `json:"phases,omitempty" yaml:"phases,omitempty"`
		Datasets   []string `json:"datasets,omitempty" yaml:"datasets,omitempty"`
		NotStated  string   `json:"not_stated,omitempty" yaml:"not_stated,omitempty"`
	}

	// Phase is a phase of a release's support: its name in the product's
	// own words, which of the ends every release's support is read by it is,
	// where it is one, the date it ends, whether it had ended when the run
	// read it, the record the date is from, whether it is an estimate, the
	// vendor that gives it where it is not, and endoflife.date's date where
	// the vendor's own differs from it. Of lets what reads the support find
	// an end by what it is, whatever the product calls it.
	Phase struct {
		Name          string `json:"name" yaml:"name"`
		Of            string `json:"of,omitempty" yaml:"of,omitempty"`
		Ends          string `json:"ends" yaml:"ends"`
		Ended         bool   `json:"ended" yaml:"ended"`
		Source        string `json:"source" yaml:"source"`
		Estimate      bool   `json:"estimate" yaml:"estimate"`
		By            string `json:"by,omitempty" yaml:"by,omitempty"`
		EndOfLifeDate string `json:"endoflife_date,omitempty" yaml:"endoflife_date,omitempty"`
	}

	// Line is a labeled line of a report of the system.
	Line struct {
		Label, Value string
	}

	// SystemView is the serializable projection of an OSInfo with duplicate
	// host-identity fields collapsed, so JSON and YAML output carries exactly the
	// information WriteText renders as text. Platform is omitted when it equals OS,
	// KernelVersion when it equals PlatformVersion; PlatformVersion is the
	// always-present version anchor. This is the single structured shape for the
	// system block across every command, so audit and all serialize host identity
	// identically rather than each maintaining its own struct. Target is the
	// host named as another host's owatch data refresh --for takes it, with the
	// platform as the host reports it, so it carries Platform even where the
	// Platform field is omitted.
	SystemView struct {
		OS              string            `json:"os" yaml:"os"`
		Hostname        string            `json:"hostname" yaml:"hostname"`
		Platform        string            `json:"platform,omitempty" yaml:"platform,omitempty"`
		PlatformVersion string            `json:"platform_version" yaml:"platform_version"`
		KernelVersion   string            `json:"kernel_version,omitempty" yaml:"kernel_version,omitempty"`
		Architecture    string            `json:"architecture" yaml:"architecture"`
		Target          string            `json:"target,omitempty" yaml:"target,omitempty"`
		AdditionalInfo  map[string]string `json:"additional_info,omitempty" yaml:"additional_info,omitempty"`

		// NotRunning is how many of Kernels' packages install a kernel the
		// host does not run, as View counts them.
		NotRunning   int           `json:"kernels_not_running,omitempty" yaml:"kernels_not_running,omitempty"`
		Kernels      *Kernels      `json:"kernels,omitempty" yaml:"kernels,omitempty"`
		Repositories *Repositories `json:"package_repositories,omitempty" yaml:"package_repositories,omitempty"`
		Snaps        *SnapReleases `json:"snap_package_releases,omitempty" yaml:"snap_package_releases,omitempty"`
		ESU          *ESULicense   `json:"esu_license,omitempty" yaml:"esu_license,omitempty"`
		FreeBSD      *FreeBSDBase  `json:"freebsd_base,omitempty" yaml:"freebsd_base,omitempty"`
		WSL          *WSL          `json:"wsl,omitempty" yaml:"wsl,omitempty"`
		Container    *Container    `json:"container,omitempty" yaml:"container,omitempty"`
		KernelBuild  *KernelBuild  `json:"kernel_build,omitempty" yaml:"kernel_build,omitempty"`
		Support      *Support      `json:"support,omitempty" yaml:"support,omitempty"`
	}

	// Container is the container a Linux host is, by the runtime that
	// started it. A container runs its host's kernel, which no package of
	// its own installs.
	Container struct {
		Runtime string `json:"runtime" yaml:"runtime"`
	}

	// KernelBuild is what a Linux kernel states of the package it is built
	// as, which a container reads of its host's kernel where no package of
	// its own installs it: the distribution that built it, the version of
	// its package there, its flavour, which names the package among those
	// the distribution builds of one version, and the upstream version it
	// is built on.
	KernelBuild struct {
		Distribution string `json:"distribution" yaml:"distribution"`
		Version      string `json:"version" yaml:"version"`
		Flavour      string `json:"flavour" yaml:"flavour"`
		Upstream     string `json:"upstream" yaml:"upstream"`
	}

	// WSL is the Windows Subsystem for Linux a Linux host runs under, by the
	// kernel it runs there, one of the WSLKernel names, and, for Microsoft's
	// own, the upstream version it is built on, which the kernel's CVEs are
	// published by, and the release Microsoft numbers it by, which
	// Microsoft's own CVEs of it are fixed by. Package is the version of the
	// WSL package the host runs under, as wslinfo states it, or
	// PackageNotRead why it was not read; a host named by a target states
	// neither.
	WSL struct {
		Kernel         string `json:"kernel" yaml:"kernel"`
		Upstream       string `json:"upstream,omitempty" yaml:"upstream,omitempty"`
		Release        string `json:"release,omitempty" yaml:"release,omitempty"`
		Package        string `json:"package,omitempty" yaml:"package,omitempty"`
		PackageNotRead string `json:"package_not_read,omitempty" yaml:"package_not_read,omitempty"`
	}

	// Kernels is the installed packages that install a Linux kernel, the
	// running one among them, or why they could not be read.
	Kernels struct {
		Installed []softwarelist.SoftwareEntry `json:"installed,omitempty" yaml:"installed,omitempty"`
		NotRead   string                       `json:"not_read,omitempty" yaml:"not_read,omitempty"`
	}

	// ESULicense is the years of the Windows 10 ESU program whose license
	// Windows' licensing states is licensed on the host, or why it could not
	// be read. A fix released in a year the host holds the license of is one
	// its updates give it.
	ESULicense struct {
		Licensed []int  `json:"licensed,omitempty" yaml:"licensed,omitempty"`
		NotRead  string `json:"not_read,omitempty" yaml:"not_read,omitempty"`
	}

	// ESUYear is a year of the Windows 10 ESU program: its number, the
	// activation ID of its license, and the last day it gives updates.
	ESUYear struct {
		Year         int
		ActivationID string
		Ends         string
	}

	// FreeBSDBase is what a FreeBSD host's base system states of its release
	// and patch level, as freebsd-version gives them: of the installed
	// userland, of the kernel it runs, and of the kernel installed for its
	// next boot, which differ until a host whose kernel was updated reboots;
	// whether the host is a jail, which sees no kernel of its own; or why
	// they could not be read. Packages are the packages it is installed as
	// on a host whose base system is installed as packages, read from the
	// run's inventory, or why the inventory could not be read.
	FreeBSDBase struct {
		Userland        string                       `json:"userland,omitempty" yaml:"userland,omitempty"`
		KernelRunning   string                       `json:"kernel_running,omitempty" yaml:"kernel_running,omitempty"`
		KernelInstalled string                       `json:"kernel_installed,omitempty" yaml:"kernel_installed,omitempty"`
		Jailed          bool                         `json:"jailed,omitempty" yaml:"jailed,omitempty"`
		NotRead         string                       `json:"not_read,omitempty" yaml:"not_read,omitempty"`
		Packages        []softwarelist.SoftwareEntry `json:"packages,omitempty" yaml:"packages,omitempty"`
		PackagesNotRead string                       `json:"packages_not_read,omitempty" yaml:"packages_not_read,omitempty"`
	}

	// Repositories is the repositories APT installs binary packages from,
	// as it states them, or why it could not be asked. A dataset whose
	// fixes only some archives give reads whether the host's repositories
	// carry them from here.
	Repositories struct {
		Listed  []softwarelist.Repository `json:"listed,omitempty" yaml:"listed,omitempty"`
		NotRead string                    `json:"not_read,omitempty" yaml:"not_read,omitempty"`
	}

	// SnapReleases is the releases the host's snaps list packages of, or
	// why the snaps could not be read. The records of those releases are
	// what judge the packages inside the snaps.
	SnapReleases struct {
		Listed  []softwarelist.Release `json:"listed,omitempty" yaml:"listed,omitempty"`
		NotRead string                 `json:"not_read,omitempty" yaml:"not_read,omitempty"`
	}
)

// DistinctPlatform returns Platform when it differs from OS, and the empty
// string when they are equal. A caller renders the Platform line only when
// this returns non-empty. OS is the anchor because it is the more general,
// always-meaningful identifier; Platform is the refinement worth showing only
// when it adds information. On darwin the two are identical, so Platform is
// omitted.
func (o *OSInfo) DistinctPlatform() string {
	if o.Platform == o.OS {
		return ""
	}
	return o.Platform
}

// DistinctKernelVersion returns KernelVersion when it differs from
// PlatformVersion, and the empty string when they are equal. A caller renders
// the platform version unconditionally and renders a kernel line only when
// this returns non-empty. PlatformVersion is the anchor: on Windows it and
// KernelVersion are the same build string, and "version" describes that string
// more truthfully than "kernel version," which carries a distinct meaning only
// on Linux where the kernel is versioned separately from the platform. On
// those systems the two differ and both lines appear.
func (o *OSInfo) DistinctKernelVersion() string {
	if o.KernelVersion == o.PlatformVersion {
		return ""
	}
	return o.KernelVersion
}

// RunningKernel is the release of the kernel the host runs, as the units of
// its system name a kernel: on FreeBSD as freebsd-version -r gives it, where
// its base system was read, and as KernelVersion holds it otherwise.
func (o *OSInfo) RunningKernel() string {
	if o.FreeBSD != nil && o.FreeBSD.NotRead == "" {
		return o.FreeBSD.KernelRunning
	}
	return o.KernelVersion
}

// Installation is the installation type a Windows host states. One that
// states none is taken by its platform's name: Server where that names a
// server, and Client otherwise. Every dataset that tells Windows Server from
// Windows reads it here, so each tells them alike.
func (o *OSInfo) Installation() string {
	switch stated := o.AdditionalInfo[InstallationType]; {
	case stated != "":
		return stated
	case strings.Contains(o.Platform, InstallationServer):
		return InstallationServer
	}
	return InstallationClient
}

// WindowsRelease is the product a Windows host runs, as Windows 11 or Windows
// Server 2022, and the release of it the host states, as 24H2. Each is empty
// where the host does not state it: a server's product is read from its
// platform's name, and no release before 20H2 states itself.
func (o *OSInfo) WindowsRelease() (product, release string) {
	parts := strings.Split(o.PlatformVersion, ".")
	if len(parts) < 3 || parts[0] != "10" || parts[1] != "0" {
		return "", ""
	}
	build, err := strconv.Atoi(parts[2])
	if err != nil {
		return "", ""
	}
	release = o.AdditionalInfo[displayVersion]
	switch {
	case strings.Contains(o.Installation(), InstallationServer):
		_, after, _ := strings.Cut(o.Platform, InstallationServer+" ")
		year, _, _ := strings.Cut(after, " ")
		if _, err := strconv.Atoi(year); err != nil {
			return "", release
		}
		return "Windows " + InstallationServer + " " + year, release
	case build < firstWindows11Build:
		return windows10, release
	}
	return "Windows 11", release
}

// Target returns o named as os/platform/version/architecture, and after them
// on Windows the installation type the host states, on Linux under WSL the
// release of its kernel, and in a container the build its kernel states,
// and after that on Linux the releases its snaps list packages of, with
// trailing empty parts dropped, so that
// ParseTarget on another host reads back the
// fields a dataset decides by as this host reports them. It returns the empty
// string when o cannot be named that way: an operating system or architecture
// a target cannot name, a part that holds a slash, or a release of its
// snaps that would not read back.
func (o *OSInfo) Target() string {
	var named [targetParts]string
	named[targetOS], named[targetPlatform], named[targetVersion] = o.OS, o.Platform, o.PlatformVersion
	named[targetArchitecture], named[targetKind] = o.Architecture, o.AdditionalInfo[InstallationType]
	switch {
	case o.OS == OSLinux && o.WSL != nil:
		named[targetKind] = o.KernelVersion
	case o.OS == OSLinux && o.KernelBuild != nil:
		named[targetKind] = o.KernelBuild.Signature()
	}
	if o.OS == OSLinux && o.Snaps != nil {
		releases := make([]string, len(o.Snaps.Listed))
		for i, r := range o.Snaps.Listed {
			if releases[i] = r.Distribution + snapReleaseOf + r.Release; !snapRelease.MatchString(releases[i]) {
				return ""
			}
		}
		named[targetSnaps] = strings.Join(releases, snapReleaseSeparator)
	}
	parts := named[:]
	if !slices.Contains(supportedOS, o.OS) || (o.Architecture != "" && !slices.Contains(supportedArch, o.Architecture)) ||
		slices.ContainsFunc(parts, func(p string) bool { return strings.Contains(p, "/") }) {
		return ""
	}
	for parts[len(parts)-1] == "" {
		parts = parts[:len(parts)-1]
	}
	return strings.Join(parts, "/")
}

// ParseTarget reads a target as Target writes it, os/platform/version/architecture
// and on Windows the installation type, on Linux under WSL the kernel's
// release, or in a container the build its kernel states, then on Linux the
// releases its snaps list packages of, or the shorter
// forms that leave the later parts out. The operating
// system and architecture are read in any case. The platform, version, and
// installation type are kept as given, since a dataset compares them with
// what the named host reports. A Linux host named with the build a kernel
// states is one whose kernel states it, as a container's; one named with a
// kernel's release is one under WSL, read as WSLOf tells that release. A host of any other system
// states neither, so a fifth part there is refused, as a sixth is on a
// system that is not Linux and one that names no releases.
func ParseTarget(value string) (*OSInfo, error) {
	parts := strings.Split(value, "/")
	if len(parts) < targetParts {
		parts = append(parts, make([]string, targetParts-len(parts))...)
	}
	system, arch, kind := strings.ToLower(parts[targetOS]), strings.ToLower(parts[targetArchitecture]), parts[targetKind]
	snaps, named := snapReleasesOf(parts[targetSnaps])
	if len(parts) > targetParts || !slices.Contains(supportedOS, system) || (arch != "" && !slices.Contains(supportedArch, arch)) ||
		(kind != "" && system != OSWindows && system != OSLinux) || !named || (snaps != nil && system != OSLinux) {
		return nil, fmt.Errorf("%q does not name a host: give it as owatch osinfo prints Target there, os/platform/version/architecture and on Windows the installation type, on Linux under WSL the kernel's release, or in a container the build its kernel states, and then on Linux the releases its snaps list packages of, where os is one of %s and architecture one of %s",
			value, strings.Join(supportedOS, ", "), strings.Join(supportedArch, ", "))
	}
	host := &OSInfo{OS: system, Platform: parts[targetPlatform], PlatformVersion: parts[targetVersion], Architecture: arch, Snaps: snaps}
	switch {
	case kind == "":
	case system == OSWindows:
		host.AdditionalInfo = map[string]string{InstallationType: kind}
	case KernelBuildOf(kind) != nil:
		host.KernelBuild = KernelBuildOf(kind)
	default:
		host.KernelVersion = kind
		host.WSL = WSLOf(kind, func(string) bool { return true })
	}
	return host, nil
}

// snapReleasesOf reads the part of a target that names the releases a host's
// snaps list packages of, as Target writes it. An empty part names none, and
// named is false for one that is not of that form.
func snapReleasesOf(part string) (snaps *SnapReleases, named bool) {
	if part == "" {
		return nil, true
	}
	snaps = &SnapReleases{}
	for _, release := range strings.Split(part, snapReleaseSeparator) {
		of := snapRelease.FindStringSubmatch(release)
		if of == nil {
			return nil, false
		}
		snaps.Listed = append(snaps.Listed, softwarelist.Release{Distribution: of[1], Release: of[2]})
	}
	return snaps, true
}

// GetOSFingerprint reads the running host's identity. It reads only the
// fields owatch reports, rather than gopsutil's whole host record, whose boot
// time, process count, and other reads would each fail the fingerprint on a
// host where they cannot be read. What gopsutil cannot read exactly is read by
// platformInformation, kernelVersion, and platformDetails, which each build
// of owatch defines for the systems it runs on.
func GetOSFingerprint(ctx context.Context) (*OSInfo, error) {
	hostname, err := os.Hostname()
	if err != nil {
		return nil, fmt.Errorf("osfingerprint: hostname: %w", err)
	}
	platform, family, version, err := platformInformation(ctx)
	if err != nil {
		return nil, fmt.Errorf("osfingerprint: platform: %w", err)
	}
	kernel, err := kernelVersion()
	if err != nil {
		return nil, fmt.Errorf("osfingerprint: kernel version: %w", err)
	}

	osInfo := &OSInfo{
		OS:              runtime.GOOS,
		Platform:        platform,
		PlatformVersion: version,
		KernelVersion:   kernel,
		Hostname:        hostname,
		AdditionalInfo:  make(map[string]string),
	}
	if err := platformDetails(ctx, osInfo, family); err != nil {
		return nil, err
	}
	return osInfo, nil
}

// productEnd is the end of a product's life as file, the file of a host's
// installed product, states it for the product itself: the date in the
// endoflife element of its root, and not one a product it is built on
// states. It is empty when the file states none, or anything that is no
// date.
func productEnd(file io.Reader) string {
	var product struct {
		EndOfLife string `xml:"endoflife"`
	}
	if err := xml.NewDecoder(io.LimitReader(file, maxProduct)).Decode(&product); err != nil {
		return ""
	}
	end := strings.TrimSpace(product.EndOfLife)
	if _, err := time.Parse(time.DateOnly, end); err != nil {
		return ""
	}
	return end
}

// WriteViewText writes v's fields to w as labeled lines in fixed order. The
// Platform and Kernel lines are omitted when the view omits them, which
// View does where they duplicate OS and the platform version; see
// DistinctPlatform and DistinctKernelVersion, which own that rule so every
// renderer inherits it identically. AdditionalInfo keys are sorted before
// writing so output is deterministic -- Go map iteration order is randomized
// and would otherwise produce nondeterministic diffs in reports and tests.
// What is stated of the support of the release closes the lines. It renders
// from the projection a saved report carries, so a live run and a saved
// report show the same text.
func WriteViewText(w io.Writer, v SystemView) error {
	lines := []Line{{"OS", v.OS}, {"Hostname", v.Hostname}}
	stated := func(label, value string) {
		if value != "" {
			lines = append(lines, Line{label, value})
		}
	}
	stated("Platform", v.Platform)
	lines = append(lines, Line{"Version", v.PlatformVersion})
	stated("Kernel", v.KernelVersion)
	stated("Kernel package", v.KernelPackage())
	if kernels, read := v.KernelsNotRunning(), v.Kernels != nil && v.Kernels.NotRead == ""; read {
		lines = append(lines, Line{"Kernels installed, not running", strconv.Itoa(len(kernels))})
	}
	for _, kernel := range v.KernelsNotRunning() {
		lines = append(lines, Line{"Kernel installed, not running", kernel})
	}
	stated("Kernel awaiting a restart", v.KernelAwaitingRestart())
	lines = append(lines, Line{"Architecture", v.Architecture})
	stated("Target", v.Target)

	keys := make([]string, 0, len(v.AdditionalInfo))
	for key := range v.AdditionalInfo {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		lines = append(lines, Line{key, v.AdditionalInfo[key]})
	}
	lines = append(lines, v.FreeBSD.Lines("Userland", "Kernel running", "Kernel installed", "Base system packages", "FreeBSD base system")...)
	lines = append(lines, v.Container.Lines("Container")...)
	lines = append(lines, v.KernelBuild.Lines("Kernel build")...)
	lines = append(lines, v.WSL.Lines("WSL", "WSL package")...)
	lines = append(lines, v.Repositories.Lines("Package repository", "Package repositories")...)
	lines = append(lines, v.Snaps.Lines("Snap packages of")...)
	lines = append(lines, v.ESU.Lines("Extended Security Updates")...)
	lines = append(lines, v.Support.Lines("Release", "Release support", "Vendor's lifecycle page")...)

	ew := render.NewErrWriter(w)
	for _, l := range lines {
		ew.Printf("%s: %s\n", l.Label, l.Value)
	}
	if err := ew.Err(); err != nil {
		return fmt.Errorf("osfingerprint: write failed: %w", err)
	}
	return nil
}

// View returns o's serializable projection with the duplicate fields collapsed
// through DistinctPlatform and DistinctKernelVersion, the same rule WriteText
// renders, so a caller's structured output cannot drift from its text output.
// The omitempty tags on Platform and KernelVersion turn the methods' empty
// return into an omitted field, matching WriteText skipping those lines.
func (o *OSInfo) View() SystemView {
	v := SystemView{
		OS:              o.OS,
		Hostname:        o.Hostname,
		Platform:        o.DistinctPlatform(),
		PlatformVersion: o.PlatformVersion,
		KernelVersion:   o.DistinctKernelVersion(),
		Architecture:    o.Architecture,
		Target:          o.Target(),
		AdditionalInfo:  o.AdditionalInfo,
		Kernels:         o.Kernels,
		Repositories:    o.Repositories,
		Snaps:           o.Snaps,
		ESU:             o.ESU,
		FreeBSD:         o.FreeBSD,
		WSL:             o.WSL,
		Container:       o.Container,
		KernelBuild:     o.KernelBuild,
		Support:         o.Support,
	}
	v.NotRunning = len(v.KernelsNotRunning())
	return v
}

// Host is the system v projects, read back as View collapsed it: Platform
// is OS, and KernelVersion the platform version, where v omits them, since
// View omits each only when it equals the field it duplicates. It carries
// every fact of the system v holds, so a dataset that reads one judges the
// system v names.
func (v SystemView) Host() *OSInfo {
	return &OSInfo{
		OS:              v.OS,
		Platform:        cmp.Or(v.Platform, v.OS),
		PlatformVersion: v.PlatformVersion,
		KernelVersion:   cmp.Or(v.KernelVersion, v.PlatformVersion),
		Hostname:        v.Hostname,
		Architecture:    v.Architecture,
		AdditionalInfo:  maps.Clone(v.AdditionalInfo),
		Kernels:         v.Kernels,
		Repositories:    v.Repositories,
		Snaps:           v.Snaps,
		ESU:             v.ESU,
		FreeBSD:         v.FreeBSD,
		WSL:             v.WSL,
		Container:       v.Container,
		KernelBuild:     v.KernelBuild,
		Support:         v.Support,
	}
}

// WSLOf is the WSL a Linux host whose kernel states release runs under, and
// nil for a host that shows no sign of it, exists reporting whether a path
// does: Microsoft's own WSL 2 kernel and WSL 1 are told by the release, and
// any other kernel on a host that shows WSL's signs is a custom one. A
// custom kernel of another name on a distribution whose settings turn the
// handler off shows no sign, and is not told from a host that is not WSL's.
func WSLOf(release string, exists func(path string) bool) *WSL {
	if m := wslMicrosoft.FindStringSubmatch(release); m != nil {
		return &WSL{Kernel: WSLKernelMicrosoft, Upstream: m[2], Release: m[1]}
	}
	if wslTranslated.MatchString(release) {
		return &WSL{Kernel: WSLKernelNone}
	}
	if exists(wslInterop) || exists(wslRun) {
		return &WSL{Kernel: WSLKernelCustom}
	}
	return nil
}

// ContainerOf is the container a Linux host is, and nil for a host that
// shows no sign of one, exists reporting whether a path does: a container
// Docker started holds Docker's file at its root. A container of a runtime
// that leaves no such file is not told from a host that is none.
func ContainerOf(exists func(path string) bool) *Container {
	if exists(dockerEnv) {
		return &Container{Runtime: ContainerDocker}
	}
	return nil
}

// Lines are c as a report of the system states it, on one line labeled
// label: the runtime, and that a container runs its host's kernel; none on a
// host that is not told as a container.
func (c *Container) Lines(label string) []Line {
	if c == nil {
		return nil
	}
	return []Line{{label, cmp.Or(containerNames[c.Runtime], c.Runtime) + ", which runs its host's kernel"}}
}

// KernelBuildOf is what signature, the text an Ubuntu kernel states of
// itself in /proc/version_signature, says of its build, as Ubuntu
// 7.0.0-44.44-generic 7.0.14: the distribution, its package's version, which
// holds one hyphen, before its ABI number, its flavour, and the upstream
// version it is built on. It is nil for any other text, as that of a kernel
// no such file is read of.
func KernelBuildOf(signature string) *KernelBuild {
	m := ubuntuSignature.FindStringSubmatch(strings.TrimSpace(signature))
	if m == nil {
		return nil
	}
	return &KernelBuild{Distribution: KernelUbuntu, Version: m[1], Flavour: m[2], Upstream: m[3]}
}

// Signature is b as the kernel states it, which KernelBuildOf reads back.
func (b *KernelBuild) Signature() string {
	return b.Distribution + " " + b.Version + "-" + b.Flavour + " " + b.Upstream
}

// Lines are b as a report of the system states it, on one line labeled
// label: the distribution, its package's version, its flavour, and the
// upstream version; none on a host whose kernel states no build.
func (b *KernelBuild) Lines(label string) []Line {
	if b == nil {
		return nil
	}
	return []Line{{label, b.Distribution + " " + b.Version + ", flavour " + b.Flavour + ", built on Linux " + b.Upstream}}
}

// ReadPackage reads the version of the WSL package w's host runs under, run
// giving what a fixed command printed: what wslinfo states, or why it was
// not read, which does not fail the fingerprint. A wslinfo that is not
// there is one container does not see, where the host is a container, and
// one the WSL does not have otherwise. It reads nothing of a host that does
// not run under WSL.
func (w *WSL) ReadPackage(ctx context.Context, run func(ctx context.Context, name string, args ...string) (string, error), container *Container) {
	if w == nil {
		return
	}
	printed, err := run(ctx, wslinfoPath, wslinfoVersion)
	version := strings.TrimSpace(printed)
	switch {
	case errors.Is(err, fs.ErrNotExist) && container != nil:
		w.PackageNotRead = "a container does not see its host's wslinfo"
	case errors.Is(err, fs.ErrNotExist):
		w.PackageNotRead = "this WSL has no wslinfo, which WSL 2.0.4 added"
	case err != nil || !wslPackage.MatchString(version):
		w.PackageNotRead = "its wslinfo does not state the package's version, which WSL 2.2.3 added"
	default:
		w.Package = version
	}
}

// Lines are w as a report of the system states it: on one line labeled
// label, the version of WSL and the kernel the host runs under it, then, on
// one labeled pkg, the version of the WSL package or why it was not read,
// where the host states either; none on a host that does not run under WSL.
func (w *WSL) Lines(label, pkg string) []Line {
	if w == nil {
		return nil
	}
	lines := []Line{{label, "version 2, a custom kernel"}}
	switch w.Kernel {
	case WSLKernelMicrosoft:
		lines[0].Value = "version 2, Microsoft's kernel, built on Linux " + w.Upstream
	case WSLKernelNone:
		lines[0].Value = "version 1, which runs no Linux kernel"
	}
	switch {
	case w.PackageNotRead != "":
		lines = append(lines, Line{pkg, "not read: " + w.PackageNotRead})
	case w.Package != "":
		lines = append(lines, Line{pkg, w.Package})
	}
	return lines
}

// Lines are r as a report of the system states it: each repository on a
// line labeled one, or one line labeled all that says APT holds the data of
// none, until apt-get update fetches it, or why APT could not be asked; none
// on a host APT does not manage.
func (r *Repositories) Lines(one, all string) []Line {
	switch {
	case r == nil:
		return nil
	case r.NotRead != "":
		return []Line{{all, "not read: " + r.NotRead}}
	case len(r.Listed) == 0:
		return []Line{{all, "none whose data APT holds; apt-get update fetches it"}}
	}
	lines := make([]Line, 0, len(r.Listed))
	for _, repo := range r.Listed {
		lines = append(lines, Line{one, repo.String()})
	}
	return lines
}

// Lines are s as a report of the system states it: each release the host's
// snaps list packages of on a line labeled label, or one saying why the
// snaps could not be read; none on a host whose snaps name no release.
func (s *SnapReleases) Lines(label string) []Line {
	switch {
	case s == nil:
		return nil
	case s.NotRead != "":
		return []Line{{label, "not read: " + s.NotRead}}
	}
	lines := make([]Line, 0, len(s.Listed))
	for _, release := range s.Listed {
		lines = append(lines, Line{label, release.String()})
	}
	return lines
}

// Lines are e as a report of the system states it, on one line labeled
// label: the years licensed, that none is, or why the license could not be
// read; none on a host the program does not cover.
func (e *ESULicense) Lines(label string) []Line {
	switch {
	case e == nil:
		return nil
	case e.NotRead != "":
		return []Line{{label, "not read: " + e.NotRead}}
	case len(e.Licensed) == 0:
		return []Line{{label, "none licensed"}}
	case len(e.Licensed) == 1:
		return []Line{{label, "licensed for year " + strconv.Itoa(e.Licensed[0])}}
	}
	years := make([]string, len(e.Licensed))
	for i, y := range e.Licensed {
		years[i] = strconv.Itoa(y)
	}
	last := len(years) - 1
	joined := strings.Join(years[:last], ", ") + " and " + years[last]
	if last > 1 {
		joined = strings.Join(years[:last], ", ") + ", and " + years[last]
	}
	return []Line{{label, "licensed for years " + joined}}
}

// ESULicenseOf is the host's license of each year of ESUYears as status
// gives it, the licensing status of the product of an activation ID and
// whether the host holds that product: the years whose product is
// licensed, or why one could not be read, which does not fail the
// fingerprint.
func ESULicenseOf(status func(activationID string) (uint32, bool, error)) *ESULicense {
	license := &ESULicense{}
	for _, y := range ESUYears {
		got, held, err := status(y.ActivationID)
		if err != nil {
			return &ESULicense{NotRead: err.Error()}
		}
		if held && got == licensedStatus {
			license.Licensed = append(license.Licensed, y.Year)
		}
	}
	return license
}

// FreeBSDBaseOf is the host's base system as run states it, run giving
// what a fixed command printed: whether the host is a jail, and the
// versions freebsd-version gives of the userland, the running kernel, and,
// outside a jail, the installed kernel, as pkg's base audit reads them. A
// read that fails is why none was read, which does not fail the fingerprint.
func FreeBSDBaseOf(ctx context.Context, run func(ctx context.Context, name string, args ...string) (string, error)) *FreeBSDBase {
	jailed, err := run(ctx, sysctlPath, "-n", "security.jail.jailed")
	if err != nil {
		return &FreeBSDBase{NotRead: "sysctl security.jail.jailed: " + err.Error()}
	}
	jailed = strings.TrimSpace(jailed)
	if jailed != "0" && jailed != "1" {
		return &FreeBSDBase{NotRead: fmt.Sprintf("sysctl security.jail.jailed printed %q, which is neither 0 nor 1", jailed)}
	}
	base := &FreeBSDBase{Jailed: jailed == "1"}
	reads := []struct {
		flag string
		into *string
	}{{"-u", &base.Userland}, {"-r", &base.KernelRunning}, {"-k", &base.KernelInstalled}}
	for _, r := range reads {
		if r.flag == "-k" && base.Jailed {
			continue
		}
		version, err := run(ctx, freebsdVersionPath, r.flag)
		if err != nil {
			return &FreeBSDBase{NotRead: "freebsd-version " + r.flag + ": " + err.Error()}
		}
		*r.into = strings.TrimSpace(version)
		if *r.into == "" {
			return &FreeBSDBase{NotRead: "freebsd-version " + r.flag + " printed nothing"}
		}
	}
	return base
}

// macOSRelease is the release and build of macOS that sw_vers states, run
// giving what a fixed command printed. A run that fails, or prints other than
// one value, is an error that says so, since the release decides what the
// host is matched as.
func macOSRelease(ctx context.Context, run func(ctx context.Context, name string, args ...string) (string, error)) (release, build string, err error) {
	reads := []struct {
		flag string
		into *string
	}{{"-productVersion", &release}, {"-buildVersion", &build}}
	for _, r := range reads {
		printed, err := run(ctx, swVersPath, r.flag)
		if err != nil {
			return "", "", fmt.Errorf("osfingerprint: %s %s: %w", swVersPath, r.flag, err)
		}
		switch values := strings.Fields(printed); len(values) {
		case 0:
			return "", "", fmt.Errorf("osfingerprint: %s %s printed nothing", swVersPath, r.flag)
		case 1:
			*r.into = values[0]
		default:
			return "", "", fmt.Errorf("osfingerprint: %s %s printed %q, which is not one value", swVersPath, r.flag, strings.TrimSpace(printed))
		}
	}
	return release, build, nil
}

// Lines are b as a report of the system states it: the userland, the
// running kernel, and the installed kernel, each on a line under its label,
// the installed kernel as not seen in a jail, or one line under all saying
// why they could not be read; then, under packages, how many packages the
// base system is installed as, where it is installed as any, or why the
// inventory could not be read; none on a host that is not FreeBSD.
func (b *FreeBSDBase) Lines(userland, running, installed, packages, all string) []Line {
	if b == nil {
		return nil
	}
	lines := []Line{{userland, b.Userland}, {running, b.KernelRunning}, {installed, b.KernelInstalled}}
	switch {
	case b.NotRead != "":
		lines = []Line{{all, "not read: " + b.NotRead}}
	case b.Jailed:
		lines[2].Value = "not seen in a jail"
	}
	switch {
	case b.PackagesNotRead != "":
		lines = append(lines, Line{packages, "not read: " + b.PackagesNotRead})
	case len(b.Packages) > 0:
		lines = append(lines, Line{packages, strconv.Itoa(len(b.Packages))})
	}
	return lines
}

// PackageLines are b's packages, each as its name and version, as the
// results browser lists them.
func (b *FreeBSDBase) PackageLines() []string {
	if b == nil {
		return nil
	}
	lines := make([]string, len(b.Packages))
	for i, p := range b.Packages {
		lines[i] = p.Name + " " + p.Version
	}
	return lines
}

// RepositoriesOf is what ask gives of the host's repositories as a
// fingerprint holds them: none where APT is absent, and why where it could
// not be asked, which does not fail the fingerprint.
func RepositoriesOf(ctx context.Context, ask func(context.Context) ([]softwarelist.Repository, bool, error)) *Repositories {
	listed, present, err := ask(ctx)
	switch {
	case err != nil:
		return &Repositories{NotRead: err.Error()}
	case !present:
		return nil
	}
	return &Repositories{Listed: listed}
}

// SnapReleasesOf is what ask gives of the releases the host's snaps list
// packages of as a fingerprint holds them: none where snapd is absent or no
// snap names a release, and why where the snaps could not be read, which
// does not fail the fingerprint.
func SnapReleasesOf(ctx context.Context, ask func(context.Context) ([]softwarelist.Release, bool, error)) *SnapReleases {
	listed, _, err := ask(ctx)
	switch {
	case err != nil:
		return &SnapReleases{NotRead: err.Error()}
	case len(listed) == 0:
		return nil
	}
	return &SnapReleases{Listed: listed}
}

// Lines are what a report of the system says of the support of its release:
// the release under the label release, with the state its vendor's record
// gives it, then a line each phase under the phase's own name, saying when it
// ended or ends and whether the date is an estimate or whose it is, then,
// under the label page, the vendor's page where any date is an estimate; or,
// under the label support, why nothing is stated. A system whose support was
// not asked has none.
func (s *Support) Lines(release, support, page string) []Line {
	switch {
	case s == nil:
		return nil
	case s.NotStated != "":
		return []Line{{support, "not stated: " + s.NotStated}}
	}
	named := s.Release
	if s.State != "" {
		named += ", " + s.State
	}
	lines := []Line{{release, named}}
	estimated := false
	for _, p := range s.Phases {
		lines = append(lines, Line{p.Name, p.Text()})
		estimated = estimated || p.Estimate
	}
	if estimated && s.VendorPage != "" {
		lines = append(lines, Line{page, s.VendorPage})
	}
	return lines
}

// Text is when the phase ended or ends, and that the date is an estimate or
// which vendor gives it, with the estimate where the vendor's date differs
// from it.
func (p Phase) Text() string {
	when, from := "ends ", "estimate"
	if p.Ended {
		when = "ended "
	}
	if !p.Estimate {
		from = "from " + p.By
	}
	if p.EndOfLifeDate != "" {
		from += "; estimate was " + p.EndOfLifeDate
	}
	return when + p.Ends + " (" + from + ")"
}

// KernelPackage is the installed package that installs the kernel v runs, with
// its version, or why none is named; it is empty when the kernel packages were
// not collected.
func (v SystemView) KernelPackage() string {
	switch {
	case v.Kernels == nil:
		return ""
	case v.Kernels.NotRead != "":
		return "not read: " + v.Kernels.NotRead
	}
	running := softwarelist.Running(v.Kernels.Installed, v.KernelVersion)
	if len(running) == 0 {
		return "none: no installed package installs the running kernel"
	}
	named := make([]string, 0, len(running))
	for _, e := range running {
		named = append(named, e.Name+" "+e.Version)
	}
	return strings.Join(named, ", ")
}

// KernelsNotRunning is each installed package that installs a kernel v does
// not run, with its version and the kernel's release.
func (v SystemView) KernelsNotRunning() []string {
	if v.Kernels == nil {
		return nil
	}
	var named []string
	for _, e := range v.Kernels.Installed {
		if e.Kernel != v.KernelVersion {
			named = append(named, e.Name+" "+e.Version+" ("+e.Kernel+")")
		}
	}
	return named
}

// KernelAwaitingRestart is the installed package that installs the newest
// kernel above the one v runs, among those its manager's records name as the
// running kernel's package is named, or empty when none is above it or the
// order cannot be told: the running kernel's package is not known, or its
// manager's version order is not.
func (v SystemView) KernelAwaitingRestart() string {
	if v.Kernels == nil {
		return ""
	}
	running := softwarelist.Running(v.Kernels.Installed, v.KernelVersion)
	if len(running) == 0 {
		return ""
	}
	name, version := running[0].Named()
	compare, ok := pkgversion.For(running[0].Manager)
	if !ok {
		return ""
	}
	held := map[string]softwarelist.SoftwareEntry{}
	var versions []string
	for _, e := range v.Kernels.Installed {
		if n, ver := e.Named(); e.Manager == running[0].Manager && n == name && e.Kernel != v.KernelVersion {
			held[ver] = e
			versions = append(versions, ver)
		}
	}
	newer, ok := held[pkgversion.Newest(compare, version, versions)]
	if !ok {
		return ""
	}
	return newer.Name + " " + newer.Version + " (" + newer.Kernel + ")"
}
