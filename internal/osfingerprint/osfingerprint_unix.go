//go:build linux || darwin || freebsd || openbsd || netbsd

// internal/osfingerprint/osfingerprint_unix.go

package osfingerprint

import (
	"context"
	"fmt"
	"os"
	"runtime"
	"slices"
	"strings"

	"github.com/shirou/gopsutil/v4/host"
	"golang.org/x/sys/unix"

	"github.com/papa0four/orkowatch/internal/fspath"
	"github.com/papa0four/orkowatch/internal/hostcmd"
	"github.com/papa0four/orkowatch/internal/softwarelist"
)

// unameMachines names the machines uname reports as Go names their
// architectures: Linux and macOS say x86_64 where the BSDs say amd64, and
// Linux says aarch64 where the others say arm64.
var unameMachines = map[string]string{
	"x86_64":  "amd64",
	"amd64":   "amd64",
	"aarch64": "arm64",
	"arm64":   "arm64",
	"i386":    "386",
	"i686":    "386",
	"armv6l":  "arm",
	"armv7l":  "arm",
}

// baseProduct is the file of the product a SUSE host is installed as, a
// link to that product's file among those of its modules.
const baseProduct = "/etc/products.d/baseproduct"

// productPlatforms are the platforms whose installed product states the end
// of its life: SUSE Linux Enterprise Server and openSUSE Leap. openSUSE
// Tumbleweed's states none.
var productPlatforms = []string{"sles", "opensuse-leap"}

// platformInformation is the host's platform, family, and version, none of
// them as gopsutil reads them. On macOS gopsutil runs sw_vers found through
// PATH, with the caller's environment, and gives no error when it fails, so
// the platform is Darwin and platformDetails reads the release. On Linux
// linuxPlatform reads the release files at their fixed paths. On the BSDs
// gopsutil gives no error on OpenBSD and NetBSD when the system's name or
// release cannot be read, so they are what uname states.
func platformInformation() (platform, family, version string, err error) {
	switch runtime.GOOS {
	case OSDarwin:
		return OSDarwin, "", "", nil
	case OSLinux:
		return linuxPlatform(fspath.Host("/"))
	}
	platform, version, err = unameSystem(unix.Uname)
	return platform, "", version, err
}

// kernelVersion is the release of the running kernel: on the BSDs the
// release uname states, which is the system's own, and elsewhere as gopsutil
// reads it.
func kernelVersion() (string, error) {
	switch runtime.GOOS {
	case OSDarwin, OSLinux:
		return host.KernelVersion()
	}
	_, release, err := unameSystem(unix.Uname)
	return release, err
}

// unameSystem is the system's name and release as uname states them, in
// lower case, as a BSD's platform and version are held. uname reads both
// from the kernel and says when it cannot, which fails the fingerprint.
func unameSystem(uname func(*unix.Utsname) error) (name, release string, err error) {
	var u unix.Utsname
	if err := uname(&u); err != nil {
		return "", "", fmt.Errorf("osfingerprint: uname: %w", err)
	}
	return strings.ToLower(unix.ByteSliceToString(u.Sysname[:])), strings.ToLower(unix.ByteSliceToString(u.Release[:])), nil
}

// platformDetails reads the host's machine and adds what each system's
// identity holds beyond gopsutil's fields, which on macOS is the release and
// its build, whose read failing fails the fingerprint, on Linux the container
// the host is, where it is told as one, the WSL the host
// runs under and its package's version, where it runs under one, the
// repositories APT installs from,
// where APT manages the host, the releases its snaps list packages of, and on a SUSE host the end of its product's
// life, and on FreeBSD what its base system states of its release and patch
// level.
func platformDetails(o *OSInfo, family string) error {
	arch, err := nativeArchitecture()
	if err != nil {
		return err
	}
	o.Architecture = arch

	switch runtime.GOOS {
	case OSDarwin:
		o.AdditionalInfo["ProductName"] = "MacOS"
		release, build, err := macOSRelease(context.Background(), hostcmd.Run)
		if err != nil {
			return err
		}
		o.PlatformVersion, o.AdditionalInfo[BuildVersion] = release, build
	case OSLinux:
		o.AdditionalInfo["DistroFamily"] = family
		o.Container = ContainerOf(exists)
		if o.Container != nil {
			o.KernelBuild = KernelBuildOf(signatureAt(versionSignature))
		}
		o.WSL = WSLOf(o.KernelVersion, exists)
		o.WSL.ReadPackage(context.Background(), hostcmd.Run, o.Container)
		o.Repositories = RepositoriesOf(context.Background(), softwarelist.Repositories)
		o.Snaps = SnapReleasesOf(context.Background(), softwarelist.CarriedReleases)
		if slices.Contains(productPlatforms, o.Platform) {
			if end := productEndAt(baseProduct); end != "" {
				o.AdditionalInfo[ProductEndOfLife] = end
			}
		}
	case OSFreeBSD:
		o.AdditionalInfo["ProductName"] = "FreeBSD"
		o.FreeBSD = FreeBSDBaseOf(context.Background(), hostcmd.Run)
	default:
		o.AdditionalInfo["ProductName"] = "Unknown"
	}
	return nil
}

// versionSignature is the file an Ubuntu kernel states its build in.
const versionSignature = "/proc/version_signature"

// signatureAt is what the file at path holds, and nothing when it cannot be
// read, as on a kernel that states no signature.
func signatureAt(path string) string {
	text, err := os.ReadFile(path) // #nosec G304 -- the fixed path of the kernel's own signature, or a test's own
	if err != nil {
		return ""
	}
	return string(text)
}

// exists reports whether path does, one of the fixed paths WSLOf and
// ContainerOf ask of.
func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// productEndAt is the end of the product's life the file at path states,
// and empty when the file cannot be read or states none, which does not
// fail the fingerprint.
func productEndAt(path string) string {
	file, err := os.Open(path) // #nosec G304 -- the fixed path of the host's product file, or a test's own
	if err != nil {
		return ""
	}
	defer file.Close() //nolint:errcheck // a file opened to read; its close error changes nothing the fingerprint reports
	return productEnd(file)
}

// nativeArchitecture is the host's machine as uname reports it, which is the
// kernel's, not the build's. Under Rosetta, macOS reports an amd64 build's
// machine as x86_64, so an amd64 owatch there names amd64.
func nativeArchitecture() (string, error) {
	var u unix.Utsname
	if err := unix.Uname(&u); err != nil {
		return "", fmt.Errorf("osfingerprint: uname: %w", err)
	}
	return machineArchitecture(unix.ByteSliceToString(u.Machine[:]))
}

// machineArchitecture names machine as Go names its architecture, refusing
// one owatch does not name.
func machineArchitecture(machine string) (string, error) {
	arch, ok := unameMachines[machine]
	if !ok {
		return "", fmt.Errorf("osfingerprint: the host's machine %q is not one owatch names", machine)
	}
	return arch, nil
}
