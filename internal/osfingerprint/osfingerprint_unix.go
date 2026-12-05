//go:build linux || darwin || freebsd || openbsd || netbsd

// internal/osfingerprint/osfingerprint_unix.go

package osfingerprint

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"slices"

	"golang.org/x/sys/unix"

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

// platformDetails reads the host's machine and adds what each system's
// identity holds beyond gopsutil's fields, which on Linux is the container
// the host is, where it is told as one, the WSL the host
// runs under and its package's version, where it runs under one, the
// repositories APT installs from,
// where APT manages the host, and on a SUSE host the end of its product's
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
	case OSLinux:
		o.AdditionalInfo["DistroFamily"] = family
		o.Container = ContainerOf(exists)
		if o.Container != nil {
			o.KernelBuild = KernelBuildOf(signatureAt(versionSignature))
		}
		o.WSL = WSLOf(o.KernelVersion, exists)
		o.WSL.ReadPackage(context.Background(), runFixed, o.Container)
		o.Repositories = RepositoriesOf(context.Background(), softwarelist.Repositories)
		if slices.Contains(productPlatforms, o.Platform) {
			if end := productEndAt(baseProduct); end != "" {
				o.AdditionalInfo[ProductEndOfLife] = end
			}
		}
	case OSFreeBSD:
		o.AdditionalInfo["ProductName"] = "FreeBSD"
		o.FreeBSD = FreeBSDBaseOf(context.Background(), runFixed)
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

// runFixed runs name, one of the fixed paths FreeBSDBaseOf and ReadPackage
// read a host's own commands by, with args, and gives what it printed.
func runFixed(ctx context.Context, name string, args ...string) (string, error) {
	out, err := exec.CommandContext(ctx, name, args...).Output() // #nosec G204 -- name is a fixed path FreeBSDBaseOf or ReadPackage names and args its fixed flags
	return string(out), err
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
