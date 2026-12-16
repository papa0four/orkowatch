//go:build linux || darwin || freebsd || openbsd || netbsd

// internal/osfingerprint/osfingerprint_unix_test.go

package osfingerprint

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/papa0four/orkowatch/internal/softwarelist"
)

// Each machine uname reports is named as Go names its architecture, and one
// owatch does not name is refused with its name.
func TestMachineArchitecture(t *testing.T) {
	for machine, want := range map[string]string{
		"x86_64":  "amd64",
		"amd64":   "amd64",
		"aarch64": "arm64",
		"arm64":   "arm64",
		"i386":    "386",
		"i686":    "386",
		"armv6l":  "arm",
		"armv7l":  "arm",
	} {
		if got, err := machineArchitecture(machine); err != nil || got != want {
			t.Errorf("machineArchitecture(%q) = %q, %v, want %q", machine, got, err, want)
		}
	}
	if got, err := machineArchitecture("evbarm"); err == nil || !strings.Contains(err.Error(), "evbarm") {
		t.Errorf("machineArchitecture(evbarm) = %q, %v, want a refusal naming it", got, err)
	}
}

// This host's fingerprint carries the machine uname -m reports, which is the
// kernel's, also when this test runs as a build of another architecture, as
// GOARCH=386 go test runs it on an amd64 host.
func TestGetOSFingerprintArchitecture(t *testing.T) {
	out, err := exec.Command("uname", "-m").Output()
	if err != nil {
		t.Skipf("uname -m: %v", err)
	}
	want, err := machineArchitecture(strings.TrimSpace(string(out)))
	if err != nil {
		t.Skip(err)
	}
	o, err := GetOSFingerprint()
	if err != nil {
		t.Fatal(err)
	}
	if o.Architecture != want {
		t.Errorf("architecture %q, want the host's %q", o.Architecture, want)
	}
}

// Every architecture the machine table gives is one a target names, so a
// host read here is named as every other system reads it.
func TestMachineTableNamesTargets(t *testing.T) {
	for machine, arch := range unameMachines {
		if !slices.Contains(supportedArch, arch) {
			t.Errorf("machine %v gives %q, which no target names", machine, arch)
		}
	}
}

// The end of a product's life is read from the file at a path, and a path
// that holds no file gives nothing and fails nothing.
func TestProductEndAt(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "baseproduct")
	if err := os.WriteFile(path, []byte("<product><endoflife>2026-04-30</endoflife></product>"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := productEndAt(path); got != "2026-04-30" {
		t.Errorf("the file's end is %q", got)
	}
	if got := productEndAt(filepath.Join(dir, "none")); got != "" {
		t.Errorf("a path with no file gives %q", got)
	}
}

// A Linux host APT manages is fingerprinted with the repositories APT installs
// from, and every other host with none: the fingerprint asks APT itself.
func TestFingerprintAsksAPT(t *testing.T) {
	host, err := GetOSFingerprint()
	if err != nil {
		t.Fatal(err)
	}
	_, missing := exec.LookPath("apt-get")
	managed := runtime.GOOS == OSLinux && missing == nil
	if (host.Repositories != nil) != managed {
		t.Fatalf("APT on the host %v, repositories %+v", managed, host.Repositories)
	}
	if managed && host.Repositories.NotRead == "" && len(host.Repositories.Listed) == 0 {
		t.Log("APT states no repository on this host")
	}
}

// The fingerprint states the releases the host's snaps list packages of as
// the snaps themselves give them, and its target names each: the fingerprint
// reads the snaps itself.
func TestFingerprintReadsTheSnaps(t *testing.T) {
	host, err := GetOSFingerprint()
	if err != nil {
		t.Fatal(err)
	}
	listed, _, err := softwarelist.CarriedReleases(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(listed) == 0 {
		if host.Snaps != nil {
			t.Errorf("no snap of this host names a release, and the fingerprint states %+v", host.Snaps)
		}
		t.Skip("no snap of this host names a release")
	}
	if host.Snaps == nil || !slices.Equal(host.Snaps.Listed, listed) {
		t.Fatalf("the fingerprint states %+v, want %+v", host.Snaps, listed)
	}
	for _, r := range listed {
		if named := r.Distribution + ":" + r.Release; !strings.Contains(host.Target(), named) {
			t.Errorf("the target %q does not name %s", host.Target(), named)
		}
	}
}

// The fingerprint reads the base system on FreeBSD alone, where it is read
// whole and the running kernel is the release uname -r gives, which
// gopsutil lowercases.
func TestFingerprintReadsFreeBSDBase(t *testing.T) {
	host, err := GetOSFingerprint()
	if err != nil {
		t.Fatal(err)
	}
	if (host.FreeBSD != nil) != (runtime.GOOS == OSFreeBSD) {
		t.Fatalf("on %s the base system is %+v", runtime.GOOS, host.FreeBSD)
	}
	if host.FreeBSD == nil {
		return
	}
	b := host.FreeBSD
	if b.NotRead != "" || b.Userland == "" || !strings.EqualFold(b.KernelRunning, host.PlatformVersion) || b.KernelInstalled == "" && !b.Jailed {
		t.Errorf("the base system reads %+v beside the platform version %q", b, host.PlatformVersion)
	}
	t.Logf("base system %+v", b)
}
