//go:build linux

// internal/security/checker/permissions_linux_test.go

package checker

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/papa0four/orkowatch/internal/security/registry"
)

// installedStates is what each family's system was read to install each critical path
// with, mode and group, in the official images named beside criticalPaths and
// on installed Ubuntu, each a path and then its states. A path a family is not
// listed for was not there to read.
var installedStates = map[registry.Distro][]string{
	registry.DistroDebian: {"/etc/passwd 644 root", "/etc/shadow 640 shadow", "/etc/group 644 root", "/etc/sudoers 440 root",
		"/etc/ssh/sshd_config 644 root", "/var/log 755 root, 775 syslog", "/home 755 root", "/boot 755 root", "/root 700 root"},
	registry.DistroAlpine: {"/etc/passwd 644 root", "/etc/shadow 640 shadow", "/etc/group 644 root", "/etc/sudoers 440 root",
		"/etc/ssh/sshd_config 644 root", "/var/log 755 root", "/home 755 root", "/root 700 root"},
	registry.DistroRHEL: {"/etc/passwd 644 root", "/etc/shadow 0 root", "/etc/group 644 root", "/etc/sudoers 440 root",
		"/etc/ssh/sshd_config 600 root", "/var/log 755 root", "/home 755 root", "/boot 555 root", "/root 550 root"},
	registry.DistroFedora: {"/etc/passwd 644 root", "/etc/shadow 0 root", "/etc/group 644 root", "/etc/sudoers 440 root",
		"/etc/ssh/sshd_config 600 root", "/var/log 755 root", "/home 755 root", "/boot 555 root", "/root 550 root"},
	registry.DistroArch: {"/etc/passwd 644 root", "/etc/shadow 600 root", "/etc/group 644 root", "/etc/sudoers 440 root",
		"/etc/ssh/sshd_config 644 root", "/var/log 755 root", "/home 755 root", "/boot 755 root", "/root 750 root"},
	registry.DistroSUSE: {"/etc/passwd 644 root", "/etc/shadow 640 shadow", "/etc/group 644 root", "/etc/sudoers 440 root",
		"/etc/ssh/sshd_config 640 root", "/var/log 755 root", "/home 755 root, 555 root", "/boot 755 root, 555 root", "/root 700 root",
		"/usr/etc/sudoers 444 root", "/usr/etc/ssh/sshd_config 640 root"},
}

// installedBeyondExpected are the states a family installs that give more than
// is accepted, which are reported on a system as it is installed.
var installedBeyondExpected = []string{"debian /etc/ssh/sshd_config", "alpine /etc/ssh/sshd_config", "arch /etc/ssh/sshd_config"}

// The code holds what each family was read to install, no more and no less, and
// what is installed passes where its group holds no regular account, but for
// the states listed, which a host is told of.
func TestLinuxShippedStates(t *testing.T) {
	for family, paths := range installedStates {
		host := registry.OSContext{Platform: registry.PlatformLinux, Families: []registry.Distro{family, registry.DistroGeneric}}
		held := make(map[string]string)
		for _, cp := range criticalPaths(host) {
			var states []string
			for _, s := range cp.ships[family] {
				states = append(states, fmt.Sprintf("%o %s", s.mode, s.group))
				beyond := s.mode&^accepted(cp.expected, true) != 0
				if listed := slices.Contains(installedBeyondExpected, string(family)+" "+cp.path); beyond != listed {
					t.Errorf("%s %s: installed %o is beyond the expected %o: %t, and listed as such: %t", family, cp.path, s.mode, cp.expected, beyond, listed)
				}
			}
			if len(states) > 0 {
				held[cp.path] = strings.Join(states, ", ")
			}
		}
		for _, read := range paths {
			path, want, _ := strings.Cut(read, " ")
			if held[path] != want {
				t.Errorf("%s %s: the code holds %q, and %q was read", family, path, held[path], want)
			}
			delete(held, path)
		}
		if len(held) > 0 {
			t.Errorf("%s: the code holds states that were not read: %v", family, held)
		}
	}
}

// A family that was not read is judged by what is expected alone, and only SUSE
// has the two files of /usr/etc.
func TestLinuxPathsOfAFamily(t *testing.T) {
	generic := criticalPaths(registry.OSContext{Platform: registry.PlatformLinux, Families: []registry.Distro{registry.DistroGeneric}})
	for _, cp := range generic {
		if got := cp.shippedTo([]registry.Distro{registry.DistroGeneric}, 0); got.text != "" || strings.HasPrefix(cp.path, "/usr/etc") {
			t.Errorf("%s on a family that was not read: installed as %q", cp.path, got.text)
		}
	}
	rhel := criticalPaths(registry.OSContext{Platform: registry.PlatformLinux, Families: []registry.Distro{registry.DistroRHEL, registry.DistroFedora, registry.DistroGeneric}})
	if len(rhel) != len(generic) {
		t.Errorf("%d paths on Red Hat, and %d on a family that was not read", len(rhel), len(generic))
	}
}
