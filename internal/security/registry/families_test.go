package registry

import (
	"slices"
	"testing"
)

// TestFamiliesOf resolves the ID and ID_LIKE each distribution's image
// states in its os-release to the family chain its rules are chosen by.
func TestFamiliesOf(t *testing.T) {
	rhel := []Distro{DistroRHEL, DistroFedora, DistroGeneric}
	suse := []Distro{DistroSUSE, DistroGeneric}
	debian := []Distro{DistroDebian, DistroGeneric}
	for _, tc := range []struct {
		name, id, idLike string
		want             []Distro
	}{
		{"Ubuntu 24.04", "ubuntu", "debian", debian},
		{"Debian 13", "debian", "", debian},
		{"Fedora 44", "fedora", "", []Distro{DistroFedora, DistroGeneric}},
		{"Rocky Linux 9", "rocky", "rhel centos fedora", rhel},
		{"AlmaLinux 9", "almalinux", "rhel centos fedora", rhel},
		{"Oracle Linux 9", "ol", "fedora", rhel},
		{"Amazon Linux 2023", "amzn", "fedora", rhel},
		{"openSUSE Leap 15.6", "opensuse-leap", "suse opensuse", suse},
		{"openSUSE Tumbleweed", "opensuse-tumbleweed", "opensuse suse", suse},
		{"SLES 15.7", "sles", "suse", suse},
		{"Arch Linux", "arch", "", []Distro{DistroArch, DistroGeneric}},
		{"Alpine 3.24", "alpine", "", []Distro{DistroAlpine, DistroGeneric}},
		{"LMDE 7", "linuxmint", "debian", debian},
		{"Deepin 25", "deepin", "", debian},
		{"Deepin 23", "Deepin", "", debian},
		{"openKylin 3.0", "openkylin", "", debian},
		{"a distribution owatch knows nothing of", "unknown-distro", "", []Distro{DistroGeneric}},
		{"no ID", "", "", []Distro{DistroGeneric}},
	} {
		release := map[string]string{"ID": tc.id}
		if tc.idLike != "" {
			release["ID_LIKE"] = tc.idLike
		}
		if got := familiesOf(release); !slices.Equal(got, tc.want) {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
}
