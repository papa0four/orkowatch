package registry

import (
	"errors"
	"slices"
	"testing"
)

// TestLinuxFamilies says why a host is audited by the generic rules alone,
// and says nothing where a family with rules applies.
func TestLinuxFamilies(t *testing.T) {
	generic := []Distro{DistroGeneric}
	for _, tc := range []struct {
		name     string
		release  map[string]string
		err      error
		want     []Distro
		fallback string
	}{
		{"Ubuntu", map[string]string{"ID": "ubuntu", "ID_LIKE": "debian"}, nil, []Distro{DistroDebian, DistroGeneric}, ""},
		{"unreadable", nil, errors.New("/etc/os-release could not be read: permission denied"), generic,
			"/etc/os-release could not be read: permission denied"},
		{"Gentoo, whose family has no rules", map[string]string{"ID": "gentoo"}, nil, []Distro{"gentoo", DistroGeneric},
			"os-release names gentoo, which no rule family covers"},
		{"Fedora, whose family's file holds no rules", map[string]string{"ID": "fedora"}, nil, []Distro{DistroFedora, DistroGeneric},
			"os-release names fedora, which no rule family covers"},
		{"openSUSE, whose family's file holds no rules", map[string]string{"ID": "opensuse-leap", "ID_LIKE": "suse opensuse"}, nil,
			[]Distro{DistroSUSE, DistroGeneric}, "os-release names opensuse-leap, suse, opensuse, which no rule family covers"},
		{"Alpine, whose family's file holds no rules", map[string]string{"ID": "alpine"}, nil, []Distro{DistroAlpine, DistroGeneric},
			"os-release names alpine, which no rule family covers"},
		{"RHEL, like Fedora", map[string]string{"ID": "rhel", "ID_LIKE": "fedora"}, nil, []Distro{DistroRHEL, DistroFedora, DistroGeneric}, ""},
		{"unknown, like another unknown", map[string]string{"ID": "a", "ID_LIKE": "b c"}, nil, generic,
			"os-release names a, b, c, which no rule family covers"},
		{"no ID", map[string]string{}, nil, generic, "os-release names no distribution"},
	} {
		families, fallback := linuxFamilies(tc.release, tc.err)
		if !slices.Equal(families, tc.want) || fallback != tc.fallback {
			t.Errorf("%s: %v, %q, want %v, %q", tc.name, families, fallback, tc.want, tc.fallback)
		}
		ctx := OSContext{Platform: PlatformLinux, Families: families}
		if tc.fallback != "" && !slices.Equal(ctx.Rules(), generic) {
			t.Errorf("%s: rules %v, want the generic rules alone", tc.name, ctx.Rules())
		}
	}
}

// TestRules names the families whose rules apply, once each, with the
// generic rules last on Linux, and none where rules are not chosen by family.
func TestRules(t *testing.T) {
	for _, tc := range []struct {
		ctx  OSContext
		want []Distro
	}{
		{OSContext{Platform: PlatformLinux, Families: []Distro{DistroRHEL, DistroFedora, DistroGeneric}}, []Distro{DistroRHEL, DistroGeneric}},
		{OSContext{Platform: PlatformLinux, Families: []Distro{DistroFedora, DistroGeneric}}, []Distro{DistroGeneric}},
		{OSContext{Platform: PlatformUnix, Families: []Distro{DistroOpenBSD}}, []Distro{DistroOpenBSD}},
		{OSContext{Platform: PlatformLinux, Families: []Distro{"gentoo"}}, []Distro{DistroGeneric}},
		{OSContext{Platform: PlatformLinux}, []Distro{DistroGeneric}},
		{OSContext{Platform: PlatformUnix, Families: []Distro{DistroFreeBSD}}, []Distro{DistroFreeBSD}},
		{OSContext{Platform: PlatformUnix, Families: []Distro{DistroNetBSD}}, nil},
		{OSContext{Platform: PlatformWindows}, nil},
	} {
		if got := tc.ctx.Rules(); !slices.Equal(got, tc.want) {
			t.Errorf("%v: %v, want %v", tc.ctx, got, tc.want)
		}
	}
}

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
