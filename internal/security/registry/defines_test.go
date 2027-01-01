// internal/security/registry/defines_test.go

package registry

import (
	"bytes"
	"strings"
	"testing"
)

// A key is <check>.<id> for an audit check, named as the check is and not by
// its flag, and a file that holds a key of any other shape does not load.
func TestFindingKeyShape(t *testing.T) {
	for _, key := range []FindingKey{"ssh.root_login_permitted", "users.a.b", "firewall.x", "permissions.x"} {
		if err := key.validate(); err != nil {
			t.Errorf("%s was refused: %v", key, err)
		}
	}
	for key, want := range map[FindingKey]string{
		"":                 "is not <check>.<id>",
		"ssh":              "is not <check>.<id>",
		"ssh.":             "is not <check>.<id>",
		".root":            `names the check ""`,
		"sshd.root":        `names the check "sshd"`,
		"fwall.x":          `names the check "fwall"`,
		"audit.x":          `names the check "audit"`,
		"SSH.root":         `names the check "SSH"`,
		" ssh.root":        `names the check " ssh"`,
		"software.package": `names the check "software"`,
	} {
		if err := key.validate(); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: error %v, want one containing %q", key, err, want)
		}
	}

	const shipped, renamed = "\nfirewall.iptables_default_accept:", "\nfwall.iptables_default_accept:"
	if !bytes.Contains(linuxArchData, []byte(shipped)) {
		t.Fatalf("linux_arch.yaml no longer holds %q", shipped)
	}
	defer func() {
		if message, _ := recover().(string); !strings.Contains(message, `finding "fwall.iptables_default_accept": the key names the check "fwall"`) {
			t.Errorf("a file with a key of no check loaded, or was refused as %q", message)
		}
	}()
	mustLoad("linux_arch.yaml", bytes.Replace(linuxArchData, []byte(shipped), []byte(renamed), 1))
}

// A platform defines a check when a key of that check is in one of its
// definition sets. FreeBSD has the users, SSH, permissions and firewall
// rules, OpenBSD the firewall's alone, a Linux family every check through the
// common set, and a platform with no definitions none.
func TestDefines(t *testing.T) {
	freebsd := OSContext{Platform: PlatformUnix, Families: []Distro{DistroFreeBSD}}
	linux := OSContext{Platform: PlatformLinux, Families: []Distro{DistroSUSE}}
	openbsd := OSContext{Platform: PlatformUnix, Families: []Distro{DistroOpenBSD}}
	netbsd := OSContext{Platform: PlatformUnix, Families: []Distro{DistroNetBSD}}

	cases := []struct {
		ctx   OSContext
		check string
		want  bool
	}{
		{freebsd, "users", true},
		{freebsd, "ssh", true},
		{freebsd, "firewall", true},
		{freebsd, "permissions", true},
		{linux, "users", true},
		{linux, "ssh", true},
		{linux, "firewall", true},
		{linux, "permissions", true},
		{linux, "user", false},
		{openbsd, "firewall", true},
		{openbsd, "users", false},
		{netbsd, "firewall", false},
	}
	for _, tc := range cases {
		if got := Defines(tc.ctx, tc.check); got != tc.want {
			t.Errorf("%s on %s: %v, want %v", tc.check, tc.ctx.DisplayLabel(), got, tc.want)
		}
	}

	if !HasDefinitions(freebsd) || !HasDefinitions(openbsd) || HasDefinitions(netbsd) {
		t.Error("FreeBSD and OpenBSD have definitions, and NetBSD has none")
	}
}

// The FreeBSD file defines the SSH rules its sshd is judged by, those it
// shares with Linux at Linux's baseline, and neither rule for a directive left
// unset: its manual states the default, so an unset directive is judged.
func TestFreeBSDSSHRules(t *testing.T) {
	freebsd := OSContext{Platform: PlatformUnix, Families: []Distro{DistroFreeBSD}}
	linux := OSContext{Platform: PlatformLinux, Families: []Distro{DistroGeneric}}

	for _, key := range []FindingKey{"ssh.config_not_found", "ssh.root_login_permitted", "ssh.password_auth_enabled", "ssh.config_path_controlled", "ssh.config_path_on_network"} {
		here, ok := Lookup(freebsd, key)
		there, _ := Lookup(linux, key)
		if !ok || here.CVSSVector != there.CVSSVector || here.CWE != there.CWE {
			t.Errorf("%s: FreeBSD %v %s %s, Linux %s %s", key, ok, here.CVSSVector, here.CWE, there.CVSSVector, there.CWE)
		}
	}
	if _, ok := Lookup(freebsd, "ssh.empty_passwords_permitted"); !ok {
		t.Error("ssh.empty_passwords_permitted: no definition for FreeBSD")
	}
	for _, key := range []FindingKey{"ssh.permit_root_login_not_set", "ssh.password_auth_not_set"} {
		if _, ok := Lookup(freebsd, key); ok {
			t.Errorf("%s is defined for FreeBSD", key)
		}
	}
}

// The FreeBSD file defines the permissions rules, each scored as Linux
// scores the same condition.
func TestFreeBSDPermissionsRules(t *testing.T) {
	freebsd := OSContext{Platform: PlatformUnix, Families: []Distro{DistroFreeBSD}}
	linux := OSContext{Platform: PlatformLinux, Families: []Distro{DistroGeneric}}

	for _, key := range []FindingKey{
		"permissions.path_exceeds_expected_mode",
		"permissions.critical_path_not_root_owned",
		"permissions.path_controlled",
		"permissions.path_on_network",
		"permissions.suid_sgid_binary",
		"permissions.world_writable_file",
		"permissions.unowned_file",
	} {
		here, ok := Lookup(freebsd, key)
		there, _ := Lookup(linux, key)
		if !ok || here.CVSSVector != there.CVSSVector || here.CWE != there.CWE {
			t.Errorf("%s: FreeBSD %v %s %s, Linux %s %s", key, ok, here.CVSSVector, here.CWE, there.CVSSVector, there.CWE)
		}
	}
}

// The FreeBSD file defines the firewall rule for the host, scored as Linux
// scores it, and no rule for a filter that is present and not filtering.
func TestFreeBSDFirewallRules(t *testing.T) {
	freebsd := OSContext{Platform: PlatformUnix, Families: []Distro{DistroFreeBSD}}
	linux := OSContext{Platform: PlatformLinux, Families: []Distro{DistroGeneric}}

	here, ok := Lookup(freebsd, "firewall.no_active_manager")
	there, _ := Lookup(linux, "firewall.no_active_manager")
	if !ok || here.CVSSVector != there.CVSSVector || here.CWE != there.CWE {
		t.Errorf("firewall.no_active_manager: FreeBSD %v %s %s, Linux %s %s", ok, here.CVSSVector, here.CWE, there.CVSSVector, there.CWE)
	}
	for _, key := range []FindingKey{"firewall.iptables_default_accept", "firewall.ufw_inactive", "firewall.firewalld_not_running"} {
		if _, ok := Lookup(freebsd, key); ok {
			t.Errorf("%s is defined for FreeBSD", key)
		}
	}
}

// The FreeBSD file defines the rules its reader names, and not the rule that
// asks for root's password to be locked: su asks for that password.
func TestFreeBSDUsersRules(t *testing.T) {
	freebsd := OSContext{Platform: PlatformUnix, Families: []Distro{DistroFreeBSD}}

	for _, key := range []FindingKey{
		"users.empty_password_hash",
		"users.no_password_login_shell",
		"users.uid_zero_non_root",
		"users.regular_user_admin_privileges",
		"users.sudo_nopasswd",
		"users.su_group_member",
		"users.su_unrestricted",
		"users.login_shell_present",
		"users.system_account_login_shell",
		"users.nologin_account_password_set",
	} {
		if _, ok := Lookup(freebsd, key); !ok {
			t.Errorf("%s: no definition for FreeBSD", key)
		}
	}
	if _, ok := Lookup(freebsd, "users.root_account_unlocked"); ok {
		t.Error("users.root_account_unlocked is defined for FreeBSD")
	}

	// A condition both platforms define is scored alike.
	linux := OSContext{Platform: PlatformLinux, Families: []Distro{DistroGeneric}}
	for _, key := range []FindingKey{
		"users.empty_password_hash",
		"users.no_password_login_shell",
		"users.uid_zero_non_root",
		"users.regular_user_admin_privileges",
		"users.sudo_nopasswd",
		"users.login_shell_present",
	} {
		here, _ := Lookup(freebsd, key)
		there, _ := Lookup(linux, key)
		if here.CVSSVector != there.CVSSVector || here.CWE != there.CWE {
			t.Errorf("%s: FreeBSD %s %s, Linux %s %s", key, here.CVSSVector, here.CWE, there.CVSSVector, there.CWE)
		}
	}
}
