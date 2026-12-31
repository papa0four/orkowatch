// internal/security/checker/directory.go

package checker

import (
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"strings"

	"github.com/papa0four/orkowatch/internal/fspath"
	"github.com/papa0four/orkowatch/internal/security/finding"
	"github.com/papa0four/orkowatch/internal/security/registry"
)

type (
	// directoryClient is a program through which a Linux host can look up or
	// authenticate accounts against a directory: the rule recording it, the
	// file that configures it, empty where the host's distribution has no
	// established path, and the name service and PAM module that wire the
	// host's lookups and logins to it, empty where it provides none. snippets
	// lists the further files a client reads its configuration from, nil for
	// a client with one file.
	directoryClient struct {
		label    string
		key      registry.FindingKey
		path     string
		nss      string
		module   string
		snippets func(fs.FS) ([]string, error)
	}

	// nssWiring is the host's name service switch: where it was read and the
	// lines configuring the account databases.
	nssWiring struct {
		path  string
		lines []nssLine
	}
)

// nssDatabases are the name service databases that hold accounts and groups,
// with the pseudo-databases from which the compat service takes its entries
// (nsswitch.conf(5)).
var nssDatabases = []string{
	"passwd", "group", "shadow", "initgroups", "netgroup",
	"passwd_compat", "group_compat", "shadow_compat",
}

// directoryClients are the clients looked for on a host of families. The
// OpenLDAP client's path is the one compiled into each family's libldap:
// /etc/ldap/ldap.conf on the Debian family and /etc/openldap/ldap.conf on the
// others. The ldap name service and pam_ldap.so are nslcd's: on every family
// they come from nss-pam-ldapd, whose modules ask nslcd.
func directoryClients(families []registry.Distro) []directoryClient {
	return []directoryClient{
		{label: "OpenLDAP client", key: ruleLDAPPresent, path: openLDAPConfig(families)},
		{label: "nslcd", key: ruleNslcdPresent, path: nslcdConfPath, nss: "ldap", module: "pam_ldap.so"},
		{label: "Kerberos", key: ruleKrb5Present, path: "/etc/krb5.conf", module: "pam_krb5.so", snippets: krb5VendorConfig(families)},
		{label: "SSSD", key: ruleSSSDPresent, path: "/etc/sssd/sssd.conf", nss: "sss", module: "pam_sss.so",
			snippets: func(fsys fs.FS) ([]string, error) { return sssdSnippets(fs.ReadDir(fsys, sssdSnippetDir)) }},
	}
}

// openLDAPConfig returns where the OpenLDAP client library of the most
// specific recognized family reads its configuration, or empty when no family
// is recognized.
func openLDAPConfig(families []registry.Distro) string {
	for _, family := range families {
		switch family {
		case registry.DistroDebian:
			return "/etc/ldap/ldap.conf"
		case registry.DistroRHEL, registry.DistroFedora, registry.DistroArch, registry.DistroSUSE, registry.DistroAlpine:
			return "/etc/openldap/ldap.conf"
		}
	}
	return ""
}

// krb5VendorConfig lists the vendor copy of krb5.conf on the families whose
// library reads one, and is nil on the others.
func krb5VendorConfig(families []registry.Distro) func(fs.FS) ([]string, error) {
	if !krb5ReadsVendorFile(families) {
		return nil
	}
	return func(fsys fs.FS) ([]string, error) {
		_, err := fs.Stat(fsys, krb5VendorFile)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			return nil, nil
		case err != nil:
			return nil, err
		}
		return []string{krb5VendorFile}, nil
	}
}

// clientFor returns the client whose presence key records.
func clientFor(clients []directoryClient, key registry.FindingKey) directoryClient {
	for _, client := range clients {
		if client.key == key {
			return client
		}
	}
	panic("checker: no directory client is recorded by " + string(key))
}

// clientModules are the PAM modules of the directory clients.
func clientModules(clients []directoryClient) []string {
	var modules []string
	for _, client := range clients {
		if client.module != "" {
			modules = append(modules, client.module)
		}
	}
	return modules
}

// pamLayoutFor is where libpam takes its configuration on a host of families:
// /etc/pam.d, then /usr/lib/pam.d, then the vendor directory, which openSUSE
// builds as /usr/etc (PAM(8)); /etc/pam.conf when none exists. Debian's
// @include is in the Debian family's libpam alone.
func pamLayoutFor(families []registry.Distro) pamLayout {
	layout := pamLayout{
		dirs:      []string{"etc/pam.d", "usr/lib/pam.d", "usr/etc/pam.d"},
		conf:      "etc/pam.conf",
		atInclude: slices.Contains(families, registry.DistroDebian),
		modules:   linuxPAMModules,
	}
	for _, family := range families {
		layout.included = append(layout.included, pamIncluded[family]...)
	}
	return layout
}

// linuxPAMModules are the directories a libpam was seen to load a module
// from: security in the directory that holds the library, which is /usr/lib
// on Arch and Alpine, /usr/lib64 on AlmaLinux 9 and openSUSE Tumbleweed, and
// a directory of /usr/lib named for the architecture on Debian 13, or the
// same under /lib on Debian 11 and Ubuntu 22.04. Debian's libpam looks in
// security of /usr/lib or /lib after it, which no release read ships.
var linuxPAMModules = []string{
	"usr/lib/security", "usr/lib64/security", "usr/lib/*/security",
	"lib/security", "lib64/security", "lib/*/security",
}

// pamIncluded are the policy files each family was seen to ship only for
// other policies to include: no installed program held their name.
var pamIncluded = map[registry.Distro][]string{
	registry.DistroDebian: {"common-account", "common-auth", "common-password", "common-session", "common-session-noninteractive"},
	registry.DistroRHEL:   {"password-auth", "postlogin", "system-auth"},
	registry.DistroFedora: {"password-auth", "postlogin", "system-auth"},
	registry.DistroSUSE: {"common-account", "common-auth", "common-password", "common-session", "common-session-nonlogin",
		"postlogin-account", "postlogin-auth", "postlogin-password", "postlogin-session",
		"common-account-pc", "common-auth-pc", "common-password-pc", "common-session-pc", "common-session-nonlogin-pc",
		"postlogin-account-pc", "postlogin-auth-pc", "postlogin-password-pc", "postlogin-session-pc"},
	registry.DistroArch:   {"system-auth", "system-local-login", "system-login", "system-remote-login"},
	registry.DistroAlpine: {"base-account", "base-auth", "base-password", "base-session", "base-session-noninteractive"},
}

// readNSSWiring reads the name service switch from /etc/nsswitch.conf, or
// from /usr/etc/nsswitch.conf where the first is absent, which is where
// openSUSE's glibc then reads it. Alpine's C library has no name service
// switch, as its own nsswitch.conf states, so nothing is read there.
func readNSSWiring(fsys fs.FS, families []registry.Distro) (nssWiring, []string) {
	if slices.Contains(families, registry.DistroAlpine) {
		return nssWiring{}, nil
	}
	for _, name := range []string{"etc/nsswitch.conf", "usr/etc/nsswitch.conf"} {
		data, err := fs.ReadFile(fsys, name)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			continue
		case err != nil:
			return nssWiring{}, []string{fmt.Sprintf("/%s could not be read: %v", name, fspath.Cause(err))}
		}
		return nssWiring{path: "/" + name, lines: readNSSwitch(data, nssDatabases)}, nil
	}
	return nssWiring{}, nil
}

// recordDirectoryClients records, for each client, its configuration file
// and what the host wires to it. Both are informational: being configured or
// wired does not show the client is used. A client with neither records why.
// A file whose presence cannot be determined is an error, because the
// directory holding sssd.conf is unreadable to an unprivileged caller and a
// stat failure there is not evidence of absence.
func recordDirectoryClients(r *report, fsys fs.FS, clients []directoryClient, nss nssWiring, stack *pamStack) {
	for _, client := range clients {
		if client.path == "" {
			r.inconclusive(finding.ResultNotChecked,
				"where the "+client.label+" reads its configuration is not established for this distribution", client.key)
			continue
		}
		var subjects []finding.Evidence
		_, err := fs.Stat(fsys, strings.TrimPrefix(client.path, "/"))
		switch {
		case err == nil:
			subjects = append(subjects, evidence(finding.KindFile, client.path, fact(finding.FactSource, client.label)))
		case !errors.Is(err, fs.ErrNotExist):
			r.inconclusive(finding.ResultError,
				fmt.Sprintf("%s configuration could not be checked: %v", client.label, err), client.key)
			continue
		}
		if client.snippets != nil {
			snippets, err := client.snippets(fsys)
			if err != nil {
				r.inconclusive(finding.ResultError,
					fmt.Sprintf("%s configuration could not be checked: %v", client.label, err), client.key)
				continue
			}
			for _, snippet := range snippets {
				subjects = append(subjects, evidence(finding.KindFile, "/"+snippet, fact(finding.FactSource, client.label)))
			}
		}
		subjects = append(subjects, client.wiring(nss, stack)...)
		if len(subjects) == 0 {
			r.inconclusive(finding.ResultInformational, client.absent(), client.key)
			continue
		}
		r.observed(client.key, subjects...)
	}
}

// wiring returns the name service lines and PAM rules naming the client.
func (c directoryClient) wiring(nss nssWiring, stack *pamStack) []finding.Evidence {
	return append(c.lookups(nss), c.logins(stack)...)
}

// lookups returns the name service lines naming the client's service, which
// send the host's account lookups to it.
func (c directoryClient) lookups(nss nssWiring) []finding.Evidence {
	var out []finding.Evidence
	if c.nss == "" {
		return out
	}
	for _, line := range nss.lines {
		if slices.Contains(line.services, c.nss) {
			out = append(out, evidence(finding.KindNSSEntry, line.database,
				fact(finding.FactLine, lineRef(nss.path, line.line)), fact(finding.FactValue, line.value)))
		}
	}
	return out
}

// logins returns the PAM rules naming the client's module, which send what
// a service's stack handles to it.
func (c directoryClient) logins(stack *pamStack) []finding.Evidence {
	var out []finding.Evidence
	if c.module == "" {
		return out
	}
	for _, rule := range stack.wiring(c.module) {
		out = append(out, evidence(finding.KindPAMRule, rule.subject,
			fact(finding.FactLine, rule.line), fact(finding.FactServices, rule.services)))
	}
	return out
}

// absent says that neither the client's file nor any wiring to it was found.
func (c directoryClient) absent() string {
	var names []string
	if c.nss != "" {
		names = append(names, "the name service switch does not name "+c.nss)
	}
	if c.module != "" {
		names = append(names, "no PAM rule names "+c.module)
	}
	reason := c.path + " is not present"
	for i, name := range names {
		if i == len(names)-1 {
			reason += ", and " + name
		} else {
			reason += ", " + name
		}
	}
	return reason
}
