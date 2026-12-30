//go:build linux

// internal/security/checker/directory_linux.go

package checker

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"slices"

	"github.com/papa0four/orkowatch/internal/fspath"
	"github.com/papa0four/orkowatch/internal/hostcmd"
	"github.com/papa0four/orkowatch/internal/security/finding"
	"github.com/papa0four/orkowatch/internal/security/registry"
)

// checkDirectoryClients records each directory client's configuration and
// what the name service switch and the PAM stack wire to it, then judges the
// configuration of the clients whose rules are defined. What could not be read
// is stated, so reduced coverage is not read as no wiring.
func (u *UnixUserChecker) checkDirectoryClients(ctx context.Context, r *report, pam hostPAM) {
	root := fspath.Host(ctx, "/")
	directoryRests(ctx, r)
	clients := directoryClients(u.osCtx.Families)
	nss, problems := readNSSWiring(root, u.osCtx.Families)
	stack := readPAMStack(pam, clientModules(clients))
	for _, problem := range append(problems, stack.problems...) {
		r.note(finding.SymbolWarning, "%s", problem)
	}
	recordDirectoryClients(r, root, clients, nss, stack)
	nslcd := clientFor(clients, ruleNslcdPresent)
	nslcdConf, nslcdErr := readNslcdConfig(root)
	recordNslcd(r, hostOwner, nslcdConf, nslcdErr, nslcd.lookups(nss), nslcd.logins(stack))
	control := hostPathControl(ctx)
	recordClientPaths(r, ruleNslcdPaths, nslcdConf.walked, nslcdErr, nslcdAbsent, control)
	recordOpenLDAP(r, root, clientFor(clients, ruleLDAPPresent).path)
	sssd, sssdErr := readSSSDConfig(root)
	control.service = sssdOwner(root)
	recordClientPaths(r, ruleSSSDPaths, sssd.walked, sssdErr, sssdAbsent, control)
	recordSSSD(r, root, sssdHost{
		version: func() (programRelease, error) { return installedSSSD(ctx) },
		owner:   hostOwner,
	}, sssd, sssdErr)
	recordKerberos(r, root, u.osCtx.Families, krb5Host{
		release: func() (programRelease, error) { return installedKerberos(ctx) },
	}, sssd, sssdErr)
}

// sssdOwner is the account SSSD runs as on the host under fsys, where it has
// one, in the directory its configuration is kept in. AlmaLinux 9 ships that
// directory and conf.d as the account's, and SSSD 2.10.0 and later accepts a
// configuration file that is.
func sssdOwner(fsys fs.FS) serviceOwner {
	service := lookupLocalAccount(fsys, sssdAccountName)
	return serviceOwner{uid: service.uid, dir: "/" + sssdConfDir, known: service.user}
}

// recordClientPaths records rule by who controls each component of every
// path the reader of a directory client's configuration walked. readErr is
// what the reader returned: a host with no configuration and nothing found
// was not checked, for the reason absent gives, unless part of a path was
// not seen, which leaves the rule in error as a configuration that could not
// be read does.
func recordClientPaths(r *report, rule registry.FindingKey, files *fspath.Files, readErr error, absent string, control pathControl) {
	controlled := newControlledPaths(control)
	controlled.addWalked(files, "/")
	switch missing := errors.Is(readErr, fs.ErrNotExist); {
	case missing && len(controlled.evidence()) == 0 && controlled.unread() == "":
		r.inconclusive(finding.ResultNotChecked, absent, rule)
		return
	case readErr != nil && !missing:
		r.inconclusive(finding.ResultError, fmt.Sprintf("the configuration could not be read: %v", fspath.Cause(readErr)), rule)
	}
	controlled.conclude(r, rule)
}

// The directories the Linux families install a shared library in: Arch and
// Alpine in /usr/lib, the RHEL family in /usr/lib64, and Debian's in a
// directory of /usr/lib named for the architecture. The names are the
// Kerberos library's and the LDAP library's, which Debian 12 installs as
// libldap-2.5.so.0.
var (
	libraryDirs   = []string{"/usr/lib", "/usr/lib64", "/usr/lib/*"}
	krb5Libraries = []string{"libkrb5.so.3"}
	ldapLibraries = []string{"libldap.so.2", "libldap-2.*.so.*"}
)

// directoryRests records what each directory client's rules rest on: the
// daemon's rules on the daemon, and the rules that judge a configuration a
// library reads on that library, which the package of the client's commands
// does not install on most families.
func directoryRests(ctx context.Context, r *report) {
	r.restsOnInstalled("sssd", slices.Concat([]registry.FindingKey{ruleSSSDPresent, ruleSSSDPaths}, sssdFileRules, sssdContentRules)...)
	r.restsOnInstalled("nslcd", slices.Concat([]registry.FindingKey{ruleNslcdPresent, ruleNslcdReadable, ruleNslcdPaths}, nslcdUseRules)...)
	for _, library := range installedLibraries(ctx, libraryDirs, krb5Libraries) {
		for _, rule := range append([]registry.FindingKey{ruleKrb5Present}, krb5Rules...) {
			r.restsOnProgram(rule, library)
		}
	}
	for _, library := range installedLibraries(ctx, libraryDirs, ldapLibraries) {
		for _, rule := range []registry.FindingKey{ruleLDAPPresent, ruleLDAPCertificate} {
			r.restsOnProgram(rule, library)
		}
	}
}

// installedLibraries are the files in dirs that names match, one path for
// each file however many names and links lead to it, in order. A directory
// that could not be searched gives none and is not reported: what a rule
// rests on is context for its finding and changes no rule's result.
func installedLibraries(ctx context.Context, dirs, names []string) []string {
	var libraries []string
	seen := make(map[string]bool)
	paths := fspath.OnHost(ctx)
	for _, dir := range dirs {
		for _, name := range names {
			matches, _ := paths.Glob(filepath.Join(dir, name)) //nolint:errcheck // see the function's comment
			for _, match := range matches {
				trail, err := paths.Follow(match)
				if err != nil || seen[trail.File] {
					continue
				}
				seen[trail.File] = true
				libraries = append(libraries, match)
			}
		}
	}
	return libraries
}

// installedKerberos asks klist for the release of the library. The default
// encryption types differ between builds, and the configuration does not
// state which is installed.
func installedKerberos(ctx context.Context) (programRelease, error) {
	output, err := hostcmd.RunProgram(ctx, "klist", "-V")
	if err != nil {
		return programRelease{}, fmt.Errorf("klist -V: %w", err)
	}
	return parseKrb5Release(output)
}

// installedSSSD asks the sssd binary for its release. The configuration does
// not state it, and the defaults and file ownership the manual gives differ
// between releases.
func installedSSSD(ctx context.Context) (programRelease, error) {
	output, err := hostcmd.RunProgram(ctx, "sssd", "--version")
	if err != nil {
		return programRelease{}, fmt.Errorf("sssd --version: %w", err)
	}
	return parseSSSDVersion(output)
}
