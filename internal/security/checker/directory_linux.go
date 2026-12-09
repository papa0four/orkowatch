//go:build linux

// internal/security/checker/directory_linux.go

package checker

import (
	"context"
	"fmt"
	"io/fs"
	"os"

	"github.com/papa0four/orkowatch/internal/hostcmd"
	"github.com/papa0four/orkowatch/internal/security/finding"
)

// checkDirectoryClients records each directory client's configuration and
// what the name service switch and the PAM stack wire to it, then judges the
// configuration of the clients whose rules are defined. What could not be read
// is stated, so reduced coverage is not read as no wiring.
func (u *UnixUserChecker) checkDirectoryClients(ctx context.Context, r *report) {
	root := os.DirFS("/")
	clients := directoryClients(u.osCtx.Families)
	nss, problems := readNSSWiring(root, u.osCtx.Families)
	stack := readPAMStack(root, pamLayoutFor(u.osCtx.Families), clientModules(clients))
	for _, problem := range append(problems, stack.problems...) {
		r.note(finding.SymbolWarning, "%s", problem)
	}
	recordDirectoryClients(r, root, clients, nss, stack)
	owner := func(info fs.FileInfo) (uint32, uint32, bool) {
		uid, gid, _, ok := fileIdentity(info)
		return uid, gid, ok
	}
	nslcd := clientFor(clients, ruleNslcdPresent)
	recordNslcd(r, root, owner, nslcd.lookups(nss), nslcd.logins(stack))
	recordOpenLDAP(r, root, clientFor(clients, ruleLDAPPresent).path)
	sssd, sssdErr := readSSSDConfig(root)
	recordSSSD(r, root, sssdHost{
		version: func() (programRelease, error) { return installedSSSD(ctx) },
		owner:   owner,
	}, sssd, sssdErr)
	recordKerberos(r, root, u.osCtx.Families, krb5Host{
		release: func() (programRelease, error) { return installedKerberos(ctx) },
	}, sssd, sssdErr)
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
