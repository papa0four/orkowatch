//go:build linux

// internal/security/checker/users_linux.go

package checker

import (
	"context"
	"strings"

	"github.com/papa0four/orkowatch/internal/account"
	"github.com/papa0four/orkowatch/internal/fspath"
	"github.com/papa0four/orkowatch/internal/security/registry"
)

const (
	// uidRangeFile configures the range useradd assigns to regular accounts.
	// The defaults are the ones login.defs(5) documents for a missing key.
	uidRangeFile  = "/etc/login.defs"
	defaultUIDMin = 1000
	defaultUIDMax = 60000

	// loginDefsFields is the key and value a login.defs setting consists of.
	loginDefsFields = 2

	// credentialStore holds the password field of every local account.
	credentialStore = "/etc/shadow"
)

// privilegeRules are the rules on administrative access the Linux reader
// judges.
var privilegeRules = sudoRules

// privilegePrograms are the programs that enforce those rules, which each
// rests on.
var privilegePrograms = map[string][]registry.FindingKey{"sudo": sudoRules}

// ruleHashExposed is the rule on a password hash kept where every account can
// read it.
const ruleHashExposed registry.FindingKey = "users.passwd_no_shadow"

// platformRules are the rules of platformRuleSet Linux defines.
var platformRules = platformRuleSet{
	rootUnlocked:       ruleRootUnlocked,
	emptyPassword:      "users.empty_password_hash",
	emptyPasswordShell: "users.no_password_login_shell",
	hashExposed:        ruleHashExposed,
	nullok:             "users.pam_unix_nullok",
	weakHash:           "users.pam_unix_weak_hash",
	pamPaths:           pathRules{controlled: rulePAMPaths, network: rulePAMNetwork},
}

// hostPAM is the PAM configuration the users check reads, as Linux-PAM reads
// it.
type hostPAM = *linuxPAM

// newHostPAM returns the reading of the configuration a host of families
// has.
func newHostPAM(ctx context.Context, families []registry.Distro) hostPAM {
	return newLinuxPAM(fspath.Host(ctx, "/"), pamLayoutFor(families))
}

// unusablePrefixes begin a shadow password field that passwd -l locked or
// that was never assigned.
var unusablePrefixes = []string{"!", "*"}

// regularUIDRange returns the range login.defs assigns to regular accounts,
// from the content of the file. An account above UID_MAX is as much a system
// account as one below UID_MIN: nobody and the identifiers services allocate
// for themselves sit there. A missing file or key leaves the documented
// default in place.
func regularUIDRange(conf []byte) uidRange {
	regular := uidRange{min: defaultUIDMin, max: defaultUIDMax}

	for _, line := range strings.Split(string(conf), "\n") {
		fields := strings.Fields(line)
		if len(fields) < loginDefsFields {
			continue
		}
		value, ok := account.ParseID(fields[1])
		if !ok {
			continue
		}
		switch fields[0] {
		case "UID_MIN":
			regular.min = value
		case "UID_MAX":
			regular.max = value
		}
	}
	return regular
}

// readHostAccounts reads /etc/passwd and, when readable, /etc/shadow,
// resolves who is administrative from what the host lets this run see, and
// reads what the policies of pam ask of pam_unix on a host of families.
func readHostAccounts(ctx context.Context, pam hostPAM, families []registry.Distro) (hostAccounts, error) {
	host, err := readStoredAccounts(ctx)
	if err != nil {
		return hostAccounts{}, err
	}
	fields, err := readCredentials(account.PasswdFile)
	if err != nil {
		return hostAccounts{}, err
	}
	for i := range host.accounts {
		if field, ok := fields[host.accounts[i].username]; ok {
			host.accounts[i].takePasswdField(field)
		}
	}

	use := readPAMUnix(pam, pamUnixNullok)
	host.applyNullok(use, linuxNullokShips, families)
	build := installedPAMUnix(ctx, pam.layout.modules)
	host.pamUnixFile = build.module
	host.applyHashMethod(use, build, readEncryptMethods(fspath.Host(ctx, "/")))
	return host, nil
}

// takePasswdField takes the account's password from its line of /etc/passwd,
// which any account can read. pam_unix looks for it in the credential store
// only where the field says it is there: by an x, or by two hash signs and the
// account's name.
func (u *userAccount) takePasswdField(field string) {
	if field == "x" || field == "##"+u.username {
		return
	}
	u.password = credentialState(field)
	u.passwordIn = account.PasswdFile

	// passwd -l puts an exclamation mark ahead of a hash and leaves it there.
	hash := strings.TrimLeft(field, "!")
	u.hashExposed = hash != "" && !strings.HasPrefix(hash, "*")
}
