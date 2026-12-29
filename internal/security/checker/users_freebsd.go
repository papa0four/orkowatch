//go:build freebsd

// internal/security/checker/users_freebsd.go

package checker

import (
	"context"
	"io/fs"
	"slices"
	"strings"

	"github.com/papa0four/orkowatch/internal/account"
	"github.com/papa0four/orkowatch/internal/fspath"
	"github.com/papa0four/orkowatch/internal/security/registry"
)

const (
	// credentialStore holds the password field of every local account.
	// passwd(5): "The passwd file is generated from the master.passwd file by
	// pwd_mkdb(8), has the class, change, and expire fields removed, and the
	// password field replaced by a ‘*’ character."
	credentialStore = "/etc/master.passwd"

	// uidRangeFile configures the range pw(8) assigns to regular accounts.
	uidRangeFile = pwConfFile
)

// privilegeRules are the rules on administrative access the FreeBSD reader
// judges: what sudo answers, and what su requires.
var privilegeRules = slices.Concat(sudoRules, suRules())

// privilegePrograms are the programs that enforce those rules, which each
// rests on.
var privilegePrograms = map[string][]registry.FindingKey{"sudo": sudoRules, "su": suRules()}

// platformRules are the rules of platformRuleSet FreeBSD defines. root's
// password is what su asks for, so no rule asks for it to be locked. root and
// toor keep a shell by design, and uucp's is the program its transfers run.
// tests is the unprivileged account the base system's test suite runs as.
var platformRules = platformRuleSet{ // #nosec G101 -- rule keys and account names, not credentials
	emptyPassword:      "users.empty_password_hash",
	emptyPasswordShell: "users.no_password_login_shell",
	systemShell:        "users.system_account_login_shell",
	nologinPassword:    "users.nologin_account_password_set",
	suMember:           "users.su_group_member",
	nullok:             "users.pam_unix_nullok",
	shellExempt:        []string{"root", "toor", "uucp"},
	shippedNames:       []string{"tests"},
}

// unusablePrefixes begin a master.passwd password field no one can present.
// passwd(5): "A password of ‘*’ indicates that password authentication is
// disabled for that account", and one "prefixed by ‘*LOCKED*’ means that the
// account is temporarily locked out".
var unusablePrefixes = []string{"*"}

// regularUIDRange returns the range pw assigns to regular accounts, from the
// content of pw.conf.
func regularUIDRange(conf []byte) uidRange {
	return pwUIDRange(conf)
}

// hostPAM is the PAM configuration the users check reads, as OpenPAM reads
// it.
type hostPAM = *openPAM

// newHostPAM returns the reading of the host's configuration.
func newHostPAM([]registry.Distro) hostPAM {
	owner := func(info fs.FileInfo) (uint32, uint32, bool) {
		uid, gid, _, ok := fileIdentity(info)
		return uid, gid, ok
	}
	return newOpenPAM(fspath.Host("/"), freeBSDPAM, owner)
}

// freeBSDNullokShips is where FreeBSD 15.1 ships nullok on an auth rule of
// pam_unix, and freeBSDPAMUnix where it installs the module.
var freeBSDNullokShips = nullokShips{registry.DistroFreeBSD: {"etc/pam.d/system"}}

const freeBSDPAMUnix = "/usr/lib/" + pamUnixModule

// pamUnixNullok reports whether pam_unix reads arg as nullok. The module
// asks OpenPAM for the option, which matches the word alone or with a value
// after an equals sign (openpam_get_option).
func pamUnixNullok(arg string) bool {
	return arg == nullokOption || strings.HasPrefix(arg, nullokOption+"=")
}

// readHostAccounts reads /etc/passwd and, when readable, /etc/master.passwd,
// resolves who may become root from what sudo answers and what su requires,
// and reads what the policies of pam ask of pam_unix.
func readHostAccounts(ctx context.Context, pam hostPAM, families []registry.Distro) (hostAccounts, error) {
	host, err := readStoredAccounts(ctx)
	if err != nil {
		return host, err
	}

	lookup := func(ctx context.Context, group string) ([]byte, error) {
		return lookupGroup(ctx, account.GetentProgram, group)
	}
	host.applySUGate(ctx, readSUGate(pam), lookup)
	host.pamUnixFile = freeBSDPAMUnix
	host.applyNullok(readPAMUnix(pam, pamUnixNullok), freeBSDNullokShips, families)
	return host, nil
}
