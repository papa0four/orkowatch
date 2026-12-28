//go:build darwin || openbsd || netbsd

// internal/security/checker/users_group.go

// What the readers that decide administrative accounts by group membership
// share: macOS by the admin group, OpenBSD and NetBSD by wheel.

package checker

import (
	"fmt"

	"github.com/papa0four/orkowatch/internal/security/finding"
	"github.com/papa0four/orkowatch/internal/security/registry"
)

// regularAccount says which identifiers are those of regular accounts: each
// from the first the platform assigns to one.
func regularAccount() func(uid uint32) bool {
	return func(uid uint32) bool { return uid >= minRegularUID }
}

// privilegeRules are the rules on administrative access these readers judge.
var privilegeRules = []registry.FindingKey{ruleAdminAccount}

// privilegePrograms names none: group membership decides the rule here, and
// no program is asked.
var privilegePrograms map[string][]registry.FindingKey

// platformRules names no rule: these platforms define none yet, and a rule
// is named here when a platform's definitions gain it.
var platformRules platformRuleSet

// passwordsUnread is what a report says where the reader takes no password
// state: no rule on an empty password is named here, and saying nothing
// would read as none being found.
const passwordsUnread = "password state is not read on this platform, so no account is judged for an empty password"

// groupLookupFailed is the gap left when the membership could not be read.
func groupLookupFailed(err error) unjudged {
	return unjudged{
		rules:  privilegeRules,
		result: finding.ResultError,
		reason: fmt.Sprintf("privileged group membership could not be determined: %v", err),
	}
}
