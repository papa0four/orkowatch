// internal/security/checker/sugate.go

// Who su admits to root where PAM decides it: the pam_group rule in the auth
// chain of the su service. pam_group(8): "accepts or rejects users based on
// their membership in a particular file group". The forms decided are the
// ones su was seen to follow on FreeBSD 15.1; any other is left undecided
// with the reason.

package checker

import (
	"fmt"
	"slices"
	"strings"
)

const (
	// suService is the service whose policy su follows.
	suService = "su"

	// suGroupModule is the module that decides by group, and suGroupDefault
	// the group it checks when given none. pam_group(8): "The default is
	// wheel".
	suGroupModule  = "pam_group"
	suGroupDefault = "wheel"

	// suGroupOption names the group, suGroupDeny reverses the test and
	// suGroupTarget tests the target account in place of the applicant.
	// suGroupFailSafe admits every applicant where the group does not exist.
	suGroupOption   = "group="
	suGroupDeny     = "deny"
	suGroupTarget   = "luser"
	suGroupFailSafe = "fail_safe"
)

var (
	// suGroupControls are the controls under which a rejection by pam_group
	// refuses the applicant.
	suGroupControls = []string{"requisite", "required"}

	// suAdmitsBefore are the controls under which a rule ahead of pam_group
	// admits an applicant without reaching it, and suAdmitsSelf the modules
	// that under them admit only root or an applicant who is the target.
	suAdmitsBefore = []string{"sufficient", "binding"}
	suAdmitsSelf   = []string{"pam_rootok", "pam_self"}
)

type (
	// suGate is what the su service requires of an applicant for root: group
	// is the group pam_group checks, failSafe that the rule has fail_safe,
	// open is set where no rule checks one, and undecided says why the chain
	// was not decided. file is the policy file the decision was read in.
	suGate struct {
		group     string
		failSafe  bool
		open      bool
		file      string
		undecided string
	}
)

// readSUGate decides the auth chain su runs, as OpenPAM assembles it.
func readSUGate(lib *openPAM) suGate {
	chain, undecided := lib.chain(suService, pamAuth)
	switch {
	case undecided != "":
		return suGate{undecided: undecided}
	case len(chain) == 0:
		return suGate{undecided: "no policy gives " + suService + " a rule of " + pamAuth}
	}

	var gate *suGate
	for _, rule := range chain {
		module := pamModuleName(rule.target)

		switch {
		case module == suGroupModule && gate != nil:
			return suGate{undecided: rule.at() + " is a second " + suGroupModule + " rule"}
		case module == suGroupModule:
			decided := suGroupRule(rule)
			if decided.undecided != "" {
				return decided
			}
			gate = &decided
		case gate != nil:
			// A rule after the group is checked admits no one the group
			// rule refused.
		case slices.Contains(suAdmitsBefore, rule.control) && !slices.Contains(suAdmitsSelf, module):
			return suGate{undecided: fmt.Sprintf("%s admits by %s, and no %s rule is ahead of it", rule.at(), module, suGroupModule)}
		}
	}

	if gate == nil {
		return suGate{open: true, file: "/" + lib.policyOf(suService)}
	}
	return *gate
}

// suGroupRule decides one pam_group rule.
func suGroupRule(rule pamEntry) suGate {
	if !slices.Contains(suGroupControls, rule.control) {
		return suGate{undecided: fmt.Sprintf("%s gives %s the control %s", rule.at(), suGroupModule, rule.control)}
	}

	gate := suGate{group: suGroupDefault, file: "/" + rule.file}
	for _, arg := range rule.args {
		switch name, found := strings.CutPrefix(arg, suGroupOption); {
		case found:
			gate.group = name
		case arg == suGroupFailSafe:
			gate.failSafe = true
		case arg == suGroupDeny, arg == suGroupTarget:
			return suGate{undecided: fmt.Sprintf("%s gives %s the option %s", rule.at(), suGroupModule, arg)}
		}
	}
	return gate
}
