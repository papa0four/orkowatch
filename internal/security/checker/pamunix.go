//go:build linux || freebsd

// internal/security/checker/pamunix.go

// What a host's PAM policies ask of pam_unix: which auth rules have it admit
// an account whose password is empty, and which password rules it stores a
// new password by.

package checker

import (
	"context"
	"slices"
	"strings"

	"github.com/papa0four/orkowatch/internal/security/finding"
	"github.com/papa0four/orkowatch/internal/security/registry"
)

const (
	// pamUnixModule is the file pam_unix is installed as.
	pamUnixModule = "pam_unix.so"

	// nullokOption has pam_unix admit an account whose password is empty.
	nullokOption = "nullok"

	// rulePAMPaths is the rule on who controls a policy file, a module, or a
	// component of the path to one.
	rulePAMPaths registry.FindingKey = "users.pam_path_controlled"

	// rulePAMNetwork is the rule on a policy file or a module another machine
	// serves.
	rulePAMNetwork registry.FindingKey = "users.pam_path_on_network"

	// noPAMPolicy is why a rule on pam_unix does not apply to a host with no
	// policy: what admits an account there is not PAM.
	noPAMPolicy = "no PAM policy is installed on this host"
)

type (
	// pamUnixUse is what a host's policies ask of pam_unix. policies is
	// whether the host has any policy. admitting are the auth rules that give
	// the module nullok, and storing the password rules that name it. unseen
	// is what of the configuration could not be opened.
	pamUnixUse struct {
		policies  bool
		admitting []pamWire
		storing   []pamWire
		unseen    []string
	}

	// nullokShips are the policy files a family's base system installs with
	// nullok on an auth rule naming pam_unix, relative to the root of the file
	// system. A family with none was read and ships none. A file another
	// package installs was not read, so no more is said of it than that.
	nullokShips map[registry.Distro][]string
)

// clear reports whether every component was judged and nothing was found.
func (j controlJudgment) clear() bool {
	return len(j.held) == 0 && j.unread == ""
}

// checkPAMPaths records the rules on the paths of the files the host's PAM
// library reads. Every chain is read, which walks each policy file and each
// module a rule names, and each component of each walk is judged: the
// library opens them as root for every service that authenticates. What
// could not be opened, or could not be told to be the file loaded, leaves
// a rule in error where nothing else is found. A host with no policy and
// nothing found has nothing a rule applies to.
func checkPAMPaths(ctx context.Context, r *report, pam hostPAM) {
	judgePAMPaths(r, pam, hostPathControl(ctx), hostMounts(ctx))
}

// judgePAMPaths is checkPAMPaths with who controls a component judged by
// control, and where it lies by mounts.
func judgePAMPaths(r *report, pam hostPAM, control pathControl, mounts mountTable) {
	stack := readPAMStack(pam, nil)
	paths := newControlledPaths(control, mounts)
	paths.addWalked(pam.files, "/")
	noPolicy, unjudged := len(pam.services()) == 0, slices.Concat(stack.unseen, stack.unjudged)
	for _, judged := range paths.judgments(platformRules.pamPaths) {
		if noPolicy && judged.clear() {
			r.inconclusive(finding.ResultNotApplicable, noPAMPolicy, judged.rule)
			continue
		}
		if len(unjudged) > 0 {
			r.inconclusive(finding.ResultError, "part of the PAM configuration could not be judged: "+strings.Join(unjudged, "; "), judged.rule)
		}
		judged.conclude(r, judged.rule)
	}
}

// readPAMUnix reads what lib's policies ask of pam_unix. admits reports
// whether an argument is nullok as the platform's module reads it.
func readPAMUnix(lib pamLibrary, admits func(arg string) bool) pamUnixUse {
	stack := readPAMStack(lib, []string{pamUnixModule})
	use := pamUnixUse{policies: len(lib.services()) > 0, unseen: stack.unseen}
	for _, rule := range stack.wiring(pamUnixModule) {
		switch {
		case rule.facility == pamAuth && slices.ContainsFunc(rule.args, admits):
			use.admitting = append(use.admitting, rule)
		case rule.facility == pamChauthtok:
			use.storing = append(use.storing, rule)
		}
	}
	return use
}

// unseenReason says what could not be opened, for a rule that found nothing
// in what could.
func (use pamUnixUse) unseenReason() string {
	return "part of the PAM configuration could not be read: " + strings.Join(use.unseen, "; ")
}

// emptyAdmitted names the services whose auth rules have pam_unix admit an
// account with an empty password, or says why none is named.
func (use pamUnixUse) emptyAdmitted() string {
	var services []string
	for _, rule := range use.admitting {
		for service := range strings.SplitSeq(rule.services, ", ") {
			if !slices.Contains(services, service) {
				services = append(services, service)
			}
		}
	}
	slices.Sort(services)
	switch {
	case len(services) > 0:
		return strings.Join(services, ", ")
	case !use.policies:
		return "none: " + noPAMPolicy
	case len(use.unseen) > 0:
		return "not established: " + use.unseenReason()
	default:
		return "none: no auth rule gives " + pamUnixModule + " " + nullokOption
	}
}

// applyNullok records the auth rules that give pam_unix nullok, each with
// whether the host's family ships its file with one, and says on each account
// which services they are. A rule that was read is reported whatever else
// could not be; with none read, what could not be opened leaves the rule
// without a judgment.
func (h *hostAccounts) applyNullok(use pamUnixUse, ships nullokShips, families []registry.Distro) {
	h.emptyAdmitted = use.emptyAdmitted()
	rule := []registry.FindingKey{platformRules.nullok}
	switch {
	case !use.policies:
		h.unjudged = append(h.unjudged, unjudged{rules: rule, result: finding.ResultNotApplicable, reason: noPAMPolicy})
	case len(use.admitting) == 0 && len(use.unseen) > 0:
		h.unjudged = append(h.unjudged, unjudged{rules: rule, result: finding.ResultError, reason: use.unseenReason()})
	}
	for _, admitting := range use.admitting {
		h.hostwide = append(h.hostwide, observation{rule: platformRules.nullok, evidence: evidence(finding.KindPAMRule, admitting.subject,
			fact(finding.FactLine, admitting.line),
			fact(finding.FactValue, admitting.written()),
			fact(finding.FactServices, admitting.services),
			fact(finding.FactShipped, ships.state(families, admitting.file)),
		)})
	}
}

// state says whether the first of families that was read ships file with
// nullok, and is empty where none was read.
func (ships nullokShips) state(families []registry.Distro, file string) string {
	for _, family := range families {
		files, read := ships[family]
		switch {
		case !read:
			continue
		case slices.Contains(files, file):
			return string(family) + " ships this file with " + nullokOption
		default:
			return "the base system of " + string(family) + " does not ship this file with " + nullokOption
		}
	}
	return ""
}

// written is the rule's control and arguments as a policy writes them, a
// control of several values within its brackets.
func (w pamWire) written() string {
	control := w.control
	if strings.Contains(control, "=") {
		control = "[" + control + "]"
	}
	return strings.Join(append([]string{control}, w.args...), " ")
}
