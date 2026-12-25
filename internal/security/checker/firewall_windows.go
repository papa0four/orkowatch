//go:build windows

// internal/security/checker/firewall_windows.go

package checker

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	winreg "golang.org/x/sys/windows/registry"

	"github.com/papa0four/orkowatch/internal/hostcmd"
	"github.com/papa0four/orkowatch/internal/security/finding"
	"github.com/papa0four/orkowatch/internal/security/registry"
)

type (
	// WindowsFirewallChecker implements FirewallChecker for Windows systems.
	// listeners returns the host's sockets, from which where the host
	// listens is recorded.
	WindowsFirewallChecker struct {
		checkIdentity
		listeners ListenersFunc
	}

	// firewallProfile is one Windows Firewall profile, whether it is on, and
	// what it does with an incoming connection no rule names, as netsh words
	// it.
	firewallProfile struct {
		name    string
		active  bool
		inbound string
	}
)

// firewallProfileNames lists the profiles netsh reports, in the order it
// reports them, so output is stable across runs.
var firewallProfileNames = []string{"Domain", "Private", "Public"}

// NewFirewallChecker returns the firewall checker for Windows hosts.
func NewFirewallChecker(osCtx registry.OSContext, listeners ListenersFunc) *WindowsFirewallChecker {
	return &WindowsFirewallChecker{
		checkIdentity: checkIdentity{
			domain:   "Firewall Configuration",
			analyzes: "firewall configuration and rules",
			osCtx:    osCtx,
		},
		listeners: listeners,
	}
}

// What a profile does with an incoming connection no rule names: lets it in,
// or blocks it and every rule's exception with it.
const (
	inboundAllowed       = "AllowInbound"
	inboundBlockedAlways = "BlockInboundAlways"
	inboundBlocked       = "BlockInbound"
)

// componentWindowsFirewall is the registry's name for the Windows firewall,
// which is part of every Windows host and which each rule rests on.
const componentWindowsFirewall = "windows-firewall"

// Check implements FirewallChecker interface for Windows systems. Output in
// which no profile state is recognized is concluded as unknown: netsh prints
// localized headings, and reading none of them is not the same as reading
// every profile off.
func (f *WindowsFirewallChecker) Check(ctx context.Context) finding.AuditResult {
	const (
		partialRule registry.FindingKey = "firewall.profile_inactive"
		totalRule   registry.FindingKey = "firewall.all_profiles_disabled"
		defaultRule registry.FindingKey = "firewall.profile_allows_inbound"
	)

	r := newReport(f.checkIdentity)
	for _, rule := range []registry.FindingKey{partialRule, totalRule, defaultRule} {
		r.restsOnComponent(rule, componentWindowsFirewall)
	}

	output, err := hostcmd.RunProgram(ctx, "netsh.exe", "advfirewall", "show", "allprofiles")
	if err != nil {
		r.inconclusive(finding.ResultError,
			fmt.Sprintf("Windows Firewall status could not be read: %v", err), partialRule, totalRule, defaultRule)
		return r.finish(ctx)
	}

	profiles := parseWindowsFirewallStatus(output)
	if len(profiles) == 0 {
		r.inconclusive(finding.ResultUnknown,
			"no profile state was recognized in the netsh output", partialRule, totalRule, defaultRule)
		return r.finish(ctx)
	}

	var inactive []finding.Evidence
	for _, profile := range profiles {
		if profile.active {
			r.note(finding.SymbolOK, "%s profile is active", profile.name)
			continue
		}
		inactive = append(inactive, evidence(finding.KindProfile, profile.name, fact(finding.FactState, "OFF")))
	}

	switch {
	case len(inactive) == 0:
		r.pass(partialRule, totalRule)
	case len(inactive) == len(profiles):
		r.observed(totalRule, append(inactive, hostListening(r, f.listeners(ctx)))...)
		r.inconclusive(finding.ResultNotChecked, "superseded by "+string(totalRule), partialRule)
		r.inconclusive(finding.ResultNotApplicable, "no firewall filters the host", defaultRule)
		return r.finish(ctx)
	default:
		r.observed(partialRule, append(inactive, hostListening(r, f.listeners(ctx)))...)
		r.pass(totalRule)
	}

	open, err := readOpenRules()
	f.judgeInbound(ctx, profiles, open, err, defaultRule, r)
	f.reportRules(ctx, r)
	return r.finish(ctx)
}

// judgeInbound concludes the rule on incoming connections no rule names. A
// profile that is on lets them in by its policy, or by a rule that allows
// everything from everyone, which is as good as none. open are those rules, and
// err why they could not be read.
func (f *WindowsFirewallChecker) judgeInbound(ctx context.Context, profiles []firewallProfile, open []openRule, err error, rule registry.FindingKey, r *report) {
	var seen []finding.Evidence
	var unknown []string
	for _, profile := range profiles {
		if !profile.active {
			continue
		}
		state := ""
		switch profile.inbound {
		case inboundAllowed:
			state = "allows incoming connections by default"
		case inboundBlocked:
			for _, o := range open {
				if o.applies(profile.name) {
					state = "allows every incoming connection by the rule " + o.name
				}
			}
		case inboundBlockedAlways:
		default:
			unknown = append(unknown, profile.name)
		}
		if state != "" {
			seen = append(seen, evidence(finding.KindProfile, profile.name, fact(finding.FactState, state)))
		}
	}
	switch {
	case len(seen) > 0:
		r.observed(rule, append(seen, hostListening(r, f.listeners(ctx)))...)
	case err != nil:
		r.inconclusive(finding.ResultError, fmt.Sprintf("the firewall's rules could not be read: %v", err), rule)
	case len(unknown) > 0:
		r.inconclusive(finding.ResultUnknown, "netsh did not state what is done with incoming connections: "+strings.Join(unknown, ", "), rule)
	default:
		r.pass(rule)
	}
}

// openRule is a rule that allows every incoming connection: its name, and the
// profiles it is for, or none for all of them.
type openRule struct {
	name     string
	profiles []string
}

func (o openRule) applies(profile string) bool {
	return len(o.profiles) == 0 || slices.Contains(o.profiles, profile)
}

// firewallRuleKeys are where Windows keeps the rules of the host itself and
// those Group Policy gives it.
var firewallRuleKeys = []string{
	`SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules`,
	`SOFTWARE\Policies\Microsoft\WindowsFirewall\FirewallRules`,
}

// readOpenRules reads the rules that allow every incoming connection. They are
// read as Windows keeps them, since netsh leaves out the app a rule is for, and
// words the rest in the host's language.
func readOpenRules() ([]openRule, error) {
	var open []openRule
	for _, path := range firewallRuleKeys {
		key, err := winreg.OpenKey(winreg.LOCAL_MACHINE, path, winreg.QUERY_VALUE|winreg.WOW64_64KEY)
		if errors.Is(err, winreg.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		names, err := key.ReadValueNames(0)
		for _, name := range names {
			value, _, errValue := key.GetStringValue(name)
			err = errors.Join(err, errValue)
			if o, ok := parseOpenRule(value); ok {
				open = append(open, o)
			}
		}
		if err := errors.Join(err, key.Close()); err != nil {
			return nil, err
		}
	}
	return open, nil
}

// parseOpenRule reads a rule as Windows keeps it, fields of a name and a value
// between bars, and reports whether it allows every incoming connection: it is
// on, and has no field that narrows it, as an app, a port, or an address. A
// field not known here is taken to narrow it.
func parseOpenRule(text string) (openRule, bool) {
	var o openRule
	stated := make(map[string]string)
	for _, field := range strings.Split(text, "|") {
		name, value, ok := strings.Cut(field, "=")
		if !ok {
			continue
		}
		switch name {
		case "Action", "Active", "Dir", "Protocol":
			stated[name] = strings.ToLower(value)
		case "Profile":
			o.profiles = append(o.profiles, value)
		case "Name":
			o.name = value
		case "Desc", "EmbedCtxt", "Edge":
		default:
			return openRule{}, false
		}
	}
	// A rule for TCP or for UDP, by its number, lets in every one of those.
	return o, stated["Action"] == "allow" && stated["Active"] == "true" && stated["Dir"] == "in" &&
		slices.Contains([]string{"", "6", "17"}, stated["Protocol"])
}

// reportRules lists the rules the firewall holds, which is worth doing only
// when at least one profile is enforcing them.
func (f *WindowsFirewallChecker) reportRules(ctx context.Context, r *report) {
	output, err := hostcmd.RunProgram(ctx, "netsh.exe", "advfirewall", "firewall", "show", "rule", "name=all", "verbose")
	if err != nil {
		r.note(finding.SymbolError, "Error enumerating firewall rules: %v", err)
		return
	}

	r.section("Firewall Rules:")
	for _, rule := range parseWindowsFirewallRules([]byte(output)) {
		r.lines(" " + rule)
	}
}

// parseWindowsFirewallStatus reads the per-profile state from netsh output.
// Each profile's section is headed "<Name> Profile Settings:" and carries a
// "State  ON|OFF" line, and one of its policy, incoming before outgoing; each is
// read from that line's value field rather than searched for as a substring. Profiles are returned in the fixed order
// of firewallProfileNames. The headings are English literals, so a localized
// netsh reports no profiles at all rather than wrong ones.
func parseWindowsFirewallStatus(output string) []firewallProfile {
	active := make(map[string]bool, len(firewallProfileNames))
	inbound := make(map[string]string, len(firewallProfileNames))
	seen := make(map[string]bool, len(firewallProfileNames))

	current := ""
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		for _, name := range firewallProfileNames {
			if strings.HasPrefix(line, name+" Profile") {
				current = name
			}
		}

		if state, ok := after(line, "State"); current != "" && ok && len(state) == 1 {
			seen[current] = true
			active[current] = strings.EqualFold(state[0], "ON")
		}
		if policy, ok := after(line, "Firewall", "Policy"); current != "" && ok && len(policy) == 1 {
			inbound[current], _, _ = strings.Cut(policy[0], ",")
		}
	}

	profiles := make([]firewallProfile, 0, len(firewallProfileNames))
	for _, name := range firewallProfileNames {
		if seen[name] {
			profiles = append(profiles, firewallProfile{name: name, active: active[name], inbound: inbound[name]})
		}
	}
	return profiles
}

// parseWindowsFirewallRules keeps each rule's name, enabled state, and
// direction from the verbose rule listing.
func parseWindowsFirewallRules(output []byte) []string {
	return filterLines(output, func(line string) bool {
		return strings.HasPrefix(line, "Rule Name:") ||
			strings.HasPrefix(line, "Enabled:") ||
			strings.HasPrefix(line, "Direction:")
	})
}
