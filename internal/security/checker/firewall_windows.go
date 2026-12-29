//go:build windows

// internal/security/checker/firewall_windows.go

package checker

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"

	winreg "golang.org/x/sys/windows/registry"

	"github.com/papa0four/orkowatch/internal/arrival"
	"github.com/papa0four/orkowatch/internal/hostcmd"
	"github.com/papa0four/orkowatch/internal/security/finding"
	"github.com/papa0four/orkowatch/internal/security/registry"
	"github.com/papa0four/orkowatch/internal/winfilter"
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

	rules, err := readFirewallRules()
	f.judgeInbound(ctx, profiles, rules, err, defaultRule, r)
	return r.finish(ctx)
}

// inbound is what judging each profile found: what is open, what lets most ports
// be reached, why one could not be judged, and the rules that were not read.
type inbound struct {
	open, seen      []finding.Evidence
	unread, unknown []string
}

// judgeInbound concludes the rule on a profile that lets most ports be reached,
// by its policy or by a rule for any program, and records what each profile that
// is on has open. err is why the rules could not be read.
func (f *WindowsFirewallChecker) judgeInbound(ctx context.Context, profiles []firewallProfile, rules storedRules, err error, key registry.FindingKey, r *report) {
	var found inbound
	for _, profile := range profiles {
		switch {
		case !profile.active:
		case !slices.Contains([]string{inboundAllowed, inboundBlocked, inboundBlockedAlways}, profile.inbound):
			found.unknown = append(found.unknown, "netsh did not state what "+profile.name+" does with incoming connections")
		case err == nil:
			found.judge(profile, rules, r)
		case profile.inbound == inboundAllowed:
			found.lets(profile, allowsByDefault)
		}
	}

	reportUnread(found.unread, r)
	switch {
	case len(found.seen) > 0:
		r.observed(key, append(append(found.seen, hostListening(r, f.listeners(ctx))), found.open...)...)
	case err != nil:
		r.inconclusive(finding.ResultError, fmt.Sprintf("the firewall's rules could not be read: %v", err), key)
	case len(found.unknown) > 0:
		r.inconclusiveOn(finding.ResultUnknown, strings.Join(found.unknown, "; "), found.open, key)
	default:
		r.passOn(found.open, key)
	}
}

// allowsByDefault is the state of a profile that lets in what no rule names.
const allowsByDefault = "allows incoming connections by default"

// lets records that a profile lets most ports be reached, and by what.
func (i *inbound) lets(profile firewallProfile, state string) {
	i.seen = append(i.seen, evidence(finding.KindProfile, profile.name, fact(finding.FactState, state)))
}

// judge follows connections through the rules of one profile. Where it blocks
// whatever its rules allow, it has none.
func (i *inbound) judge(profile firewallProfile, rules storedRules, r *report) {
	var texts []string
	if profile.inbound != inboundBlockedAlways {
		texts = rules.of(profile.name)
	}
	allows := profile.inbound == inboundAllowed
	read, strange := winfilter.Read(texts, profile.name, allows)
	for _, text := range strange {
		if !slices.Contains(i.unread, text) {
			i.unread = append(i.unread, text)
		}
	}
	on := profileDevice(profile.name)
	reached := read.Open(on, winfilter.Afar)
	i.open = append(i.open, profileOpenings(profile.name, reached, read.Open(on, winfilter.Near)))
	reportPrograms(profile.name, read, on, r)

	meets := func(fate arrival.Fate) bool {
		return slices.ContainsFunc(reached, func(a arrival.Arrival) bool { return a.Fate == fate })
	}
	switch {
	case allows:
		i.lets(profile, allowsByDefault)
	case meets(arrival.Accepted):
		i.lets(profile, "lets most ports be reached by the rule "+strings.Join(read.Widest(), ", "))
	case meets(arrival.Unclear):
		i.unknown = append(i.unknown, "the rules do not show whether "+profile.name+" lets most ports be reached")
	}
}

// profileDevice stands for the interfaces a profile is for. Rules are of
// profiles, and Windows gives an interface one by the network it is on.
func profileDevice(profile string) *arrival.Device {
	return &arrival.Device{Name: profile, Routed: true, Outside: true, Address: map[arrival.Family]netip.Addr{
		arrival.IPv4: netip.MustParseAddr("192.0.2.1"), arrival.IPv6: netip.MustParseAddr("2001:db8::1")}}
}

// profileOpenings records what a profile has open to any program, from other
// networks, and what more it has from the network the host is on.
func profileOpenings(profile string, afar, near []arrival.Arrival) finding.Evidence {
	entry := openings(afar)[0]
	entry.Kind, entry.Subject = finding.KindProfile, profile
	var more []string
	for i, a := range near {
		if ports := a.At(arrival.Accepted); ports != "" && ports != afar[i].At(arrival.Accepted) {
			more = append(more, fmt.Sprintf("%s over %s: %s", a.Protocol, a.Family, ports))
		}
	}
	if len(more) > 0 {
		entry.Facts = append(entry.Facts, fact(finding.FactOwnNetwork, strings.Join(more, "; ")))
	}
	return entry
}

// reportPrograms lists what the rules for one program, interface, or address
// alone change of what a profile has open to any: what more is open to it, while
// a program listens there, and what is not.
func reportPrograms(profile string, rules winfilter.Rules, on *arrival.Device, r *report) {
	afar, near := rules.Programs(on, winfilter.Afar), rules.Programs(on, winfilter.Near)
	open, shut := make(map[string][]string), make(map[string][]string)
	for i, program := range afar {
		list(open, program.Name, portsOf(program.Open, program.Words), portsOf(near[i].Open, near[i].Words))
		list(shut, program.Name, portsOf(program.Shut, nil), portsOf(near[i].Shut, nil))
	}
	reportPorts(profile+" profile, open to one program, interface, or address alone, while a program listens:", open, r)
	reportPorts(profile+" profile, closed to one program, interface, or address alone, though open to others:", shut, r)
}

// list puts a name with others of the same ports: those from other networks,
// and those from the network the host is on where they differ.
func list(named map[string][]string, name, afar, near string) {
	ports := afar
	if near != afar {
		ports = strings.TrimPrefix(ports+"; from its own network: "+near, "; ")
	}
	if ports != "" {
		named[ports] = append(named[ports], name)
	}
}

// reportPorts lists names under a title, those of the same ports on one line.
func reportPorts(title string, named map[string][]string, r *report) {
	if len(named) == 0 {
		return
	}
	r.section(title)
	for _, ports := range slices.Sorted(maps.Keys(named)) {
		r.lines(" " + ports + ": " + strings.Join(named[ports], ", "))
	}
}

// portsOf is the ports let in at, with the versions of IP said once where both
// are the same, and then those a rule states by a word.
func portsOf(arrivals []arrival.Arrival, words []string) string {
	ports := make(map[arrival.Protocol]map[arrival.Family]string)
	for _, a := range arrivals {
		if ports[a.Protocol] == nil {
			ports[a.Protocol] = make(map[arrival.Family]string)
		}
		ports[a.Protocol][a.Family] = strings.Replace(a.At(arrival.Accepted), "1-65535", "any port", 1)
	}
	var said []string
	for _, protocol := range []arrival.Protocol{arrival.TCP, arrival.UDP} {
		if four := ports[protocol][arrival.IPv4]; four == ports[protocol][arrival.IPv6] {
			if four != "" {
				said = append(said, fmt.Sprintf("%s %s", protocol, four))
			}
			continue
		}
		for _, family := range []arrival.Family{arrival.IPv4, arrival.IPv6} {
			if listed := ports[protocol][family]; listed != "" {
				said = append(said, fmt.Sprintf("%s over %s %s", protocol, family, listed))
			}
		}
	}
	return strings.Join(append(said, words...), ", ")
}

// LoopbackRedirect gives false. What Windows forwards with netsh interface
// portproxy is taken by a service that listens on the network, and so is listed
// as one.
func LoopbackRedirect(context.Context) (bool, error) { return false, nil }

// policyPath is where Windows keeps the settings of the firewall Group Policy
// gives the host.
const policyPath = `SOFTWARE\Policies\Microsoft\WindowsFirewall`

// firewallRuleKeys are where Windows keeps the rules of the host itself, those a
// device manager gives it, and those Group Policy does, each over the one before
// it for a rule of the same name.
var firewallRuleKeys = []string{
	`SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules`,
	`SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\Mdm\FirewallRules`,
	policyPath + `\FirewallRules`,
}

// policyProfiles are the names Windows keeps the profiles by.
var policyProfiles = map[string]string{"Domain": "DomainProfile", "Private": "StandardProfile", "Public": "PublicProfile"}

// storedRules are the rules Windows holds, those of the host itself apart from
// the rest, and the profiles for which Group Policy leaves the host's out.
type storedRules struct {
	own, given map[string]string
	givenOnly  map[string]bool
}

// of is the rules in effect for a profile.
func (s storedRules) of(profile string) []string {
	texts := slices.Collect(maps.Values(s.given))
	if !s.givenOnly[profile] {
		for name, text := range s.own {
			if _, over := s.given[name]; !over {
				texts = append(texts, text)
			}
		}
	}
	slices.Sort(texts)
	return texts
}

// readFirewallRules reads the rules as Windows keeps them, since netsh leaves
// out the app a rule is for, and words the rest in the host's language.
func readFirewallRules() (storedRules, error) {
	rules := storedRules{own: make(map[string]string), given: make(map[string]string), givenOnly: make(map[string]bool)}
	for i, at := range firewallRuleKeys {
		into := rules.given
		if i == 0 {
			into = rules.own
		}
		if err := readRuleKey(at, into); err != nil {
			return storedRules{}, err
		}
	}
	for profile, name := range policyProfiles {
		merges, stated, err := policyNumber(policyPath+`\`+name, "AllowLocalPolicyMerge")
		if err != nil {
			return storedRules{}, err
		}
		rules.givenOnly[profile] = stated && merges == 0
	}
	return rules, nil
}

// readRuleKey reads the rules under a key, by the names Windows gives them. A
// key that is not there holds none.
func readRuleKey(at string, into map[string]string) (err error) {
	key, err := winreg.OpenKey(winreg.LOCAL_MACHINE, at, winreg.QUERY_VALUE|winreg.WOW64_64KEY)
	if errors.Is(err, winreg.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, key.Close()) }()
	names, err := key.ReadValueNames(0)
	if err != nil {
		return err
	}
	for _, name := range names {
		text, _, err := key.GetStringValue(name)
		if err != nil {
			return err
		}
		into[strings.ToLower(name)] = text
	}
	return nil
}

// policyNumber reads a number Group Policy sets, and whether it does.
func policyNumber(at, name string) (value uint64, stated bool, err error) {
	key, err := winreg.OpenKey(winreg.LOCAL_MACHINE, at, winreg.QUERY_VALUE|winreg.WOW64_64KEY)
	if errors.Is(err, winreg.ErrNotExist) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	defer func() { err = errors.Join(err, key.Close()) }()
	value, _, err = key.GetIntegerValue(name)
	if errors.Is(err, winreg.ErrNotExist) {
		return 0, false, nil
	}
	return value, err == nil, err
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
