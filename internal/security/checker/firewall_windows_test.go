//go:build windows

// internal/security/checker/firewall_windows_test.go

package checker

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/papa0four/orkowatch/internal/security/finding"
	"github.com/papa0four/orkowatch/internal/security/registry"
)

// netshState is what netsh advfirewall show allprofiles state printed on
// Windows 11 on 2026-11-30, its CRLF line endings kept.
const netshState = "\r\nDomain Profile Settings: \r\n" +
	"----------------------------------------------------------------------\r\n" +
	"State                                 ON\r\n\r\n" +
	"Private Profile Settings: \r\n" +
	"----------------------------------------------------------------------\r\n" +
	"State                                 ON\r\n\r\n" +
	"Public Profile Settings: \r\n" +
	"----------------------------------------------------------------------\r\n" +
	"State                                 ON\r\nOk.\r\n\r\n"

// Each profile's state is read from the State line of its own section, in
// the fixed order of the profiles; a State line with more than its value, or
// one before any profile's heading, is not read, and a localized netsh, whose
// headings are not the English ones, gives no profiles.
func TestParseWindowsFirewallStatus(t *testing.T) {
	all := []firewallProfile{{name: "Domain", active: true}, {name: "Private", active: true}, {name: "Public", active: true}}
	if got := parseWindowsFirewallStatus(netshState); !slices.Equal(got, all) {
		t.Errorf("netsh's output gave %+v, want %+v", got, all)
	}

	publicOff := strings.Replace(netshState, "Public Profile Settings: \r\n"+
		"----------------------------------------------------------------------\r\n"+
		"State                                 ON", "Public Profile Settings: \r\n"+
		"----------------------------------------------------------------------\r\n"+
		"State                                 OFF", 1)
	if got := parseWindowsFirewallStatus(publicOff); !slices.Equal(got, []firewallProfile{all[0], all[1], {name: "Public"}}) {
		t.Errorf("the public profile turned off gave %+v", got)
	}

	if got := parseWindowsFirewallStatus("State ON\r\nDomain Profile Settings:\r\nState ON extra\r\n"); len(got) != 0 {
		t.Errorf("State lines before a heading or with more than a value gave %+v", got)
	}
	if got := parseWindowsFirewallStatus(strings.ReplaceAll(netshState, " Profile Settings", "")); len(got) != 0 {
		t.Errorf("a localized netsh gave %+v, want no profiles", got)
	}
}

// Each rule of the Windows firewall check rest on the Windows firewall,
// whatever this host's profiles conclude them as.
func TestWindowsFirewallRulesRestOnTheFirewall(t *testing.T) {
	checker := NewFirewallChecker(registry.OSContext{Platform: registry.PlatformWindows}, func(context.Context) Listeners { return Listeners{} })
	result := checker.Check(context.Background())
	if len(result.Conditions) != 3 {
		t.Fatalf("conditions %+v, want the three rules", result.Conditions)
	}
	want := []finding.RestsOn{{Kind: finding.RestComponent, Name: "windows-firewall", Title: "The Windows firewall, its service and its filtering platform"}}
	for _, condition := range result.Conditions {
		if !slices.Equal(condition.RestsOn, want) {
			t.Errorf("%s (%s) rests on %+v, want %+v", condition.Key, condition.Result, condition.RestsOn, want)
		}
	}
}

// A profile's policy for incoming connections is read from the line of its own
// section, as netsh advfirewall show allprofiles printed it on Windows 11.
func TestParseWindowsFirewallPolicy(t *testing.T) {
	section := func(name, policy string) string {
		return "\r\n" + name + " Profile Settings: \r\n----\r\nState                                 ON\r\n" +
			"Firewall Policy                       " + policy + ",AllowOutbound\r\nLocalFirewallRules                    N/A (GPO-store only)\r\n"
	}
	got := parseWindowsFirewallStatus(section("Domain", "BlockInbound") + section("Private", "AllowInbound") + section("Public", "BlockInboundAlways"))
	want := []firewallProfile{{"Domain", true, inboundBlocked}, {"Private", true, inboundAllowed}, {"Public", true, inboundBlockedAlways}}
	if !slices.Equal(got, want) {
		t.Errorf("%+v, want %+v", got, want)
	}
}

// The rules Group Policy gives a host are in effect over its own of the same
// name, and alone where it leaves the host's out of a profile.
func TestStoredRules(t *testing.T) {
	rules := storedRules{own: map[string]string{"a": "own a", "b": "own b"}, given: map[string]string{"a": "given a"}, givenOnly: map[string]bool{"Public": true}}
	if got := rules.of("Private"); !slices.Equal(got, []string{"given a", "own b"}) {
		t.Errorf("a profile both are in effect for has %q", got)
	}
	if got := rules.of("Public"); !slices.Equal(got, []string{"given a"}) {
		t.Errorf("a profile Group Policy's alone are in effect for has %q", got)
	}
}

// The rule on incoming connections looks at the profiles that are on, by their
// policy and by the rules for any program, names what lets most ports be
// reached, and states what is open whatever it concludes.
func TestJudgeInbound(t *testing.T) {
	const rule = "firewall.profile_allows_inbound"
	blocks, always := firewallProfile{"Private", true, inboundBlocked}, firewallProfile{"Public", true, inboundBlockedAlways}
	const everywhere, public = "v2.32|Action=Allow|Active=TRUE|Dir=In|Name=everything|", "v2.32|Action=Allow|Active=TRUE|Dir=In|Profile=Public|Name=everything|"
	const ssh, program = "v2.32|Action=Allow|Active=TRUE|Dir=In|Protocol=6|LPort=22|Name=ssh|", `v2.32|Action=Allow|Active=TRUE|Dir=In|App=C:\x.exe|Name=x|`
	const strange = "v2.32|Action=Allow|Active=TRUE|Dir=In|SomethingNew=1|Name=y|"
	for name, tc := range map[string]struct {
		profiles []firewallProfile
		rules    []string
		err      error
		want     finding.Result
		says     string
	}{
		"each blocks":               {[]firewallProfile{blocks, always}, nil, nil, finding.ResultPass, "Subject:Private Facts:[{Name:tcp_ipv4 Value:none}"},
		"a port is open":            {[]firewallProfile{blocks}, []string{ssh}, nil, finding.ResultPass, "{Name:tcp_ipv4 Value:22}"},
		"open to one program":       {[]firewallProfile{blocks}, []string{program}, nil, finding.ResultPass, "{Name:tcp_ipv4 Value:none}"},
		"a rule not read":           {[]firewallProfile{blocks}, []string{strange}, nil, finding.ResultUnknown, "whether Private lets most ports be reached"},
		"one allows":                {[]firewallProfile{blocks, {"Public", true, inboundAllowed}}, nil, nil, finding.ResultFail, "Public"},
		"one that is off allows":    {[]firewallProfile{blocks, {"Public", false, inboundAllowed}}, nil, nil, finding.ResultPass, ""},
		"one does not say":          {[]firewallProfile{{"Public", true, ""}}, nil, nil, finding.ResultUnknown, "Public"},
		"a rule allows everything":  {[]firewallProfile{blocks}, []string{everywhere}, nil, finding.ResultFail, "lets most ports be reached by the rule everything"},
		"a rule of another profile": {[]firewallProfile{blocks}, []string{public}, nil, finding.ResultPass, ""},
		"a rule that is overridden": {[]firewallProfile{always}, []string{everywhere}, nil, finding.ResultPass, ""},
		"the rules were not read":   {[]firewallProfile{blocks}, nil, errors.New("denied"), finding.ResultError, "denied"},
		"not read, and one allows":  {[]firewallProfile{{"Public", true, inboundAllowed}}, nil, errors.New("denied"), finding.ResultFail, "Public"},
	} {
		f := NewFirewallChecker(registry.OSContext{Platform: registry.PlatformWindows}, func(context.Context) Listeners { return Listeners{} })
		r := newReport(f.checkIdentity)
		own := make(map[string]string)
		for _, text := range tc.rules {
			own[text] = text
		}
		f.judgeInbound(context.Background(), tc.profiles, storedRules{own: own}, tc.err, rule, r)
		if len(r.result.Conditions) != 1 {
			t.Fatalf("%s: %+v, want one condition", name, r.result.Conditions)
		}
		got := r.result.Conditions[0]
		if said := fmt.Sprintf("%s %+v", got.Reason, got.Evidence); got.Result != tc.want || !strings.Contains(said, tc.says) {
			t.Errorf("%s: %s saying %s, want %s saying %q", name, got.Result, said, tc.want, tc.says)
		}
	}
}
