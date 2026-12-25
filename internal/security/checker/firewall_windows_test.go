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

// A rule allows everything only where it is on, for incoming connections, and
// narrowed by nothing. The narrowed ones are of the forms Windows 11 holds.
func TestParseOpenRule(t *testing.T) {
	const all = "v2.32|Action=Allow|Active=TRUE|Dir=In|"
	for text, open := range map[string]bool{
		all + "Name=everything|":                                           true,
		all + "Protocol=6|Profile=Public|Name=all of TCP|":                 true,
		all + "Protocol=17|Name=all of UDP|EmbedCtxt=mine|":                true,
		all + "Protocol=1|Name=ICMP|":                                      false,
		all + "Protocol=6|LPort=22|Name=sshd|":                             false,
		all + "App=%SystemRoot%\\system32\\svchost.exe|Name=a program|":    false,
		all + "AppPkgId=S-1-15-2-1|LUOwn=S-1-5-21-1-2-3-1001|Name=an app|": false,
		all + "RA4=LocalSubnet|Name=the network it is on|":                 false,
		all + "SomethingNew=1|Name=of a later version|":                    false,
		"v2.32|Action=Block|Active=TRUE|Dir=In|Name=a block|":              false,
		"v2.32|Action=Allow|Active=FALSE|Dir=In|Name=off|":                 false,
		"v2.32|Action=Allow|Active=TRUE|Dir=Out|Name=outgoing|":            false,
		"": false,
	} {
		if _, got := parseOpenRule(text); got != open {
			t.Errorf("%s allows everything: %t, want %t", text, got, open)
		}
	}
	o, _ := parseOpenRule(all + "Profile=Private|Profile=Domain|Name=x|")
	if !o.applies("Private") || !o.applies("Domain") || o.applies("Public") {
		t.Errorf("a rule for two profiles applies to %v", o.profiles)
	}
}

// The rule on incoming connections looks at the profiles that are on, by their
// policy and by the rules that allow everything, and names what lets them in.
func TestJudgeInbound(t *testing.T) {
	const rule = "firewall.profile_allows_inbound"
	blocks, always := firewallProfile{"Private", true, inboundBlocked}, firewallProfile{"Public", true, inboundBlockedAlways}
	everywhere, public := openRule{name: "everything"}, openRule{name: "everything", profiles: []string{"Public"}}
	for name, tc := range map[string]struct {
		profiles []firewallProfile
		open     []openRule
		err      error
		want     finding.Result
		says     string
	}{
		"each blocks":               {[]firewallProfile{blocks, always}, nil, nil, finding.ResultPass, ""},
		"one allows":                {[]firewallProfile{blocks, {"Public", true, inboundAllowed}}, nil, nil, finding.ResultFail, "Public"},
		"one that is off allows":    {[]firewallProfile{blocks, {"Public", false, inboundAllowed}}, nil, nil, finding.ResultPass, ""},
		"one does not say":          {[]firewallProfile{{"Public", true, ""}}, nil, nil, finding.ResultUnknown, "Public"},
		"a rule allows everything":  {[]firewallProfile{blocks}, []openRule{everywhere}, nil, finding.ResultFail, "the rule everything"},
		"a rule of another profile": {[]firewallProfile{blocks}, []openRule{public}, nil, finding.ResultPass, ""},
		"a rule that is overridden": {[]firewallProfile{always}, []openRule{everywhere}, nil, finding.ResultPass, ""},
		"the rules were not read":   {[]firewallProfile{blocks}, nil, errors.New("denied"), finding.ResultError, "denied"},
		"not read, and one allows":  {[]firewallProfile{{"Public", true, inboundAllowed}}, nil, errors.New("denied"), finding.ResultFail, "Public"},
	} {
		f := NewFirewallChecker(registry.OSContext{Platform: registry.PlatformWindows}, func(context.Context) Listeners { return Listeners{} })
		r := newReport(f.checkIdentity)
		f.judgeInbound(context.Background(), tc.profiles, tc.open, tc.err, rule, r)
		if len(r.result.Conditions) != 1 {
			t.Fatalf("%s: %+v, want one condition", name, r.result.Conditions)
		}
		got := r.result.Conditions[0]
		if said := fmt.Sprintf("%s %+v", got.Reason, got.Evidence); got.Result != tc.want || !strings.Contains(said, tc.says) {
			t.Errorf("%s: %s saying %s, want %s saying %q", name, got.Result, said, tc.want, tc.says)
		}
	}
}
