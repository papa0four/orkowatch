//go:build windows

// internal/security/checker/firewall_windows_test.go

package checker

import (
	"context"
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

// Both rules of the Windows firewall check rest on the Windows firewall,
// whatever this host's profiles conclude them as.
func TestWindowsFirewallRulesRestOnTheFirewall(t *testing.T) {
	checker := NewFirewallChecker(registry.OSContext{Platform: registry.PlatformWindows}, func(context.Context) Listeners { return Listeners{} })
	result := checker.Check(context.Background())
	if len(result.Conditions) != 2 {
		t.Fatalf("conditions %+v, want the two rules", result.Conditions)
	}
	want := []finding.RestsOn{{Kind: finding.RestComponent, Name: "windows-firewall", Title: "The Windows firewall, its service and its filtering platform"}}
	for _, condition := range result.Conditions {
		if !slices.Equal(condition.RestsOn, want) {
			t.Errorf("%s (%s) rests on %+v, want %+v", condition.Key, condition.Result, condition.RestsOn, want)
		}
	}
}
