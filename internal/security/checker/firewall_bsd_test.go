//go:build freebsd || openbsd

// internal/security/checker/firewall_bsd_test.go

package checker

import "testing"

// pf's state is read from what pfctl -si printed on FreeBSD 15.1 and OpenBSD
// 8.0. One that is on is enabled, not enforcing, since with no rules it passed
// every packet.
func TestPfState(t *testing.T) {
	for output, want := range map[string]firewallState{
		"Status: Enabled for 0 days 00:00:00           Debug: Urgent\n\nState Table                          Total             Rate\n": firewallEnabled,
		"Status: Disabled for 0 days 00:02:08          Debug: Urgent\n\n":                                                              firewallDisabled,
		"Status: Enabled for 0 days 00:00:36              Debug: err\n\nState Table                          Total             Rate\n": firewallEnabled,
		"Status: Disabled                                 Debug: err\n\n":                                                              firewallDisabled,
		"": firewallUnknown,
	} {
		if got := parsePfState([]byte(output)); got != want {
			t.Errorf("%q: %v, want %v", output, got, want)
		}
	}
}

// No filter of these systems names a rule of its own, and each says what its
// rules do.
func TestFirewallToolsAreJudged(t *testing.T) {
	for _, tool := range firewallTools() {
		if tool.judge == nil || tool.disabledKey != "" {
			t.Errorf("%s: judged %t, rule key %q", tool.name, tool.judge != nil, tool.disabledKey)
		}
	}
}
