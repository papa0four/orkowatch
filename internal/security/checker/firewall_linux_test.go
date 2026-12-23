//go:build linux

// internal/security/checker/firewall_linux_test.go

package checker

import (
	"context"
	"slices"
	"testing"

	"github.com/papa0four/orkowatch/internal/hostcmd"
	"github.com/papa0four/orkowatch/internal/security/finding"
	"github.com/papa0four/orkowatch/internal/security/registry"
)

// What iptables 1.8.7 and ufw 0.36.1 printed on Ubuntu 22.04 in each state.
const (
	iptablesNoRules     = "-P INPUT ACCEPT\n-P FORWARD ACCEPT\n-P OUTPUT ACCEPT\n"
	iptablesDropPolicy  = "-P INPUT DROP\n-P FORWARD ACCEPT\n-P OUTPUT ACCEPT\n-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT\n"
	iptablesInputRule   = "-P INPUT ACCEPT\n-P FORWARD ACCEPT\n-P OUTPUT ACCEPT\n-A INPUT -p tcp -m tcp --dport 22 -j DROP\n"
	iptablesForwardRule = "-P INPUT ACCEPT\n-P FORWARD ACCEPT\n-P OUTPUT ACCEPT\n-A FORWARD -j DROP\n"

	ufwInactive = "Status: inactive\n"
	ufwActive   = `Status: active
Logging: on (low)
Default: deny (incoming), allow (outgoing), deny (routed)
New profiles: skip

To                         Action      From
--                         ------      ----
22/tcp                     ALLOW IN    Anywhere
23/tcp                     DENY IN     Anywhere
25/tcp                     REJECT IN   Anywhere
2222/tcp                   LIMIT IN    Anywhere
22/tcp (v6)                ALLOW IN    Anywhere (v6)

`
)

// iptables enforces with a policy that drops or with a rule on INPUT, and a
// rule on another chain is not one; ufw says so itself. firewalld 1.1.1
// printed "running" on Ubuntu 22.04; stopped, it printed nothing there and
// answered by its status, so a reply of "not running" is as unknown as none.
func TestLinuxFirewallStates(t *testing.T) {
	for _, tc := range []struct {
		name   string
		parse  func([]byte) firewallState
		output string
		want   firewallState
	}{
		{"iptables no rules", parseIptablesState, iptablesNoRules, firewallDisabled},
		{"iptables drop policy", parseIptablesState, iptablesDropPolicy, firewallEnforcing},
		{"iptables input rule", parseIptablesState, iptablesInputRule, firewallEnforcing},
		{"iptables forward rule only", parseIptablesState, iptablesForwardRule, firewallDisabled},
		{"iptables no policy", parseIptablesState, "", firewallUnknown},
		{"ufw inactive", parseUfwState, ufwInactive, firewallDisabled},
		{"ufw active", parseUfwState, ufwActive, firewallEnforcing},
		{"ufw no status", parseUfwState, "", firewallUnknown},
		{"firewalld running", parseFirewalldState, "running\n", firewallEnforcing},
		{"firewalld not running", parseFirewalldState, "not running\n", firewallUnknown},
		{"firewalld other", parseFirewalldState, "", firewallUnknown},
	} {
		if got := tc.parse([]byte(tc.output)); got != tc.want {
			t.Errorf("%s: state %d, want %d", tc.name, got, tc.want)
		}
	}
}

// The rules kept are iptables' policy and rule lines and ufw's lines that
// state an action: its Default line states policies in lower case and is not
// one.
func TestLinuxFirewallRules(t *testing.T) {
	for _, tc := range []struct {
		name   string
		parse  func([]byte) []string
		output string
		want   []string
	}{
		{"iptables", parseIptablesRules, iptablesDropPolicy, []string{
			"-P INPUT DROP", "-P FORWARD ACCEPT", "-P OUTPUT ACCEPT", "-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT",
		}},
		{"ufw inactive", parseUfwRules, ufwInactive, []string{}},
		{"ufw active", parseUfwRules, ufwActive, []string{
			"22/tcp                     ALLOW IN    Anywhere",
			"23/tcp                     DENY IN     Anywhere",
			"25/tcp                     REJECT IN   Anywhere",
			"2222/tcp                   LIMIT IN    Anywhere",
			"22/tcp (v6)                ALLOW IN    Anywhere (v6)",
		}},
	} {
		if got := tc.parse([]byte(tc.output)); !slices.Equal(got, tc.want) {
			t.Errorf("%s: rules %q, want %q", tc.name, got, tc.want)
		}
	}
}

// Every Linux manager names the rule it is judged by, and Linux defines it:
// a result recorded against an undefined key panics.
func TestLinuxFirewallToolKeysAreDefined(t *testing.T) {
	linux := registry.OSContext{Platform: registry.PlatformLinux, Families: []registry.Distro{registry.DistroGeneric}}
	for _, tool := range firewallTools() {
		if _, ok := registry.Lookup(linux, tool.disabledKey); !ok {
			t.Errorf("%s: rule key %q is not defined for Linux", tool.name, tool.disabledKey)
		}
	}
}

// A manager's rule rests on the package of its program and on the filter it
// programs, whether it holds or not, and the host's rule on those of the
// managers found enforcing. A manager not installed rests on nothing, and so
// does the host's rule when none enforces. sh stands for each manager's
// program: a package installs it on every host. The file stated is the one
// the program's path leads to, which its package manager was asked about.
func TestFirewallRulesRestOnManagerAndFilter(t *testing.T) {
	sh, err := hostcmd.Find("sh")
	if err != nil {
		t.Skip(err)
	}
	file := fileOf(t, sh)
	state := func(s firewallState) func([]byte) firewallState { return func([]byte) firewallState { return s } }
	none := func([]byte) []string { return nil }
	linux := checkIdentity{osCtx: registry.OSContext{Platform: registry.PlatformLinux, Families: []registry.Distro{registry.DistroGeneric}}}
	enforcing := firewallTool{name: "iptables", program: "sh", backend: backendNetfilter, stateArgs: []string{"true"}, parseState: state(firewallEnforcing), parseRules: none, disabledKey: "firewall.iptables_default_accept"}
	disabled := firewallTool{name: "ufw", program: "sh", backend: backendNetfilter, stateArgs: []string{"true"}, parseState: state(firewallDisabled), parseRules: none, disabledKey: "firewall.ufw_inactive"}
	absent := firewallTool{name: "firewalld", program: "sh", backend: backendNetfilter, stateArgs: []string{"owatch-no-such-program"}, parseState: state(firewallEnforcing), disabledKey: "firewall.firewalld_not_running"}

	rests := func(tools ...firewallTool) map[string][]finding.RestsOn {
		r := newReport(linux)
		reach := evidence(finding.KindListening, "host", fact(finding.FactListening, "none"))
		(&UnixFirewallChecker{}).judge(context.Background(), tools, reach, r)
		got := make(map[string][]finding.RestsOn)
		for _, condition := range r.finish(context.Background()).Conditions {
			got[condition.Key] = condition.RestsOn
		}
		return got
	}
	stated := func(on []finding.RestsOn) bool {
		return len(on) >= 2 && on[len(on)-1] == finding.RestsOn{Kind: finding.RestComponent, Name: "netfilter", Title: "The Linux kernel's packet filter"} &&
			!slices.ContainsFunc(on[:len(on)-1], func(o finding.RestsOn) bool {
				return o.Kind != finding.RestPackage || o.Name == "" || o.Manager == "" || o.File != file
			})
	}

	got := rests(enforcing, disabled, absent)
	for _, key := range []string{"firewall.iptables_default_accept", "firewall.ufw_inactive", "firewall.no_active_manager"} {
		if !stated(got[key]) {
			t.Errorf("%s rests on %+v, want the packages that install %s and then netfilter", key, got[key], sh)
		}
	}
	if on, concluded := got["firewall.firewalld_not_running"]; !concluded || on != nil {
		t.Errorf("a manager not installed rests on %+v (concluded %t), want nothing", on, concluded)
	}

	got = rests(disabled, absent)
	if on, concluded := got["firewall.no_active_manager"]; !concluded || on != nil {
		t.Errorf("with no manager enforcing the host's rule rests on %+v (concluded %t), want nothing", on, concluded)
	}
	if !stated(got["firewall.ufw_inactive"]) {
		t.Errorf("a manager not enforcing rests on %+v", got["firewall.ufw_inactive"])
	}
}
