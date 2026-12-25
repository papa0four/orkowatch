//go:build linux

// internal/security/checker/firewall_linux_test.go

package checker

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/papa0four/orkowatch/internal/arrival"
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
		(&UnixFirewallChecker{}).judge(context.Background(), tools, kernelFilter{}, reach, r)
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

// The rule of a manager that filters nothing says the host is open, as the
// host's rule does. Neither fails where the kernel holds a chain that
// filters, whichever manager is asked first, and neither is decided where the
// kernel's rules could not be read. A manager found enforcing decides them
// as well as the kernel does.
func TestFirewallRulesHeedEveryFilter(t *testing.T) {
	const iptables, ufw, host = "firewall.iptables_default_accept", "firewall.ufw_inactive", "firewall.no_active_manager"
	linux := checkIdentity{osCtx: registry.OSContext{Platform: registry.PlatformLinux, Families: []registry.Distro{registry.DistroGeneric}}}
	tool := func(name string, key registry.FindingKey, state firewallState) firewallTool {
		return firewallTool{name: name, program: "sh", backend: backendNetfilter, stateArgs: []string{"true"}, disabledKey: key,
			parseState: func([]byte) firewallState { return state }, parseRules: func([]byte) []string { return nil }}
	}
	open := []firewallTool{tool("iptables", iptables, firewallDisabled), tool("ufw", ufw, firewallDisabled)}
	last := []firewallTool{tool("iptables", iptables, firewallDisabled), tool("ufw", ufw, firewallEnforcing)}
	chain := kernelFilter{name: "netfilter", backend: backendNetfilter, chains: []string{"table inet host, chain input: policy drop, rules: 3"}}
	unread := kernelFilter{name: "netfilter", backend: backendNetfilter, err: unix.EPERM}
	pass, fail, failed := finding.ResultPass, finding.ResultFail, finding.ResultError

	for _, tc := range []struct {
		name   string
		tools  []firewallTool
		kernel kernelFilter
		want   map[string]finding.Result
	}{
		{"nothing filters", open, kernelFilter{name: "netfilter", backend: backendNetfilter}, map[string]finding.Result{iptables: fail, ufw: fail, host: fail}},
		{"the kernel does", open, chain, map[string]finding.Result{iptables: pass, ufw: pass, host: pass}},
		{"nothing filters, and a manager does not answer", append(slices.Clone(open), firewallTool{name: "firewalld", program: "sh", backend: backendNetfilter, stateArgs: []string{"false"}}),
			kernelFilter{name: "netfilter", backend: backendNetfilter}, map[string]finding.Result{iptables: fail, ufw: fail, host: fail}},
		{"the kernel does, with no manager", nil, chain, map[string]finding.Result{host: pass}},
		{"the kernel was not read", open, unread, map[string]finding.Result{iptables: failed, ufw: failed, host: failed}},
		{"the kernel was not read, with no manager", nil, unread, map[string]finding.Result{host: failed}},
		{"a manager runs with rules that block nothing", last, kernelFilter{name: "netfilter", backend: backendNetfilter}, map[string]finding.Result{iptables: fail, ufw: fail, host: fail}},
		{"a manager asked last does", last, unread, map[string]finding.Result{iptables: pass, ufw: pass, host: pass}},
	} {
		r := newReport(linux)
		reach := evidence(finding.KindListening, "host", fact(finding.FactListening, "none"))
		(&UnixFirewallChecker{}).judge(context.Background(), tc.tools, tc.kernel, reach, r)
		got := make(map[string]finding.Result)
		for _, condition := range r.result.Conditions {
			got[condition.Key] = condition.Result
			if condition.Result == failed && !strings.Contains(condition.Reason, "rerun with elevated privileges") {
				t.Errorf("%s: %s gives no advice: %q", tc.name, condition.Key, condition.Reason)
			}
		}
		if !maps.Equal(got, tc.want) {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
		if len(tc.kernel.chains) > 0 && !slices.Contains(r.result.Details, tc.kernel.chains[0]) {
			t.Errorf("%s: the details %q do not name the chain", tc.name, r.result.Details)
		}
	}
}

// The rule on a filter that lets most ports be reached is observed where any
// kind of packet is let in at them, and says which. It is not applicable where
// nothing filters the host, and undetermined where the kernel was not read or
// its rules do not show it. What is open is stated where it holds too, and an
// interface that leads to no other network does not decide it.
func TestFirewallDefaultRule(t *testing.T) {
	const rule = "firewall.accepts_by_default"
	linux := checkIdentity{osCtx: registry.OSContext{Platform: registry.PlatformLinux, Families: []registry.Distro{registry.DistroGeneric}}}
	kernel := func(err error, chains int, arrivals ...arrival.Arrival) kernelFilter {
		return kernelFilter{name: "netfilter", backend: backendNetfilter, chains: slices.Repeat([]string{"a chain"}, chains), arrivals: arrivals, err: err, defaultKey: rule}
	}
	ufw := []firewallTool{{name: "ufw", program: "sh", backend: backendNetfilter, stateArgs: []string{"true"}, disabledKey: "firewall.ufw_inactive",
		parseState: func([]byte) firewallState { return firewallEnforcing }, parseRules: func([]byte) []string { return nil }}}
	blocked := arrival.Arrival{Family: arrival.IPv4, Protocol: arrival.TCP, Interface: "eth0", Outside: true, Fate: arrival.Blocked, Ports: []arrival.Range{
		{From: 1, To: 21, Fate: arrival.Blocked}, {From: 22, To: 22, Fate: arrival.Accepted}, {From: 23, To: 79, Fate: arrival.Blocked},
		{From: 80, To: 80, Fate: arrival.Redirected}, {From: 81, To: 7999, Fate: arrival.Blocked}, {From: 8000, To: 65535, Fate: arrival.Accepted}}}
	let := arrival.Arrival{Family: arrival.IPv6, Protocol: arrival.TCP, Interface: "eth0", Outside: true, Fate: arrival.Accepted}
	unclear := arrival.Arrival{Family: arrival.IPv4, Protocol: arrival.UDP, Interface: "eth0", Outside: true, Fate: arrival.Unclear}
	beside := arrival.Arrival{Family: arrival.IPv6, Protocol: arrival.TCP, Interface: "eth1", Fate: arrival.Accepted}

	for _, tc := range []struct {
		name   string
		tools  []firewallTool
		kernel kernelFilter
		want   finding.Result
		says   string
	}{
		{"nothing filters", nil, kernel(nil, 0, let), finding.ResultNotApplicable, "no firewall filters the host"},
		{"nothing read", nil, kernel(unix.EPERM, 0), finding.ResultError, "operation not permitted"},
		{"a manager runs, nothing read", ufw, kernel(unix.EPERM, 0), finding.ResultError, "operation not permitted"},
		{"most is blocked", ufw, kernel(nil, 1, blocked), finding.ResultPass, "[{Kind:network-interface Subject:eth0 Facts:[{Name:tcp_ipv4 Value:22, 8000-65535} {Name:redirected Value:TCP over IPv4: 80}]}]"},
		{"another interface is open", ufw, kernel(nil, 1, blocked, beside), finding.ResultPass, "{Name:scope Value:not judged, since no default route leaves by it}"},
		{"IPv6 is let in", ufw, kernel(nil, 1, blocked, let), finding.ResultFail, "TCP over IPv6"},
		{"one is let in and one unclear", nil, kernel(nil, 1, let, unclear), finding.ResultFail, "TCP over IPv6"},
		{"one is unclear", nil, kernel(nil, 1, blocked, unclear), finding.ResultUnknown, "UDP over IPv4"},
	} {
		r := newReport(linux)
		reach := evidence(finding.KindListening, "host", fact(finding.FactListening, "network"))
		(&UnixFirewallChecker{}).judge(context.Background(), tc.tools, tc.kernel, reach, r)
		at := slices.IndexFunc(r.result.Conditions, func(c finding.Condition) bool { return c.Key == rule })
		if at < 0 {
			t.Errorf("%s: %s was not concluded", tc.name, rule)
			continue
		}
		got := r.result.Conditions[at]
		if said := fmt.Sprintf("%s %+v", got.Reason, got.Evidence); got.Result != tc.want || !strings.Contains(said, tc.says) || strings.Contains(said, "reached: TCP over IPv4") {
			t.Errorf("%s: %s, saying %s, want %s saying %q", tc.name, got.Result, said, tc.want, tc.says)
		}
	}
}
