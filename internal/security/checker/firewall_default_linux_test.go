//go:build linux

// internal/security/checker/firewall_default_linux_test.go

package checker

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/papa0four/orkowatch/internal/security/finding"
	"github.com/papa0four/orkowatch/internal/security/registry"
)

// capturedList reads one list of a rule set in testdata/nftables: what the
// kernel of WSL, 6.18.58.1, answered over netlink for its tables, chains, or
// rules, with the rule set loaded by the tool that writes it.
func capturedList(t *testing.T, set, list string) []nfObject {
	t.Helper()
	data := capturedFile(t, set+"."+list)
	objects, done, err := nfObjects(data)
	if err != nil {
		t.Fatalf("%s.%s: %v", set, list, err)
	}
	if !done {
		t.Fatalf("%s.%s does not end", set, list)
	}
	return objects
}

func capturedFile(t *testing.T, name string) []byte {
	t.Helper()
	captured(t, "") // skips a host of another byte order
	data, err := os.ReadFile(filepath.Join("testdata", "nftables", name))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// Each rule set is judged from the kernel's rules, one verdict to a chain on
// the input hook, and from iptables -S where iptables lists it. ufw 0.36.1,
// firewalld 1.1.1, iptables 1.8.7, and nft 1.0.2 wrote them on Ubuntu 22.04.
//
//	ufw, ufw-allow        ufw on, denying and allowing incoming by default
//	firewalld             firewalld on, its default zone
//	f2b, f2b-iptables     a ban list, as fail2ban writes it, for SSH alone
//	rhel-iptables         RHEL's INPUT chain, which ends in a REJECT
//	logdrop-iptables      ends by going to a chain that logs and drops
//	workstation           nft: ends two chains deep in a reject
//	open                  nft: a chain that returns to a policy of drop, and
//	                      one that accepts everything under one
//	interface, new        block an interface, and each new connection
//	queue                 leaves what is not SSH to a program
func TestIngressDefault(t *testing.T) {
	const none, blocked, accepted, unclear = ingressUnjudged, ingressBlocked, ingressAccepted, ingressUnclear
	for _, tc := range []struct {
		set      string
		kernel   []ingressDefault
		iptables ingressDefault
	}{
		{"ufw", []ingressDefault{blocked}, blocked},
		{"ufw-allow", []ingressDefault{unclear}, accepted},
		{"firewalld", []ingressDefault{blocked}, none},
		{"f2b", []ingressDefault{accepted}, none},
		{"f2b-iptables", []ingressDefault{accepted}, accepted},
		{"rhel-iptables", []ingressDefault{blocked}, blocked},
		{"logdrop-iptables", []ingressDefault{blocked}, blocked},
		{"workstation", []ingressDefault{blocked}, none},
		{"open", []ingressDefault{blocked, accepted}, none},
		{"interface", []ingressDefault{unclear}, none},
		{"interface-iptables", []ingressDefault{unclear}, unclear},
		{"new", []ingressDefault{unclear}, none},
		{"new-iptables", []ingressDefault{accepted}, unclear},
		{"queue", []ingressDefault{unclear}, none},
		{"queue-iptables", []ingressDefault{unclear}, unclear},
	} {
		chains, err := ingressChains(capturedList(t, tc.set, "tables"), capturedList(t, tc.set, "chains"), capturedList(t, tc.set, "rules"))
		if err != nil {
			t.Errorf("%s: %v", tc.set, err)
			continue
		}
		var got []ingressDefault
		for _, chain := range chains {
			got = append(got, chain.byDefault)
			if chain.iptables != (tc.iptables != none) {
				t.Errorf("%s: %q is iptables' own: %t", tc.set, chain.text, chain.iptables)
			}
		}
		if !slices.Equal(got, tc.kernel) {
			t.Errorf("%s: the kernel's rules give %v, want %v", tc.set, got, tc.kernel)
		}
		if tc.iptables != none {
			if got := parseIptablesDefault(capturedFile(t, tc.set+".iptables")); got != tc.iptables {
				t.Errorf("%s: iptables -S gives %d, want %d", tc.set, got, tc.iptables)
			}
		}
	}
}

// A rule that jumps to a chain not listed, or deeper than the kernel lets
// rules jump, is unclear, and so are rules of a table that was not listed.
func TestIngressDefaultOfRulesAtOdds(t *testing.T) {
	jump := func(to string) []filterRule { return []filterRule{{chain: to, returns: true}} }
	for name, chains := range map[string]filterChains{
		"a chain not listed":           {"in": jump("gone")},
		"a chain that jumps to itself": {"in": jump("in")},
	} {
		if got := chains.byDefault("in", true); got != ingressUnclear {
			t.Errorf("%s: %d, want unclear", name, got)
		}
	}

	// A chain gone to does not come back: what follows is never reached.
	gone := filterChains{"in": {{chain: "to"}, {fate: fateBlocked}}, "to": nil}
	if got := gone.byDefault("in", false); got != ingressAccepted {
		t.Errorf("a chain gone to, that decides nothing, gives %d, want the policy's accept", got)
	}
	if _, err := ingressChains(nil, nil, capturedList(t, "f2b", "rules")); !errors.Is(err, errNFChanged) {
		t.Errorf("rules of a table not listed gave %v", err)
	}
}

// The words of iptables -S keep a quoted comment whole, whatever it holds.
func TestIptablesWords(t *testing.T) {
	line := `-A INPUT -m comment --comment "the \"ssh\" -j DROP port" -j ACCEPT`
	want := []string{"-A", "INPUT", "-m", "comment", "--comment", `the "ssh" -j DROP port`, "-j", "ACCEPT"}
	if got := iptablesWords(line); !slices.Equal(got, want) {
		t.Errorf("%q, want %q", got, want)
	}
}

// The rule on traffic no rule names is concluded for every host: not
// applicable where no firewall filters it, and undetermined where the
// firewalls are. One filter that blocks the rest is enough, and what
// iptables states of its own chain stands over what the kernel cannot tell.
func TestFirewallDefaultRule(t *testing.T) {
	const rule = "firewall.accepts_by_default"
	linux := checkIdentity{osCtx: registry.OSContext{Platform: registry.PlatformLinux, Families: []registry.Distro{registry.DistroGeneric}}}
	kernel := func(err error, chains ...kernelChain) kernelFilter {
		return kernelFilter{name: "nf_tables", backend: backendNetfilter, chains: chains, err: err, defaultKey: rule}
	}
	chain := func(d ingressDefault) kernelChain { return kernelChain{text: "a chain", byDefault: d} }
	own := func(d ingressDefault) kernelChain { return kernelChain{text: "its own", byDefault: d, iptables: true} }
	iptables := func(state firewallState, d ingressDefault) []firewallTool {
		return []firewallTool{{name: "iptables", program: "sh", backend: backendNetfilter, stateArgs: []string{"true"}, disabledKey: "firewall.iptables_default_accept",
			parseState: func([]byte) firewallState { return state }, parseRules: func([]byte) []string { return nil },
			byDefault: func([]byte) ingressDefault { return d }}}
	}

	for _, tc := range []struct {
		name   string
		tools  []firewallTool
		kernel kernelFilter
		want   finding.Result
	}{
		{"no firewall", nil, kernel(nil), finding.ResultNotApplicable},
		{"nothing read", nil, kernel(unix.EPERM), finding.ResultError},
		{"a ban list", nil, kernel(nil, chain(ingressAccepted)), finding.ResultFail},
		{"a ban list beside a firewall", nil, kernel(nil, chain(ingressAccepted), chain(ingressBlocked)), finding.ResultPass},
		{"unclear beside a ban list", nil, kernel(nil, chain(ingressAccepted), chain(ingressUnclear)), finding.ResultUnknown},
		{"iptables settles its own chain", iptables(firewallEnforcing, ingressAccepted), kernel(nil, own(ingressUnclear)), finding.ResultFail},
		{"iptables does not settle another", iptables(firewallEnforcing, ingressAccepted), kernel(nil, chain(ingressUnclear)), finding.ResultUnknown},
		{"the kernel blocks in iptables' chain", iptables(firewallEnforcing, ingressAccepted), kernel(nil, own(ingressBlocked)), finding.ResultPass},
		{"iptables accepts, kernel not read", iptables(firewallEnforcing, ingressAccepted), kernel(unix.EPERM), finding.ResultError},
		{"iptables blocks, kernel not read", iptables(firewallEnforcing, ingressBlocked), kernel(unix.EPERM), finding.ResultPass},
	} {
		r := newReport(linux)
		reach := evidence(finding.KindListening, "host", fact(finding.FactListening, "network"))
		(&UnixFirewallChecker{}).judge(context.Background(), tc.tools, tc.kernel, reach, r)
		at := slices.IndexFunc(r.result.Conditions, func(c finding.Condition) bool { return c.Key == rule })
		if at < 0 || r.result.Conditions[at].Result != tc.want {
			t.Errorf("%s: conditions %+v, want %s of %s", tc.name, r.result.Conditions, tc.want, rule)
		}
	}
}
