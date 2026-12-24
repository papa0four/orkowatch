//go:build linux

// internal/security/checker/firewall_linux.go

package checker

import (
	"fmt"
	"strings"

	"github.com/papa0four/orkowatch/internal/netfilter"
)

// The packet filter a Linux manager programs. ufw(8) manages a netfilter
// firewall and iptables(8) sets up the kernel's packet filter rules, so a host
// running both has one enforcement point reported by two commands; firewalld
// is the same relationship on RHEL-family hosts.
const backendNetfilter firewallBackend = "netfilter"

// firewalldNotRunning is the status firewall-cmd exits with when the daemon
// is not running, NOT_RUNNING in firewalld's own errors.
const firewalldNotRunning = 252

// readKernelFilter asks the kernel for its rules, whichever tool wrote them,
// and what they do with each kind of packet that can reach the host.
func readKernelFilter() kernelFilter {
	filter := kernelFilter{name: string(backendNetfilter), backend: backendNetfilter, defaultKey: "firewall.accepts_by_default"}
	rules, err := netfilter.Read()
	if err != nil {
		filter.err = err
		return filter
	}
	filter.chains = rules.Filters()
	for _, a := range rules.Arrivals() {
		fates := map[netfilter.Fate]ingressDefault{netfilter.Blocked: ingressBlocked, netfilter.Accepted: ingressAccepted}
		filter.arrivals = append(filter.arrivals, arrival{
			kind:      fmt.Sprintf("%s over %s on %s", a.Protocol, a.Family, a.Interface),
			byDefault: fates[a.Fate],
		})
	}
	return filter
}

// firewallTools lists the managers the check recognizes on Linux. nft is not
// one: what it writes is read from the kernel, by readKernelFilter.
func firewallTools() []firewallTool {
	return []firewallTool{
		{
			name:        "iptables",
			program:     "iptables",
			backend:     backendNetfilter,
			stateArgs:   []string{"iptables", "-S"},
			parseState:  parseIptablesState,
			parseRules:  parseIptablesRules,
			disabledKey: "firewall.iptables_default_accept",
		},
		{
			name:        "ufw",
			program:     "ufw",
			backend:     backendNetfilter,
			stateArgs:   []string{"ufw", "status", "verbose"},
			runsOthers:  true,
			parseState:  parseUfwState,
			parseRules:  parseUfwRules,
			disabledKey: "firewall.ufw_inactive",
		},
		{
			name:          "firewalld",
			program:       "firewall-cmd",
			backend:       backendNetfilter,
			stateArgs:     []string{"firewall-cmd", "--state"},
			stoppedStatus: firewalldNotRunning,
			parseState:    parseFirewalldState,
			rulesArgs:     []string{"firewall-cmd", "--list-all"},
			parseRules:    parseFirewalldRules,
			disabledKey:   "firewall.firewalld_not_running",
		},
	}
}

// parseIptablesState judges ingress filtering from iptables -S, whose output
// states every chain policy and every rule one per line. A default ACCEPT
// policy on INPUT with no INPUT rules admits all ingress traffic, which is
// the absence of a host firewall however many rules other chains hold.
func parseIptablesState(output []byte) firewallState {
	var policy string
	var inputRules int

	for _, line := range strings.Split(string(output), "\n") {
		if target, ok := after(line, "-P", "INPUT"); ok && len(target) == 1 {
			policy = target[0]
		} else if _, ok := after(line, "-A", "INPUT"); ok {
			inputRules++
		}
	}

	switch {
	case policy == "":
		return firewallUnknown
	case policy == "DROP" || policy == "REJECT", inputRules > 0:
		return firewallEnforcing
	default:
		return firewallDisabled
	}
}

// parseIptablesRules keeps the policy and rule lines of iptables -S. Each
// already names its chain, so the listing needs no reassembly and carries no
// column headers to discard.
func parseIptablesRules(output []byte) []string {
	return filterLines(output, func(line string) bool {
		return strings.HasPrefix(line, "-")
	})
}

// parseUfwState reads the Status field ufw reports, measured on Ubuntu
// 22.04 as the single line "Status: inactive" when ufw is off.
func parseUfwState(output []byte) firewallState {
	for _, line := range strings.Split(string(output), "\n") {
		status, ok := after(line, "Status:")
		if !ok || len(status) != 1 {
			continue
		}
		switch strings.ToLower(status[0]) {
		case "active":
			return firewallEnforcing
		case "inactive":
			return firewallDisabled
		}
	}
	return firewallUnknown
}

// parseUfwRules keeps the lines that state a rule's action. All four ufw
// actions are matched: a REJECT or LIMIT rule is a rule.
func parseUfwRules(output []byte) []string {
	return filterLines(output, func(line string) bool {
		return strings.Contains(line, "ALLOW") || strings.Contains(line, "DENY") ||
			strings.Contains(line, "REJECT") || strings.Contains(line, "LIMIT")
	})
}

// parseFirewalldState reads what firewall-cmd --state prints when it exits
// with no error, measured on firewalld 1.1.1 as the single line "running".
// A stopped daemon is answered by firewalldNotRunning and never reaches
// here, so any other reply is undetermined.
func parseFirewalldState(output []byte) firewallState {
	if strings.TrimSpace(string(output)) == "running" {
		return firewallEnforcing
	}
	return firewallUnknown
}

// parseFirewalldRules keeps the zone's service and port lists.
func parseFirewalldRules(output []byte) []string {
	return filterLines(output, func(line string) bool {
		return strings.Contains(line, "services:") || strings.Contains(line, "ports:")
	})
}
