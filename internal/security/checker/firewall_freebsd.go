//go:build freebsd

// internal/security/checker/firewall_freebsd.go

package checker

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/papa0four/orkowatch/internal/arrival"
	"github.com/papa0four/orkowatch/internal/bsdfilter"
	"github.com/papa0four/orkowatch/internal/hostcmd"
)

// The packet filters FreeBSD ships, each its own enforcement point.
const (
	backendPF       firewallBackend = "pf"
	backendIPFW     firewallBackend = "ipfw"
	backendIPFilter firewallBackend = "ipfilter"
)

// ipfwEnable and ipfwDefaultToAccept are the sysctls that say whether ipfw
// filters and what its default rule does; any account can read them, where
// only root can list its rules. ipfwDefaultRule is the number ipfw(8)
// reserves for the default rule, which every listing ends with.
const (
	ipfwEnable          = "net.inet.ip.fw.enable"
	ipfwEnable6         = "net.inet6.ip6.fw.enable"
	ipfwDefaultToAccept = "net.inet.ip.fw.default_to_accept"
	ipfwDefaultRule     = "65535"
)

// firewallTools lists the managers the check recognizes on FreeBSD. Each is a
// kernel module, so each says how to tell it is loaded.
func firewallTools() []firewallTool {
	return []firewallTool{
		{
			name:       "pf",
			program:    "pfctl",
			backend:    backendPF,
			loaded:     deviceLoaded("/dev/pf"),
			stateArgs:  []string{"pfctl", "-si"},
			parseState: parsePfState,
			rulesArgs:  []string{"pfctl", "-a", "*", "-sr"},
			parseRules: parseListedRules,
			judge:      judgePf,
		},
		{
			name:       "ipfw",
			program:    "ipfw",
			backend:    backendIPFW,
			loaded:     ipfwLoaded,
			stateArgs:  []string{"sysctl", ipfwEnable, ipfwDefaultToAccept},
			parseState: parseIpfwState,
			rulesArgs:  []string{"ipfw", "list"},
			parseRules: parseIpfwRules,
			judge:      judgeIpfw,
		},
		{
			name:       "ipfilter",
			program:    "ipf",
			backend:    backendIPFilter,
			loaded:     deviceLoaded("/dev/ipl"),
			stateArgs:  []string{"ipf", "-V"},
			parseState: parseIpfState,
			rulesArgs:  []string{"ipfstat", "-io"},
			parseRules: parseListedRules,
			judge:      judgeIPFilter,
		},
	}
}

// readKernelFilter reads nothing: each packet filter of FreeBSD has a manager
// of its own, which firewallTools lists, and whose rules are judged.
func readKernelFilter() kernelFilter {
	return kernelFilter{defaultKey: "firewall.accepts_by_default"}
}

// judgePf reads pf's rules, with the interfaces it is told to pass over.
func judgePf(ctx context.Context, listing string) (bsdfilter.Rules, error) {
	interfaces, err := hostcmd.RunProgram(ctx, "pfctl", "-vvsI")
	if err != nil {
		return nil, err
	}
	var skipped []string
	for line := range strings.Lines(interfaces) {
		if words := strings.Fields(line); len(words) > 1 && words[1] == "(skip)" {
			skipped = append(skipped, words[0])
		}
	}
	return bsdfilter.PF(listing, skipped), nil
}

// judgeIpfw reads ipfw's rules, which the listing given leaves the default one
// out of. Its sysctl says what that one does, and another whether ipfw filters
// IPv6 at all.
func judgeIpfw(_ context.Context, listing string) (bsdfilter.Rules, error) {
	accepts, err := unix.SysctlUint32(ipfwDefaultToAccept)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", ipfwDefaultToAccept, err)
	}
	ipv6, err := unix.SysctlUint32(ipfwEnable6)
	if err != nil && !errors.Is(err, unix.ENOENT) {
		return nil, fmt.Errorf("%s: %w", ipfwEnable6, err)
	}
	last := "deny"
	if accepts != 0 {
		last = "allow"
	}
	return bsdfilter.IPFW(listing+"\n"+ipfwDefaultRule+" "+last+" ip from any to any", ipv6 != 0), nil
}

// judgeIPFilter reads ipfilter's rules, with what ipf says it does with a
// packet none applies to.
func judgeIPFilter(ctx context.Context, listing string) (bsdfilter.Rules, error) {
	about, err := hostcmd.RunProgram(ctx, "ipf", "-V")
	if err != nil {
		return nil, err
	}
	for line := range strings.Lines(about) {
		if policy, ok := strings.CutPrefix(line, "Default: "); ok {
			return bsdfilter.IPFilter(listing, strings.HasPrefix(policy, "pass all")), nil
		}
	}
	return nil, errors.New("ipf does not state what it does by default")
}

// arrivalsThrough is the fate of each kind of packet that can reach the host,
// through every filter that is on: one that blocks it is enough.
func arrivalsThrough(ctx context.Context, filters []bsdfilter.Rules) ([]arrival.Arrival, error) {
	routed := make(map[string]bool)
	for _, family := range []string{"-4", "-6"} {
		route, err := hostcmd.RunProgram(ctx, "route", "-n", "get", family, "default")
		if _, exited := hostcmd.ExitCode(err); exited {
			// A host with no such route is told so by the status.
			continue
		}
		if err != nil {
			return nil, err
		}
		for line := range strings.Lines(route) {
			if words := strings.Fields(line); len(words) == 2 && words[0] == "interface:" {
				routed[words[1]] = true
			}
		}
	}
	devices, err := arrival.Devices(routed)
	if err != nil {
		return nil, err
	}
	return arrival.Fates(devices, func(p arrival.Packet) (arrival.Fate, bool) { return bsdfilter.Through(filters, p) }), nil
}

// deviceLoaded reports a filter loaded while its device node exists: the
// module creates it on load and removes it on unload. A node that cannot be
// examined for another reason is taken as present, so the filter's own
// commands decide.
func deviceLoaded(path string) func() bool {
	return func() bool {
		_, err := os.Stat(path)
		return !errors.Is(err, fs.ErrNotExist)
	}
}

// ipfwLoaded reports ipfw loaded while its sysctl exists. ipfw has no device
// node, and its sysctl names are unknown until the module loads.
func ipfwLoaded() bool {
	_, err := unix.SysctlUint32(ipfwEnable)
	return !errors.Is(err, unix.ENOENT)
}

// parsePfState reads the status pfctl -si reports. An enabled pf filters only
// by its rules: with none, every packet passes.
func parsePfState(output []byte) firewallState {
	for _, line := range strings.Split(string(output), "\n") {
		status, ok := after(line, "Status:")
		if !ok || len(status) == 0 {
			continue
		}
		switch status[0] {
		case "Enabled":
			return firewallEnabled
		case "Disabled":
			return firewallDisabled
		}
	}
	return firewallUnknown
}

// parseListedRules keeps the rules of a listing that prints nothing else, one
// per line. pfctl -sr and ipfstat -io both do: ipfstat prints an empty list's
// notice on stderr, which is not read.
func parseListedRules(output []byte) []string {
	return filterLines(output, func(line string) bool { return line != "" })
}

// parseIpfwState reads the two sysctls. An enabled ipfw whose default rule
// denies filters without other rules; one whose default rule accepts filters
// only by the rules ahead of it.
func parseIpfwState(output []byte) firewallState {
	values := make(map[string]string)
	for _, line := range strings.Split(string(output), "\n") {
		if name, value, ok := strings.Cut(line, ":"); ok {
			values[strings.TrimSpace(name)] = strings.TrimSpace(value)
		}
	}
	switch {
	case values[ipfwEnable] == "0":
		return firewallDisabled
	case values[ipfwEnable] != "1":
		return firewallUnknown
	case values[ipfwDefaultToAccept] == "0":
		return firewallEnforcing
	case values[ipfwDefaultToAccept] == "1":
		return firewallEnabled
	}
	return firewallUnknown
}

// parseIpfwRules keeps the rules ipfw list shows ahead of the default rule.
// The default rule's action is read from its sysctl, and the counter ipfw
// lists under the same number is not a rule anyone wrote.
func parseIpfwRules(output []byte) []string {
	return filterLines(output, func(line string) bool {
		return line != "" && !strings.HasPrefix(line, ipfwDefaultRule+" ")
	})
}

// parseIpfState reads whether ipf -V reports the filter running. A running
// ipfilter filters only by its rules: its default passes all.
func parseIpfState(output []byte) firewallState {
	for _, line := range strings.Split(string(output), "\n") {
		name, value, ok := strings.Cut(line, ":")
		if !ok || strings.TrimSpace(name) != "Running" {
			continue
		}
		switch strings.TrimSpace(value) {
		case "yes":
			return firewallEnabled
		case "no":
			return firewallDisabled
		}
	}
	return firewallUnknown
}
