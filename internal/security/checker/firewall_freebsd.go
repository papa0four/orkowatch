//go:build freebsd

// internal/security/checker/firewall_freebsd.go

package checker

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path"
	"slices"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/papa0four/orkowatch/internal/arrival"
	"github.com/papa0four/orkowatch/internal/bsdfilter"
	"github.com/papa0four/orkowatch/internal/hostcmd"
	"github.com/papa0four/orkowatch/internal/security/finding"
	"github.com/papa0four/orkowatch/internal/security/registry"
)

// The packet filters FreeBSD ships, each its own enforcement point.
const (
	backendPF       firewallBackend = "pf"
	backendIPFW     firewallBackend = "ipfw"
	backendIPFilter firewallBackend = "ipfilter"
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
			judge:      bsdfilter.ReadPF,
		},
		{
			name:       "ipfw",
			program:    "ipfw",
			backend:    backendIPFW,
			loaded:     ipfwLoaded,
			stateArgs:  []string{"sysctl", "-i", bsdfilter.IPFWEnable4, bsdfilter.IPFWEnable6, bsdfilter.IPFWDefaultToAccept},
			parseState: parseIpfwState,
			rulesArgs:  []string{"ipfw", "list"},
			parseRules: parseIpfwRules,
			judge:      bsdfilter.ReadIPFW,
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
			judge:      bsdfilter.ReadIPFilter,
		},
	}
}

// readKernelFilter reads nothing: each packet filter of FreeBSD has a manager
// of its own, which firewallTools lists, and whose rules are judged.
func readKernelFilter() kernelFilter {
	return kernelFilter{defaultKey: "firewall.accepts_by_default"}
}

// hostDevices lists the interfaces packets arrive on, with those a default
// route leaves by.
func hostDevices(ctx context.Context) ([]*arrival.Device, error) {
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
	return arrival.Devices(routed)
}

// inUse is the modules and the words of rules a vulnerability of a filter can
// need, of those the registry asks about, that the host has loaded and the
// filter's rules hold.
func inUse(ctx context.Context, backend string, rules []string) *finding.InUse {
	modules, words := registry.Asked(backend)
	use := &finding.InUse{}
	for _, word := range words {
		if slices.ContainsFunc(rules, func(rule string) bool { return slices.Contains(strings.Fields(rule), word) }) {
			use.Rules = append(use.Rules, word)
		}
	}
	if len(modules) == 0 {
		return use
	}
	// Each file of the kernel is listed with the modules in it, a number and a
	// name a line.
	listing, err := hostcmd.RunProgram(ctx, "kldstat", "-v")
	if err != nil {
		use.NotRead = err.Error()
		return use
	}
	for line := range strings.Lines(listing) {
		words := strings.Fields(line)
		if len(words) == 0 {
			continue
		}
		name := strings.TrimSuffix(path.Base(words[len(words)-1]), ".ko")
		if slices.Contains(modules, name) && !slices.Contains(use.Loaded, name) {
			use.Loaded = append(use.Loaded, name)
		}
	}
	return use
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
	_, err := unix.SysctlUint32(bsdfilter.IPFWEnable4)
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

// parseIpfwState reads the sysctls. ipfw is on where it filters either version
// of IP. An enabled one whose default rule denies filters without other rules;
// one whose default rule accepts filters only by the rules ahead of it.
func parseIpfwState(output []byte) firewallState {
	values := make(map[string]string)
	for _, line := range strings.Split(string(output), "\n") {
		if name, value, ok := strings.Cut(line, ":"); ok {
			values[strings.TrimSpace(name)] = strings.TrimSpace(value)
		}
	}
	switch {
	case values[bsdfilter.IPFWEnable4] == "":
		return firewallUnknown
	case values[bsdfilter.IPFWEnable4] == "0" && values[bsdfilter.IPFWEnable6] != "1":
		return firewallDisabled
	case values[bsdfilter.IPFWDefaultToAccept] == "0":
		return firewallEnforcing
	case values[bsdfilter.IPFWDefaultToAccept] == "1":
		return firewallEnabled
	}
	return firewallUnknown
}

// parseIpfwRules keeps the rules ipfw list shows ahead of the default rule.
// The default rule's action is read from its sysctl, and the counter ipfw
// lists under the same number is not a rule anyone wrote.
func parseIpfwRules(output []byte) []string {
	return filterLines(output, func(line string) bool {
		return line != "" && !strings.HasPrefix(line, bsdfilter.IPFWDefaultRule+" ")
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
