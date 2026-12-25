//go:build freebsd || openbsd

// internal/security/checker/firewall_bsd.go

package checker

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"strings"

	"github.com/papa0four/orkowatch/internal/arrival"
	"github.com/papa0four/orkowatch/internal/bsdfilter"
	"github.com/papa0four/orkowatch/internal/hostcmd"
)

const backendPF firewallBackend = "pf"

// pfTool is pf, which FreeBSD took from OpenBSD, and pfctl with it.
var pfTool = firewallTool{
	name:       "pf",
	program:    "pfctl",
	backend:    backendPF,
	stateArgs:  []string{"pfctl", "-si"},
	parseState: parsePfState,
	rulesArgs:  []string{"pfctl", "-a", "*", "-sr"},
	parseRules: parseListedRules,
	judge:      bsdfilter.ReadPF,
}

// readKernelFilter reads nothing: each packet filter of these systems has a manager
// of its own, which firewallTools lists, and whose rules are judged.
func readKernelFilter() kernelFilter {
	return kernelFilter{defaultKey: "firewall.accepts_by_default"}
}

// hostDevices lists the interfaces packets arrive on, with those a default
// route leaves by.
func hostDevices(ctx context.Context) ([]*arrival.Device, error) {
	routed := make(map[string]bool)
	for _, family := range []string{"-inet", "-inet6"} {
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

// LoopbackRedirect reports whether a filter that is on can send a new connection
// from another host to loopback, or to where is not known.
func LoopbackRedirect(ctx context.Context) (bool, error) {
	devices, err := hostDevices(ctx)
	if err != nil {
		return false, err
	}
	for _, tool := range firewallTools() {
		if tool.loaded != nil && !tool.loaded() {
			continue
		}
		printed, err := hostcmd.RunProgram(ctx, tool.stateArgs[0], tool.stateArgs[1:]...)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			continue
		case err != nil:
			return false, err
		}
		switch tool.parseState([]byte(printed)) {
		case firewallDisabled:
			continue
		case firewallUnknown:
			return false, fmt.Errorf("%s does not say whether it is on", tool.name)
		}
		rules, err := listRules(ctx, tool, []byte(printed))
		if err != nil {
			return false, err
		}
		judged, err := tool.judge(ctx, strings.Join(rules, "\n"))
		if err != nil {
			return false, err
		}
		if arrival.Any(devices, judged.ToLoopback) {
			return true, nil
		}
	}
	return false, nil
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
