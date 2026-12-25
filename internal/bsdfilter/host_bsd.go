//go:build freebsd || openbsd

// internal/bsdfilter/host_bsd.go

package bsdfilter

import (
	"context"
	"net/netip"
	"path"
	"slices"
	"strings"

	"github.com/papa0four/orkowatch/internal/hostcmd"
)

// ReadPF reads the rules pfctl printed, with what the host adds to them.
func ReadPF(ctx context.Context, listing string) (Rules, error) {
	host, err := pfHost(ctx)
	if err != nil {
		return nil, err
	}
	return PF(listing, host), nil
}

func pfHost(ctx context.Context) (PFHost, error) {
	host := PFHost{HeldTables: asked(func(table, address string) (bool, bool) { return heldByPF(ctx, table, address) })}

	interfaces, err := hostcmd.RunProgram(ctx, "pfctl", "-vvsI")
	if err != nil {
		return PFHost{}, err
	}
	for line := range strings.Lines(interfaces) {
		if words := strings.Fields(line); len(words) > 1 && words[1] == "(skip)" {
			host.Skipped = append(host.Skipped, words[0])
		}
	}
	if host.Groups, err = groups(ctx); err != nil {
		return PFHost{}, err
	}
	return host, host.addKernel(ctx)
}

// heldByPF asks pf about an address of a table. One an anchor does not hold is
// pf's own of that name, and one that is nowhere holds nothing. pfctl prints
// how many of the addresses asked about are held, and exits as if it had failed
// where that is none. One that is nowhere, asked about by an anchor whose name
// is not known, may be that anchor's own.
func heldByPF(ctx context.Context, table, address string) (held, known bool) {
	program, err := hostcmd.Find("pfctl")
	if err != nil {
		return false, false
	}
	anchor, name := path.Split(table)
	anchor = strings.TrimSuffix(anchor, "/")
	nameless := slices.Contains(strings.Split(anchor, "/"), namelessAnchor)
	if nameless {
		anchor = ""
	}
	for _, in := range slices.Compact([]string{anchor, ""}) {
		args := []string{"-t", name, "-T", "test", address}
		if in != "" {
			args = append([]string{"-a", in}, args...)
		}
		_, complaint, err := hostcmd.RunWith(ctx, nil, program, args...)
		if _, exited := hostcmd.ExitCode(err); err != nil && !exited {
			return false, false
		}
		printed := string(complaint)
		if strings.Contains(printed, "Table does not exist") {
			continue
		}
		return strings.Contains(printed, "1/1 addresses match"), strings.Contains(printed, "addresses match")
	}
	return false, !nameless
}

// groups is the groups each interface is in, and its routing domain where
// ifconfig states one.
func groups(ctx context.Context) (map[string][]string, error) {
	listing, err := hostcmd.RunProgram(ctx, "ifconfig", "-a")
	if err != nil {
		return nil, err
	}
	in, name := make(map[string][]string), ""
	for line := range strings.Lines(listing) {
		if before, _, found := strings.Cut(line, ":"); found && !strings.HasPrefix(line, "\t") {
			name = before
			words := strings.Fields(line)
			if at := slices.Index(words, "rdomain"); at >= 0 && at+1 < len(words) {
				in[name] = []string{strings.Join(words[at:at+2], " ")}
			}
		}
		if listed, found := strings.CutPrefix(line, "\tgroups:"); found {
			in[name] = append(in[name], strings.Fields(listed)...)
		}
	}
	return in, nil
}

// asked asks a filter about each table and address once, since a packet is
// followed at many ports and meets the same tables at each.
func asked(filter func(table, address string) (held, known bool)) Tables {
	type question struct {
		table   string
		address netip.Addr
	}
	type answer struct{ held, known bool }
	answers := make(map[question]answer)
	return func(table string, address netip.Addr) (bool, bool) {
		q := question{table, address}
		a, ok := answers[q]
		if !ok {
			a.held, a.known = filter(table, address.String())
			answers[q] = a
		}
		return a.held, a.known
	}
}
