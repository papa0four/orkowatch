//go:build freebsd

// internal/bsdfilter/host_freebsd.go

package bsdfilter

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"path"
	"slices"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/papa0four/orkowatch/internal/hostcmd"
)

// The sysctls that say whether ipfw filters each version of IP and what its
// default rule does, and what pf does with a packet no rule applies to. Any
// account can read them.
const (
	IPFWEnable4         = "net.inet.ip.fw.enable"
	IPFWEnable6         = "net.inet6.ip6.fw.enable"
	IPFWDefaultToAccept = "net.inet.ip.fw.default_to_accept"
	pfDefaultToDrop     = "net.pf.default_to_drop"
)

// freebsd15 is the first release of FreeBSD 15, as kern.osreldate numbers it.
const freebsd15 = 1500000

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
	drops, err := number(pfDefaultToDrop)
	if err != nil {
		return PFHost{}, err
	}
	release, err := number("kern.osreldate")
	if err != nil {
		return PFHost{}, err
	}
	host.Drops, host.Since15 = drops != 0, release >= freebsd15
	return host, nil
}

// heldByPF asks pf about an address of a table. One an anchor does not hold is
// pf's own of that name, and one that is nowhere holds nothing. pfctl prints
// how many of the addresses asked about are held, and exits as if it had failed
// where that is none.
func heldByPF(ctx context.Context, table, address string) (held, known bool) {
	program, err := hostcmd.Find("pfctl")
	if err != nil {
		return false, false
	}
	anchor, name := path.Split(table)
	for _, in := range slices.Compact([]string{strings.TrimSuffix(anchor, "/"), ""}) {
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
	return false, true
}

// groups is the groups each interface is in.
func groups(ctx context.Context) (map[string][]string, error) {
	listing, err := hostcmd.RunProgram(ctx, "ifconfig", "-a")
	if err != nil {
		return nil, err
	}
	in, name := make(map[string][]string), ""
	for line := range strings.Lines(listing) {
		if before, _, found := strings.Cut(line, ":"); found && !strings.HasPrefix(line, "\t") {
			name = before
		}
		if listed, found := strings.CutPrefix(line, "\tgroups:"); found {
			in[name] = strings.Fields(listed)
		}
	}
	return in, nil
}

// ReadIPFW reads the rules ipfw printed, with what the host adds to them.
func ReadIPFW(ctx context.Context, listing string) (Rules, error) {
	host, err := ipfwHost(ctx)
	if err != nil {
		return nil, err
	}
	return IPFW(listing, host), nil
}

func ipfwHost(ctx context.Context) (IPFWHost, error) {
	accepts, errDefault := number(IPFWDefaultToAccept)
	ipv4, err4 := number(IPFWEnable4)
	ipv6, err6 := number(IPFWEnable6)
	return IPFWHost{
		IPv4: ipv4 != 0, IPv6: ipv6 != 0, Accepts: accepts != 0,
		HeldTables: asked(func(table, address string) (bool, bool) {
			_, err := hostcmd.RunProgram(ctx, "ipfw", "table", table, "lookup", address)
			return err == nil, err == nil || strings.Contains(err.Error(), "Entry "+address+" not found")
		}),
	}, errors.Join(errDefault, err4, err6)
}

// ReadIPFilter reads the rules ipfstat printed, with what ipf says it does with
// a packet none applies to.
func ReadIPFilter(ctx context.Context, listing string) (Rules, error) {
	about, err := hostcmd.RunProgram(ctx, "ipf", "-V")
	if err != nil {
		return nil, err
	}
	for line := range strings.Lines(about) {
		if policy, ok := strings.CutPrefix(line, "Default: "); ok {
			return IPFilter(listing, strings.HasPrefix(policy, "pass all")), nil
		}
	}
	return nil, errors.New("ipf does not state what it does by default")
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

// number is a sysctl's, and zero for one a kernel without the part it belongs
// to does not have.
func number(name string) (uint32, error) {
	n, err := unix.SysctlUint32(name)
	if err != nil && !errors.Is(err, unix.ENOENT) {
		return 0, fmt.Errorf("%s: %w", name, err)
	}
	return n, nil
}
