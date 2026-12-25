//go:build freebsd

// internal/bsdfilter/host_freebsd.go

package bsdfilter

import (
	"context"
	"errors"
	"fmt"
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

// addKernel adds what the kernel states of itself, and the rules that translate,
// which FreeBSD keeps apart from those that filter.
func (h *PFHost) addKernel(ctx context.Context) error {
	translations, errTranslations := hostcmd.RunProgram(ctx, "pfctl", "-a", "*", "-sn")
	drops, errDrops := number(pfDefaultToDrop)
	release, errRelease := number("kern.osreldate")
	h.Translations, h.Drops, h.Since15 = translations, drops != 0, release >= freebsd15
	return errors.Join(errTranslations, errDrops, errRelease)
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
	translations, err := hostcmd.RunProgram(ctx, "ipnat", "-l")
	if err != nil {
		return nil, err
	}
	for line := range strings.Lines(about) {
		if policy, ok := strings.CutPrefix(line, "Default: "); ok {
			return IPFilter(listing, translations, strings.HasPrefix(policy, "pass all")), nil
		}
	}
	return nil, errors.New("ipf does not state what it does by default")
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
