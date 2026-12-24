//go:build linux

// internal/netfilter/rules.go

package netfilter

import (
	"errors"
	"fmt"
	"net/netip"

	"golang.org/x/sys/unix"
)

type (
	// Rules are the rules the kernel held when they were read, and the
	// interfaces packets from other networks arrive on.
	Rules struct {
		bases   []*chain
		devices []*device
	}

	// Arrival is one kind of packet that can reach the host, and its fate
	// when no rule names its address or its port.
	Arrival struct {
		Protocol  string
		Family    string
		Interface string
		Fate      Fate
	}
)

// readTries is how often the rules are read again while they are being
// changed.
const readTries = 5

// Read reads the rules from the kernel, which only root may do. A kernel
// without a part of netfilter holds no rules of it.
func Read() (*Rules, error) {
	devices, err := readDevices()
	if err != nil {
		return nil, fmt.Errorf("the interfaces could not be read: %w", err)
	}
	for range readTries {
		bases, err := readChains()
		if errors.Is(err, errNFChanged) {
			continue
		}
		if err != nil {
			return nil, err
		}
		return &Rules{bases: bases, devices: devices}, nil
	}
	return nil, errNFChanged
}

// readChains reads the chains on the hooks of a packet's way in, in the order
// it passes them. The number the kernel gives its rules is the same before
// and after, or the lists may be at odds.
func readChains() ([]*chain, error) {
	before, err := nfGeneration()
	if err != nil {
		return nil, err
	}
	listed, err := readLists()
	if err != nil {
		return nil, err
	}
	after, err := nfGeneration()
	if err != nil {
		return nil, err
	}
	if before != after {
		return nil, errNFChanged
	}
	bases, err := chainsOf(listed, kernelElements)
	if err != nil {
		return nil, err
	}
	older, err := readLegacy()
	if err != nil {
		return nil, err
	}
	bases = append(bases, older...)
	inOrder(bases)
	return bases, nil
}

// Filters describes each chain that can block a packet on its way in. A host
// with none is not filtered, whatever other rules it holds: one that only
// accepts, or counts, stops nothing.
func (r *Rules) Filters() []string {
	var filters []string
	for _, c := range r.bases {
		if c.blocks() {
			filters = append(filters, c.String())
		}
	}
	return filters
}

func (c *chain) String() string {
	family := map[uint8]string{familyInet: "inet ", familyNetdev: "netdev ", unix.NFPROTO_IPV4: "ip ", unix.NFPROTO_IPV6: "ip6 "}[c.family]
	policy, older, hook := "accept", "", ""
	if c.drops {
		policy = "drop"
	}
	if c.legacy {
		older = " of the older iptables"
	}
	switch c.hook {
	case prerouting:
		hook = " on prerouting"
	case ingress:
		hook = " on ingress"
	}
	return fmt.Sprintf("table %s%s%s, chain %s%s: policy %s, rules: %d", family, c.table, older, c.name, hook, policy, len(c.rules))
}

// Arrivals is the fate of each kind of packet that can reach the host: TCP
// and UDP, over each family the host has an address of, on each interface
// that packets from other networks arrive on.
func (r *Rules) Arrivals() []Arrival {
	var arrivals []Arrival
	for _, d := range r.devices {
		for _, family := range []uint8{unix.NFPROTO_IPV4, unix.NFPROTO_IPV6} {
			if _, ok := d.address[family]; !ok {
				continue
			}
			for _, protocol := range []uint8{unix.IPPROTO_TCP, unix.IPPROTO_UDP} {
				arrivals = append(arrivals, Arrival{
					Protocol:  map[uint8]string{unix.IPPROTO_TCP: "TCP", unix.IPPROTO_UDP: "UDP"}[protocol],
					Family:    map[uint8]string{unix.NFPROTO_IPV4: "IPv4", unix.NFPROTO_IPV6: "IPv6"}[family],
					Interface: d.name,
					Fate:      unnamedFate(r.bases, d, family, protocol),
				})
			}
		}
	}
	return arrivals
}

// unnamedFate is the fate of a packet no rule names. Samples are tried until
// one meets no rule that names its address or port. Where each is named, as
// where ranges cover every port, what they all meet is the answer.
func unnamedFate(bases []*chain, d *device, family, protocol uint8) Fate {
	met := make(map[Fate]bool)
	for _, source := range sources[family] {
		for _, port := range ports {
			f, named := fate(newPacket(d, family, protocol, source, port), bases)
			if !named {
				return f
			}
			met[f] = true
		}
	}
	if len(met) == 1 {
		for f := range met {
			return f
		}
	}
	return Unclear
}

// parse is the addresses of texts this package states itself.
func parse(texts ...string) []netip.Addr {
	parsed := make([]netip.Addr, len(texts))
	for i, text := range texts {
		parsed[i] = netip.MustParseAddr(text)
	}
	return parsed
}
