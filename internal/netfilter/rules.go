//go:build linux

// internal/netfilter/rules.go

package netfilter

import (
	"cmp"
	"errors"
	"fmt"
	"maps"
	"slices"

	"golang.org/x/sys/unix"

	"github.com/papa0four/orkowatch/internal/arrival"
)

type (
	// Rules are the rules the kernel held when they were read, and the
	// interfaces packets from other networks arrive on.
	Rules struct {
		bases   []*chain
		devices map[*arrival.Device]*device

		// unread are the parts of the rules a packet met that are not known
		// here.
		unread map[string]bool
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
		return &Rules{bases: bases, devices: devices, unread: make(map[string]bool)}, nil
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

// Filters describes each chain that can block a new connection to the host. A
// host with none is not filtered, whatever other rules it holds: one that only
// accepts, or that is for packets to another address, protects nothing of it.
func (r *Rules) Filters() []string {
	holds := func(asked func(p *packet) bool) bool {
		return arrival.Any(r.listed(), func(p arrival.Packet) bool { return asked(r.packet(p)) })
	}
	marked := slices.ContainsFunc(r.bases, func(c *chain) bool { return holds(c.marks) })
	exempted := slices.ContainsFunc(r.bases, func(c *chain) bool { return holds(c.exempts) })
	var filters []string
	for _, c := range r.bases {
		if holds(func(p *packet) bool { return c.blocks(p, marked, exempted) }) {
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

// ToLoopback reports whether a rule can send a new connection from another host
// to an address of loopback, or to one that is not known, so that a service
// listening there alone is reached.
func (r *Rules) ToLoopback() bool {
	return arrival.Any(r.listed(), func(sample arrival.Packet) bool {
		p := r.packet(sample)
		sends := func(action, state) bool { return p.looped }
		return slices.ContainsFunc(r.bases, func(c *chain) bool {
			return c.takes(p) != never && c.meets(p, c.first(false), make(map[*chain]bool), sends)
		})
	})
}

// Arrivals is the fate of each kind of packet that can reach the host.
func (r *Rules) Arrivals() []arrival.Arrival {
	return arrival.Fates(r.listed(), func(sample arrival.Packet) (arrival.Fate, bool) {
		return fate(r.packet(sample), r.bases)
	})
}

// packet is a sample as the rules see it.
func (r *Rules) packet(sample arrival.Packet) *packet {
	p := newPacket(sample, r.devices[sample.Device])
	p.unread = r.unread
	return p
}

// Unread lists the parts of the rules the packets followed so far have met that
// are not known here, whose outcome is unclear.
func (r *Rules) Unread() []string { return slices.Sorted(maps.Keys(r.unread)) }

// listed is the host's interfaces in the kernel's order.
func (r *Rules) listed() []*arrival.Device {
	return slices.SortedFunc(maps.Keys(r.devices), func(a, b *arrival.Device) int { return cmp.Compare(a.Index, b.Index) })
}
