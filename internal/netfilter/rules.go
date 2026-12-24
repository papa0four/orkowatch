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

// Arrivals is the fate of each kind of packet that can reach the host.
func (r *Rules) Arrivals() []arrival.Arrival {
	listed := slices.SortedFunc(maps.Keys(r.devices), func(a, b *arrival.Device) int { return cmp.Compare(a.Index, b.Index) })
	return arrival.Fates(listed, func(sample arrival.Packet) (arrival.Fate, bool) {
		return fate(newPacket(sample, r.devices[sample.Device]), r.bases)
	})
}
