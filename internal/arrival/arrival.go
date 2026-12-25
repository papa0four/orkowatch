// internal/arrival/arrival.go

// Package arrival holds what judging any host's packet filter needs: the
// packets that can reach the host from other networks, the interfaces they
// arrive on, and the fates one can meet. A reader of one platform's rules says
// what those do with a packet, and this package asks it of each kind, at every
// port.
package arrival

import (
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

type (
	// Fate is what becomes of a packet. The zero value is one that the rules
	// do not show.
	Fate uint8

	// Applies is whether a rule, or one condition of it, holds for a packet.
	// The zero value is one that does not.
	Applies uint8

	// Family is the version of IP a packet is of.
	Family uint8

	// Protocol is what a packet carries.
	Protocol uint8

	// Device is an interface packets from other hosts arrive on. Routed is
	// whether the host's way to other networks is through it, and Outside
	// whether it is one the host is judged by: each routed one, or every one
	// on a host with no such way. Address is the one of each family it is
	// reached at, and Addresses are all it has.
	Device struct {
		Name      string
		Index     int
		Routed    bool
		Outside   bool
		Address   map[Family]netip.Addr
		Addresses []netip.Addr
	}

	// Packet is a sample: the first of a new connection to the host, from an
	// address on another network. Any is set for one that stands for those
	// from every address to every port, of which a condition on either may
	// hold.
	Packet struct {
		Family   Family
		Protocol Protocol
		Device   *Device
		Source   netip.Addr
		Target   netip.Addr
		Port     uint16
		Any      bool

		// changes is the lowest port above the packet's at which a condition
		// asked of it would have answered otherwise, as a port the packet was
		// sent to. moved is how far above that a rule has sent it.
		changes *int
		moved   int
	}

	// Range is the ports from one to another, both within it, that share a
	// fate.
	Range struct {
		From, To uint16
		Fate     Fate
	}

	// Arrival is one kind of packet that can reach the host: its fate at each
	// port, from an address no rule names, and the one it meets at most of
	// them. Outside is whether its interface is one the host is judged by.
	Arrival struct {
		Family    Family
		Protocol  Protocol
		Interface string
		Outside   bool
		Fate      Fate
		Ports     []Range
	}
)

// The fates of a packet. One that is redirected is sent to another address or
// port than it asked for, and does not reach the one it did.
const (
	Unclear Fate = iota
	Blocked
	Accepted
	Redirected
)

// Whether a rule holds for a packet.
const (
	Never Applies = iota
	Always
	Perhaps
)

// The families a sample is of.
const (
	IPv4 Family = iota
	IPv6
)

// The protocols a sample carries.
const (
	TCP Protocol = iota
	UDP
)

const (
	// SourcePort is the port a sample is sent from, of the range hosts pick
	// one from for a connection they open.
	SourcePort = 61234

	// lastPort is the highest port, and how many there are to send to.
	lastPort = 1<<16 - 1

	// maxRanges is how many ranges of ports one kind of packet is followed at
	// before the rest are given up as unclear.
	maxRanges = 1 << 13
)

// sources are the addresses a sample is given, tried in turn until one is
// found that no rule names. They are of networks far apart.
var sources = map[Family][]string{
	IPv4: {"203.0.113.77", "5.45.97.3", "37.120.9.41", "77.91.204.17", "104.28.7.133", "146.70.51.9", "185.33.86.78", "213.152.6.7"},
	IPv6: {"2001:db8:77::d", "2a02:898:52::7:3", "2606:4700:9::11", "2400:cb00:71::9", "2c0f:fb50:4::5", "2800:3f0:66::21"},
}

// String is the fate as a report states it.
func (f Fate) String() string {
	switch f {
	case Blocked:
		return "blocked"
	case Accepted:
		return "accepted"
	case Redirected:
		return "redirected"
	}
	return "unclear"
}

func (f Family) String() string {
	if f == IPv6 {
		return "IPv6"
	}
	return "IPv4"
}

func (p Protocol) String() string {
	if p == UDP {
		return "UDP"
	}
	return "TCP"
}

// String is the kind of packet as a report names it.
func (a Arrival) String() string {
	return fmt.Sprintf("%s over %s on %s", a.Protocol, a.Family, a.Interface)
}

// String is the range as a report states it.
func (r Range) String() string {
	if r.From == r.To {
		return strconv.Itoa(int(r.From))
	}
	return fmt.Sprintf("%d-%d", r.From, r.To)
}

// At is the ranges of ports that meet a fate, as a report lists them, empty
// where none does.
func (a Arrival) At(fate Fate) string {
	var listed []string
	for _, r := range a.Ports {
		if r.Fate == fate {
			listed = append(listed, r.String())
		}
	}
	return strings.Join(listed, ", ")
}

// Devices lists the interfaces packets from other hosts arrive on, which are
// those that are up and have an address, but never loopback. routed names
// those a default route leaves by. A host with none is given one, so its rules
// are judged as they will stand when it has a network.
func Devices(routed map[string]bool) ([]*Device, error) {
	interfaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var up []*Device
	leaves := false
	for _, i := range interfaces {
		if i.Flags&net.FlagUp == 0 || i.Flags&net.FlagLoopback != 0 {
			continue
		}
		listed, err := i.Addrs()
		if err != nil {
			return nil, err
		}
		d := &Device{Name: i.Name, Index: i.Index, Routed: routed[i.Name], Address: make(map[Family]netip.Addr)}
		for _, a := range listed {
			d.add(a)
		}
		if len(d.Addresses) == 0 {
			continue
		}
		up = append(up, d)
		leaves = leaves || d.Routed
	}
	if len(up) == 0 {
		only := netip.MustParseAddr("192.0.2.1")
		up = []*Device{{Name: "eth0", Address: map[Family]netip.Addr{IPv4: only}, Addresses: []netip.Addr{only}}}
	}
	for _, d := range up {
		d.Outside = d.Routed || !leaves
	}
	return up, nil
}

// add keeps an address, and as the one its family is reached at the first
// that hosts far off can reach over one of the link alone.
func (d *Device) add(a net.Addr) {
	prefix, err := netip.ParsePrefix(a.String())
	if err != nil {
		return
	}
	address := prefix.Addr().Unmap()
	d.Addresses = append(d.Addresses, address)
	family := IPv6
	if address.Is4() {
		family = IPv4
	}
	if held, ok := d.Address[family]; !ok || held.IsLinkLocalUnicast() {
		d.Address[family] = address
	}
}

// PortWithin reports whether the packet's port is one of those from low to
// high, and notes where that would change. A reader asks every condition on a
// port through it, or says by PortChanges where one changes, so that following
// the packet once settles its fate for every port up to there.
func (p Packet) PortWithin(low, high uint16) bool {
	p.PortChanges(int(low))
	p.PortChanges(int(high) + 1)
	return p.Port >= low && p.Port <= high
}

// PortChanges notes that a condition asked of the packet changes its answer at
// a port, which counts where it is above the packet's own.
func (p Packet) PortChanges(at int) {
	if p.changes != nil && at > int(p.Port) {
		*p.changes = min(*p.changes, at-p.moved)
	}
}

// AtPort is the packet once a rule has sent it to another port. Those sent to
// the steps ports above it are sent as far as it is, and at the next that
// changes.
func (p Packet) AtPort(port uint16, steps int) Packet {
	p.PortChanges(int(p.Port) + steps + 1)
	p.moved += int(port) - int(p.Port)
	p.Port = port
	return p
}

// kinds is every kind of packet that can reach the host: TCP and UDP, over
// each family each device has an address of.
func kinds(devices []*Device) []Packet {
	var all []Packet
	for _, d := range devices {
		for _, family := range []Family{IPv4, IPv6} {
			target, ok := d.Address[family]
			if !ok {
				continue
			}
			for _, protocol := range []Protocol{TCP, UDP} {
				all = append(all, Packet{Family: family, Protocol: protocol, Device: d, Target: target})
			}
		}
	}
	return all
}

// Any reports whether something asked of rules holds for any new connection to
// the host, as whether they can block it. Each packet asked about stands for
// those from every address to every port. Rules that name only other addresses,
// or packets that open no connection, protect nothing of the host.
func Any(devices []*Device, asked func(Packet) bool) bool {
	return slices.ContainsFunc(kinds(devices), func(p Packet) bool {
		p.Any = true
		return asked(p)
	})
}

// Fates is the fate of each kind of packet that can reach the host. follow
// says what the host's rules do with one packet, and whether a rule that names
// its address had a part in it.
func Fates(devices []*Device, follow func(Packet) (fate Fate, named bool)) []Arrival {
	var arrivals []Arrival
	for _, kind := range kinds(devices) {
		ranges := unnamed(kind, follow)
		arrivals = append(arrivals, Arrival{
			Family: kind.Family, Protocol: kind.Protocol, Interface: kind.Device.Name, Outside: kind.Device.Outside,
			Fate: most(ranges), Ports: ranges,
		})
	}
	return arrivals
}

// unnamed is the fate at each port of a packet from an address no rule names.
// Where each address tried is named, as where networks cover every one, what
// they all meet is the answer.
func unnamed(kind Packet, follow func(Packet) (Fate, bool)) []Range {
	var met []Range
	agree := true
	for i, source := range sources[kind.Family] {
		kind.Source = netip.MustParseAddr(source)
		ranges, named := sweep(kind, follow)
		if !named {
			return ranges
		}
		agree = agree && (i == 0 || slices.Equal(met, ranges))
		met = ranges
	}
	if agree {
		return met
	}
	return []Range{{From: 1, To: lastPort, Fate: Unclear}}
}

// sweep follows a packet at the first port, and again at each port where a
// condition asked on the way changes its answer, so no port is left out.
func sweep(p Packet, follow func(Packet) (Fate, bool)) (ranges []Range, named bool) {
	for port, tries := 1, 0; port <= lastPort; tries++ {
		changes := lastPort + 1
		fate := Unclear
		if tries < maxRanges {
			p.Port, p.changes = uint16(port), &changes // #nosec G115 -- at most lastPort
			met, names := follow(p)
			fate, named = met, named || names
		}
		last := uint16(changes - 1) // #nosec G115 -- at most lastPort
		if n := len(ranges); n > 0 && ranges[n-1].Fate == fate {
			ranges[n-1].To = last
		} else {
			ranges = append(ranges, Range{From: uint16(port), To: last, Fate: fate}) // #nosec G115 -- at most lastPort
		}
		port = changes
	}
	return ranges, named
}

// most is the fate met at more than half the ports. Where those let in are
// fewer, and with those unclear or redirected would not be, it is unclear.
func most(ranges []Range) Fate {
	count := make(map[Fate]int)
	for _, r := range ranges {
		count[r.Fate] += int(r.To) - int(r.From) + 1
	}
	switch {
	case count[Accepted] > lastPort/2:
		return Accepted
	case count[Accepted]+count[Unclear]+count[Redirected] > lastPort/2:
		return Unclear
	}
	return Blocked
}
