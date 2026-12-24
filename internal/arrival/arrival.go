// internal/arrival/arrival.go

// Package arrival holds what judging any host's packet filter needs: the
// packets that can reach the host from other networks, the interfaces they
// arrive on, and the fates one can meet. A reader of one platform's rules says
// what those do with a packet, and this package asks it of each kind and finds
// the answer for one that no rule names.
package arrival

import (
	"fmt"
	"net"
	"net/netip"
)

type (
	// Fate is what becomes of a packet. The zero value is one that the rules
	// do not show.
	Fate uint8

	// Family is the version of IP a packet is of.
	Family uint8

	// Protocol is what a packet carries.
	Protocol uint8

	// Device is an interface packets from other networks arrive on. Routed is
	// whether the host's way to other networks is through it. Address is the
	// one of each family it is reached at, and Addresses are all it has.
	Device struct {
		Name      string
		Index     int
		Routed    bool
		Address   map[Family]netip.Addr
		Addresses []netip.Addr
	}

	// Packet is a sample: the first of a new connection to the host, from an
	// address on another network.
	Packet struct {
		Family   Family
		Protocol Protocol
		Device   *Device
		Source   netip.Addr
		Target   netip.Addr
		Port     uint16
	}

	// Arrival is one kind of packet that can reach the host, and its fate when
	// no rule names its address or its port.
	Arrival struct {
		Family    Family
		Protocol  Protocol
		Interface string
		Fate      Fate
	}
)

// The fates of a packet.
const (
	Unclear Fate = iota
	Blocked
	Accepted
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

// SourcePort is the port a sample is sent from, of the range hosts pick one
// from for a connection they open.
const SourcePort = 61234

// The addresses and ports a sample is given, tried in turn until one is
// found that no rule names. The addresses are of networks far apart, and the
// ports of no service common enough to be let in by itself.
var (
	sources = map[Family][]string{
		IPv4: {"203.0.113.77", "5.45.97.3", "37.120.9.41", "77.91.204.17", "104.28.7.133", "146.70.51.9", "185.33.86.78", "213.152.6.7"},
		IPv6: {"2001:db8:77::d", "2a02:898:52::7:3", "2606:4700:9::11", "2400:cb00:71::9", "2c0f:fb50:4::5", "2800:3f0:66::21"},
	}
	ports = []uint16{40007, 617, 1613, 7919, 23209, 51511}
)

// String is the fate as a report states it.
func (f Fate) String() string {
	switch f {
	case Blocked:
		return "blocked"
	case Accepted:
		return "accepted"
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

// Devices lists the interfaces packets from other networks arrive on: those
// routed names, which a default route leaves by, or, on a host with none,
// every one that has an address, but never loopback. A host with neither is
// given one, so its rules are judged as they will stand when it has a network.
func Devices(routed map[string]bool) ([]*Device, error) {
	interfaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var through, up []*Device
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
		if d.Routed {
			through = append(through, d)
		}
	}
	switch {
	case len(through) > 0:
		return through, nil
	case len(up) > 0:
		return up, nil
	}
	only := netip.MustParseAddr("192.0.2.1")
	return []*Device{{Name: "eth0", Address: map[Family]netip.Addr{IPv4: only}, Addresses: []netip.Addr{only}}}, nil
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

// Fates is the fate of each kind of packet that can reach the host: TCP and
// UDP, over each family each device has an address of. follow says what the
// host's rules do with one packet, and whether a rule that names its address
// or port had a part in it.
func Fates(devices []*Device, follow func(Packet) (fate Fate, named bool)) []Arrival {
	var arrivals []Arrival
	for _, d := range devices {
		for _, family := range []Family{IPv4, IPv6} {
			target, ok := d.Address[family]
			if !ok {
				continue
			}
			for _, protocol := range []Protocol{TCP, UDP} {
				kind := Packet{Family: family, Protocol: protocol, Device: d, Target: target}
				arrivals = append(arrivals, Arrival{Family: family, Protocol: protocol, Interface: d.Name, Fate: unnamed(kind, follow)})
			}
		}
	}
	return arrivals
}

// unnamed is the fate of a packet no rule names. Samples are tried until one
// meets no rule that names its address or port. Where each is named, as where
// ranges cover every port, what they all meet is the answer.
func unnamed(kind Packet, follow func(Packet) (Fate, bool)) Fate {
	met := make(map[Fate]bool)
	var last Fate
	for _, source := range sources[kind.Family] {
		for _, port := range ports {
			kind.Source, kind.Port = netip.MustParseAddr(source), port
			fate, named := follow(kind)
			if !named {
				return fate
			}
			met[fate], last = true, fate
		}
	}
	if len(met) == 1 {
		return last
	}
	return Unclear
}
