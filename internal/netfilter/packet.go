//go:build linux

// internal/netfilter/packet.go

package netfilter

import (
	"encoding/binary"
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/papa0four/orkowatch/internal/arrival"
)

type (
	// device is the interface a packet arrives on, with what the kernel's
	// rules can ask of one: its type, and the group it is in. under are the
	// interfaces a packet passes before it, as the ports of a bridge, and
	// whole whether it passes one as it is, without a tag of its own. localnet
	// is whether packets on it can be sent to loopback's addresses.
	device struct {
		*arrival.Device
		under      []string
		whole      bool
		kind       uint16
		group      uint32
		groupKnown bool
		localnet   bool
	}

	// packet is a sample with its headers, as they are on the wire. A byte of
	// them that differs from packet to packet is not known. family and
	// protocol are the numbers the kernel gives them.
	packet struct {
		arrival.Packet
		family, protocol uint8
		device           *device
		unread           map[string]bool
		link             header
		network          header
		transport        header

		// looped is whether a rule it met sends it to loopback, or to where is
		// not known.
		looped bool
	}

	// header is bytes, each with which of its bits are known, and what of the
	// packet it is, where that is a thing a rule can name.
	header []octet

	octet struct {
		value, known byte
		of           origin
	}

	// origin is what of the packet a byte was read from.
	origin uint8
)

// The things of a packet a rule can name: the address it is from, and the two
// bytes of the port it is to. A byte worked out from the port is no longer
// either of them.
const (
	ofNothing origin = iota
	ofSource
	ofPortHigh
	ofPortLow
	ofPortWorked
)

const (
	// wholeByte is a byte every bit of which is known.
	wholeByte = 0xff

	// The lengths of the headers a sample has.
	linkLength = 14
	ipv4Length = 20
	ipv6Length = 40
	tcpLength  = 20
	udpLength  = 8

	// flagSYN is the flag that asks to open a connection.
	flagSYN = 0x02

	// How the kernel's tables of routes state a default route, and the flags
	// of one of IPv6: in use, and refusing what is sent by it.
	defaultRoute4 = "00000000"
	defaultRoute6 = "00"
	routeFields4  = 8
	routeFields6  = 10
	routeUp       = 0x1
	routeReject   = 0x200
)

// paddedName is the interface's name as the kernel holds it in a register.
func (d *device) paddedName() []byte {
	name := make([]byte, unix.IFNAMSIZ)
	copy(name, d.Name)
	return name
}

// The families as the arrival package names them, by the numbers of the
// kernel, and the protocols.
var (
	families  = map[arrival.Family]uint8{arrival.IPv4: unix.NFPROTO_IPV4, arrival.IPv6: unix.NFPROTO_IPV6}
	protocols = map[arrival.Protocol]uint8{arrival.TCP: unix.IPPROTO_TCP, arrival.UDP: unix.IPPROTO_UDP}
)

// newPacket gives a sample its headers.
func newPacket(sample arrival.Packet, d *device) *packet {
	family, protocol := families[sample.Family], protocols[sample.Protocol]
	p := &packet{Packet: sample, family: family, protocol: protocol, device: d}

	p.link = make(header, linkLength)
	p.link.put(0, []byte{0x02, 0, 0, 0, 0, 0x01})
	p.link.put(6, []byte{0x02, 0x5e, 0x10, 0x77, 0xa1, 0xb2}, ofSource)
	p.link.put(12, binary.BigEndian.AppendUint16(nil, p.etherType()))

	if family == unix.NFPROTO_IPV4 {
		p.network = make(header, ipv4Length)
		p.network.put(0, []byte{0x45, 0})
		p.network.put(6, []byte{0x40, 0}) // not a fragment
		p.network.put(9, []byte{protocol})
		p.network.put(12, p.Source.AsSlice(), ofSource)
		p.network.put(16, p.Target.AsSlice())
	} else {
		p.network = make(header, ipv6Length)
		p.network.put(0, []byte{0x60})
		p.network.put(6, []byte{protocol})
		p.network.put(8, p.Source.AsSlice(), ofSource)
		p.network.put(24, p.Target.AsSlice())
	}

	length := tcpLength
	if protocol == unix.IPPROTO_UDP {
		length = udpLength
	}
	p.transport = make(header, length)
	p.transport.put(0, binary.BigEndian.AppendUint16(nil, arrival.SourcePort))
	if !p.Any {
		p.transport.put(2, binary.BigEndian.AppendUint16(nil, p.Port), ofPortHigh, ofPortLow)
	}
	if protocol == unix.IPPROTO_TCP {
		p.transport.put(8, make([]byte, 4)) // acknowledges nothing
		p.transport.put(13, []byte{flagSYN})
	}
	return p
}

// strange notes a part of a rule that is not known here, and that leaves what
// the rule does unclear.
func (p *packet) strange(what, name string) {
	if p.unread != nil {
		p.unread[what+" "+name] = true
	}
}

// put writes known bytes, and what each is of. One origin is of them all.
func (h header) put(at int, value []byte, of ...origin) {
	copy(h[at:], known(value, of...))
}

// known is bytes all of whose bits are known, and what each is of.
func known(value []byte, of ...origin) []octet {
	octets := make([]octet, len(value))
	for i, b := range value {
		octets[i] = octet{value: b, known: wholeByte}
		switch len(of) {
		case 0:
		case 1:
			octets[i].of = of[0]
		default:
			octets[i].of = of[i]
		}
	}
	return octets
}

func (p *packet) etherType() uint16 {
	if p.family == unix.NFPROTO_IPV4 {
		return unix.ETH_P_IP
	}
	return unix.ETH_P_IPV6
}

// readDevices lists the interfaces packets from other networks arrive on.
func readDevices() (map[*arrival.Device]*device, error) {
	routed, err := routedDevices()
	if err != nil {
		return nil, err
	}
	listed, err := arrival.Devices(routed)
	if err != nil {
		return nil, err
	}
	devices := make(map[*arrival.Device]*device, len(listed))
	every := routesLocalnet("all")
	for _, l := range listed {
		d := &device{Device: l, localnet: every || routesLocalnet(l.Name)}
		kind, _ := deviceNumber(l.Name, "type")
		d.kind = uint16(kind) // #nosec G115 -- the kernel holds an interface's type in 16 bits
		d.group, d.groupKnown = deviceNumber(l.Name, "netdev_group")
		if err := d.readUnder(); err != nil {
			return nil, err
		}
		devices[l] = d
	}
	return devices, nil
}

// routesLocalnet reports whether the kernel routes packets from an interface, or
// from all of them, to loopback's addresses. Any account can read it.
func routesLocalnet(name string) bool {
	set, err := os.ReadFile(filepath.Join("/proc/sys/net/ipv4/conf", name, "route_localnet")) // #nosec G304 -- a setting of an interface the kernel named
	return err == nil && strings.TrimSpace(string(set)) != "0"
}

// RoutesLocalnet reports whether the kernel routes packets from any interface to
// loopback's addresses, without which no rule that gives them another address
// gets one there.
func RoutesLocalnet() bool {
	listed, err := net.Interfaces()
	return err != nil || routesLocalnet("all") || slices.ContainsFunc(listed, func(i net.Interface) bool { return routesLocalnet(i.Name) })
}

// routedDevices names the interfaces a default route leaves by.
func routedDevices() (map[string]bool, error) {
	routed := make(map[string]bool)
	for path, name := range map[string]func([]string) string{"/proc/net/route": default4, "/proc/net/ipv6_route": default6} {
		data, err := os.ReadFile(path) // #nosec G304 -- one of the two paths above
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
		for line := range strings.Lines(string(data)) {
			routed[name(strings.Fields(line))] = true
		}
	}
	return routed, nil
}

// default4 and default6 are the interface of a default route, from a line of
// the kernel's table of routes, or empty for a line of any other route.
func default4(fields []string) string {
	if len(fields) < routeFields4 || fields[1] != defaultRoute4 || fields[7] != defaultRoute4 {
		return ""
	}
	return fields[0]
}

func default6(fields []string) string {
	if len(fields) < routeFields6 || fields[1] != defaultRoute6 {
		return ""
	}
	flags, err := strconv.ParseUint(fields[8], 16, 32)
	if err != nil || flags&routeUp == 0 || flags&routeReject != 0 {
		return ""
	}
	return fields[9]
}

// readUnder reads the interfaces under a device, which the kernel links to
// from its own as lower_ and their name. A bridge and a bond hand on what one
// of them receives as it was; a VLAN takes off a tag.
func (d *device) readUnder() error {
	listed, err := os.ReadDir(filepath.Join("/sys/class/net", filepath.Base(d.Name)))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	for _, e := range listed {
		if name, ok := strings.CutPrefix(e.Name(), "lower_"); ok {
			d.under = append(d.under, name)
		}
		d.whole = d.whole || e.Name() == "bridge" || e.Name() == "bonding"
	}
	return err
}

// deviceNumber is a number the kernel states of an interface.
func deviceNumber(name, what string) (uint32, bool) {
	data, err := os.ReadFile(filepath.Join("/sys/class/net", filepath.Base(name), what)) // #nosec G304 -- a file of the kernel's, of an interface it listed
	if err != nil {
		return 0, false
	}
	n, err := strconv.ParseUint(strings.TrimSpace(string(data)), 0, 32)
	return uint32(n), err == nil // #nosec G115 -- parsed to 32 bits
}
