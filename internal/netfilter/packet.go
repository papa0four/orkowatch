//go:build linux

// internal/netfilter/packet.go

package netfilter

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

type (
	// device is the interface a packet arrives on.
	device struct {
		name       string
		index      uint32
		kind       uint16
		group      uint32
		groupKnown bool

		// routed is whether the host's way to other networks is through it.
		routed  bool
		address map[uint8]netip.Addr
	}

	// packet is a sample: the first of a new connection, from an address on
	// another network. Its headers are as they are on the wire, and a byte
	// of them that differs from packet to packet is not known.
	packet struct {
		family, protocol uint8
		device           *device
		source, target   netip.Addr
		port             uint16
		link             header
		network          header
		transport        header
	}

	// header is bytes, each with which of its bits are known, and whether it
	// is of the packet's address or port, which a rule can name.
	header []octet

	octet struct {
		value, known byte
		naming       bool
	}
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

	// sourcePort is a port of the range hosts pick one from for a connection
	// they open, and flagSYN the flag that asks to open one.
	sourcePort = 61234
	flagSYN    = 0x02

	// How the kernel's tables of routes state a default route, and the flags
	// of one of IPv6: in use, and refusing what is sent by it.
	defaultRoute4 = "00000000"
	defaultRoute6 = "00"
	routeFields4  = 8
	routeFields6  = 10
	routeUp       = 0x1
	routeReject   = 0x200
)

// The addresses and ports a sample is given, tried in turn until one is
// found that no rule names. The addresses are of networks far apart, and the
// ports of no service common enough to be let in by itself.
var (
	sources = map[uint8][]netip.Addr{
		unix.NFPROTO_IPV4: parse("203.0.113.77", "5.45.97.3", "37.120.9.41", "77.91.204.17", "104.28.7.133", "146.70.51.9", "185.33.86.78", "213.152.6.7"),
		unix.NFPROTO_IPV6: parse("2001:db8:77::d", "2a02:898:52::7:3", "2606:4700:9::11", "2400:cb00:71::9", "2c0f:fb50:4::5", "2800:3f0:66::21"),
	}
	ports = []uint16{40007, 617, 1613, 7919, 23209, 51511}
)

// paddedName is the interface's name as the kernel holds it in a register.
func (d *device) paddedName() []byte {
	name := make([]byte, unix.IFNAMSIZ)
	copy(name, d.name)
	return name
}

// newPacket is a sample with its headers.
func newPacket(d *device, family, protocol uint8, source netip.Addr, port uint16) *packet {
	p := &packet{family: family, protocol: protocol, device: d, source: source, target: d.address[family], port: port}

	p.link = make(header, linkLength)
	p.link.put(0, []byte{0x02, 0, 0, 0, 0, 0x01}, false)
	p.link.put(6, []byte{0x02, 0x5e, 0x10, 0x77, 0xa1, 0xb2}, true)
	p.link.put(12, binary.BigEndian.AppendUint16(nil, p.etherType()), false)

	if family == unix.NFPROTO_IPV4 {
		p.network = make(header, ipv4Length)
		p.network.put(0, []byte{0x45, 0}, false)
		p.network.put(6, []byte{0x40, 0}, false) // not a fragment
		p.network.put(9, []byte{protocol}, false)
		p.network.put(12, source.AsSlice(), true)
		p.network.put(16, p.target.AsSlice(), false)
	} else {
		p.network = make(header, ipv6Length)
		p.network.put(0, []byte{0x60}, false)
		p.network.put(6, []byte{protocol}, false)
		p.network.put(8, source.AsSlice(), true)
		p.network.put(24, p.target.AsSlice(), false)
	}

	length := tcpLength
	if protocol == unix.IPPROTO_UDP {
		length = udpLength
	}
	p.transport = make(header, length)
	p.transport.put(0, binary.BigEndian.AppendUint16(nil, sourcePort), false)
	p.transport.put(2, binary.BigEndian.AppendUint16(nil, port), true)
	if protocol == unix.IPPROTO_TCP {
		p.transport.put(8, make([]byte, 4), false) // acknowledges nothing
		p.transport.put(13, []byte{flagSYN}, false)
	}
	return p
}

func (h header) put(at int, value []byte, naming bool) {
	for i, b := range value {
		h[at+i] = octet{value: b, known: wholeByte, naming: naming}
	}
}

func (p *packet) etherType() uint16 {
	if p.family == unix.NFPROTO_IPV4 {
		return unix.ETH_P_IP
	}
	return unix.ETH_P_IPV6
}

// readDevices lists the interfaces packets from other networks arrive on: the
// ones a default route leaves by, or, on a host with none, every one that has
// an address, but never loopback. A host with neither is given one, so its
// rules are judged as they will stand when it has a network.
func readDevices() ([]*device, error) {
	interfaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	routed, err := routedDevices()
	if err != nil {
		return nil, err
	}

	var through, up []*device
	for _, i := range interfaces {
		if i.Flags&net.FlagUp == 0 || i.Flags&net.FlagLoopback != 0 {
			continue
		}
		d := &device{name: i.Name, index: uint32(i.Index), routed: routed[i.Name], address: make(map[uint8]netip.Addr)} // #nosec G115 -- an interface's index is a small positive number
		listed, err := i.Addrs()
		if err != nil {
			return nil, err
		}
		for _, a := range listed {
			d.add(a)
		}
		if len(d.address) == 0 {
			continue
		}
		kind, _ := deviceNumber(i.Name, "type")
		d.kind = uint16(kind) // #nosec G115 -- the kernel holds an interface's type in 16 bits
		d.group, d.groupKnown = deviceNumber(i.Name, "netdev_group")
		up = append(up, d)
		if d.routed {
			through = append(through, d)
		}
	}
	if len(through) > 0 {
		return through, nil
	}
	if len(up) == 0 {
		up = []*device{{name: "eth0", address: map[uint8]netip.Addr{unix.NFPROTO_IPV4: netip.MustParseAddr("192.0.2.1")}}}
	}
	return up, nil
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

// add keeps the first address of each family, and one other hosts far off
// can reach over one of the link alone.
func (d *device) add(a net.Addr) {
	prefix, err := netip.ParsePrefix(a.String())
	if err != nil {
		return
	}
	address := prefix.Addr().Unmap()
	family := uint8(unix.NFPROTO_IPV6)
	if address.Is4() {
		family = unix.NFPROTO_IPV4
	}
	if held, ok := d.address[family]; !ok || held.IsLinkLocalUnicast() {
		d.address[family] = address
	}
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

// deviceNumber is a number the kernel states of an interface.
func deviceNumber(name, what string) (uint32, bool) {
	data, err := os.ReadFile(filepath.Join("/sys/class/net", filepath.Base(name), what)) // #nosec G304 -- a file of the kernel's, of an interface it listed
	if err != nil {
		return 0, false
	}
	n, err := strconv.ParseUint(strings.TrimSpace(string(data)), 0, 32)
	return uint32(n), err == nil // #nosec G115 -- parsed to 32 bits
}
