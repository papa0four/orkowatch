//go:build linux

// internal/netfilter/xtables.go

package netfilter

import (
	"encoding/binary"
	"net/netip"
	"slices"

	"golang.org/x/sys/unix"

	"github.com/papa0four/orkowatch/internal/arrival"
)

// The conditions and targets of iptables, which its older tables hold and
// which its nf_tables form keeps inside an expression. Each has a structure
// of its own, laid out by the header named beside it.

const (
	// The states of a connection as the state and conntrack matches number
	// them, which agree but for one exempt from tracking: xt_state.h and
	// xt_conntrack.h.
	xtStateUntracked     = 1 << 6
	xtConntrackUntracked = 1 << 8

	// xt_conntrack.h: what is asked, and where it is.
	conntrackState      = 1 << 0
	conntrackStateAlias = 1 << 13
	conntrackAsked      = 146
	conntrackInverted   = 148
	conntrackStates     = 150

	// xt_addrtype.h
	addressUnicast      = 1 << 1
	addressLocal        = 1 << 2
	addressSourceInvert = 0x1
	addressTargetInvert = 0x2

	// xt_tcpudp.h
	portsSourceInvert = 0x1
	portsTargetInvert = 0x2
	tcpFlagsInvert    = 0x4

	// xt_multiport.h
	multiportSource = 0
	multiportTarget = 1
	multiportMost   = 15
	multiportRanges = 32
	multiportInvert = 47

	// xt_recent.h, ip_set.h, xt_rpfilter.h, and xt_iprange.h
	recentSet         = 1 << 1
	ipsetInvert       = 1 << 0
	rpfilterInvert    = 1 << 3
	rangeSource       = 1 << 0
	rangeTarget       = 1 << 1
	rangeSourceInvert = 1 << 4
	rangeTargetInvert = 1 << 5
	rangeAddress      = 16
	rangeFlags        = 64

	// xt_CT.h and xt_connmark.h
	ctNoTrack       = 1<<0 | 1<<1
	connmarkSet     = 0
	connmarkSave    = 1
	connmarkRestore = 2
)

// fields reads the structure of a condition or a target. short is set once
// anything past its end is asked for.
type fields struct {
	data  []byte
	short bool
}

func (f *fields) bytes(at, length int) []byte {
	if at < 0 || length > len(f.data)-at {
		f.short = true
		return make([]byte, length)
	}
	return f.data[at : at+length]
}

func (f *fields) one(at int) uint8     { return f.bytes(at, 1)[0] }
func (f *fields) two(at int) uint16    { return binary.NativeEndian.Uint16(f.bytes(at, 2)) }
func (f *fields) four(at int) uint32   { return binary.NativeEndian.Uint32(f.bytes(at, 4)) }
func (f *fields) flag(at int) bool     { return f.one(at) != 0 }
func between(n, low, high uint16) bool { return n >= low && n <= high }

// match runs one condition of iptables. One not known here, or of a revision
// that is not, may or may not be met.
func (m *machine) match(name string, revision uint32, info []byte) {
	f := &fields{data: info}
	met, known := m.meets(name, revision, f)
	if !known || f.short {
		m.applies = perhaps
		return
	}
	m.require(met)
}

// meets reports whether the packet meets a condition, and whether that can be
// known. A packet from an address that is in no list is in no ipset, and in
// none that the recent match keeps.
func (m *machine) meets(name string, revision uint32, f *fields) (met, known bool) {
	p := m.packet
	switch name {
	case "comment":
		return true, true
	case "ah", "dst", "frag", "hbh", "mh", "rt":
		// Each asks for a header the sample does not have.
		return false, true
	case "tcp":
		return m.meetsTCP(f)
	case "udp":
		return m.meetsPorts(f, f.one(8))
	case "multiport":
		return m.meetsMultiport(revision, f)
	case "state":
		bit := m.state.connection()
		return f.four(0)&bit != 0, true
	case "conntrack":
		return m.meetsConntrack(revision, f)
	case "addrtype":
		return meetsAddressType(revision, f)
	case "mark":
		return m.state.mark&f.four(4) == f.four(0) != f.flag(8), m.state.markKnown && revision == 1
	case "connmark":
		if !m.state.tracked || m.state.untracked {
			return false, true
		}
		return m.state.connectionMark&f.four(4) == f.four(0) != f.flag(8), m.state.connectionMarkKnown && revision == 1
	case "pkttype":
		return f.four(0) == packetForHost != (f.four(4) != 0), true
	case "iprange":
		return m.meetsAddressRange(f), revision == 1 && (!p.Any || f.one(rangeFlags)&rangeSource == 0)
	case "recent":
		sets := f.one(8)&recentSet != 0
		return sets != f.flag(9), sets || !p.Any
	case "set":
		return f.one(3)&ipsetInvert != 0, revision > 0 && !p.Any
	case "rpfilter":
		return f.one(0)&rpfilterInvert == 0, p.device.Routed
	case "limit", "hashlimit", "connlimit", "statistic", "time":
		// Each depends on what came before the packet, or on when it comes.
		return false, false
	}
	p.strange("the iptables match", name)
	return false, false
}

// meetsPorts reads the ranges of the source and the target port that the tcp
// and udp matches both begin with.
func (m *machine) meetsPorts(f *fields, inverted uint8) (met, known bool) {
	low, high := f.two(4), f.two(6)
	if between(arrival.SourcePort, f.two(0), f.two(2)) == (inverted&portsSourceInvert != 0) {
		return false, true
	}
	if m.packet.Any && (low != 0 || high != 1<<16-1) {
		return false, false
	}
	return m.packet.PortWithin(low, high) != (inverted&portsTargetInvert != 0), true
}

func (m *machine) meetsTCP(f *fields) (met, known bool) {
	option, mask, flags, inverted := f.one(8), f.one(9), f.one(10), f.one(11)
	if flagSYN&mask == flags == (inverted&tcpFlagsInvert != 0) {
		return false, true
	}
	met, known = m.meetsPorts(f, inverted)
	return met, known && (option == 0 || !met)
}

func (m *machine) meetsMultiport(revision uint32, f *fields) (met, known bool) {
	if revision > 1 {
		return false, false
	}
	count := min(int(f.one(1)), multiportMost)
	holds := func(within func(low, high uint16) bool) bool {
		for i := 0; i < count; i++ {
			low := f.two(2 + 2*i)
			high := low
			if revision == 1 && f.flag(multiportRanges+i) && i+1 < count {
				i++
				high = f.two(2 + 2*i)
			}
			if within(low, high) {
				return true
			}
		}
		return false
	}
	of := f.one(0)
	source := of != multiportTarget && holds(func(low, high uint16) bool { return between(arrival.SourcePort, low, high) })
	if m.packet.Any && of != multiportSource && !source {
		return false, false
	}
	target := of != multiportSource && holds(m.packet.PortWithin)
	inverted := revision == 1 && f.flag(multiportInvert)
	return (source || target) != inverted, true
}

func (m *machine) meetsConntrack(revision uint32, f *fields) (met, known bool) {
	if revision < 1 || revision > 3 {
		return false, false
	}
	states := f.two(conntrackStates)
	if revision == 1 {
		states = uint16(f.one(conntrackStates))
	}
	bit := uint16(m.state.connection()) // #nosec G115 -- one of three bits, the highest the seventh
	if bit == xtStateUntracked {
		bit = xtConntrackUntracked
	}
	met = states&bit != 0 != (f.two(conntrackInverted)&conntrackState != 0)
	return met, f.two(conntrackAsked)&^conntrackStateAlias == conntrackState
}

// meetsAddressType compares the kinds of the packet's addresses: one of
// another network, and one of the host.
func meetsAddressType(revision uint32, f *fields) (met, known bool) {
	source, target := f.two(0), f.two(2)
	sourceInverted, targetInverted := f.four(4) != 0, false
	if revision == 0 {
		targetInverted = f.four(8) != 0
	} else {
		flags := f.four(4)
		sourceInverted, targetInverted = flags&addressSourceInvert != 0, flags&addressTargetInvert != 0
	}
	met = (source == 0 || source&addressUnicast != 0 != sourceInverted) &&
		(target == 0 || target&addressLocal != 0 != targetInverted)
	return met, revision <= 1
}

func (m *machine) meetsAddressRange(f *fields) bool {
	flags := f.one(rangeFlags)
	within := func(address []byte, at int) bool {
		return slices.Compare(address, f.bytes(at, len(address))) >= 0 &&
			slices.Compare(address, f.bytes(at+rangeAddress, len(address))) <= 0
	}
	if flags&rangeSource != 0 {
		inverted := flags&rangeSourceInvert != 0
		if within(m.packet.Source.AsSlice(), 0) == inverted {
			return false
		}
		m.named = m.named || !inverted
	}
	return flags&rangeTarget == 0 || within(m.packet.Target.AsSlice(), 2*rangeAddress) != (flags&rangeTargetInvert != 0)
}

// passingTargets are the targets that do something to a packet, or with it,
// and send it on to the next rule.
var passingTargets = []string{
	"AUDIT", "CHECKSUM", "CLASSIFY", "CONNMARK", "CONNSECMARK", "CT", "DSCP", "HL", "IDLETIMER", "LED", "LOG", "MARK", "NFLOG",
	"NOTRACK", "RATEEST", "SECMARK", "SET", "TCPMSS", "TCPOPTSTRIP", "TEE", "TOS", "TRACE", "TTL", "ULOG",
}

// targetAction is what a target of iptables does with a packet. One not
// known, as NFQUEUE, which hands the packet to a program, may do anything.
func targetAction(name string) action {
	switch {
	case name == "REJECT":
		return action{kind: drop}
	case name == "DNAT", name == "NETMAP", name == "REDIRECT":
		return action{kind: redirect}
	case name == "SNAT":
		return action{kind: accept}
	case slices.Contains(passingTargets, name):
		return action{kind: goOn}
	}
	return action{kind: unknown}
}

// target runs a target, with what it leaves for later rules to read.
func (m *machine) target(name string, revision uint32, info []byte) {
	f := &fields{data: info}
	s := m.state
	switch name {
	case "MARK":
		mark, mask := f.four(0), f.four(4)
		s.mark, s.markKnown = s.mark&^mask^mark, revision == 2 && (s.markKnown || mask == 1<<32-1)
	case "CONNMARK":
		s.connmark(revision, f)
	case "SET":
		// One of its forms marks the packet with what a set holds.
		s.markKnown = false
	case "NOTRACK":
		s.exempt()
	case "DNAT", "NETMAP":
		m.translatedBy(revision, f)
	case "TPROXY":
		// After a mark and its mask. The address of the interface is meant
		// where it is all zeros.
		if given := m.addressAt(f, 8); !given.IsUnspecified() {
			m.handedTo(given)
		}
	case "CT":
		if f.two(0)&ctNoTrack != 0 {
			s.exempt()
		}
	}
	if f.short {
		s = state{tracked: s.tracked}
	}
	m.state = s
	if m.does = targetAction(name); m.does.kind == unknown {
		m.packet.strange("the iptables target", name)
	}
}

// translatedBy notes where a target sends a packet: flags, and after them the
// first address of a range. The first revision counts the ranges ahead of it,
// and is of IPv4 alone.
func (m *machine) translatedBy(revision uint32, f *fields) {
	flags := 0
	if revision == 0 {
		flags = 4
	}
	if f.four(flags)&natMapsAddress != 0 {
		m.translatedTo(m.addressAt(f, flags+4))
	}
}

// natMapsAddress is the flag of a range that states addresses, and not ports
// alone, NF_NAT_RANGE_MAP_IPS.
const natMapsAddress = 1 << 0

// addressAt is an address of a target, of the packet's family. Both begin at
// the same place.
func (m *machine) addressAt(f *fields, at int) netip.Addr {
	address, _ := netip.AddrFromSlice(f.bytes(at, m.packet.Target.BitLen()/8))
	return address
}

// connmark sets the mark of the connection, or copies it to or from that of
// the packet.
func (s *state) connmark(revision uint32, f *fields) {
	mark, connectionMask, packetMask := f.four(0), f.four(4), f.four(8)
	both := s.markKnown && s.connectionMarkKnown && revision == 1
	switch f.one(12) {
	case connmarkSet:
		s.connectionMark = s.connectionMark&^connectionMask ^ mark
		s.connectionMarkKnown = s.connectionMarkKnown && revision == 1
	case connmarkSave:
		s.connectionMark, s.connectionMarkKnown = s.connectionMark&^connectionMask^s.mark&packetMask, both
	case connmarkRestore:
		s.mark, s.markKnown = s.mark&^packetMask^s.connectionMark&connectionMask, both
	default:
		s.markKnown, s.connectionMarkKnown = false, false
	}
}

// familyOf is the family of nf_tables' numbers that a socket's domain is of.
func familyOf(domain int) uint8 {
	if domain == unix.AF_INET6 {
		return unix.NFPROTO_IPV6
	}
	return unix.NFPROTO_IPV4
}
