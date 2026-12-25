//go:build linux

// internal/netfilter/expressions.go

package netfilter

import (
	"encoding/binary"
	"net/netip"
	"slices"

	"golang.org/x/sys/unix"

	"github.com/papa0four/orkowatch/internal/arrival"
)

type (
	// expression is one step of a rule of nf_tables: its name, and its own
	// attributes.
	expression struct {
		name string
		of   nfObject
	}

	// nfRule is a rule of nf_tables, whose expressions the kernel runs in
	// turn, each loading a value into a register, comparing one, or deciding.
	nfRule struct {
		table       *table
		expressions []expression
	}

	// machine is the kernel's registers while one rule is run on a packet,
	// and what the rule has come to. applies is perhaps once a step may or
	// may not have let the packet by.
	machine struct {
		packet    *packet
		state     state
		registers [registerBytes]octet
		applies   condition
		does      action
		named     bool
	}
)

const (
	// The registers are 16 words of four bytes, which a rule names one by one
	// from NFT_REG32_00, or as four of 16 bytes from NFT_REG_1.
	registerBytes = 64
	wordBytes     = 4
	wideBytes     = 16

	// Attributes and values of nf_tables.h that golang.org/x/sys does not
	// state.
	bitwiseOperation = 0x6 // NFTA_BITWISE_OP
	exthdrFlags      = 0x5 // NFTA_EXTHDR_FLAGS
	exthdrOperation  = 0x6 // NFTA_EXTHDR_OP
	dynsetExpression = 0x7 // NFTA_DYNSET_EXPR
	dynsetMore       = 0xa // NFTA_DYNSET_EXPRESSIONS
	exthdrIPv6       = 0   // NFT_EXTHDR_OP_IPV6
	exthdrPresent    = 1   // NFT_EXTHDR_F_PRESENT
	lookupInverted   = 1   // NFT_LOOKUP_F_INV
	metaSecPath      = 25  // NFT_META_SECPATH
	tproxyAddress    = 0x2 // NFTA_TPROXY_REG_ADDR

	fibSource      = 1 << 0 // NFTA_FIB_F_SADDR
	fibTarget      = 1 << 1 // NFTA_FIB_F_DADDR
	fibPresent     = 1 << 5 // NFTA_FIB_F_PRESENT
	fibDevice      = 1      // NFT_FIB_RESULT_OIF
	fibDeviceName  = 2      // NFT_FIB_RESULT_OIFNAME
	fibAddressType = 3      // NFT_FIB_RESULT_ADDRTYPE

	objectCounter = 1 // NFT_OBJECT_COUNTER
	objectHelper  = 3 // NFT_OBJECT_CT_HELPER
	objectTimeout = 7 // NFT_OBJECT_CT_TIMEOUT
	objectSecmark = 8 // NFT_OBJECT_SECMARK
	objectExpect  = 9 // NFT_OBJECT_CT_EXPECT

	// The states of a connection as bits, NF_CT_STATE_BIT and the two beside
	// it.
	stateInvalid   = 1 << 0
	stateNew       = 1 << 3
	stateUntracked = 1 << 6

	// statusTranslationDone are the bits of a connection's status that say its
	// addresses were looked at for translation, IPS_NAT_DONE_MASK.
	statusTranslationDone = 1<<7 | 1<<8

	// packetForHost is the kind of packet that is addressed to the host,
	// PACKET_HOST.
	packetForHost = 0
)

// rule reads one rule's expressions. Each chain a rule names is of its table.
func (t *table) rule(raw []byte) (nfRule, error) {
	r := nfRule{table: t}
	items, err := nfAttributeList(raw)
	if err != nil {
		return r, err
	}
	for _, item := range items {
		attributes, err := nfAttributes(item.value)
		if err != nil {
			return r, err
		}
		data, err := nfAttributes(attributes[unix.NFTA_EXPR_DATA])
		if err != nil {
			return r, err
		}
		e := expression{name: textOf(attributes[unix.NFTA_EXPR_NAME]), of: nfObject{attributes: data}}
		if e.name == "immediate" {
			// Read here so that a chain not listed is found before a packet is
			// followed.
			if _, _, err := t.verdict(data[unix.NFTA_IMMEDIATE_DATA]); err != nil {
				return r, err
			}
		}
		r.expressions = append(r.expressions, e)
	}
	return r, nil
}

// verdict reads the action in an attribute that holds data, and whether it
// holds one. A chain not listed was added since.
func (t *table) verdict(raw []byte) (action, bool, error) {
	data, err := nfAttributes(raw)
	if err != nil {
		return action{}, false, err
	}
	held, ok := data[unix.NFTA_DATA_VERDICT]
	if !ok {
		return action{}, false, nil
	}
	attributes, err := nfAttributes(held)
	if err != nil {
		return action{}, false, err
	}
	if len(attributes[unix.NFTA_VERDICT_CODE]) != wordBytes {
		return action{}, false, errNFMalformed
	}

	of := nfObject{attributes: attributes}
	switch code := int32(of.number(unix.NFTA_VERDICT_CODE)); code { // #nosec G115 -- the kernel sends a signed number in four bytes
	case nfDrop:
		return action{kind: drop}, true, nil
	case nfAccept:
		return action{kind: accept}, true, nil
	case unix.NFT_CONTINUE:
		return action{kind: goOn}, true, nil
	case unix.NFT_RETURN:
		return action{kind: leave}, true, nil
	case unix.NFT_JUMP, unix.NFT_GOTO:
		to := t.chains[of.text(unix.NFTA_VERDICT_CHAIN)]
		if to == nil {
			return action{}, false, errNFChanged
		}
		if code == unix.NFT_JUMP {
			return action{kind: jump, to: to}, true, nil
		}
		return action{kind: goTo, to: to}, true, nil
	}
	return action{kind: unknown}, true, nil
}

// apply runs the rule. What it did before the step that ended it is done.
func (r nfRule) apply(p *packet, s state) (condition, action, state, bool) {
	m := machine{packet: p, state: s, applies: always}
	for _, e := range r.expressions {
		m.step(r.table, e)
		if m.applies == never || m.does.kind != goOn {
			break
		}
	}
	return m.applies, m.does, m.state, m.named
}

func (r nfRule) can() []action {
	var all []action
	for _, e := range r.expressions {
		switch e.name {
		case "immediate":
			if does, ok, err := r.table.verdict(e.of.attributes[unix.NFTA_IMMEDIATE_DATA]); ok && err == nil {
				all = append(all, does)
			}
		case "lookup":
			all = append(all, r.table.mapped(e.of)...)
		case "target":
			all = append(all, targetAction(e.of.text(unix.NFTA_TARGET_NAME)))
		case "reject":
			all = append(all, action{kind: drop})
		case "nat", "masq", "redir":
		default:
			if !slices.Contains(steps, e.name) {
				all = append(all, action{kind: unknown})
			}
		}
	}
	return all
}

// steps are the expressions that decide nothing by themselves.
var steps = []string{
	"bitwise", "byteorder", "cmp", "connlimit", "counter", "ct", "dup", "dynset", "exthdr", "fib", "flow_offload", "hash", "inner",
	"last", "limit", "log", "match", "meta", "notrack", "numgen", "objref", "osf", "payload", "quota", "range", "rt", "socket", "tunnel", "xfrm",
}

// mapped lists the actions of the verdict map a lookup reads, and none for a
// lookup in any other set.
func (t *table) mapped(of nfObject) []action {
	held := t.sets[of.text(unix.NFTA_LOOKUP_SET)]
	if _, maps := of.attributes[unix.NFTA_LOOKUP_DREG]; !maps || of.number(unix.NFTA_LOOKUP_DREG) != unix.NFT_REG_VERDICT {
		return nil
	}
	if held == nil || held.fill() != nil {
		return []action{{kind: unknown}}
	}
	var all []action
	for _, item := range held.elements {
		if does, ok, err := t.verdict(item.data); ok && err == nil {
			all = append(all, does)
		}
	}
	return all
}

// require goes on only where the packet meets a condition that is known.
func (m *machine) require(met bool) {
	if !met {
		m.applies = never
	}
}

// translate gives a packet another address: the one it is for, which sends it
// elsewhere, or the one it is from. A rule of a table of both families does so
// for the one it states, and goes on with a packet of the other.
func (m *machine) translate(of nfObject) {
	family := of.number(unix.NFTA_NAT_FAMILY)
	switch {
	case family != familyInet && family != uint32(m.packet.family):
	case of.number(unix.NFTA_NAT_TYPE) == unix.NFT_NAT_SNAT:
		m.does = action{kind: accept}
	default:
		m.does = action{kind: redirect}
		if _, given := of.attributes[unix.NFTA_NAT_REG_ADDR_MIN]; given {
			m.translatedTo(m.address(of, unix.NFTA_NAT_REG_ADDR_MIN))
		}
	}
}

// address is the one of the packet's family a register holds, which is not
// valid where it is not known.
func (m *machine) address(of nfObject, attribute uint16) netip.Addr {
	value, _, known := plain(m.at(of, attribute, m.packet.Target.BitLen()/8))
	if !known {
		return netip.Addr{}
	}
	address, _ := netip.AddrFromSlice(value)
	return address
}

// translatedTo notes that the packet is sent to an address that is loopback's,
// or not known. The kernel takes one from the network only over IPv4, and where
// it is told to route such addresses, which it is not as it comes.
func (m *machine) translatedTo(address netip.Addr) {
	if m.packet.Family == arrival.IPv4 && m.packet.device.localnet {
		m.handedTo(address)
	}
}

// handedTo notes the same of a packet given to a socket at an address, which
// passes no route.
func (m *machine) handedTo(address netip.Addr) {
	m.packet.looped = m.packet.looped || !address.IsValid() || address.IsLoopback()
}

// doubt is where the packet may or may not meet a condition.
func (m *machine) doubt() {
	if m.applies == always {
		m.applies = perhaps
	}
}

// step runs one expression. One not known here may do anything.
func (m *machine) step(t *table, e expression) {
	if _, given := e.of.attributes[tproxyAddress]; given && e.name == "tproxy" {
		m.handedTo(m.address(e.of, tproxyAddress))
	}
	switch e.name {
	case "counter", "log", "last", "dup", "flow_offload":
	case "meta":
		m.meta(e.of)
	case "payload":
		m.payload(e.of)
	case "ct":
		m.connection(e.of)
	case "cmp":
		m.compare(e.of)
	case "range":
		m.inRange(e.of)
	case "bitwise":
		m.bitwise(e.of)
	case "byteorder":
		m.byteOrder(e.of)
	case "lookup":
		m.lookup(t, e.of)
	case "immediate":
		m.immediate(t, e.of)
	case "fib":
		m.fib(e.of)
	case "exthdr":
		m.extension(e.of)
	case "reject":
		m.does = action{kind: drop}
	case "nat":
		m.translate(e.of)
	case "redir":
		// To the host's own address on the interface.
		m.does = action{kind: redirect}
	case "notrack":
		m.state.exempt()
	case "match":
		m.match(e.of.text(unix.NFTA_MATCH_NAME), e.of.number(unix.NFTA_MATCH_REV), e.of.attributes[unix.NFTA_MATCH_INFO])
	case "target":
		m.target(e.of.text(unix.NFTA_TARGET_NAME), e.of.number(unix.NFTA_TARGET_REV), e.of.attributes[unix.NFTA_TARGET_INFO])
	case "objref":
		if !slices.Contains([]uint32{objectCounter, objectHelper, objectTimeout, objectSecmark, objectExpect}, e.of.number(unix.NFTA_OBJREF_IMM_TYPE)) {
			m.applies = perhaps
		}
	case "dynset":
		_, one := e.of.attributes[dynsetExpression]
		if _, more := e.of.attributes[dynsetMore]; one || more {
			m.applies = perhaps
		}
	case "limit", "quota", "connlimit":
		m.applies = perhaps
	case "socket", "osf", "xfrm", "tunnel", "rt", "inner", "numgen", "hash":
		m.packet.strange("the nftables expression", e.name)
		// Each loads a register by an attribute of its own, or ends the rule,
		// so nothing loaded before it is relied on.
		m.applies = perhaps
		clear(m.registers[:])
	default:
		m.packet.strange("the nftables expression", e.name)
		m.does = action{kind: unknown}
	}
}

// register is where a register starts, or false for one that is none.
func register(number uint32) (int, bool) {
	switch {
	case number >= unix.NFT_REG_1 && number <= unix.NFT_REG_4:
		return int(number-unix.NFT_REG_1) * wideBytes, true
	case number >= unix.NFT_REG32_00 && number <= unix.NFT_REG32_15:
		return int(number-unix.NFT_REG32_00) * wordBytes, true
	}
	return 0, false
}

// at is length bytes of the registers from the one an attribute names, or nil
// where there are not as many.
func (m *machine) at(of nfObject, attribute uint16, length int) []octet {
	start, ok := register(of.number(attribute))
	if !ok || length < 0 || length > registerBytes-start {
		return nil
	}
	return m.registers[start : start+length]
}

// load puts a value in the register an attribute names, and one not known
// where the value is nil.
func (m *machine) load(of nfObject, attribute uint16, value []byte) {
	m.loadOctets(of, attribute, known(value))
}

// loadOctets does as load does, and fills the last word with zeros as the
// kernel does.
func (m *machine) loadOctets(of nfObject, attribute uint16, value []octet) {
	start, ok := register(of.number(attribute))
	if !ok {
		return
	}
	if len(value) == 0 {
		clear(m.registers[start:min(start+wideBytes, registerBytes)])
		return
	}
	for i := start; i < min(start+alignedInt(len(value)), registerBytes); i++ {
		m.registers[i] = octet{known: wholeByte}
		if i-start < len(value) {
			m.registers[i] = value[i-start]
		}
	}
}

// word is a number as the kernel holds one in a register.
func word(n uint32) []byte { return binary.NativeEndian.AppendUint32(nil, n) }

// numberIn is the number a register's word holds, where all of it is known.
// Kept as a number, it no longer says that it is of the packet's port, so what
// is asked of it later may change with the next one.
func (m *machine) numberIn(octets []octet) (uint32, bool) {
	value, _, known := plain(octets)
	if !known || len(value) != wordBytes {
		return 0, false
	}
	m.portBeside(octets)
	return binary.NativeEndian.Uint32(value), true
}

// plain is the bytes of octets, whether any is of the packet's address, and
// whether all are known.
func plain(octets []octet) (value []byte, naming, known bool) {
	known = octets != nil
	for _, o := range octets {
		value = append(value, o.value)
		naming = naming || o.of == ofSource
		known = known && o.known == wholeByte
	}
	return value, naming, known
}

// portBeside notes at which ports the outcome of comparing octets with each
// value given changes. Where they hold the port as it is on the wire, that is
// at the port in the same place of the value, or the one after it, however the
// two are ordered. Where they hold anything else of the port it may be at the
// next.
func (m *machine) portBeside(octets []octet, values ...[]byte) {
	for i := 0; i < len(octets); i++ {
		if octets[i].of < ofPortHigh {
			continue
		}
		if octets[i].of != ofPortHigh || i+1 == len(octets) || octets[i+1].of != ofPortLow || len(values) == 0 {
			m.packet.PortChanges(int(m.packet.Port) + 1)
			return
		}
		for _, v := range values {
			if len(v) > i+1 {
				at := int(binary.BigEndian.Uint16(v[i:]))
				m.packet.PortChanges(at)
				m.packet.PortChanges(at + 1)
			}
		}
		i++
	}
}

func (m *machine) meta(of nfObject) {
	key := of.number(unix.NFTA_META_KEY)
	if _, sets := of.attributes[unix.NFTA_META_SREG]; sets {
		if key == unix.NFT_META_MARK {
			m.state.mark, m.state.markKnown = m.numberIn(m.at(of, unix.NFTA_META_SREG, wordBytes))
		}
		return
	}

	var value []byte
	d := m.packet.device
	switch key {
	case unix.NFT_META_PROTOCOL:
		value = binary.BigEndian.AppendUint16(nil, m.packet.etherType())
	case unix.NFT_META_MARK:
		if m.state.markKnown {
			value = word(m.state.mark)
		}
	case unix.NFT_META_IIF:
		value = word(uint32(d.Index)) // #nosec G115 -- an interface's index is a small positive number
	case unix.NFT_META_IIFNAME:
		value = d.paddedName()
	case unix.NFT_META_IIFTYPE:
		value = binary.NativeEndian.AppendUint16(nil, d.kind)
	case unix.NFT_META_NFPROTO:
		value = []byte{m.packet.family}
	case unix.NFT_META_L4PROTO:
		value = []byte{m.packet.protocol}
	case unix.NFT_META_PKTTYPE:
		value = []byte{packetForHost}
	case unix.NFT_META_IIFGROUP:
		if d.groupKnown {
			value = word(d.group)
		}
	case metaSecPath:
		value = []byte{0}
	}
	m.load(of, unix.NFTA_META_DREG, value)
}

func (m *machine) payload(of nfObject) {
	if _, sets := of.attributes[unix.NFTA_PAYLOAD_SREG]; sets {
		// What a rule writes into the packet is not followed.
		m.does = action{kind: unknown}
		return
	}
	var from header
	switch of.number(unix.NFTA_PAYLOAD_BASE) {
	case unix.NFT_PAYLOAD_LL_HEADER:
		from = m.packet.link
	case unix.NFT_PAYLOAD_NETWORK_HEADER:
		from = m.packet.network
	case unix.NFT_PAYLOAD_TRANSPORT_HEADER:
		from = m.packet.transport
	}
	at, length := uint64(of.number(unix.NFTA_PAYLOAD_OFFSET)), uint64(of.number(unix.NFTA_PAYLOAD_LEN))
	if at+length > uint64(len(from)) {
		// What lies past the headers differs from packet to packet, and the
		// rule passes over one that ends before it.
		m.applies = perhaps
		m.loadOctets(of, unix.NFTA_PAYLOAD_DREG, nil)
		return
	}
	m.loadOctets(of, unix.NFTA_PAYLOAD_DREG, from[at:at+length])
}

// connection reads connection tracking, which holds a new connection. Before
// it has seen the packet it answers only for the state, which is invalid.
func (m *machine) connection(of nfObject) {
	key := of.number(unix.NFTA_CT_KEY)
	if _, sets := of.attributes[unix.NFTA_CT_SREG]; sets {
		if key == unix.NFT_CT_MARK && m.state.tracked {
			m.state.connectionMark, m.state.connectionMarkKnown = m.numberIn(m.at(of, unix.NFTA_CT_SREG, wordBytes))
		}
		return
	}
	switch {
	case key == unix.NFT_CT_STATE:
		m.load(of, unix.NFTA_CT_DREG, word(m.state.connection()))
	case !m.state.tracked || m.state.untracked:
		m.applies = never
	case of.number(unix.NFTA_CT_DIRECTION) != 0:
		m.load(of, unix.NFTA_CT_DREG, nil)
	case key == unix.NFT_CT_STATUS:
		// Nothing has been settled of a connection at its first packet, but
		// for whether it was looked at for a translation of its addresses.
		m.loadOctets(of, unix.NFTA_CT_DREG, unsure(word(statusTranslationDone)))
	default:
		m.loadOctets(of, unix.NFTA_CT_DREG, m.connectionValue(key))
	}
}

// unsure is a number whose bits are zero but for those of mask, which are not
// known.
func unsure(mask []byte) []octet {
	octets := make([]octet, len(mask))
	for i, b := range mask {
		octets[i].known = ^b
	}
	return octets
}

// connectionValue is what connection tracking holds of the packet's
// connection, nil where that is not known.
func (m *machine) connectionValue(key uint32) []octet {
	p := m.packet
	switch key {
	case unix.NFT_CT_DIRECTION:
		return known([]byte{0})
	case unix.NFT_CT_MARK:
		if m.state.connectionMarkKnown {
			return known(word(m.state.connectionMark))
		}
	case unix.NFT_CT_L3PROTOCOL:
		return known([]byte{p.family})
	case unix.NFT_CT_PROTOCOL:
		return known([]byte{p.protocol})
	case unix.NFT_CT_SRC, unix.NFT_CT_SRC_IP, unix.NFT_CT_SRC_IP6:
		return known(p.Source.AsSlice(), ofSource)
	case unix.NFT_CT_DST, unix.NFT_CT_DST_IP, unix.NFT_CT_DST_IP6:
		return known(p.Target.AsSlice())
	case unix.NFT_CT_PROTO_SRC:
		return known(binary.BigEndian.AppendUint16(nil, arrival.SourcePort))
	case unix.NFT_CT_PROTO_DST:
		return p.transport[2:4]
	}
	return nil
}

// connection is the state of the packet's connection, as a bit.
func (s state) connection() uint32 {
	switch {
	case s.untracked:
		return stateUntracked
	case !s.tracked:
		return stateInvalid
	}
	return stateNew
}

func (m *machine) compare(of nfObject) {
	against, err := of.value(unix.NFTA_CMP_DATA)
	held := m.at(of, unix.NFTA_CMP_SREG, len(against))
	value, naming, known := plain(held)
	if err != nil || len(against) == 0 || !known {
		m.applies = perhaps
		return
	}
	m.portBeside(held, against)
	order := slices.Compare(value, against)
	operation := of.number(unix.NFTA_CMP_OP)
	switch operation {
	case unix.NFT_CMP_EQ:
		m.require(order == 0)
	case unix.NFT_CMP_NEQ:
		m.require(order != 0)
	case unix.NFT_CMP_LT:
		m.require(order < 0)
	case unix.NFT_CMP_LTE:
		m.require(order <= 0)
	case unix.NFT_CMP_GT:
		m.require(order > 0)
	case unix.NFT_CMP_GTE:
		m.require(order >= 0)
	default:
		m.applies = perhaps
	}
	m.named = m.named || naming && operation != unix.NFT_CMP_NEQ
}

func (m *machine) inRange(of nfObject) {
	from, errFrom := of.value(unix.NFTA_RANGE_FROM_DATA)
	to, errTo := of.value(unix.NFTA_RANGE_TO_DATA)
	held := m.at(of, unix.NFTA_RANGE_SREG, len(from))
	value, naming, known := plain(held)
	if errFrom != nil || errTo != nil || !known || len(from) == 0 || len(from) != len(to) {
		m.applies = perhaps
		return
	}
	m.portBeside(held, from, to)
	inverted := of.number(unix.NFTA_RANGE_OP) == unix.NFT_RANGE_NEQ
	m.require((slices.Compare(value, from) >= 0 && slices.Compare(value, to) <= 0) != inverted)
	m.named = m.named || naming && !inverted
}

// bitwise keeps some bits of a value and flips others. A bit not kept is known
// whatever it was, and a byte with none kept is of nothing.
func (m *machine) bitwise(of nfObject) {
	length := int(of.number(unix.NFTA_BITWISE_LEN))
	mask, errMask := of.value(unix.NFTA_BITWISE_MASK)
	flip, errFlip := of.value(unix.NFTA_BITWISE_XOR)
	held := m.at(of, unix.NFTA_BITWISE_SREG, length)
	if errMask != nil || errFlip != nil || held == nil || of.number(bitwiseOperation) != 0 || len(mask) != length || len(flip) != length {
		m.loadOctets(of, unix.NFTA_BITWISE_DREG, nil)
		return
	}
	result := make([]octet, length)
	for i, o := range held {
		result[i] = octet{value: o.value&mask[i] ^ flip[i], known: o.known | ^mask[i], of: o.of}
		switch {
		case mask[i] == 0:
			result[i].of = ofNothing
		case o.of >= ofPortHigh && (mask[i] != wholeByte || flip[i] != 0):
			result[i].of = ofPortWorked
		}
	}
	m.loadOctets(of, unix.NFTA_BITWISE_DREG, result)
}

// byteOrder turns each number of a value from the network's order to the
// host's or back, which on a host of the network's own order is nothing.
func (m *machine) byteOrder(of nfObject) {
	length, size := int(of.number(unix.NFTA_BYTEORDER_LEN)), int(of.number(unix.NFTA_BYTEORDER_SIZE))
	held := m.at(of, unix.NFTA_BYTEORDER_SREG, length)
	if held == nil || size <= 0 {
		m.loadOctets(of, unix.NFTA_BYTEORDER_DREG, nil)
		return
	}
	result := slices.Clone(held)
	if binary.NativeEndian.Uint16([]byte{1, 0}) == 1 {
		for part := range slices.Chunk(result, size) {
			slices.Reverse(part)
		}
	}
	m.loadOctets(of, unix.NFTA_BYTEORDER_DREG, result)
}

// lookup finds a value in a set, and takes what a map holds for it: an
// action, or a value for a register.
func (m *machine) lookup(t *table, of nfObject) {
	held := t.sets[of.text(unix.NFTA_LOOKUP_SET)]
	if held == nil || held.fill() != nil {
		m.does = action{kind: unknown}
		return
	}
	_, maps := of.attributes[unix.NFTA_LOOKUP_DREG]
	verdicts := maps && of.number(unix.NFTA_LOOKUP_DREG) == unix.NFT_REG_VERDICT

	asked := m.at(of, unix.NFTA_LOOKUP_SREG, held.keyLength())
	value, naming, known := plain(asked)
	if !known && len(held.elements) > 0 {
		m.applies = perhaps
		switch {
		case verdicts:
			m.does = action{kind: unknown}
		case maps:
			m.loadOctets(of, unix.NFTA_LOOKUP_DREG, nil)
		}
		return
	}

	for _, e := range held.elements {
		m.portBeside(asked, e.key, e.end)
	}
	data, found := held.find(value)
	inverted := of.number(unix.NFTA_LOOKUP_FLAGS)&lookupInverted != 0
	m.require(found != inverted)
	m.named = m.named || naming && !inverted
	if !maps || !found {
		return
	}
	if !verdicts {
		mapped, err := nfAttributes(data)
		if err != nil {
			clear(mapped)
		}
		m.load(of, unix.NFTA_LOOKUP_DREG, mapped[unix.NFTA_DATA_VALUE])
		return
	}
	does, ok, err := t.verdict(data)
	if err != nil || !ok {
		does = action{kind: unknown}
	}
	m.does = does
}

// immediate takes an action, or loads a value a rule states.
func (m *machine) immediate(t *table, of nfObject) {
	does, verdict, err := t.verdict(of.attributes[unix.NFTA_IMMEDIATE_DATA])
	value, errValue := of.value(unix.NFTA_IMMEDIATE_DATA)
	switch {
	case err != nil || errValue != nil:
		m.does = action{kind: unknown}
	case verdict:
		m.does = does
	default:
		m.load(of, unix.NFTA_IMMEDIATE_DREG, value)
	}
}

// fib asks the routes about an address. The packet comes from another
// network, by the way the host would answer it, to an address of the host.
func (m *machine) fib(of nfObject) {
	flags, result := of.number(unix.NFTA_FIB_FLAGS), of.number(unix.NFTA_FIB_RESULT)
	d := m.packet.device
	var value []byte
	switch {
	case result == fibAddressType && flags&fibSource != 0:
		value = word(unix.RTN_UNICAST)
	case result == fibAddressType && flags&fibTarget != 0:
		value = word(unix.RTN_LOCAL)
	case !d.Routed || flags&fibSource == 0:
	case flags&fibPresent != 0:
		value = []byte{1}
	case result == fibDevice:
		value = word(uint32(d.Index)) // #nosec G115 -- an interface's index is a small positive number
	case result == fibDeviceName:
		value = d.paddedName()
	}
	m.load(of, unix.NFTA_FIB_DREG, value)
}

// extension reads an extension header of IPv6, of which the sample has none,
// or an option of another header, of which it may have any.
func (m *machine) extension(of nfObject) {
	switch {
	case of.number(exthdrOperation) != exthdrIPv6:
		m.applies = perhaps
		m.loadOctets(of, unix.NFTA_EXTHDR_DREG, nil)
	case of.number(exthdrFlags)&exthdrPresent != 0:
		m.load(of, unix.NFTA_EXTHDR_DREG, []byte{0})
	default:
		m.applies = never
	}
}
