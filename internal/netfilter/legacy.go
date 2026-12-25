//go:build linux

// internal/netfilter/legacy.go

package netfilter

import (
	"errors"
	"os"
	"runtime"
	"slices"
	"strings"
	"unsafe"

	"golang.org/x/sys/unix"
)

type (
	// xtUse is one condition or target of a rule: its name, its revision, and
	// its structure.
	xtUse struct {
		name     string
		revision uint32
		info     []byte
	}

	// xtRule is a rule of the older tables: the addresses, interfaces, and
	// protocol every rule states, then its conditions, then what it does.
	xtRule struct {
		family  uint8
		head    fields
		matches []xtUse
		target  xtUse
		does    action
	}

	// xtLayout is where the parts of a rule are, which differs by family:
	// struct ipt_entry and struct ip6t_entry.
	xtLayout struct {
		address                                       int
		protocol, flags, inverted                     int
		targetOffset, nextOffset, length              int
		goTo, fragment, statesProtocol, statesService uint8
	}
)

const (
	// The structures of ip_tables.h: the name that opens each, the hooks, and
	// where struct ipt_getinfo holds what is read of it.
	xtNameLength    = 32
	xtHooks         = 5
	xtInfoValid     = xtNameLength
	xtInfoEntry     = xtInfoValid + 4
	xtInfoUnderflow = xtInfoEntry + 4*xtHooks
	xtInfoSize      = xtInfoUnderflow + 4*xtHooks + 4
	xtInfoLength    = xtInfoSize + 4

	// The options that read a table, IPT_SO_GET_INFO and IPT_SO_GET_ENTRIES,
	// which IPv6 numbers alike.
	xtGetInfo    = 64
	xtGetEntries = 65

	// xtUseLength is the length of the header of a condition or a target, of
	// which a name is all but the last byte, the revision.
	xtUseLength   = 32
	xtUseName     = 2
	xtUseRevision = 31

	// The bits that turn a part of a rule about, IPT_INV_*.
	xtInvertIn       = 0x01
	xtInvertOut      = 0x02
	xtInvertSource   = 0x08
	xtInvertTarget   = 0x10
	xtInvertFragment = 0x20
	xtInvertProtocol = 0x40

	// The verdicts of a rule with no target of its own: one below zero is
	// this much below the verdict of netfilter, and XT_RETURN leaves.
	xtDrop   = -nfDrop - 1
	xtAccept = -nfAccept - 1
	xtReturn = -5

	// maxTableLength bounds what is read of one table. The kernel states the
	// length, and a table of a hundred thousand rules is a tenth of it.
	maxTableLength = 256 << 20

	// xtTries is how often a table is read again when it grew in between.
	xtTries = 5
)

// xtPriorities are the tables a packet on its way in passes, with the
// priority each runs at, from netfilter_ipv4.h.
var xtPriorities = map[string]int32{"raw": -300, "mangle": -150, "nat": -100, "filter": 0, "security": 50}

// layoutOf is the layout of a family's rules. The counters that end a rule's
// header are aligned as a number of 64 bits is, which 386 alone aligns to 4.
func layoutOf(family uint8) xtLayout {
	if family == unix.NFPROTO_IPV4 {
		return xtLayout{address: 4, protocol: 80, flags: 82, inverted: 83, targetOffset: 88, nextOffset: 90, length: 112, goTo: 0x2, fragment: 0x1}
	}
	length := 168
	if runtime.GOARCH == "386" {
		length = 164
	}
	return xtLayout{address: 16, protocol: 128, flags: 131, inverted: 132, targetOffset: 140, nextOffset: 142, length: length, goTo: 0x4, statesProtocol: 0x1, statesService: 0x2}
}

// readLegacy reads the older tables of iptables of both families that the
// kernel holds. It names those in use, so asking does not make it load one.
func readLegacy() ([]*chain, error) {
	var bases []*chain
	for _, of := range []struct {
		domain, level int
		names         string
	}{
		{unix.AF_INET, unix.SOL_IP, "/proc/net/ip_tables_names"},
		{unix.AF_INET6, unix.SOL_IPV6, "/proc/net/ip6_tables_names"},
	} {
		names, err := os.ReadFile(of.names)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		for _, name := range strings.Fields(string(names)) {
			if _, passed := xtPriorities[name]; !passed {
				continue
			}
			info, entries, err := readTable(of.domain, of.level, name)
			if err != nil {
				return nil, err
			}
			chains, err := legacyChains(familyOf(of.domain), name, info, entries)
			if err != nil {
				return nil, err
			}
			bases = append(bases, chains...)
		}
	}
	return bases, nil
}

// readTable asks for a table's description and then its rules, whose length
// the description gives and the kernel holds the second question to.
func readTable(domain, level int, name string) (info, entries []byte, err error) {
	fd, err := unix.Socket(domain, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.IPPROTO_RAW)
	if err != nil {
		return nil, nil, err
	}
	defer func() { err = errors.Join(err, unix.Close(fd)) }()

	header := xtNameLength + 8
	if runtime.GOARCH == "386" {
		header = xtNameLength + 4
	}
	for range xtTries {
		info = make([]byte, xtInfoLength)
		copy(info, name)
		if err = option(fd, level, xtGetInfo, info); err != nil {
			return nil, nil, err
		}
		f := fields{data: info}
		size := f.four(xtInfoSize)
		if size > maxTableLength {
			return nil, nil, errNFMalformed
		}
		asked := make([]byte, header+int(size))
		copy(asked, name)
		copy(asked[xtNameLength:], word(size))
		err = option(fd, level, xtGetEntries, asked)
		if err == nil {
			return info, asked[header:], nil
		}
		if !errors.Is(err, unix.EAGAIN) && !errors.Is(err, unix.EINVAL) {
			return nil, nil, err
		}
	}
	return nil, nil, errNFChanged
}

// option asks the kernel for an option whose question and answer share a
// buffer, which golang.org/x/sys has no call for.
func option(fd, level, name int, buffer []byte) error {
	length := uint32(len(buffer)) // #nosec G115 -- at most maxTableLength
	_, _, errno := unix.Syscall6(unix.SYS_GETSOCKOPT, uintptr(fd), uintptr(level), uintptr(name),
		uintptr(unsafe.Pointer(&buffer[0])), uintptr(unsafe.Pointer(&length)), 0) // #nosec G103 -- the kernel writes at most length bytes to buffer
	if errno != 0 {
		return errno
	}
	return nil
}

// legacyChains reads a table's rules into chains, and gives those a packet on
// its way in enters. The rules lie one after another: a chain on a hook runs
// from where the description says to its policy, and any other from a rule
// that holds its name.
func legacyChains(family uint8, table string, info, entries []byte) ([]*chain, error) {
	layout := layoutOf(family)
	about := fields{data: info}
	starts := make(map[int]*chain)
	policies := make(map[int]bool)
	var bases []*chain
	for number, on := range map[int]struct {
		hook hook
		name string
	}{unix.NF_INET_PRE_ROUTING: {prerouting, "PREROUTING"}, unix.NF_INET_LOCAL_IN: {input, "INPUT"}, unix.NF_INET_FORWARD: {}, unix.NF_INET_LOCAL_OUT: {}, unix.NF_INET_POST_ROUTING: {}} {
		if about.four(xtInfoValid)&(1<<number) == 0 {
			continue
		}
		c := &chain{table: table, name: on.name, family: family, hook: on.hook, priority: xtPriorities[table], legacy: true, translates: table == "nat"}
		starts[int(about.four(xtInfoEntry+4*number))] = c
		policies[int(about.four(xtInfoUnderflow+4*number))] = true
		if on.hook != noHook {
			bases = append(bases, c)
		}
	}

	type placed struct {
		rule *xtRule
		at   int
		next int
		in   *chain
	}
	var rules []placed
	var in *chain
	for at := 0; at < len(entries); {
		r, next, err := readRule(family, layout, entries[at:])
		if err != nil {
			return nil, err
		}
		if c := starts[at]; c != nil {
			in = c
		}
		if r.target.name == "ERROR" {
			in = &chain{table: table, name: textOf(r.target.info), family: family, legacy: true}
			starts[at+next] = in
		} else {
			rules = append(rules, placed{r, at, at + next, in})
		}
		at += next
	}
	if about.short {
		return nil, errNFMalformed
	}

	for _, p := range rules {
		if err := p.rule.decide(layout, p.next, starts); err != nil || p.in == nil {
			return nil, errors.Join(err, orphan(p.in))
		}
		if policies[p.at] {
			p.in.drops = p.rule.does.kind == drop
			continue
		}
		p.in.rules = append(p.in.rules, p.rule)
	}
	return bases, nil
}

// orphan is the fault of a rule that lies in no chain.
func orphan(in *chain) error {
	if in == nil {
		return errNFMalformed
	}
	return nil
}

// readRule reads the rule that starts data, and gives its length.
func readRule(family uint8, layout xtLayout, data []byte) (*xtRule, int, error) {
	f := fields{data: data}
	target, next := int(f.two(layout.targetOffset)), int(f.two(layout.nextOffset))
	if f.short || target < layout.length || next < target+xtUseLength || next > len(data) {
		return nil, 0, errNFMalformed
	}
	r := &xtRule{family: family, head: fields{data: data[:layout.length]}}
	for at := layout.length; at < target; {
		use, length, err := readUse(data[at:target])
		if err != nil {
			return nil, 0, err
		}
		r.matches = append(r.matches, use)
		at += length
	}
	var err error
	r.target, _, err = readUse(data[target:next])
	return r, next, err
}

func readUse(data []byte) (xtUse, int, error) {
	f := fields{data: data}
	length := int(f.two(0))
	if f.short || length < xtUseLength || length > len(data) {
		return xtUse{}, 0, errNFMalformed
	}
	return xtUse{name: textOf(data[xtUseName:xtUseRevision]), revision: uint32(data[xtUseRevision]), info: data[xtUseLength:length]}, length, nil
}

// decide settles what a rule does. One with no target of its own gives a
// verdict, or the place of the chain it goes to, or that of the rule after
// it, which is to go on.
func (r *xtRule) decide(layout xtLayout, next int, starts map[int]*chain) error {
	if r.target.name != "" {
		r.does = targetAction(r.target.name)
		return nil
	}
	f := fields{data: r.target.info}
	verdict := int32(f.four(0)) // #nosec G115 -- the kernel holds a signed number in four bytes
	switch {
	case f.short:
		return errNFMalformed
	case verdict == xtDrop:
		r.does.kind = drop
	case verdict == xtAccept:
		r.does.kind = accept
	case verdict == xtReturn:
		r.does.kind = leave
	case verdict < 0:
		r.does.kind = unknown
	case int(verdict) == next:
		r.does.kind = goOn
	case starts[int(verdict)] == nil:
		return errNFMalformed
	default:
		r.does = action{kind: jump, to: starts[int(verdict)]}
		if r.head.one(layout.flags)&layout.goTo != 0 {
			r.does.kind = goTo
		}
	}
	return nil
}

func (r *xtRule) can() []action { return []action{r.does} }

func (r *xtRule) apply(p *packet, s state) (condition, action, state, bool) {
	m := machine{packet: p, state: s, applies: always}
	r.meetsHead(&m)
	for _, use := range r.matches {
		if m.applies == never {
			break
		}
		m.match(use.name, use.revision, use.info)
	}
	if m.applies == never {
		return never, action{}, m.state, false
	}
	if r.target.name != "" {
		m.target(r.target.name, r.target.revision, r.target.info)
	}
	return m.applies, r.does, m.state, m.named
}

// meetsHead compares what every rule states: addresses under a mask,
// interfaces, and the protocol, each of which can be turned about.
func (r *xtRule) meetsHead(m *machine) {
	layout, f, p := layoutOf(r.family), r.head, m.packet
	flags, inverted := f.one(layout.flags), f.one(layout.inverted)
	size := layout.address

	addressed := func(address []byte, at int, invert uint8) bool {
		want, mask := f.bytes(at, size), f.bytes(at+2*size, size)
		same := true
		for i := range address {
			same = same && address[i]&mask[i] == want[i]
		}
		return same != (inverted&invert != 0)
	}
	m.require(addressed(p.Target.AsSlice(), size, xtInvertTarget))
	anySource := !slices.ContainsFunc(f.bytes(2*size, size), func(b byte) bool { return b != 0 })
	switch {
	case p.Any && !anySource:
		m.doubt()
	default:
		m.require(addressed(p.Source.AsSlice(), 0, xtInvertSource))
		m.named = m.named || !anySource && inverted&xtInvertSource == 0
	}

	// A packet on its way in has no interface to leave by.
	for i, on := range []struct {
		name   []byte
		invert uint8
	}{{p.device.paddedName(), xtInvertIn}, {make([]byte, unix.IFNAMSIZ), xtInvertOut}} {
		at := 4*size + i*unix.IFNAMSIZ
		m.require(sameUnder(on.name, f.bytes(at, unix.IFNAMSIZ), f.bytes(at+2*unix.IFNAMSIZ, unix.IFNAMSIZ)) != (inverted&on.invert != 0))
	}

	protocol := f.two(layout.protocol)
	if protocol != 0 && (layout.statesProtocol == 0 || flags&layout.statesProtocol != 0) {
		m.require(uint16(p.protocol) == protocol != (inverted&xtInvertProtocol != 0))
	}
	if flags&layout.fragment != 0 {
		m.require(inverted&xtInvertFragment != 0)
	}
	if flags&layout.statesService != 0 {
		m.doubt()
	}
}

// sameUnder reports whether two names agree in the bytes a mask keeps.
func sameUnder(a, b, mask []byte) bool {
	for i := range a {
		if (a[i]^b[i])&mask[i] != 0 {
			return false
		}
	}
	return true
}
