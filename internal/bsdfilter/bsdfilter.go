// internal/bsdfilter/bsdfilter.go

// Package bsdfilter says what the rules of the packet filters of FreeBSD and
// OpenBSD do with a packet arriving at the host. It reads the rules as pfctl,
// ipfw, and ipfstat print them, whose forms are settled whatever the file they were loaded from
// looks like, and follows a sample packet through them as the filter does. A
// word it does not know leaves a rule that may or may not apply, and the
// packet's fate unclear wherever that decides it.
package bsdfilter

import (
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/papa0four/orkowatch/internal/arrival"
)

type (
	// Rules are the rules of one filter. Blocks reports whether they can block
	// any packet that p stands for, and Follow is what they do with one, and
	// whether a rule that names its address had a part in it. ToLoopback
	// reports whether they can send one to an address of the host's own alone,
	// or to one that is not known, so that a service listening there is reached
	// from other hosts.
	// Unread lists the rules with a word that is not known here, whose part in
	// it is unclear.
	Rules interface {
		Unread() []string
		Blocks(p arrival.Packet) bool
		ToLoopback(p arrival.Packet) bool
		Follow(p arrival.Packet) (fate arrival.Fate, named bool)
	}

	// applies is whether a rule, or one condition of it, holds for a packet.
	applies = arrival.Applies

	// condition is one condition of a rule: whether it holds, and whether it
	// holds because it names the packet's address.
	condition func(p arrival.Packet) (holds applies, named bool)

	// words are the words of a line, read from the front.
	words []string
)

const (
	never   = arrival.Never
	always  = arrival.Always
	perhaps = arrival.Perhaps
)

// maxSteps is how many rules one packet is run through before its fate is
// given up as unclear, since a rule that perhaps applies is followed both ways,
// and rules can send a packet round.
const maxSteps = 1 << 16

// holdsIf is always or never.
func holdsIf(met bool) applies {
	if met {
		return always
	}
	return never
}

// opposite is whether what does not hold where a does, does.
func opposite(a applies) applies {
	switch a {
	case never:
		return always
	case always:
		return never
	}
	return perhaps
}

// Through is a packet's fate through several filters, each of which it passes.
// One that blocks it is enough, and so is one that sends it elsewhere where it
// is clear what the others do.
func Through(filters []Rules, p arrival.Packet) (fate arrival.Fate, named bool) {
	fate = arrival.Accepted
	for _, f := range filters {
		each, names := f.Follow(p)
		named = named || names
		switch each {
		case arrival.Blocked:
			return arrival.Blocked, named
		case arrival.Unclear:
			fate = arrival.Unclear
		case arrival.Redirected:
			if fate == arrival.Accepted {
				fate = arrival.Redirected
			}
		}
	}
	return fate, named
}

// constant is a condition that is the same for every packet.
func constant(a applies) condition {
	return func(arrival.Packet) (applies, bool) { return a, false }
}

// turned is a condition turned about by a word before it. One that then holds
// does not name the packet.
func turned(c condition, inverted bool) condition {
	if !inverted {
		return c
	}
	return func(p arrival.Packet) (applies, bool) {
		holds, _ := c(p)
		return opposite(holds), false
	}
}

// all is whether every condition holds.
func all(conditions []condition, p arrival.Packet) (holds applies, named bool) {
	holds = always
	for _, c := range conditions {
		each, names := c(p)
		switch each {
		case never:
			return never, false
		case perhaps:
			holds = perhaps
		}
		named = named || names
	}
	return holds, named
}

// either is a condition that holds where any of several does.
func either(conditions []condition) condition {
	return func(p arrival.Packet) (applies, bool) {
		holds, named := never, false
		for _, c := range conditions {
			each, names := c(p)
			switch each {
			case always:
				return always, names
			case perhaps:
				holds, named = perhaps, named || names
			}
		}
		return holds, named
	}
}

// next takes the first word, or gives none at the end.
func (w *words) next() string {
	if len(*w) == 0 {
		return ""
	}
	first := (*w)[0]
	*w = (*w)[1:]
	return first
}

// peek is the first word, left where it is.
func (w words) peek() string {
	if len(w) == 0 {
		return ""
	}
	return w[0]
}

// take drops the first word where it is one of those given, and reports
// whether it was.
func (w *words) take(any ...string) bool {
	if len(*w) == 0 || !slices.Contains(any, (*w)[0]) {
		return false
	}
	*w = (*w)[1:]
	return true
}

// split gives the words of a line. What is in double quotes is one word, and
// so is what is in parentheses, spaces and all.
func split(line string) words {
	var w words
	var word strings.Builder
	quoted, depth := false, 0
	for _, r := range strings.TrimSpace(line) {
		switch {
		case r == '"':
			quoted = !quoted
		case quoted:
		case r == '(':
			depth++
		case r == ')':
			depth--
		case r == ' ' && depth <= 0:
			if word.Len() > 0 {
				w = append(w, word.String())
				word.Reset()
			}
			continue
		}
		word.WriteRune(r)
	}
	if word.Len() > 0 {
		w = append(w, word.String())
	}
	return w
}

// protocol is a condition on what the packet carries, by a protocol's name.
func protocol(name string) condition {
	return func(p arrival.Packet) (applies, bool) {
		return holdsIf(strings.EqualFold(name, p.Protocol.String())), false
	}
}

// family is a condition on the version of IP.
func family(f arrival.Family) condition {
	return func(p arrival.Packet) (applies, bool) { return holdsIf(p.Family == f), false }
}

// network is a condition that an address is in a network, or is the one
// written. source is whether it is the packet's source, which a rule that
// states one names, but for one that holds every address of a family.
func network(text string, source bool) (condition, bool) {
	prefix, err := netip.ParsePrefix(text)
	if err != nil {
		address, err := netip.ParseAddr(text)
		if err != nil {
			return nil, false
		}
		prefix = netip.PrefixFrom(address.WithZone(""), address.BitLen())
	}
	return func(p arrival.Packet) (applies, bool) {
		address := end(p, source)
		switch {
		case prefix.Bits() == 0:
			return holdsIf(prefix.Addr().Is4() == (p.Family == arrival.IPv4)), false
		case !address.IsValid():
			return perhaps, false
		}
		return holdsIf(prefix.Contains(address)), source
	}, true
}

// inTable is a condition that an address is in a table of the filter's.
func inTable(tables Tables, name string, source bool) condition {
	return func(p arrival.Packet) (applies, bool) {
		address := end(p, source)
		if tables == nil || !address.IsValid() {
			return perhaps, false
		}
		held, known := tables(name, address)
		if !known {
			return perhaps, false
		}
		return holdsIf(held), source
	}
}

// end is the address a packet is from or for, which is not valid where it is
// not known: that of a sample which stands for those from every address, or one
// a rule put in its place.
func end(p arrival.Packet, source bool) netip.Addr {
	switch {
	case !source:
		return p.Target.WithZone("")
	case p.Any:
		return netip.Addr{}
	}
	return p.Source.WithZone("")
}

// oneAddress is the address a rule sends packets to, which is not valid where
// the rule states several, or none.
func oneAddress(text string) netip.Addr {
	address, err := netip.ParseAddr(text)
	if err == nil {
		return address
	}
	if prefix, err := netip.ParsePrefix(text); err == nil && prefix.IsSingleIP() {
		return prefix.Addr()
	}
	return netip.Addr{}
}

// toLoopback reports whether an address a rule sends packets to is loopback's,
// or not known.
func toLoopback(target netip.Addr) bool { return !target.IsValid() || target.IsLoopback() }

// portNumber is a port by its number or the name the system gives it.
func portNumber(text string) (uint16, bool) {
	if n, err := strconv.ParseUint(text, 10, 16); err == nil {
		return uint16(n), true
	}
	n, ok := services()[text]
	return n, ok
}

// services are the names the system gives ports, read once from its own list.
// Without one, a port written by its name is not known.
var services = sync.OnceValue(func() map[string]uint16 {
	named := make(map[string]uint16)
	list, err := os.ReadFile("/etc/services")
	if err != nil {
		return named
	}
	for line := range strings.Lines(string(list)) {
		line, _, _ = strings.Cut(line, "#")
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		number, _, _ := strings.Cut(fields[1], "/")
		n, err := strconv.ParseUint(number, 10, 16)
		if err != nil {
			continue
		}
		for _, name := range append(fields[2:], fields[0]) {
			named[name] = uint16(n)
		}
	}
	return named
})

// portWithin is a condition that a port is between two others.
func portWithin(low, high uint16, source bool) condition {
	return func(p arrival.Packet) (applies, bool) {
		switch {
		case source && !p.Any && !p.Source.IsValid():
			return perhaps, false
		case source:
			return holdsIf(arrival.SourcePort >= low && arrival.SourcePort <= high), false
		case p.Any && (low > 0 || high < 1<<16-1):
			return perhaps, false
		}
		return holdsIf(p.PortWithin(low, high)), false
	}
}
