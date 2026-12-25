// internal/bsdfilter/ipfw.go

package bsdfilter

import (
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/papa0four/orkowatch/internal/arrival"
)

type (
	// firstMatch are the rules of ipfw, in the order of their numbers: the
	// first that applies and decides ends the search.
	firstMatch struct {
		rules []firstMatchRule

		// ipv6 is whether ipfw filters IPv6, which has a switch of its own.
		ipv6 bool
	}

	// firstMatchRule is one rule: its number, what it does, and the number of
	// the rule it sends the packet to, for one that does. everything is
	// whether it is for every packet, with no condition.
	firstMatchRule struct {
		number     int
		conditions []condition
		does       ipfwAction
		to         int
		incoming   bool
		everything bool
	}

	ipfwAction uint8
)

const (
	ipfwGoOn ipfwAction = iota
	ipfwAccept
	ipfwBlock
	ipfwSkip
	ipfwCall
	ipfwReturn
	ipfwUnknown
)

// maxCalls is how deep rules are followed that call others, each of which can
// call the one before it.
const maxCalls = 16

// ipfwActions are what the first word of a rule does, and how many words after
// it are its own. An action not listed may do anything: nat, divert, fwd, a
// pipe, and netgraph hand the packet to something else.
var ipfwActions = map[string]struct {
	does    ipfwAction
	follows int
}{
	"allow": {ipfwAccept, 0}, "accept": {ipfwAccept, 0}, "pass": {ipfwAccept, 0}, "permit": {ipfwAccept, 0},
	"deny": {ipfwBlock, 0}, "drop": {ipfwBlock, 0}, "reject": {ipfwBlock, 0}, "reset": {ipfwBlock, 0}, "reset6": {ipfwBlock, 0},
	"unreach": {ipfwBlock, 1}, "unreach6": {ipfwBlock, 1},
	"count": {ipfwGoOn, 0}, "tee": {ipfwGoOn, 1}, "setfib": {ipfwGoOn, 1}, "setdscp": {ipfwGoOn, 1}, "tcp-setmss": {ipfwGoOn, 1},
	"skipto": {ipfwSkip, 1}, "call": {ipfwCall, 1}, "return": {ipfwReturn, 0},
}

// IPFW reads the rules ipfw list prints, the default rule last. ipv6 is
// whether it filters IPv6.
func IPFW(listing string, ipv6 bool) Rules {
	rules := &firstMatch{ipv6: ipv6}
	for line := range strings.Lines(listing) {
		line, _, _ = strings.Cut(line, "//")
		w := split(line)
		number, err := strconv.Atoi(w.next())
		if err != nil {
			continue
		}
		rules.rules = append(rules.rules, readFirstMatch(number, w))
	}
	return rules
}

// Blocks reports whether a rule can block a packet on its way in. None after
// one that lets everything in is met, unless an earlier one sends packets past
// it.
func (f *firstMatch) Blocks() bool {
	past := false
	for _, r := range f.rules {
		switch {
		case r.incoming && (r.does == ipfwBlock || r.does == ipfwUnknown):
			return true
		case r.does == ipfwSkip || r.does == ipfwCall:
			past = true
		case r.does == ipfwAccept && r.everything && !past:
			return false
		}
	}
	return false
}

func (f *firstMatch) Follow(p arrival.Packet) (arrival.Fate, bool) {
	if p.Family == arrival.IPv6 && !f.ipv6 {
		return arrival.Accepted, false
	}
	w := firstMatchWalk{firstMatch: f, packet: p}
	fate := w.from(0, nil)
	return fate, w.named
}

// firstMatchWalk is one packet's way through the rules.
type firstMatchWalk struct {
	*firstMatch
	packet arrival.Packet
	steps  int
	named  bool
}

// from is the packet's fate from the rule at. calls are the numbers of the
// rules that called for the ones it is among. The default rule decides every
// packet, so a listing that ends without one is not whole.
func (w *firstMatchWalk) from(at int, calls []int) arrival.Fate {
	for ; at < len(w.rules); at++ {
		if w.steps++; w.steps > maxSteps {
			return arrival.Unclear
		}
		r := w.rules[at]
		holds, names := all(r.conditions, w.packet)
		if holds == never {
			continue
		}
		w.named = w.named || names
		if r.does == ipfwGoOn || r.does == ipfwReturn && len(calls) == 0 {
			continue
		}
		taken := w.take(r, calls)
		if holds == perhaps && taken != w.from(at+1, calls) {
			return arrival.Unclear
		}
		return taken
	}
	return arrival.Unclear
}

// take is the packet's fate where a rule applies.
func (w *firstMatchWalk) take(r firstMatchRule, calls []int) arrival.Fate {
	switch r.does {
	case ipfwAccept:
		return arrival.Accepted
	case ipfwBlock:
		return arrival.Blocked
	case ipfwSkip:
		return w.from(w.find(r.to), calls)
	case ipfwCall:
		if len(calls) == maxCalls {
			return arrival.Unclear
		}
		return w.from(w.find(r.to), append(slices.Clone(calls), r.number))
	case ipfwReturn:
		return w.from(w.find(calls[len(calls)-1]+1), calls[:len(calls)-1])
	}
	return arrival.Unclear
}

// find is where the first rule of a number or a higher one is.
func (f *firstMatch) find(number int) int {
	at, _ := slices.BinarySearchFunc(f.rules, number, func(r firstMatchRule, n int) int { return r.number - n })
	return at
}

// readFirstMatch reads one rule after its number.
func readFirstMatch(number int, w words) firstMatchRule {
	r := firstMatchRule{number: number, does: ipfwUnknown, incoming: true}
	if w.take("set") {
		w.next()
	}
	if w.take("prob") {
		w.next()
		r.conditions = append(r.conditions, constant(perhaps))
	}

	if w.take("check-state") {
		// It asks for a connection seen before, and the sample opens one.
		r.does = ipfwGoOn
		return r
	}
	r.act(&w)
	r.everything = len(r.conditions) == 0 && slices.Contains([]string{"ip from any to any", "ip from any to any in"}, strings.Join(w, " "))
	r.conditions = append(r.conditions, group(&w, ipfwProtocol))
	if w.take("from") {
		r.conditions = append(r.conditions, ipfwEnd(&w, true))
	}
	if w.take("to") {
		r.conditions = append(r.conditions, ipfwEnd(&w, false))
	}
	for len(w) > 0 {
		if w.peek() == "out" {
			r.incoming = false
		}
		r.conditions = append(r.conditions, group(&w, ipfwOption))
	}
	return r
}

// act reads what the rule does, and the words that are its own.
func (r *firstMatchRule) act(w *words) {
	action, known := ipfwActions[w.next()]
	if known {
		r.does = action.does
	}
	argument := ""
	for range action.follows {
		argument = w.next()
	}
	if r.does == ipfwSkip || r.does == ipfwCall {
		to, err := strconv.Atoi(argument)
		if err != nil {
			r.does = ipfwUnknown
		}
		r.to = to
	}

	// What is between the action and the protocol says how the packet is
	// logged or tagged, or belongs to an action not known.
	for len(*w) > 0 && !slices.Contains([]string{"ip", "ip4", "ip6", "ipv4", "ipv6", "all", "tcp", "udp", "{", "not"}, w.peek()) && !slices.Contains((*w)[1:min(len(*w), 2)], "from") {
		w.next()
	}
}

// group reads one condition with read, or several in braces, of which one is
// enough. Each can be turned about by the word not.
func group(w *words, read func(w *words, word string) condition) condition {
	one := func() condition {
		inverted := w.take("not")
		return turned(read(w, w.next()), inverted)
	}
	if !w.take("{") {
		return one()
	}
	var any []condition
	for len(*w) > 0 && !w.take("}") {
		if w.take("or") {
			continue
		}
		any = append(any, one())
	}
	return either(any)
}

func ipfwProtocol(_ *words, name string) condition {
	switch name {
	case "ip", "all":
		return constant(always)
	case "ip4", "ipv4":
		return family(arrival.IPv4)
	case "ip6", "ipv6":
		return family(arrival.IPv6)
	}
	return protocol(name)
}

// ipfwEnd reads one end of a rule: its addresses, and the ports after them.
func ipfwEnd(w *words, source bool) condition {
	conditions := []condition{group(w, func(_ *words, text string) condition { return ipfwAddresses(text, source) })}
	inverted := false
	if len(*w) > 1 && w.peek() == "not" && isPorts((*w)[1]) {
		w.next()
		inverted = true
	}
	if isPorts(w.peek()) {
		conditions = append(conditions, turned(ipfwPorts(w.next(), source), inverted))
	}
	return func(p arrival.Packet) (applies, bool) { return all(conditions, p) }
}

// ipfwAddresses reads a list of addresses. A packet from an address in no list
// is in no table, and is from no address of the host.
func ipfwAddresses(text string, source bool) condition {
	var any []condition
	for _, one := range strings.Split(text, ",") {
		switch {
		case one == "any":
			any = append(any, constant(always))
		case one == "me", one == "me6":
			c := constant(holdsIf(!source))
			if one == "me6" && !source {
				c = family(arrival.IPv6)
			}
			any = append(any, c)
		case strings.HasPrefix(one, "table("):
			if source {
				any = append(any, constant(never))
			} else {
				any = append(any, constant(perhaps))
			}
		default:
			c, ok := network(one, source)
			if !ok {
				c = constant(perhaps)
			}
			any = append(any, c)
		}
	}
	return either(any)
}

// isPorts reports whether a word is a list of ports.
func isPorts(word string) bool {
	return word != "" && strings.Trim(word, "0123456789,-") == ""
}

func ipfwPorts(text string, source bool) condition {
	var any []condition
	for _, one := range strings.Split(text, ",") {
		low, high, ranged := strings.Cut(one, "-")
		if !ranged {
			high = low
		}
		from, okFrom := portNumber(low)
		to, okTo := portNumber(high)
		if !okFrom || !okTo {
			return constant(perhaps)
		}
		any = append(any, portWithin(from, to, source))
	}
	return either(any)
}

// ipfwOption reads one option after a rule's ends.
func ipfwOption(w *words, word string) condition {
	switch word {
	case "in":
		return constant(always)
	case "out", "xmit":
		if word == "xmit" {
			w.next()
		}
		return constant(never)
	case "via", "recv":
		return ipfwDevice(w.next())
	case "setup":
		return protocol("tcp")
	case "established", "layer2", "MAC", "icmptypes", "icmp6types", "ip6icmp6types", "diverted", "ipsec", "tagged":
		// Each asks for a packet of another kind than the sample.
		if !slices.Contains([]string{"established", "layer2", "diverted", "ipsec"}, word) {
			w.next()
		}
		if word == "MAC" {
			w.next()
		}
		return constant(never)
	case "frag":
		if w.peek() != "" && !strings.ContainsAny(w.peek(), "0123456789") {
			w.next()
		}
		return constant(never)
	case "keep-state", "record-state", "defer-action", "defer-immediate-action":
		if strings.HasPrefix(w.peek(), ":") {
			w.next()
		}
		return constant(always)
	case "limit", "set-limit":
		for slices.Contains([]string{"src-addr", "src-port", "dst-addr", "dst-port"}, w.peek()) {
			w.next()
		}
		w.next()
		if strings.HasPrefix(w.peek(), ":") {
			w.next()
		}
		return constant(always)
	case "tcpflags":
		return ipfwFlags(w.next())
	case "src-ip", "src-ip6":
		return ipfwAddresses(w.next(), true)
	case "dst-ip", "dst-ip6":
		return ipfwAddresses(w.next(), false)
	case "src-port":
		return ipfwPorts(w.next(), true)
	case "dst-port":
		return ipfwPorts(w.next(), false)
	case "proto":
		return ipfwProtocol(w, w.next())
	case "verrevpath", "versrcreach", "antispoof":
		// The packet comes by the way the host would answer it, where it has
		// one.
		return func(p arrival.Packet) (applies, bool) {
			if p.Device.Routed {
				return always, false
			}
			return perhaps, false
		}
	}
	return constant(perhaps)
}

// ipfwDevice reads an interface: its name, a pattern, or an address it has.
func ipfwDevice(name string) condition {
	return func(p arrival.Packet) (applies, bool) {
		if strings.HasPrefix(name, "table(") {
			return perhaps, false
		}
		if matched, err := path.Match(name, p.Device.Name); err == nil && matched {
			return always, false
		}
		for _, a := range p.Device.Addresses {
			if a.WithZone("").String() == name {
				return always, false
			}
		}
		return never, false
	}
}

// ipfwFlags reads flags of TCP that are to be set, or not where one is written
// with an exclamation mark. The sample has the one that opens a connection.
func ipfwFlags(text string) condition {
	met := true
	for _, flag := range strings.Split(text, ",") {
		name, unset := strings.CutPrefix(flag, "!")
		met = met && (name == "syn") != unset
	}
	return func(p arrival.Packet) (applies, bool) {
		return holdsIf(met && p.Protocol == arrival.TCP), false
	}
}
