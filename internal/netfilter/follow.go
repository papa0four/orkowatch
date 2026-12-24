//go:build linux

// internal/netfilter/follow.go

package netfilter

import "slices"

type (
	// Fate is what becomes of a packet. The zero value is one that the rules
	// do not show.
	Fate uint8

	// condition is whether a rule applies to a packet.
	condition uint8

	// actionKind is what a rule that applies does with the packet.
	actionKind uint8

	// action is what a rule that applies does, and the chain it sends the
	// packet to, for one that does.
	action struct {
		kind actionKind
		to   *chain
	}

	// rule is one rule of either kind. apply runs it on a packet, and gives
	// whether it applies, what it then does, the state it leaves, and whether
	// it applied because it names the packet's address or port.
	rule interface {
		apply(p *packet, s state) (applies condition, does action, after state, named bool)

		// can lists what the rule can do, whatever packet it is given.
		can() []action
	}

	// chain is a list of rules. The fields after rules are of a chain on a
	// hook, which every packet that passes the hook enters.
	chain struct {
		table, name string
		rules       []rule

		hook     hook
		priority int32
		family   uint8
		devices  []string
		drops    bool

		// legacy is whether the chain is of the older tables of iptables.
		legacy bool
	}

	// hook is a place on a packet's way in, in the order it passes them.
	hook uint8

	// state is what rules leave for later ones to read. tracked is whether
	// the packet has met connection tracking, and untracked whether a rule
	// exempted it.
	state struct {
		mark, connectionMark           uint32
		markKnown, connectionMarkKnown bool
		tracked, untracked             bool
	}

	// walk is one packet's way through the chains on its hooks.
	walk struct {
		packet *packet
		bases  []*chain
		steps  int
		named  bool
	}
)

// The fates of a packet.
const (
	Unclear Fate = iota
	Blocked
	Accepted
)

// String is the fate as a test or a report states it.
func (f Fate) String() string {
	switch f {
	case Blocked:
		return "blocked"
	case Accepted:
		return "accepted"
	}
	return "unclear"
}

const (
	never condition = iota
	always
	perhaps
)

const (
	goOn actionKind = iota
	drop
	accept
	leave
	jump
	goTo
	unknown
)

const (
	noHook hook = iota
	ingress
	prerouting
	input
)

const (
	// maxSteps is how many rules one packet is run through before its fate is
	// given up as unclear. A rule that perhaps sends a packet elsewhere has it
	// followed both ways, which can double with each.
	maxSteps = 1 << 18

	// trackingPriority is the priority connection tracking runs at on the
	// prerouting hook, NF_IP_PRI_CONNTRACK.
	trackingPriority = -200
)

// fate runs the packet through each chain in turn. named is whether a rule
// that names its address or port had a part in it.
func fate(p *packet, bases []*chain) (f Fate, named bool) {
	w := walk{packet: p, bases: bases}
	f = w.enter(0, state{markKnown: true, connectionMarkKnown: true})
	return f, w.named
}

// enter runs the packet through the chains on its hooks from the one at. One
// that accepts it hands it to the next, and one that drops it ends its way.
func (w *walk) enter(at int, s state) Fate {
	for ; at < len(w.bases); at++ {
		if w.bases[at].takes(w.packet) {
			break
		}
	}
	if at == len(w.bases) {
		return Accepted
	}
	base := w.bases[at]
	s.tracked = base.hook == input || base.hook == prerouting && base.priority > trackingPriority

	onward := func(s state) Fate { return w.enter(at+1, s) }
	return w.run(base, 0, s, onward, func(s state) Fate {
		if base.drops {
			return Blocked
		}
		return onward(s)
	})
}

// takes reports whether the packet enters a chain on a hook, by its family
// and, on the ingress hook, its interface.
func (c *chain) takes(p *packet) bool {
	if c.hook == ingress && !slices.Contains(c.devices, p.device.name) {
		return false
	}
	return c.family == familyInet || c.family == familyNetdev || c.family == p.family
}

// run follows the packet through a chain from the rule at. accepted is what
// follows a rule that accepts it, and left what follows the end of the chain.
func (w *walk) run(c *chain, at int, s state, accepted, left func(state) Fate) Fate {
	for ; at < len(c.rules); at++ {
		if w.steps++; w.steps > maxSteps {
			return Unclear
		}
		applies, does, after, named := c.rules[at].apply(w.packet, s)
		if applies == never {
			s = after
			continue
		}
		w.named = w.named || named

		var taken Fate
		switch does.kind {
		case goOn:
			if applies == perhaps {
				after = after.orElse(s)
			}
			s = after
			continue
		case drop:
			taken = Blocked
		case accept:
			taken = accepted(after)
		case leave:
			taken = left(after)
		case goTo:
			taken = w.run(does.to, 0, after, accepted, left)
		case jump:
			taken = w.run(does.to, 0, after, accepted, func(s state) Fate { return w.run(c, at+1, s, accepted, left) })
		default:
			taken = Unclear
		}
		if applies == perhaps && taken != Unclear && w.run(c, at+1, s, accepted, left) != taken {
			return Unclear
		}
		return taken
	}
	return left(s)
}

// exempt keeps the packet from connection tracking, which it does only before
// tracking has met it.
func (s *state) exempt() { s.untracked = s.untracked || !s.tracked }

// orElse is the state of a packet left in one state or the other.
func (s state) orElse(other state) state {
	s.markKnown = s.markKnown && other.markKnown && s.mark == other.mark
	s.connectionMarkKnown = s.connectionMarkKnown && other.connectionMarkKnown && s.connectionMark == other.connectionMark
	s.untracked = s.untracked && other.untracked
	return s
}

// blocks reports whether a chain on a hook can block a packet: it drops by
// policy, or a rule of it, or of a chain it leads to, does or may.
func (c *chain) blocks() bool {
	return c.drops || canBlock(c, make(map[*chain]bool))
}

func canBlock(c *chain, seen map[*chain]bool) bool {
	if seen[c] {
		return false
	}
	seen[c] = true
	for _, r := range c.rules {
		for _, does := range r.can() {
			switch does.kind {
			case drop, unknown:
				return true
			case jump, goTo:
				if canBlock(does.to, seen) {
					return true
				}
			}
		}
	}
	return false
}
