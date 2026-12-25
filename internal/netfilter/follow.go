//go:build linux

// internal/netfilter/follow.go

package netfilter

import (
	"slices"
	"strings"

	"github.com/papa0four/orkowatch/internal/arrival"
)

type (
	// condition is whether a rule applies to a packet.
	condition = arrival.Applies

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
	// it applied because it names the packet's address.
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
		drops    bool

		// devices are the interfaces an ingress chain is on, and prefixes how
		// the names of others it is on begin.
		devices, prefixes []string

		// legacy is whether the chain is of the older tables of iptables, and
		// translates whether it is one that translates addresses, which a
		// packet exempt from tracking passes by.
		legacy, translates bool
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

const (
	never   = arrival.Never
	always  = arrival.Always
	perhaps = arrival.Perhaps
)

const (
	goOn actionKind = iota
	drop
	accept
	leave
	jump
	goTo
	redirect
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
// that names its address had a part in it.
func fate(p *packet, bases []*chain) (f arrival.Fate, named bool) {
	w := walk{packet: p, bases: bases}
	f = w.enter(0, state{markKnown: true, connectionMarkKnown: true})
	return f, w.named
}

// enter runs the packet through the chains on its hooks from the one at. One
// that accepts it hands it to the next, and one that drops it ends its way.
func (w *walk) enter(at int, s state) arrival.Fate {
	takes := never
	for ; at < len(w.bases); at++ {
		if c := w.bases[at]; !c.translates || !s.untracked {
			if takes = c.takes(w.packet); takes != never {
				break
			}
		}
	}
	if at == len(w.bases) {
		return arrival.Accepted
	}
	base := w.bases[at]
	s.tracked = base.tracked()

	onward := func(s state) arrival.Fate { return w.enter(at+1, s) }
	taken := w.run(base, 0, s, onward, func(s state) arrival.Fate {
		if base.drops {
			return arrival.Blocked
		}
		return onward(s)
	})
	if takes == perhaps && onward(s) != taken {
		return arrival.Unclear
	}
	return taken
}

// tracked reports whether packets have met connection tracking by the time
// they enter a chain on a hook.
func (c *chain) tracked() bool {
	return c.hook == input || c.hook == prerouting && c.priority > trackingPriority
}

// takes is whether the packet enters a chain on a hook, by its family and, on
// the ingress hook, its interface. It enters one on every interface under its
// own first, as the ports of a bridge are, and may enter one on some of them.
func (c *chain) takes(p *packet) condition {
	if c.hook == ingress && !c.isOn(p.device.Name) {
		on := 0
		for _, under := range p.device.under {
			if c.isOn(under) {
				on++
			}
		}
		switch {
		case on == 0:
			return never
		case on < len(p.device.under) || !p.device.whole:
			return perhaps
		}
	}
	if c.family == familyInet || c.family == familyNetdev || c.family == p.family {
		return always
	}
	return never
}

// isOn reports whether an interface is one of the chain's.
func (c *chain) isOn(name string) bool {
	return slices.Contains(c.devices, name) || slices.ContainsFunc(c.prefixes, func(prefix string) bool { return strings.HasPrefix(name, prefix) })
}

// run follows the packet through a chain from the rule at. accepted is what
// follows a rule that accepts it, and left what follows the end of the chain.
func (w *walk) run(c *chain, at int, s state, accepted, left func(state) arrival.Fate) arrival.Fate {
	for ; at < len(c.rules); at++ {
		if w.steps++; w.steps > maxSteps {
			return arrival.Unclear
		}
		applies, does, after, named := c.rules[at].apply(w.packet, s)
		if applies == never {
			s = after
			continue
		}
		w.named = w.named || named

		var taken arrival.Fate
		switch does.kind {
		case goOn:
			if applies == perhaps && after.untracked != s.untracked {
				// Tracked and not are each a state a rule can ask for, so the
				// packet is followed in both.
				taken = w.run(c, at+1, after, accepted, left)
				break
			}
			if applies == perhaps {
				after = after.orElse(s)
			}
			s = after
			continue
		case drop:
			taken = arrival.Blocked
		case accept:
			taken = accepted(after)
		case redirect:
			taken = arrival.Redirected
		case leave:
			taken = left(after)
		case goTo:
			taken = w.run(does.to, 0, after, accepted, left)
		case jump:
			taken = w.run(does.to, 0, after, accepted, func(s state) arrival.Fate { return w.run(c, at+1, s, accepted, left) })
		default:
			taken = arrival.Unclear
		}
		if applies == perhaps && taken != arrival.Unclear && w.run(c, at+1, s, accepted, left) != taken {
			return arrival.Unclear
		}
		return taken
	}
	return left(s)
}

// exempt keeps the packet from connection tracking, which it does only before
// tracking has met it.
func (s *state) exempt() { s.untracked = s.untracked || !s.tracked }

// orElse is the state of a packet left in one state or the other, which differ
// by their marks alone.
func (s state) orElse(other state) state {
	s.markKnown = s.markKnown && other.markKnown && s.mark == other.mark
	s.connectionMarkKnown = s.connectionMarkKnown && other.connectionMarkKnown && s.connectionMark == other.connectionMark
	return s
}

// blocks reports whether a chain on a hook can block any packet that p stands
// for: it drops by policy, or a rule of it, or of a chain it leads to, does or
// may. marked is whether a rule of any chain marks packets, without which one
// that asks for a mark meets none, and exempted whether one exempts them from
// tracking, where a packet is asked about both ways.
func (c *chain) blocks(p *packet, marked, exempted bool) bool {
	if c.takes(p) == never {
		return false
	}
	stops := func(does action, _ state) bool { return does.kind == drop || does.kind == unknown }
	tracked := c.first(!marked)
	untracked := tracked
	untracked.untracked = true
	return c.drops || c.meets(p, tracked, make(map[*chain]bool), stops) || exempted && c.meets(p, untracked, make(map[*chain]bool), stops)
}

// exempts reports whether a rule of the chain, or of one it leads to, exempts a
// packet that p stands for from tracking.
func (c *chain) exempts(p *packet) bool {
	return c.takes(p) != never && c.meets(p, c.first(true), make(map[*chain]bool), func(_ action, after state) bool { return after.untracked })
}

// marks reports whether a rule of the chain, or of one it leads to, marks a
// packet that p stands for, or its connection.
func (c *chain) marks(p *packet) bool {
	return c.takes(p) != never && c.meets(p, c.first(true), make(map[*chain]bool), func(_ action, after state) bool {
		return after.mark != 0 || after.connectionMark != 0 || !after.markKnown || !after.connectionMarkKnown
	})
}

// first is the state a packet meets the chain in, unmarked where that is
// known.
func (c *chain) first(unmarked bool) state {
	return state{markKnown: unmarked, connectionMarkKnown: unmarked, tracked: c.tracked()}
}

// meets reports whether what a rule that may apply to the packet can do, or
// the state it leaves, is what is asked for, in the chain or one it leads to.
func (c *chain) meets(p *packet, s state, seen map[*chain]bool, asked func(does action, after state) bool) bool {
	if seen[c] {
		return false
	}
	seen[c] = true
	for _, r := range c.rules {
		applies, _, after, _ := r.apply(p, s)
		if applies == never {
			continue
		}
		if asked(action{}, after) {
			return true
		}
		for _, does := range r.can() {
			if asked(does, s) || does.to != nil && does.to.meets(p, s, seen, asked) {
				return true
			}
		}
	}
	return false
}
