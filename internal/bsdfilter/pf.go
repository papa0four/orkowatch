// internal/bsdfilter/pf.go

package bsdfilter

import (
	"net/netip"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/papa0four/orkowatch/internal/arrival"
)

type (
	// PFHost is what the host adds to the rules pf prints: the interfaces pf
	// passes over, whether a packet no rule applies to is dropped, whether its
	// pf is that of FreeBSD 15 or later, which ends the search in more places,
	// the groups each interface is in, and the addresses its tables hold.
	PFHost struct {
		Skipped    []string
		Drops      bool
		Since15    bool
		Groups     map[string][]string
		HeldTables Tables
	}

	// Tables says whether a table of a filter holds an address, and whether
	// that is known. One a rule of an anchor of pf names is given after the
	// anchor, as f2b/sshd/banned.
	Tables func(table string, address netip.Addr) (held, known bool)

	// lastMatch are the rules of pf or ipfilter: the last one that applies
	// decides, unless one marked quick ends the search first.
	lastMatch struct {
		rules []*lastMatchRule

		// skipped are the interfaces pf passes over.
		skipped []string

		// otherwise is the fate of a packet no rule applies to.
		otherwise arrival.Fate

		unread []string

		// since15 is whether the rules are followed as pf does since FreeBSD
		// 15.
		since15 bool
	}

	// lastMatchRule is one rule, or an anchor, which holds rules. fate is what
	// it does, for one that decides, and tag the name it puts on the packet
	// for later rules to ask of. skips is how many rules after it a packet it
	// applies to passes over. wildcard is an anchor that stands for those under
	// a name, and path where it is among them.
	lastMatchRule struct {
		conditions []condition
		decides    bool
		fate       arrival.Fate
		quick      bool
		tag        string
		tagged     string
		untagged   bool
		skips      int
		anchor     bool
		wildcard   bool
		path       string
		rules      []*lastMatchRule
	}

	// reader reads the words of one filter's rules on one host.
	reader struct {
		groups map[string][]string
		tables Tables

		// anchor is the path of the one whose rules are being read, and strange
		// whether the rule being read has a word that is not known.
		anchor  string
		strange bool
	}
)

// unknown is a condition written in a word that is not known here, which may or
// may not hold.
func (of *reader) unknown() condition {
	of.strange = true
	return constant(perhaps)
}

func (l *lastMatch) Unread() []string { return l.unread }

// PF reads the rules pfctl -a '*' -sr prints, which are pf's own and those of
// each anchor inside the line that calls it.
func PF(listing string, host PFHost) Rules {
	rules := &lastMatch{skipped: host.Skipped, otherwise: arrival.Accepted, since15: host.Since15}
	if host.Drops {
		rules.otherwise = arrival.Blocked
	}
	of := reader{groups: host.Groups, tables: host.HeldTables}
	into := []*lastMatchRule{{}}
	for line := range strings.Lines(listing) {
		line = strings.TrimSpace(line)
		if line == "}" {
			into = into[:max(len(into)-1, 1)]
			continue
		}
		body, opens := strings.CutSuffix(line, "{")
		w := split(body)
		kind := w.next()
		if kind == "" || kind == "scrub" || kind == "no" && w.peek() == "scrub" {
			continue
		}
		name := ""
		if kind == "anchor" && strings.HasPrefix(w.peek(), `"`) {
			name = strings.Trim(w.next(), `"`)
		}
		in := into[len(into)-1]
		of.anchor, of.strange = in.path, false
		rule := of.lastMatch(kind, w)
		if of.strange {
			rules.unread = append(rules.unread, line)
		}
		rule.wildcard, rule.path = strings.HasSuffix(name, "*"), strings.TrimSuffix(path.Join(in.path, name), "*")
		if kind == "match" && !host.Since15 {
			rule.quick = false
		}
		in.rules = append(in.rules, rule)
		if opens {
			into = append(into, rule)
		}
	}
	rules.rules = into[0].rules
	return rules
}

// IPFilter reads the rules ipfstat -io prints. passes is whether a packet no
// rule applies to is let by, as ipf -V states.
func IPFilter(listing string, passes bool) Rules {
	rules := &lastMatch{otherwise: arrival.Blocked}
	if passes {
		rules.otherwise = arrival.Accepted
	}
	for line := range strings.Lines(listing) {
		w := split(line)
		if strings.HasPrefix(w.peek(), "@") {
			w.next()
		}
		kind := w.next()
		if kind == "" || strings.HasPrefix(kind, "#") {
			continue
		}
		skips := 0
		if kind == "skip" {
			skips, _ = strconv.Atoi(w.next()) //nolint:errcheck // one that is no number skips none, and leaves the rule to be read
		}
		var of reader
		rule := of.lastMatch(kind, w)
		if of.strange {
			rules.unread = append(rules.unread, strings.TrimSpace(line))
		}
		if skips > 0 {
			rule.decides, rule.skips = false, skips
		}
		rules.rules = append(rules.rules, rule)
	}
	return rules
}

// Blocks reports whether a rule that applies to the packet can block it, or it
// is blocked where none lets it by.
func (l *lastMatch) Blocks(p arrival.Packet) bool {
	return !slices.Contains(l.skipped, p.Device.Name) && (l.otherwise == arrival.Blocked || canBlock(l.rules, p))
}

func canBlock(rules []*lastMatchRule, p arrival.Packet) bool {
	return slices.ContainsFunc(rules, func(r *lastMatchRule) bool {
		if holds, _ := all(r.conditions, p); holds == never {
			return false
		}
		return r.decides && r.fate != arrival.Accepted || canBlock(r.rules, p)
	})
}

func (l *lastMatch) Follow(p arrival.Packet) (arrival.Fate, bool) {
	if slices.Contains(l.skipped, p.Device.Name) {
		return arrival.Accepted, false
	}
	w := lastMatchWalk{packet: p, since15: l.since15}
	fate := w.run(l.rules, passed{fate: l.otherwise}, func(so passed) arrival.Fate { return so.fate })
	return fate, w.named
}

type (
	// lastMatchWalk is one packet's way through the rules.
	lastMatchWalk struct {
		packet  arrival.Packet
		since15 bool
		steps   int
		named   bool
	}

	// passed is what the rules a packet has passed left it: a fate, a tag,
	// whether one of those of the anchor it is in applied to it, and whether
	// it has met an anchor marked quick.
	passed struct {
		fate  arrival.Fate
		tag   string
		met   bool
		quick bool
	}
)

// run is the packet's fate through the rules, and then through what comes
// after them.
func (w *lastMatchWalk) run(rules []*lastMatchRule, so passed, after func(passed) arrival.Fate) arrival.Fate {
	for at, r := range rules {
		if w.steps++; w.steps > maxSteps {
			return arrival.Unclear
		}
		holds, names := r.holds(w.packet, so.tag)
		if holds == never {
			continue
		}
		w.named = w.named || names

		next := func(so passed) arrival.Fate { return w.run(rules[at+1:], so, after) }
		then := r.leaves(so)
		var taken arrival.Fate
		switch {
		case r.anchor:
			taken = w.enter(r, then, next)
		case r.quick:
			taken = then.fate
		case r.skips > 0:
			taken = w.run(rules[min(at+1+r.skips, len(rules)):], then, after)
		case holds == always:
			so = then
			continue
		default:
			taken = next(then)
		}
		if holds == perhaps && taken != next(so) {
			return arrival.Unclear
		}
		return taken
	}
	return after(so)
}

// enter follows the packet through an anchor's rules. One marked quick ends
// the search where a rule in it applied. Since FreeBSD 15 it does so whether
// one did or not, whatever pf.conf(5) says, as does every anchor the packet
// leaves after it entered one marked quick. One that stands for the anchors
// under a name, of which there are none, is not left.
func (w *lastMatchWalk) enter(anchor *lastMatchRule, so passed, next func(passed) arrival.Fate) arrival.Fate {
	so.quick = so.quick || w.since15 && anchor.quick
	if anchor.wildcard && len(anchor.rules) == 0 {
		return next(so)
	}
	outside := so.met
	so.met = false
	return w.run(anchor.rules, so, func(so passed) arrival.Fate {
		if so.quick || anchor.quick && so.met {
			return so.fate
		}
		so.met = so.met || outside
		return next(so)
	})
}

// holds is whether the rule applies to a packet that carries a tag.
func (r *lastMatchRule) holds(p arrival.Packet, tag string) (applies, bool) {
	if r.tagged != "" && (r.tagged == tag) == r.untagged {
		return never, false
	}
	return all(r.conditions, p)
}

// leaves is what the rule leaves a packet it applies to.
func (r *lastMatchRule) leaves(so passed) passed {
	if r.decides {
		so.fate, so.met = r.fate, true
	}
	if r.tag != "" {
		so.tag = r.tag
	}
	return so
}

// lastMatch reads one rule after its first word, which is what it does.
func (of *reader) lastMatch(kind string, w words) *lastMatchRule {
	r := &lastMatchRule{anchor: kind == "anchor"}
	switch kind {
	case "pass":
		r.decides, r.fate = true, arrival.Accepted
	case "block":
		r.decides, r.fate = true, arrival.Blocked
	case "match", "anchor", "log", "count", "skip":
	default:
		// What it does is not known, so where it applies the fate is not.
		r.decides, r.fate, of.strange = true, arrival.Unclear, true
	}

	for len(w) > 0 {
		inverted := w.take("!")
		r.untagged = r.untagged || inverted && w.peek() == "tagged"
		if c := of.condition(r, &w, w.next()); c != nil {
			r.conditions = append(r.conditions, turned(c, inverted))
		}
	}
	return r
}

// asides are the words of a rule that do not bear on whether it applies, and
// how many words follow each that belong to it.
var asides = map[string]int{
	"all": 0, "drop": 0, "return": 0, "return-rst": 0, "return-icmp": 0, "return-icmp6": 0, "return-icmp-as-dest": 0, "log": 0,
	"keep": 1, "no": 1, "modulate": 1, "label": 1, "ridentifier": 1, "rtable": 1, "queue": 1, "set": 1, "scrub": 0, "synproxy": 1,
	"allow-opts": 0, "dnpipe": 1, "dnqueue": 1, "reply-to": 1, "once": 0, "max-pkt-size": 1, "body": 0, "first": 0, "or-block": 0,
}

// condition reads one condition of the rule from its first word, or notes what
// else the word says of the rule and gives none.
func (of *reader) condition(r *lastMatchRule, w *words, word string) condition {
	if follows, aside := asides[wordOnly(word)]; aside {
		for range follows {
			w.next()
		}
		if strings.HasPrefix(w.peek(), "(") {
			w.next() // the options of what came before
		}
		return nil
	}
	switch word {
	case "in":
		return nil
	case "out":
		return constant(never)
	case "quick":
		r.quick = true
		return nil
	case "on":
		inverted := w.take("!")
		return turned(of.onDevice(w.next()), inverted)
	case "inet":
		return family(arrival.IPv4)
	case "inet6":
		return family(arrival.IPv6)
	case "proto":
		return protocols(w)
	case "from":
		return of.endpoint(w, true)
	case "to":
		return of.endpoint(w, false)
	case "flags":
		return flags(w.next())
	case "tag":
		r.tag = w.next()
		return nil
	case "tagged":
		r.tagged = w.next()
		return nil
	case "icmp-type", "icmp6-type":
		w.next()
		return constant(never)
	case "fragment":
		return constant(never)
	case "with":
		// Each asks for something wrong with the packet, or an option of it.
		w.take("not")
		w.next()
		return constant(perhaps)
	case "probability":
		w.next()
		return constant(perhaps)
	}
	return of.unknown()
}

// wordOnly is a word without the parentheses that follow it with no space.
func wordOnly(word string) string {
	name, _, _ := strings.Cut(word, "(")
	return name
}

// protocols reads the protocol of a rule, of which ipfilter states two as
// tcp/udp.
func protocols(w *words) condition {
	var any []condition
	for _, name := range strings.Split(w.next(), "/") {
		any = append(any, protocol(name))
	}
	return either(any)
}

// flags reads the flags of TCP a rule asks for, and of which others. The
// sample asks to open a connection. A packet that is not TCP has none, and pf
// states them on a rule for any protocol, where they bear on TCP alone.
func flags(text string) condition {
	want, of, masked := strings.Cut(text, "/")
	if !masked {
		of = "FSRPAU"
	}
	return func(p arrival.Packet) (applies, bool) {
		if p.Protocol != arrival.TCP || text == "any" {
			return always, false
		}
		has := ""
		if strings.Contains(of, "S") {
			has = "S"
		}
		return holdsIf(want == has), false
	}
}

// endpoint reads one end of a rule: its address, and the port after it.
func (of *reader) endpoint(w *words, source bool) condition {
	inverted := w.take("!")
	conditions := []condition{turned(of.address(w.next(), source), inverted)}
	if w.peek() == "-" {
		// A range of addresses, of which only the first was read.
		w.next()
		w.next()
		conditions = []condition{constant(perhaps)}
	}
	if w.take("os") {
		w.next()
		conditions = append(conditions, constant(perhaps))
	}
	if w.take("port") {
		conditions = append(conditions, portCondition(w, source))
	}
	return func(p arrival.Packet) (applies, bool) { return all(conditions, p) }
}

// address reads an address of a rule.
func (of *reader) address(text string, source bool) condition {
	inner := strings.Trim(text, "()")
	name, what, _ := strings.Cut(inner, ":")
	switch {
	case text == "any":
		return constant(always)
	case text == "no-route", text == "urpf-failed":
		return constant(never)
	case strings.HasPrefix(text, "<"):
		return inTable(of.tables, path.Join(of.anchor, strings.Trim(text, "<>")), source)
	case strings.HasPrefix(text, "!"):
		return turned(of.address(text[1:], source), true)
	case inner != text && source:
		// An interface's own addresses or network, where the packet is not
		// from.
		return constant(never)
	case inner == "self":
		return constant(always)
	case inner != text && (what == "" || what == "0" || what == "network"):
		return ownsAddress(name)
	}
	if c, ok := network(text, source); ok {
		return c
	}
	return of.unknown()
}

// onDevice is a condition on the interface the packet arrives on, by its name
// or by a group it is in. ipfilter names two, of which the first is the one a
// packet arrives on.
func (of reader) onDevice(name string) condition {
	name, _, _ = strings.Cut(name, ",")
	return func(p arrival.Packet) (applies, bool) {
		return holdsIf(name == "any" || name == p.Device.Name || slices.Contains(of.groups[p.Device.Name], name)), false
	}
}

// portCondition reads a condition on a port: a comparison, or a range in one
// of three forms, the first of which holds its ends.
func portCondition(w *words, source bool) condition {
	const last = 1<<16 - 1
	first := w.next()
	switch first {
	case "=", "!=", "<", "<=", ">", ">=":
		port, ok := portNumber(w.next())
		if !ok {
			return constant(perhaps)
		}
		switch first {
		case "=":
			return portWithin(port, port, source)
		case "!=":
			return turned(portWithin(port, port, source), true)
		case "<":
			return portWithin(0, max(port, 1)-1, source)
		case "<=":
			return portWithin(0, port, source)
		case ">":
			return portWithin(min(port, last-1)+1, last, source)
		}
		return portWithin(port, last, source)
	}

	if low, high, ok := strings.Cut(first, ":"); ok {
		from, okFrom := portNumber(low)
		to, okTo := portNumber(high)
		if okFrom && okTo {
			return portWithin(from, to, source)
		}
		return constant(perhaps)
	}
	between := w.next()
	from, okFrom := portNumber(first)
	to, okTo := portNumber(w.next())
	switch {
	case !okFrom || !okTo:
		return constant(perhaps)
	case between == "><":
		return portWithin(min(from, last-1)+1, max(to, 1)-1, source)
	case between == "<>":
		return turned(portWithin(from, to, source), true)
	}
	return constant(perhaps)
}
