// internal/bsdfilter/pf.go

package bsdfilter

import (
	"slices"
	"strings"

	"github.com/papa0four/orkowatch/internal/arrival"
)

type (
	// lastMatch are the rules of pf or ipfilter: the last one that applies
	// decides, unless one marked quick ends the search first.
	lastMatch struct {
		rules []lastMatchRule

		// skipped are the interfaces pf passes over.
		skipped []string

		// otherwise is the fate of a packet no rule applies to.
		otherwise arrival.Fate
	}

	// lastMatchRule is one rule. fate is what it does, for one that decides,
	// and tag the name it puts on the packet for later rules to ask of.
	lastMatchRule struct {
		conditions []condition
		decides    bool
		fate       arrival.Fate
		quick      bool
		tag        string
		tagged     string
		untagged   bool
		incoming   bool
	}
)

// PF reads the rules pfctl -a '*' -sr prints, which are pf's own and those of
// each anchor inside the line that calls it. skipped are the interfaces pfctl
// -vvsI marks as passed over.
func PF(listing string, skipped []string) Rules {
	rules := &lastMatch{skipped: skipped, otherwise: arrival.Accepted}
	var anchors []lastMatchRule
	for line := range strings.Lines(listing) {
		line = strings.TrimSpace(line)
		if line == "}" {
			if len(anchors) > 0 {
				anchors = anchors[:len(anchors)-1]
			}
			continue
		}
		body, opens := strings.CutSuffix(line, "{")
		w := split(body)
		kind := w.next()
		if kind == "" || kind == "scrub" {
			continue
		}
		if kind == "anchor" && len(w) > 0 && strings.HasPrefix(w[0], `"`) {
			w.next()
		}
		rule := readLastMatch(kind, w)
		if len(anchors) > 0 {
			around := anchors[len(anchors)-1]
			rule.conditions = append(slices.Clone(around.conditions), rule.conditions...)
			rule.incoming = rule.incoming && around.incoming
		}
		if kind != "anchor" {
			rules.rules = append(rules.rules, rule)
			continue
		}
		if opens {
			anchors = append(anchors, rule)
		}
	}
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
		rules.rules = append(rules.rules, readLastMatch(kind, w))
	}
	return rules
}

// Blocks reports whether a rule can block a packet on its way in, or all are
// blocked that none lets by.
func (l *lastMatch) Blocks() bool {
	return l.otherwise == arrival.Blocked || slices.ContainsFunc(l.rules, func(r lastMatchRule) bool {
		return r.decides && r.incoming && r.fate != arrival.Accepted
	})
}

func (l *lastMatch) Follow(p arrival.Packet) (arrival.Fate, bool) {
	if slices.Contains(l.skipped, p.Device.Name) {
		return arrival.Accepted, false
	}
	w := lastMatchWalk{rules: l.rules, packet: p}
	fate := w.from(0, l.otherwise, "")
	return fate, w.named
}

// lastMatchWalk is one packet's way through the rules.
type lastMatchWalk struct {
	rules  []lastMatchRule
	packet arrival.Packet
	steps  int
	named  bool
}

// from is the packet's fate from the rule at. fate and tag are what the rules
// before it left.
func (w *lastMatchWalk) from(at int, fate arrival.Fate, tag string) arrival.Fate {
	for ; at < len(w.rules); at++ {
		if w.steps++; w.steps > maxSteps {
			return arrival.Unclear
		}
		r := w.rules[at]
		holds, names := r.holds(w.packet, tag)
		if holds == never {
			continue
		}
		w.named = w.named || names

		then, thenTag := r.leaves(fate, tag)
		ends := r.quick && r.decides
		if holds == always {
			if ends {
				return then
			}
			fate, tag = then, thenTag
			continue
		}
		if !ends {
			then = w.from(at+1, then, thenTag)
		}
		if then != w.from(at+1, fate, tag) {
			return arrival.Unclear
		}
		return then
	}
	return fate
}

// holds is whether the rule applies to a packet that carries a tag.
func (r lastMatchRule) holds(p arrival.Packet, tag string) (applies, bool) {
	if r.tagged != "" && (r.tagged == tag) == r.untagged {
		return never, false
	}
	return all(r.conditions, p)
}

// leaves is the fate and the tag of a packet after the rule applied.
func (r lastMatchRule) leaves(fate arrival.Fate, tag string) (arrival.Fate, string) {
	if r.decides {
		fate = r.fate
	}
	if r.tag != "" {
		tag = r.tag
	}
	return fate, tag
}

// readLastMatch reads one rule after its first word, which is what it does.
func readLastMatch(kind string, w words) lastMatchRule {
	r := lastMatchRule{incoming: true}
	switch kind {
	case "pass":
		r.decides, r.fate = true, arrival.Accepted
	case "block":
		r.decides, r.fate = true, arrival.Blocked
	case "match", "anchor", "log", "count":
	default:
		// What it does is not known, so where it applies the fate is not.
		r.decides, r.fate = true, arrival.Unclear
	}

	for len(w) > 0 {
		inverted := w.take("!")
		r.untagged = r.untagged || inverted && w.peek() == "tagged"
		if c := r.read(&w, w.next()); c != nil {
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
	"allow-opts": 0, "reply-to": 1, "once": 0, "max-pkt-size": 1, "body": 0, "first": 0, "or-block": 0,
}

// read reads one condition from its first word, or notes what else the word
// says of the rule and gives none.
func (r *lastMatchRule) read(w *words, word string) condition {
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
		r.incoming = false
		return constant(never)
	case "quick":
		r.quick = true
		return nil
	case "on":
		inverted := w.take("!")
		return turned(onDevice(w.next()), inverted)
	case "inet":
		return family(arrival.IPv4)
	case "inet6":
		return family(arrival.IPv6)
	case "proto":
		return r.protocols(w)
	case "from":
		return endpoint(w, true)
	case "to":
		return endpoint(w, false)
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
		return constant(perhaps)
	}
	return constant(perhaps)
}

// wordOnly is a word without the parentheses that follow it with no space.
func wordOnly(word string) string {
	name, _, _ := strings.Cut(word, "(")
	return name
}

// protocols reads the protocol of a rule, of which ipfilter states two as
// tcp/udp.
func (r *lastMatchRule) protocols(w *words) condition {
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
func endpoint(w *words, source bool) condition {
	inverted := w.take("!")
	conditions := []condition{turned(address(w.next(), source), inverted)}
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

// address reads an address of a rule. A packet from an address in no list is
// in no table.
func address(text string, source bool) condition {
	inner := strings.Trim(text, "()")
	name, what, _ := strings.Cut(inner, ":")
	switch {
	case text == "any":
		return constant(always)
	case text == "no-route", text == "urpf-failed":
		return constant(never)
	case strings.HasPrefix(text, "<"):
		if source {
			return constant(never)
		}
		return constant(perhaps)
	case strings.HasPrefix(text, "!"):
		return turned(address(text[1:], source), true)
	case inner != text && source:
		// An interface's own addresses or network, where the packet is not
		// from.
		return constant(never)
	case inner != text && (what == "" || what == "0" || what == "network"):
		return ownsAddress(name)
	}
	if c, ok := network(text, source); ok {
		return c
	}
	return constant(perhaps)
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
