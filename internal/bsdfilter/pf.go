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
	// pf is that of FreeBSD 15 or later, or OpenBSD's, which end the search in
	// other places, the groups each interface is in, and on OpenBSD its routing
	// domain as one of them, and the addresses its tables hold. Translations
	// are the rules pfctl -a '*' -sn prints, which only FreeBSD keeps apart.
	PFHost struct {
		Skipped      []string
		Drops        bool
		Since15      bool
		OpenBSD      bool
		Groups       map[string][]string
		HeldTables   Tables
		Translations string
	}

	// Tables says whether a table of a filter holds an address, and whether
	// that is known. One a rule of an anchor of pf names is given after the
	// anchor, as f2b/sshd/banned.
	Tables func(table string, address netip.Addr) (held, known bool)

	// lastMatch are the rules of pf or ipfilter: the last one that applies
	// decides, unless one marked quick ends the search first.
	lastMatch struct {
		rules []*lastMatchRule

		// translations are passed before the rules, and the first that applies
		// decides.
		translations []*lastMatchRule

		// skipped are the interfaces pf passes over.
		skipped []string

		// otherwise is the fate of a packet no rule applies to.
		otherwise arrival.Fate

		unread []string

		// since15 is whether the rules are followed as pf does since FreeBSD
		// 15, and openBSD whether they are as OpenBSD's does.
		since15 bool
		openBSD bool

		// redirects is whether ipnat's rules, which are apart from those of
		// ipfilter, send packets to loopback, or to where is not known.
		redirects bool
	}

	// lastMatchRule is one rule, or an anchor, which holds rules. fate is what
	// it does, for one that decides, and tag the name it puts on the packet
	// for later rules to ask of. skips is how many rules after it a packet it
	// applies to passes over. wildcard is an anchor that stands for those under
	// a name, and path where it is among them. in is the anchor that called for
	// the rule. first ends the translations.
	// to is where it sends the packet, and hidden that it changes where the
	// packet is from. away sends it to what is not the host's own services, and
	// unsure to what may or may not hand it back. stateless is a rule that
	// remembers no connection, without which OpenBSD changes no address.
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
		in         *lastMatchRule
		first      bool
		to         *sending
		hidden     bool
		away       bool
		unsure     bool
		stateless  bool
	}

	// sending is the address a rule sends a packet to, not valid where it is
	// one of several or not stated, and the ports from low to high, or none to
	// leave the port as it is. from is the port that the first of them stands
	// for.
	sending struct {
		target          netip.Addr
		low, high, from int
	}

	// reader reads the words of one filter's rules on one host.
	reader struct {
		groups  map[string][]string
		tables  Tables
		openBSD bool

		// anchor is the path of the one whose rules are being read, and within
		// whether there is one. strange is whether the rule being read has a
		// word that is not known, and port the first one it names of the
		// packet's.
		anchor  string
		within  bool
		strange bool
		port    int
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
	rules := &lastMatch{skipped: host.Skipped, otherwise: arrival.Accepted, since15: host.Since15, openBSD: host.OpenBSD}
	if host.Drops {
		rules.otherwise = arrival.Blocked
	}
	rules.rules = rules.pf(listing, host)
	rules.translations = rules.pf(host.Translations, host)
	return rules
}

// pf reads the rules of one listing.
func (l *lastMatch) pf(listing string, host PFHost) []*lastMatchRule {
	of := reader{groups: host.Groups, tables: host.HeldTables, openBSD: host.OpenBSD}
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
		if kind == "" || kind == "scrub" || kind == "no" && w.peek() == "scrub" || w.peek() == "limiter" {
			// A limiter is defined ahead of the rules that name it.
			continue
		}
		name := anchorName(kind, &w)
		in := into[len(into)-1]
		of.anchor, of.strange, of.within = in.path, false, in.anchor
		rule := of.lastMatch(kind, w)
		if in.wildcard && !rule.anchor {
			// The rules of the anchor itself are printed in place of those
			// under it, which are the ones pf follows.
			rule, of.strange = &lastMatchRule{decides: true, unsure: true, conditions: []condition{of.unknown()}}, true
		}
		if of.strange {
			l.unread = append(l.unread, line)
		}
		rule.wildcard, rule.path, rule.in = strings.HasSuffix(name, "*"), strings.TrimSuffix(path.Join(in.path, name), "*"), in.owner()
		if kind == "match" && !host.Since15 && !host.OpenBSD {
			rule.quick = false
		}
		in.rules = append(in.rules, rule)
		if opens {
			into = append(into, rule)
		}
	}
	return into[0].rules
}

// namelessAnchor stands for the name of an anchor written with none, which pf
// gives one that is not printed.
const namelessAnchor = "_"

// anchorName takes the name of an anchor, and gives none for a rule.
func anchorName(kind string, w *words) string {
	switch {
	case !strings.HasSuffix(kind, "anchor"):
		return ""
	case strings.HasPrefix(w.peek(), `"`):
		return strings.Trim(w.next(), `"`)
	}
	return namelessAnchor
}

// owner is the anchor pf takes the rules of this one to be in: the one that
// stands for it, where one does.
func (r *lastMatchRule) owner() *lastMatchRule {
	if r.in != nil && r.in.wildcard {
		return r.in
	}
	return r
}

// IPFilter reads the rules ipfstat -io prints. passes is whether a packet no
// rule applies to is let by, as ipf -V states, and translations are the rules
// ipnat -l prints, of which only where they send packets is read.
func IPFilter(listing, translations string, passes bool) Rules {
	rules := &lastMatch{otherwise: arrival.Blocked}
	if passes {
		rules.otherwise = arrival.Accepted
	}
	for line := range strings.Lines(translations) {
		if _, to, sends := strings.Cut(line, " -> "); sends && strings.HasPrefix(line, "rdr ") {
			address, _, _ := strings.Cut(to, " ")
			rules.redirects = rules.redirects || toLoopback(oneAddress(address))
		}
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
	return anyRule(rules, p, func(r *lastMatchRule) bool {
		return r.decides && (r.fate != arrival.Accepted || r.unsure)
	})
}

// ToLoopback reports whether a rule that applies to the packet can send it to
// an address of loopback, or to one that is not known.
func (l *lastMatch) ToLoopback(p arrival.Packet) bool {
	sends := func(r *lastMatchRule) bool { return r.to != nil && toLoopback(r.to.target) || r.unsure }
	return l.redirects || !slices.Contains(l.skipped, p.Device.Name) && (anyRule(l.translations, p, sends) || anyRule(l.rules, p, sends))
}

// anyRule reports whether something holds of a rule that can apply to the
// packet, wherever one before it sends the packet.
func anyRule(rules []*lastMatchRule, p arrival.Packet, holds func(*lastMatchRule) bool) bool {
	return slices.ContainsFunc(rules, func(r *lastMatchRule) bool {
		if applies, _ := all(r.conditions, p); applies == never {
			return false
		}
		if r.to != nil {
			p.Target = netip.Addr{}
		}
		return holds(r) || anyRule(r.rules, p, holds)
	})
}

func (l *lastMatch) Follow(p arrival.Packet) (arrival.Fate, bool) {
	if slices.Contains(l.skipped, p.Device.Name) {
		return arrival.Accepted, false
	}
	w := lastMatchWalk{lastMatch: l, sent: p}
	fate := w.run(l.translations, passed{packet: p, fate: l.otherwise}, w.filter)
	return fate, w.named
}

type (
	// lastMatchWalk is one packet's way through the rules, as it was sent.
	lastMatchWalk struct {
		*lastMatch
		sent  arrival.Packet
		steps int
		named bool
	}

	// passed is what the rules a packet has passed left it: where it is now
	// from and for, a fate and the rule that gave it, a tag, whether one of
	// those of the anchor it is in applied to it, whether it has met an anchor
	// marked quick, whether it was sent to another address or port, and whether
	// it is sent away, or may be.
	passed struct {
		packet arrival.Packet
		fate   arrival.Fate
		by     *lastMatchRule
		tag    string
		met    bool
		quick  bool
		moved  bool
		away   bool
		unsure bool
	}
)

// filter is the packet's fate once it has passed the translations, one of which
// can let it by the rules.
func (w *lastMatchWalk) filter(so passed) arrival.Fate {
	if so.by != nil {
		return w.end(so)
	}
	return w.run(w.rules, so, w.end)
}

// end is the packet's fate once it has passed every rule. The one that decided
// sends it where it says only now.
func (w *lastMatchWalk) end(so passed) arrival.Fate {
	if so.fate != arrival.Accepted {
		return so.fate
	}
	if so.by != nil {
		so.follow(so.by)
	}
	moved := !sameEnd(so.packet, w.sent)
	if w.openBSD && (so.by == nil || so.by.stateless) {
		moved = false
	}
	switch {
	case so.unsure || !moved && so.moved && w.since15:
		// Since FreeBSD 15, one sent elsewhere and back was seen not to arrive.
		return arrival.Unclear
	case so.away || moved:
		return arrival.Redirected
	}
	return arrival.Accepted
}

// sameEnd reports whether two packets are for the same address and port.
func sameEnd(p, other arrival.Packet) bool { return p.Target == other.Target && p.Port == other.Port }

// follow has the packet go where a rule sends it.
func (so *passed) follow(r *lastMatchRule) {
	so.away, so.unsure = so.away || r.away, so.unsure || r.unsure
	if r.to != nil {
		sent := r.to.send(so.packet)
		so.moved = so.moved || !sameEnd(sent, so.packet)
		so.packet = sent
	}
	if r.hidden {
		so.packet.Source = netip.Addr{}
	}
}

// send is the packet once it is sent. Its port is as far into those stated as
// it was from the first they stand for.
func (s *sending) send(p arrival.Packet) arrival.Packet {
	p.Target = s.target
	if s.low == 0 {
		return p
	}
	among := max(s.high-s.low+1, 1)
	into := (int(p.Port) - s.from) % among
	steps := among - 1 - into
	if into < 0 {
		steps = -into
	}
	return p.AtPort(uint16(s.low+into), steps) // #nosec G115 -- as pf reckons it, in as many bits
}

// run is the packet's fate through the rules, and then through what comes
// after them.
func (w *lastMatchWalk) run(rules []*lastMatchRule, so passed, after func(passed) arrival.Fate) arrival.Fate {
	for at, r := range rules {
		if w.steps++; w.steps > maxSteps {
			return arrival.Unclear
		}
		holds, names := r.holds(so.packet, so.tag)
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
		case r.first && r.to != nil && sameEnd(r.to.send(so.packet), so.packet):
			// One that changes nothing is none to pf, and does not let the
			// packet by the rules.
			taken = w.filter(so)
		case r.first:
			taken = w.filter(then)
		case r.quick:
			taken = w.end(then)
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
// leaves after it entered one marked quick. OpenBSD does so where the rule that
// decides so far is the anchor's own, and not one of an anchor within it,
// whatever pf.conf(5) says there. One that stands for the anchors under a name,
// of which there are none, is not left.
func (w *lastMatchWalk) enter(anchor *lastMatchRule, so passed, next func(passed) arrival.Fate) arrival.Fate {
	so.quick = so.quick || w.since15 && anchor.quick
	if anchor.wildcard && len(anchor.rules) == 0 {
		return next(so)
	}
	outside := so.met
	so.met = false
	return w.run(anchor.rules, so, func(so passed) arrival.Fate {
		if w.openBSD && so.by.endsAt(anchor) || !w.openBSD && (so.quick || anchor.quick && so.met) {
			return w.end(so)
		}
		so.met = so.met || outside
		return next(so)
	})
}

// endsAt reports whether the rule that decides so far is one of an anchor
// marked quick, or of the one that stands for it.
func (r *lastMatchRule) endsAt(anchor *lastMatchRule) bool {
	anchor = anchor.owner()
	return r != nil && r.in == anchor && anchor.quick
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
		so.fate, so.by, so.met = r.fate, r, true
	} else {
		so.follow(r)
	}
	if r.tag != "" {
		so.tag = r.tag
	}
	return so
}

// lastMatch reads one rule after its first word, which is what it does.
func (of *reader) lastMatch(kind string, w words) *lastMatchRule {
	r := &lastMatchRule{anchor: strings.HasSuffix(kind, "anchor")}
	of.port = 0
	if kind == "no" {
		kind = "no " + w.next()
	}
	switch kind {
	case "pass":
		r.decides, r.fate = true, arrival.Accepted
	case "block":
		r.decides, r.fate = true, arrival.Blocked
	case "match", "anchor", "log", "count", "skip", "rdr-anchor", "binat-anchor":
	case "no rdr", "rdr", "binat":
		r.first = true
		r.decides, r.fate = w.take("pass"), arrival.Accepted
	case "nat-anchor", "nat", "no nat", "no binat":
		// These bear on what the host sends. pfctl also names nat-anchor each
		// one it lists under a name, which pf reads in turn.
		if kind != "nat-anchor" || !of.within {
			r.conditions = append(r.conditions, constant(never))
		}
	default:
		// What it does is not known, so where it applies the fate is not.
		r.decides, r.fate, of.strange = true, arrival.Unclear, true
	}

	if kind == "binat" {
		w = w.arriving()
	}
	for len(w) > 0 {
		inverted := w.take("!")
		r.untagged = r.untagged || inverted && w.peek() == "tagged"
		if c := of.condition(r, &w, w.next()); c != nil {
			r.conditions = append(r.conditions, turned(c, inverted))
		}
	}
	if r.to != nil {
		r.to.from = of.port
	}
	return r
}

// arriving turns a binat rule, which states what the host sends from one address
// as another, into what it does with what arrives for the other: it sends that
// to the one.
func (w words) arriving() words {
	from, to, as := slices.Index(w, "from"), slices.Index(w, "to"), slices.Index(w, "->")
	if from < 0 || to < from || as < to || as == len(w)-1 {
		return w
	}
	turned := append(slices.Clone(w[:from]), "from")
	turned = append(append(turned, w[to+1:as]...), "to", w[as+1], "->")
	return append(turned, w[from+1:to]...)
}

// pool reads where a rule sends a packet: an address, or several of which one
// is picked, the ports there, and how one is picked.
func pool(w *words) *sending {
	s := &sending{}
	address := w.next()
	if address == "{" {
		for len(*w) > 0 && w.next() != "}" {
			continue
		}
	}
	address, _, _ = strings.Cut(address, "@")
	s.target = oneAddress(address)
	if w.take("port") {
		first, last, ranged := strings.Cut(w.next(), ":")
		if !ranged {
			last = first
		}
		low, okLow := portNumber(first)
		high, okHigh := portNumber(last)
		s.low, s.high = int(low), int(high)
		if !okLow || !okHigh {
			s.target = netip.Addr{}
		}
	}
	for w.take("bitmask", "random", "source-hash", "round-robin", "least-states", "sticky-address", "static-port") || strings.HasPrefix(w.peek(), "0x") {
		if strings.HasPrefix(w.peek(), "0x") {
			w.next() // the key of source-hash
		}
	}
	return s
}

// asides are the words of a rule that do not bear on whether it applies, and
// how many words follow each that belong to it.
var asides = map[string]int{
	"all": 0, "drop": 0, "return": 0, "return-rst": 0, "return-icmp": 0, "return-icmp6": 0, "return-icmp-as-dest": 0, "log": 0,
	"keep": 1, "no": 1, "modulate": 1, "label": 1, "ridentifier": 1, "rtable": 1, "queue": 1, "set": 1, "scrub": 0, "synproxy": 1,
	"allow-opts": 0, "dnpipe": 1, "dnqueue": 1, "reply-to": 1, "once": 0, "max-pkt-size": 1, "body": 0, "first": 0, "or-block": 0,
	"divert-reply": 0, "max-pkt-rate": 1,
}

// condition reads one condition of the rule from its first word, or notes what
// else the word says of the rule and gives none.
func (of *reader) condition(r *lastMatchRule, w *words, word string) condition {
	if word == "no" && w.peek() == "state" {
		r.stateless = true
	}
	if word == "rtable" && of.openBSD {
		// It may be of a routing domain where nothing of the host's listens.
		r.unsure = true
	}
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
		name := w.next()
		if name == "rdomain" {
			name += " " + w.next()
		}
		return turned(of.onDevice(name), inverted)
	case "received-on", "!received-on":
		return turned(of.onDevice(w.next()), word != "received-on")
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
		if w.take("code") {
			w.next()
		}
		return constant(never)
	case "fragment":
		return constant(never)
	case "with":
		// Each asks for something wrong with the packet, or an option of it.
		w.take("not")
		w.next()
		return constant(perhaps)
	case "probability", "tos", "prio":
		w.next()
		return constant(perhaps)
	case "user", "group":
		// Of the socket the packet is for.
		portCondition(w, false)
		return constant(perhaps)
	case "state", "source":
		// A limiter by its name or number, which stops the rule once it is
		// used up.
		w.next()
		w.take("id")
		w.next()
		w.next()
		return nil
	}
	return of.sends(r, w, word)
}

// sends reads where a rule sends a packet from the first word of it, and gives
// no condition.
func (of *reader) sends(r *lastMatchRule, w *words, word string) condition {
	switch word {
	case "->", "rdr-to":
		r.to = pool(w)
	case "nat-to":
		r.hidden = true
		pool(w)
	case "dup-to":
		pool(w)
	case "route-to":
		r.away = true
		pool(w)
	case "divert-to":
		r.away, r.to = true, pool(w)
	case "divert-packet":
		// A program takes it, and decides.
		w.take("port")
		w.next()
		r.unsure = true
	case "af-to":
		// It goes on as a packet of the other family.
		r.away, r.hidden, r.to = true, true, &sending{}
		w.next()
		for w.take("from", "to") {
			pool(w)
		}
	default:
		return of.unknown()
	}
	return nil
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
	first := w.next()
	stated := of.address(first, source)
	switch {
	case first == "route":
		w.next()
		stated = constant(perhaps)
	case w.take("-"):
		stated = between(first, w.next(), source)
	}
	conditions := []condition{turned(stated, inverted)}
	if w.take("os") {
		w.next()
		conditions = append(conditions, constant(perhaps))
	}
	if w.take("port") {
		ports, first := portCondition(w, source)
		conditions = append(conditions, ports)
		if !source {
			of.port = int(first)
		}
	}
	return func(p arrival.Packet) (applies, bool) { return all(conditions, p) }
}

// between is a condition that an address is one of those from low to high.
func between(low, high string, source bool) condition {
	first, errFirst := netip.ParseAddr(low)
	last, errLast := netip.ParseAddr(high)
	return func(p arrival.Packet) (applies, bool) {
		address := end(p, source)
		if errFirst != nil || errLast != nil || !address.IsValid() {
			return perhaps, false
		}
		return holdsIf(address.BitLen() == first.BitLen() && first.Compare(address) <= 0 && address.Compare(last) <= 0), source
	}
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
		return of.owns("")
	case inner != text && (what == "" || what == "0" || what == "network"):
		return of.owns(name)
	case text == "route":
		return nil
	}
	if c, ok := network(text, source); ok {
		return c
	}
	return of.unknown()
}

// owns is a condition that the packet is for an address of an interface, by its
// name or by a group it is in, or of the host's where none is named. One the
// packet was sent to by a rule can be of an interface that is not known here.
func (of *reader) owns(name string) condition {
	named := of.onDevice(name)
	return func(p arrival.Packet) (applies, bool) {
		if name != "" {
			if on, _ := named(p); on != always {
				return perhaps, false
			}
		}
		if slices.Contains(p.Device.Addresses, p.Target) {
			return always, false
		}
		return perhaps, false
	}
}

// onDevice is a condition on the interface the packet arrives on, by its name
// or by a group it is in, of which its routing domain is one where that is not
// the first, 0. ipfilter names two, of which the first is the one a
// packet arrives on.
func (of *reader) onDevice(name string) condition {
	name, _, _ = strings.Cut(name, ",")
	return func(p arrival.Packet) (applies, bool) {
		in := of.groups[p.Device.Name]
		if name == "rdomain 0" && !slices.ContainsFunc(in, func(group string) bool { return strings.HasPrefix(group, "rdomain ") }) {
			return always, false
		}
		return holdsIf(name == "any" || name == p.Device.Name || slices.Contains(in, name)), false
	}
}

// portCondition reads a condition on a port: a comparison, or a range in one
// of three forms, the first of which holds its ends. low is the first port it
// names.
func portCondition(w *words, source bool) (ports condition, low uint16) {
	const last = 1<<16 - 1
	first := w.next()
	switch first {
	case "=", "!=", "<", "<=", ">", ">=":
		port, ok := portNumber(w.next())
		if !ok {
			return constant(perhaps), 0
		}
		switch first {
		case "=":
			return portWithin(port, port, source), port
		case "!=":
			return turned(portWithin(port, port, source), true), port
		case "<":
			return portWithin(0, max(port, 1)-1, source), port
		case "<=":
			return portWithin(0, port, source), port
		case ">":
			return portWithin(min(port, last-1)+1, last, source), port
		}
		return portWithin(port, last, source), port
	}

	if low, high, ok := strings.Cut(first, ":"); ok {
		from, okFrom := portNumber(low)
		to, okTo := portNumber(high)
		if okFrom && okTo {
			return portWithin(from, to, source), from
		}
		return constant(perhaps), 0
	}
	between := w.next()
	from, okFrom := portNumber(first)
	to, okTo := portNumber(w.next())
	switch {
	case !okFrom || !okTo:
		return constant(perhaps), 0
	case between == "><":
		return portWithin(min(from, last-1)+1, max(to, 1)-1, source), from
	case between == "<>":
		return turned(portWithin(from, to, source), true), from
	}
	return constant(perhaps), 0
}
