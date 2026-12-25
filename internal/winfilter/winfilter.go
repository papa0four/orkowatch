// internal/winfilter/winfilter.go

// Package winfilter says what the rules of the Windows firewall do with a
// packet arriving at the host. It reads them as Windows keeps them in the
// registry, whose form Microsoft states in MS-GPFAS, and tells what is open to
// any program from what is open to one. A field it does not know leaves a rule
// that may or may not apply.
package winfilter

import (
	"net/netip"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/papa0four/orkowatch/internal/arrival"
)

type (
	// Rules are the rules of one profile that are on and are for incoming
	// connections, with whether the profile lets in what none names.
	Rules struct {
		Allows bool
		rules  []rule
	}

	// rule is one rule. who is what it is for alone, a program, a service, or an
	// app, on an interface or at an address of the host's, or from addresses of
	// others, and empty for any. words are the ports it states by a word, as RPC, which
	// stand for whichever are in use.
	rule struct {
		name      string
		blocks    bool
		who       string
		protocol  string
		ports     []span
		anyPort   bool
		words     []string
		from      []netip.Prefix
		fromRange [][2]netip.Addr
		anyone    bool
		near      bool
		doubt     bool
	}

	span struct{ low, high uint16 }

	// Reach is where a connection comes from: another network, or the one the
	// host is on.
	Reach bool

	// Program is what is open to one program, interface, or address alone, and
	// what is shut to it that is open to any other.
	Program struct {
		Name string
		Open []arrival.Arrival
		Shut []arrival.Arrival
		// Words are the ports stated by a word, with their protocol.
		Words []string
	}
)

// Where a connection comes from.
const (
	Afar Reach = false
	Near Reach = true
)

// The numbers rules give protocols.
const (
	numberTCP = "6"
	numberUDP = "17"
)

// ignored are the fields that do not bear on which connections a rule is for, or
// that are read apart from the rest.
// The rules that state a platform are for a version of Windows and every later
// one, and each that Windows writes is met by any it still supports.
var ignored = []string{
	"action", "active", "dir", "name", "desc", "embedctxt", "edge", "defer", "platform", "platform2", "icmp4", "icmp6", "luown", "lsm", "pcross", "authbypassout",
	"app", "svc", "pfn", "apppkgid", "if", "la4", "la6", "profile", "protocol", "lom",
}

// apart are the fields of a rule for connections of another kind than an
// ordinary one: those Windows has authenticated, and those of a feature with a
// network of its own, as printing over Wi-Fi Direct is.
var apart = []string{"security", "security2_9", "security2", "rmauth", "ruauth", "ttk", "ttk2_22", "ttk2_27", "ttk2_28", "vmcreatorid"}

// Read reads the rules of a profile, each as Windows keeps it, fields of a name
// and a value between bars. allows is whether the profile lets in what no rule
// names. unread are those with a field that is not known here.
func Read(texts []string, profile string, allows bool) (rules Rules, unread []string) {
	rules.Allows = allows
	for _, text := range texts {
		r, here, known := read(text, profile)
		if !here {
			continue
		}
		rules.rules = append(rules.rules, r)
		if !known {
			unread = append(unread, text)
		}
	}
	return rules, unread
}

// stated is the fields of a rule, by their names in small letters. One can be
// stated several times.
type stated map[string][]string

func (s stated) first(name string) string {
	if len(s[name]) == 0 {
		return ""
	}
	return s[name][0]
}

func (s stated) is(name, value string) bool { return strings.EqualFold(s.first(name), value) }

// concerns reports whether a rule is on, for incoming connections, of the
// profile, and of a protocol that is judged.
func (s stated) concerns(profile string) bool {
	profiles := s["profile"]
	return s.is("active", "true") && s.is("dir", "in") && (s.is("action", "block") || s.is("action", "allow")) &&
		(len(profiles) == 0 || slices.ContainsFunc(profiles, func(p string) bool { return strings.EqualFold(p, profile) })) &&
		slices.Contains([]string{"", numberTCP, numberUDP}, s.first("protocol")) &&
		!slices.ContainsFunc(apart, func(name string) bool { return len(s[name]) > 0 })
}

// read reads one rule. here is whether it is one that is judged, and known
// whether every field of it is.
func read(text, profile string) (r rule, here, known bool) {
	fields := make(stated)
	for _, field := range strings.Split(text, "|") {
		if name, value, ok := strings.Cut(field, "="); ok {
			name = strings.ToLower(name)
			fields[name] = append(fields[name], value)
		}
	}
	if !fields.concerns(profile) {
		return rule{}, false, true
	}
	r = rule{name: fields.first("name"), blocks: fields.is("action", "block"), protocol: fields.first("protocol"), who: only(fields), anyPort: true, anyone: true}
	known = true
	for name, values := range fields {
		known = r.limit(name, values, fields.is("lom", "true")) && known
	}
	r.fromSome(fields)
	return r, true, known
}

// addressFields are the fields that state the addresses a connection may come
// from.
var addressFields = []string{"ra4", "ra6", "ra42", "ra62"}

// fromSome makes a rule for connections from a few addresses one for those
// alone, so what it opens is stated with them. One for the host's own network is
// told apart by where a connection comes from, and one for so many addresses
// that a stranger is among them is for any.
func (r *rule) fromSome(fields stated) {
	wide := slices.ContainsFunc(r.from, func(n netip.Prefix) bool { return n.Bits() <= 1 }) ||
		slices.ContainsFunc(r.fromRange, func(n [2]netip.Addr) bool { return n[0].IsUnspecified() })
	if r.anyone || r.near || r.doubt || wide {
		return
	}
	var from []string
	for _, name := range addressFields {
		from = append(from, fields[name]...)
	}
	if r.who == "" {
		r.who = "any program"
	}
	r.who += " from " + strings.Join(from, " or ")
	r.anyone = true
}

// limit reads one field of a rule, and reports whether it is known here.
// everywhere is whether the addresses it may state are not heeded.
func (r *rule) limit(name string, values []string, everywhere bool) (known bool) {
	switch {
	case slices.Contains(ignored, name):
	case name == "lport", strings.HasPrefix(name, "lport2_"):
		r.anyPort = false
		for _, v := range values {
			r.port(v)
		}
	case name == "rport", strings.HasPrefix(name, "rport2_"):
		r.doubt = r.doubt || !slices.ContainsFunc(values, holdsSource)
	case slices.Contains(addressFields, name):
		if everywhere {
			return true
		}
		r.anyone = false
		for _, v := range values {
			if !r.address(v) {
				r.doubt = true
				return false
			}
		}
	case slices.Contains([]string{"iftype", "luauth", "luauth2_24"}, name):
		// Each is met by some of the host's adapters, or its accounts.
		r.doubt = true
	default:
		r.doubt = true
		return false
	}
	return true
}

// only names what a rule is for alone: the file of a program, with its service,
// or a packaged app, and the interface or the address it is limited to.
func only(fields stated) string {
	first := fields.first
	file, service := path.Base(strings.ReplaceAll(first("app"), `\`, "/")), first("svc")
	who := ""
	switch {
	case first("app") != "" && service != "" && service != "*":
		who = file + " (service " + service + ")"
	case first("app") != "":
		who = file
	case service != "":
		who = "service " + service
	case first("pfn") != "":
		who = "app " + first("pfn")
	case first("apppkgid") != "":
		who = "app " + packageOf(first("name"), first("apppkgid"))
	}

	var at []string
	if on := first("if"); on != "" {
		at = append(at, "on the interface "+on)
	}
	if addresses := append(slices.Clone(fields["la4"]), fields["la6"]...); len(addresses) > 0 {
		at = append(at, "at "+strings.Join(addresses, " or "))
	}
	if len(at) == 0 {
		return who
	}
	if who == "" {
		who = "any program"
	}
	return who + " " + strings.Join(at, " ")
}

// packageOf is the app a rule's name states, where Windows writes it as a
// resource of the app's package, @{Vendor.App_1.0_x64__id?ms-resource://...}, or
// the name itself, or the identifier of the app where neither says.
func packageOf(name, id string) string {
	if of, ok := strings.CutPrefix(name, "@{"); ok {
		of, _, _ = strings.Cut(of, "_")
		return of
	}
	if name == "" || strings.HasPrefix(name, "@") {
		return id
	}
	return name
}

// port reads a port, a range of them, or a word that stands for some.
func (r *rule) port(text string) {
	low, high, ranged := strings.Cut(text, "-")
	if !ranged {
		high = low
	}
	from, errFrom := strconv.ParseUint(low, 10, 16)
	to, errTo := strconv.ParseUint(high, 10, 16)
	if errFrom != nil || errTo != nil {
		r.words = append(r.words, text)
		return
	}
	r.ports = append(r.ports, span{uint16(from), uint16(to)})
}

// holdsSource reports whether the port a sample is sent from is one of those a
// rule states.
func holdsSource(text string) bool {
	var r rule
	r.port(text)
	return slices.ContainsFunc(r.ports, func(s span) bool { return arrival.SourcePort >= s.low && arrival.SourcePort <= s.high })
}

// address reads an address a connection may come from, and reports whether it
// is of a form known here: one, a network, a range, or a word.
func (r *rule) address(text string) bool {
	switch strings.ToLower(text) {
	case "localsubnet", "localsubnet4", "localsubnet6":
		r.near = true
		return true
	case "intranet", "rmtintranet", "ply2renders", "dns", "dhcp", "wins", "defaultgateway", "captiveportal":
		// Each is hosts Windows picks out, among which a sample is none.
		return true
	case "internet":
		r.anyone = true
		return true
	}
	if low, high, ok := strings.Cut(text, "-"); ok {
		from, errFrom := netip.ParseAddr(low)
		to, errTo := netip.ParseAddr(high)
		r.fromRange = append(r.fromRange, [2]netip.Addr{from, to})
		return errFrom == nil && errTo == nil
	}
	if address, err := netip.ParseAddr(text); err == nil {
		r.from = append(r.from, netip.PrefixFrom(address, address.BitLen()))
		return true
	}
	address, mask, _ := strings.Cut(text, "/")
	if dotted, err := netip.ParseAddr(mask); err == nil && dotted.Is4() {
		// A network with its mask written out, whose bits are those set.
		bits := 0
		for _, b := range dotted.AsSlice() {
			for ; b&0x80 != 0; b <<= 1 {
				bits++
			}
		}
		text = address + "/" + strconv.Itoa(bits)
	}
	network, err := netip.ParsePrefix(text)
	if err != nil {
		return false
	}
	r.from = append(r.from, network)
	return true
}

// meets is whether the rule is for a packet, and whether it names its address.
func (r rule) meets(p arrival.Packet, reach Reach) (applies arrival.Applies, named bool) {
	if r.protocol == numberTCP && p.Protocol != arrival.TCP || r.protocol == numberUDP && p.Protocol != arrival.UDP {
		return arrival.Never, false
	}
	if !r.anyPort && !slices.ContainsFunc(r.ports, func(s span) bool { return p.PortWithin(s.low, s.high) }) {
		return arrival.Never, false
	}
	applies = arrival.Always
	if r.doubt {
		applies = arrival.Perhaps
	}
	switch {
	case r.anyone, r.near && reach == Near:
		return applies, false
	case slices.ContainsFunc(r.from, func(n netip.Prefix) bool { return n.Contains(p.Source) }),
		slices.ContainsFunc(r.fromRange, func(n [2]netip.Addr) bool { return n[0].Compare(p.Source) <= 0 && p.Source.Compare(n[1]) <= 0 }):
		return applies, true
	}
	return arrival.Never, false
}

// follow is a packet's fate by the rules for any program and those for who. One
// that blocks is heeded before any that allows.
func (rs Rules) follow(p arrival.Packet, reach Reach, who string) (fate arrival.Fate, named bool) {
	var blocks, allows arrival.Applies
	for _, r := range rs.rules {
		if r.who != "" && r.who != who {
			continue
		}
		into := &allows
		if r.blocks {
			into = &blocks
		}
		applies, names := r.meets(p, reach)
		if applies == arrival.Always || *into == arrival.Never {
			*into = applies
		}
		named = named || applies != arrival.Never && names
	}
	if rs.Allows {
		allows = arrival.Always
	}
	switch {
	case blocks == arrival.Always, allows == arrival.Never:
		return arrival.Blocked, named
	case blocks == arrival.Never && allows == arrival.Always:
		return arrival.Accepted, named
	}
	return arrival.Unclear, named
}

// Open is what is open to any program on an interface of the profile.
func (rs Rules) Open(on *arrival.Device, reach Reach) []arrival.Arrival {
	return arrival.Fates([]*arrival.Device{on}, func(p arrival.Packet) (arrival.Fate, bool) { return rs.follow(p, reach, "") })
}

// Programs is what the rules for each program, service, app, interface, or
// address alone change of what is open to any, in order of their names. The
// ports are open while it listens at them.
func (rs Rules) Programs(on *arrival.Device, reach Reach) []Program {
	words := make(map[string][]string)
	for _, r := range rs.rules {
		switch {
		case r.who == "":
		case r.blocks:
			words[r.who] = slices.Clip(words[r.who])
		default:
			words[r.who] = append(words[r.who], r.wordsFrom(reach)...)
		}
	}
	var programs []Program
	for who, stated := range words {
		slices.Sort(stated)
		programs = append(programs, Program{Name: who, Words: slices.Compact(stated), Open: rs.alone(on, reach, who), Shut: rs.shut(on, reach, who)})
	}
	slices.SortFunc(programs, func(a, b Program) int { return strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)) })
	return programs
}

// wordsFrom is the ports the rule states by a word, where it is for connections
// from there.
func (r rule) wordsFrom(reach Reach) []string {
	if r.anyone || r.near && reach == Near {
		return r.words
	}
	return nil
}

// alone is what is open to one program and not to any. One with every port is
// said to have it, whatever else is open.
func (rs Rules) alone(on *arrival.Device, reach Reach, who string) []arrival.Arrival {
	own := func(p arrival.Packet) (arrival.Fate, bool) { return rs.follow(p, reach, who) }
	beyond := func(p arrival.Packet) (arrival.Fate, bool) {
		if open, named := rs.follow(p, reach, ""); open == arrival.Accepted {
			return arrival.Blocked, named
		}
		return own(p)
	}
	open := arrival.Fates([]*arrival.Device{on}, own)
	for i, rest := range arrival.Fates([]*arrival.Device{on}, beyond) {
		if len(open[i].Ports) > 1 || rest.At(arrival.Accepted) == "" {
			open[i] = rest
		}
	}
	return open
}

// shut is what a rule closes to one program that is open to any other, as the
// ports that are accepted for the others.
func (rs Rules) shut(on *arrival.Device, reach Reach, who string) []arrival.Arrival {
	return arrival.Fates([]*arrival.Device{on}, func(p arrival.Packet) (arrival.Fate, bool) {
		others, named := rs.follow(p, reach, "")
		if own, _ := rs.follow(p, reach, who); own == arrival.Blocked {
			return others, named
		}
		return arrival.Blocked, named
	})
}

// Widest names the rules for any program that let in, from other networks,
// connections of a protocol at most ports.
func (rs Rules) Widest() []string {
	var names []string
	for _, r := range rs.rules {
		ports := 0
		for _, s := range r.ports {
			ports += int(s.high) - int(s.low) + 1
		}
		if !r.blocks && r.who == "" && r.anyone && !r.doubt && (r.anyPort || ports > 1<<15) {
			names = append(names, r.name)
		}
	}
	return names
}
