// internal/bsdfilter/bsdfilter_test.go

package bsdfilter

import (
	"math/rand/v2"
	"net/netip"
	"path"
	"slices"
	"strings"
	"testing"

	"github.com/papa0four/orkowatch/internal/arrival"
)

// host is a FreeBSD host with one interface, which its default route leaves by.
var host = []*arrival.Device{{
	Name: "em0", Index: 1, Routed: true,
	Address:   map[arrival.Family]netip.Addr{arrival.IPv4: netip.MustParseAddr("192.0.2.1"), arrival.IPv6: netip.MustParseAddr("2001:db8::1")},
	Addresses: []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8::1")},
}}

// held is what the tables of these tests hold, for both filters, at the top or
// in an anchor.
func held(table string, address netip.Addr) (bool, bool) {
	networks, known := map[string][]string{
		"b": {"198.51.100.7/32"}, "bad": {"198.51.100.7/32"}, "named": {"198.51.100.7/32", "100.64.0.0/10"}, "world": {"0.0.0.0/0"}, "everyone": {"0.0.0.0/0", "::/0"},
		"banned": {"0.0.0.0/0"}, "within": {"0.0.0.0/0"}, "1": {"198.51.100.7/32"}, "2": {"0.0.0.0/0"},
	}[path.Base(table)]
	return slices.ContainsFunc(networks, func(n string) bool { return netip.MustParsePrefix(n).Contains(address) }), known
}

func anyPF() PFHost {
	return PFHost{Since15: true, Groups: map[string][]string{"em0": {"wan"}}, HeldTables: held}
}
func anyIPFW() IPFWHost { return IPFWHost{IPv4: true, IPv6: true, HeldTables: held} }

// listings are rules as FreeBSD 15.1 printed them, whether any can block, and
// the fate of TCP and UDP over IPv4 and then over IPv6 that no rule names, each
// by its first letter. Those of ipfilter, and each marked seen, were held to
// whether a connection was let in.
var listings = []struct {
	name   string
	rules  Rules
	blocks bool
	fates  string
}{
	{"ipfilter, no rules", IPFilter("# empty list for ipfilter(out)\n# empty list for ipfilter(in)\n", "", true), false, "aa aa"},
	{"ipfilter, passing all", IPFilter("pass in all\n", "", true), false, "aa aa"},
	{"ipfilter, blocking but for SSH", IPFilter("pass out all keep state\nblock in all\npass in quick proto tcp from any to any port = 22 keep state\n", "", true), true, "bb bb"},
	{"ipfilter, blocking a port", IPFilter("pass in all\nblock in quick proto tcp from any to any port = 23\n", "", true), true, "aa aa"},
	{"ipfilter, blocking TCP", IPFilter("block in quick proto tcp from any to any\n", "", true), true, "ba ba"},
	{"ipfilter, blocking a network", IPFilter("block in quick from 10.0.0.0/8 to any\n", "", true), true, "aa aa"},
	{"ipfilter, blocking all but a network", IPFilter("block in quick from !10.0.0.0/8 to any\n", "", true), true, "bb bb"},
	{"ipfilter, with groups", IPFilter("block in all head 100\npass in quick proto tcp from any to any group 100\n", "", true), true, "uu uu"},
	{"ipfilter, blocking by default", IPFilter("", "", false), true, "bb bb"},

	{"pf, passing all", PF("pass all flags S/SA keep state\n", anyPF()), false, "aa aa"},
	{"pf, blocking what comes in", PF("block drop in all\npass out all flags S/SA keep state\n", anyPF()), true, "bb bb"},
	{"pf, a ban table", PF("block drop in quick from <b> to any\npass all flags S/SA keep state\n", anyPF()), true, "aa aa"},
	{"pf, a table allowed alone", PF("block drop in quick from ! <b> to any\npass all flags S/SA keep state\n", anyPF()), true, "bb bb"},
	{"pf, IPv4 alone", PF("block drop in inet all\npass out all flags S/SA keep state\n", anyPF()), true, "bb aa"},
	{"pf, IPv6 let in", PF("block drop in all\npass in inet6 all flags S/SA keep state\n", anyPF()), true, "bb aa"},
	{"pf, a network a sample is of", PF("block drop in all\npass in from 203.0.113.0/24 to any flags S/SA keep state\n", anyPF()), true, "bb bb"},
	{"pf, each half of the addresses", PF("block drop in inet from 0.0.0.0/1 to any\npass in inet from 128.0.0.0/1 to any flags S/SA keep state\n", anyPF()), true, "uu aa"},
	{"pf, the last that applies", PF("block drop in all\npass in proto tcp all flags S/SA keep state\n", anyPF()), true, "ab ab"},
	{"pf, quick ends it", PF("block drop in quick all\npass in all flags S/SA keep state\n", anyPF()), true, "bb bb"},
	{"pf, passing over the interface", PF("block drop all\n", PFHost{Skipped: []string{"lo0", "em0"}}), false, "aa aa"},
	{"pf, on another interface", PF("block drop in on ! em0 all\nblock drop in on em1 all\n", anyPF()), false, "aa aa"},
	{"pf, high ports let in", PF("block drop all\npass in proto tcp from any to any port 1024:65535 flags S/SA keep state\n", anyPF()), true, "ab ab"},
	{"pf, options in parentheses", PF("block drop in all\npass in quick on em0 proto tcp from any to (em0) port = 22 flags S/SA keep state (source-track rule, max-src-conn 10, overload <bad> flush global)\n", anyPF()), true, "bb bb"},
	{"pf, a label that looks like a rule", PF("pass in all flags S/SA keep state label \"block in quick all\"\nblock drop out all\n", anyPF()), false, "aa aa"},
	{"pf, tagged", PF("pass in all flags S/SA keep state tag x\nblock drop in all tagged x\n", anyPF()), true, "bb bb"},
	{"pf, not tagged", PF("block drop in all ! tagged x\n", anyPF()), true, "bb bb"},
	{"pf, flags of a packet under way", PF("block drop in proto tcp all flags A/A\n", anyPF()), false, "aa aa"},
	{"pf, by chance", PF("block drop in all probability 20%\n", anyPF()), true, "uu uu"},
	{"pf, a word of a later version", PF("block drop in all something-new 3\n", anyPF()), true, "uu uu"},
	{"pf, anchors", PF("anchor \"f2b/*\" all {\n  anchor \"sshd\" all {\n    block drop in quick inet proto tcp from 198.51.100.9 to any port = 22\n  }\n}\n"+
		"anchor \"in\" in on em0 proto tcp all {\n  block drop quick all\n}\npass all flags S/SA keep state\n", anyPF()), true, "ba ba"},
	{"pf, an anchor with nothing in it", PF("anchor \"f2b/*\" all\npass all flags S/SA keep state\n", anyPF()), false, "aa aa"},

	{"pf, an anchor marked quick", PF("anchor \"x\" quick on em0 all {\n  pass in all\n}\nblock drop in on em0 all\n", anyPF()), true, "aa aa"},
	{"pf, an anchor marked quick that nothing applies in", PF("anchor \"x\" quick all {\n  pass in inet proto udp all\n}\nblock drop in all\n", anyPF()), true, "aa aa"},
	{"pf, the same on 14", PF("anchor \"x\" quick all {\n  pass in inet proto udp all\n}\nblock drop in all\n", PFHost{}), true, "ba bb"},
	{"pf, an anchor in one marked quick", PF("anchor \"x\" quick all {\n  anchor \"y\" all {\n    pass in all\n  }\n  block drop in all\n}\n", anyPF()), true, "aa aa"},
	{"pf, no anchor under a name marked quick", PF("anchor \"x/*\" quick all\nblock drop in all\n", anyPF()), true, "bb bb"},
	{"pf, a table of an anchor", PF("anchor \"f2b/*\" all {\n  anchor \"sshd\" all {\n    block drop in quick proto tcp from <banned> to any port = 22\n    block drop in quick proto udp from <banned> to any\n  }\n}\n", anyPF()), true, "ab aa"},
	{"pf, an anchor for a tag", PF("anchor \"x\" all tagged foo {\n  block drop in all\n}\npass out all\n", anyPF()), true, "aa aa"},
	{"pf, an anchor that tags", PF("anchor \"x\" all tag foo\nblock drop in all tagged foo\n", anyPF()), true, "bb bb"},
	{"pf, match quick on 15", PF("pass in all\nmatch in quick all\nblock drop in all\n", anyPF()), true, "aa aa"},
	{"pf, match quick on 14", PF("pass in all\nmatch in quick all\nblock drop in all\n", PFHost{}), true, "bb bb"},
	{"pf, a table of every address", PF("block drop in from ! <world> to any\n", anyPF()), true, "aa bb"},
	{"pf, blocking a table of every address", PF("block drop in from <world> to any\n", anyPF()), true, "bb aa"},
	{"pf, a table not known", PF("block drop in from <other> to any\n", anyPF()), true, "uu uu"},
	{"pf, putting nothing together", PF("no scrub in on lo0 all\npass all\n", anyPF()), false, "aa aa"},
	{"pf, dropping by default", PF("", PFHost{Drops: true}), true, "bb bb"},
	{"pf, a group", PF("block drop in on wan all\n", anyPF()), true, "bb bb"},
	{"pf, a driver, which is no group", PF("block drop in on em all\n", anyPF()), false, "aa aa"},
	{"pf, to itself", PF("block drop in from any to (self)\n", anyPF()), true, "bb bb"},
	{"pf, for another address", PF("block drop in inet from any to 192.0.2.9\n", anyPF()), false, "aa aa"},
	{"ipfilter, a rule skipped", IPFilter("skip 1 in proto udp from any to any\nblock in all\n", "", true), true, "ba ba"},
	{"ipfilter, two interfaces", IPFilter("block in on em0,em1 all\n", "", true), true, "bb bb"},

	{"ipfw, allowing all", IPFW("00100 allow ip from any to any\n65535 deny ip from any to any\n", anyIPFW()), false, "aa aa"},
	{"ipfw, allowing all past a skip", IPFW("00100 skipto 300 udp from any to any\n00200 allow ip from any to any\n00300 deny ip from any to any\n65535 deny ip from any to any\n", anyIPFW()), true, "ab ab"},
	{"ipfw, the rule skipped to", IPFW("00100 skipto 300 ip from any to any\n00200 allow ip from any to any\n00300 deny tcp from any to any\n00400 allow ip from any to any\n65535 deny ip from any to any\n", anyIPFW()), true, "ba ba"},
	{"ipfw, of type open", IPFW("00100 allow ip from any to any via lo0\n00200 deny ip from any to 127.0.0.0/8\n00300 deny ip from 127.0.0.0/8 to any\n65000 allow ip from any to any\n65535 deny ip from any to any\n", anyIPFW()), true, "aa aa"},
	{"ipfw, allowing SSH", IPFW("00100 allow ip from any to any via lo0\n00200 check-state :default\n00300 allow tcp from me to any setup keep-state :default\n00400 allow tcp from any to me 22,80,8000-8100 in setup keep-state :default\n65535 deny ip from any to any\n", anyIPFW()), true, "bb bb"},
	{"ipfw, IPv6 not filtered", IPFW("00100 allow ip from any to any out\n65535 deny ip from any to any\n", IPFWHost{IPv4: true}), true, "bb aa"},
	{"ipfw, counting", IPFW("00100 count ip from any to any\n65535 allow ip from any to any\n", anyIPFW()), false, "aa aa"},
	{"ipfw, one of two", IPFW("00100 allow { tcp or udp } from any to { 192.0.2.1 or 192.0.2.9 } // a comment\n65535 deny ip from any to any\n", anyIPFW()), true, "aa bb"},
	{"ipfw, not a network", IPFW("00100 deny ip from not 10.0.0.0/8 to any in recv em0\n65535 allow ip from any to any\n", anyIPFW()), true, "bb bb"},
	{"ipfw, every interface but some", IPFW("00100 deny ip from any to any via em[!1-9]\n65535 allow ip from any to any\n", anyIPFW()), true, "bb bb"},
	{"ipfw, not a port", IPFW("00100 deny udp from any to me not 53\n65535 allow ip from any to any\n", anyIPFW()), true, "ab ab"},
	{"ipfw, call and return", IPFW("00100 call 500 tcp from any to any\n00200 deny ip from any to any\n00500 count ip from any to any\n00600 return ip from any to any\n65535 allow ip from any to any\n", anyIPFW()), true, "bb bb"},
	{"ipfw, calling round", IPFW("00100 call 100 ip from any to any\n65535 allow ip from any to any\n", anyIPFW()), false, "uu uu"},
	{"ipfw, by chance", IPFW("00100 prob 0.500000 deny ip from any to any\n65535 allow ip from any to any\n", anyIPFW()), true, "uu uu"},
	{"ipfw, put together first", IPFW("00100 reass ip from any to any in\n65535 deny ip from any to any\n", anyIPFW()), true, "bb bb"},
	{"ipfw, never back", IPFW("00100 count ip from any to any\n00300 skipto 100 ip from any to any\n00400 allow ip from any to any\n65535 deny ip from any to any\n", anyIPFW()), false, "aa aa"},
	{"ipfw, a table of every address", IPFW("00100 deny ip from not table(2) to any\n65535 allow ip from any to any\n", anyIPFW()), true, "aa bb"},
	{"ipfw, IPv6 alone", IPFW("65535 deny ip from any to any\n", IPFWHost{IPv6: true}), true, "aa bb"},
	{"ipfw, handed to nat", IPFW("00100 nat 1 ip from any to any in\n65535 allow ip from any to any\n", anyIPFW()), true, "uu uu"},
	{"ipfw, accepting by default", IPFW("00100 deny tcp from any to any 22\n", IPFWHost{IPv4: true, IPv6: true, Accepts: true}), true, "aa aa"},
}

func TestListings(t *testing.T) {
	for _, l := range listings {
		var fates strings.Builder
		for i, a := range arrival.Fates(host, l.rules.Follow) {
			if i == 2 {
				fates.WriteByte(' ')
			}
			fates.WriteString(a.Fate.String()[:1])
		}
		blocks := arrival.Any(host, l.rules.Blocks)
		if fates.String() != l.fates || blocks != l.blocks {
			t.Errorf("%s: %q, blocks %t, want %q and %t", l.name, fates.String(), blocks, l.fates, l.blocks)
		}
	}
}

// A rule with a word that is not known is named as it was printed, and one
// whose words are known is not, though what it does may depend on chance.
func TestUnread(t *testing.T) {
	for name, tc := range map[string]struct {
		rules Rules
		want  []string
	}{
		"pf":       {PF("block drop in all probability 20%\nanchor \"a\" all {\n  block drop in all something-new 3\n}\nsomething-newer in all\n", anyPF()), []string{"block drop in all something-new 3", "something-newer in all"}},
		"ipfilter": {IPFilter("block in all with short\nblock in from pool/13 to any\n", "", true), []string{"block in from pool/13 to any"}},
		"ipfw":     {IPFW("00100 prob 0.5 deny ip from any to any\n00200 nat 1 ip from any to any\n00300 allow ip from any to any something-new\n", anyIPFW()), []string{"00200 nat 1 ip from any to any", "00300 allow ip from any to any something-new"}},
	} {
		if got := tc.rules.Unread(); !slices.Equal(got, tc.want) {
			t.Errorf("%s: %q, want %q", name, got, tc.want)
		}
	}
}

// The ports OpenBSD's pf treats alike, where a rule sends packets on by how far
// their port is into a range, where one can put them in another routing domain,
// and where pfctl prints the rules of an anchor in place of those it follows.
func TestOpenBSDPorts(t *testing.T) {
	for name, tc := range map[string]struct {
		rules, want string
	}{
		"sent on, then blocked by where to": {"pass all flags S/SA\nmatch in inet proto tcp from any to any port 1000:1999 rdr-to 192.0.2.1 port 3000:3999\nblock drop in proto tcp from any to any port 3500:3599\n",
			"1-999 accepted, 1000-1499 redirected, 1500-1599 blocked, 1600-1999 redirected, 2000-3499 accepted, 3500-3599 blocked, 3600-65535 accepted"},
		"sent on in turns": {"pass all flags S/SA\nmatch in inet proto tcp from any to any port 10:15 rdr-to 192.0.2.1 port 80:82\nblock drop in proto tcp from any to any port = 81\n",
			"1-9 accepted, 10 redirected, 11 blocked, 12-13 redirected, 14 blocked, 15 redirected, 16-80 accepted, 81 blocked, 82-65535 accepted"},
		"by another table of routes": {"pass all flags S/SA\npass in proto tcp from any to any port = 22 flags S/SA rtable 1\n", "1-21 accepted, 22 unclear, 23-65535 accepted"},
		"rules in place of others":   {"pass all flags S/SA\nanchor \"t/*\" all {\n  block drop in all\n}\n", "1-65535 unclear"},
	} {
		var ports []string
		for _, r := range arrival.Fates(host, PF(tc.rules, PFHost{OpenBSD: true}).Follow)[0].Ports {
			ports = append(ports, r.String()+" "+r.Fate.String())
		}
		if got := strings.Join(ports, ", "); got != tc.want {
			t.Errorf("%s: %s, want %s", name, got, tc.want)
		}
	}
}

// Whether rules can send a new connection to loopback, where a service that
// listens on it alone is then reached, by how each filter prints them. A
// connection to each marked seen was opened from another host, on OpenBSD 8.0
// and FreeBSD 15.1.
func TestToLoopback(t *testing.T) {
	openBSD, skipped := PFHost{OpenBSD: true, HeldTables: held}, PFHost{OpenBSD: true, HeldTables: held, Skipped: []string{"em0"}}
	translated := func(rules string) Rules {
		return PF("pass all flags S/SA keep state\n", PFHost{Translations: rules, HeldTables: held})
	}
	const passing = "pass in inet proto tcp from any to any port = 80 flags S/SA "
	for name, tc := range map[string]struct {
		rules Rules
		want  bool
	}{
		"pf, none":                           {PF("pass all flags S/SA\n", openBSD), false},
		"pf, to loopback, seen":              {PF(passing+"rdr-to 127.0.0.1 port 9001\n", openBSD), true},
		"pf, to loopback over IPv6, seen":    {PF("match in on em0 inet6 proto tcp from any to any port = 80 rdr-to ::1 port 9001\n", openBSD), true},
		"pf, handed to a socket there, seen": {PF(passing+"divert-to 127.0.0.1 port 9001\n", openBSD), true},
		"pf, to an interface's address":      {PF(passing+"rdr-to (lo0) round-robin\n", openBSD), true},
		"pf, to a table":                     {PF(passing+"rdr-to <__automatic_67f2bfd8_0> round-robin\n", openBSD), true},
		"pf, to a program":                   {PF("pass in inet all flags S/SA scrub (reassemble tcp) divert-packet port 700\n", openBSD), true},
		"pf, to another host":                {PF(passing+"rdr-to 198.51.100.9 port 3000:3999\n", openBSD), false},
		"pf, by another router":              {PF(passing+"route-to 192.0.2.9\n", openBSD), false},
		"pf, on the way out":                 {PF("pass out inet proto tcp all flags S/SA rdr-to 127.0.0.1\n", openBSD), false},
		"pf, in an anchor":                   {PF("anchor \"relayd/*\" all {\n  anchor \"www\" all {\n    "+passing+"rdr-to 127.0.0.1 port 9001\n  }\n}\n", openBSD), true},
		"pf, on an interface passed over":    {PF(passing+"rdr-to 127.0.0.1 port 9001\n", skipped), false},
		"pf of FreeBSD, to loopback, seen":   {translated("rdr on em0 inet proto tcp from any to any port = http -> 127.0.0.1 port 9001\n"), true},
		"pf of FreeBSD, to one of several":   {translated("rdr on em0 inet proto udp from ! 198.51.100.7 to 192.0.2.1 port = 53 tag X -> { 198.51.100.8, 198.51.100.9 } round-robin sticky-address\n"), true},
		"pf of FreeBSD, to another host":     {translated("rdr on em0 inet proto tcp from any to (em0) port 1000:1999 -> 198.51.100.9 port 3000:3999\nnat on em0 inet from 10.0.0.0/8 to any -> (em0) round-robin\nbinat on em0 inet from 198.51.100.5 to any -> 192.0.2.7\n"), false},
		"pf of FreeBSD, in an anchor":        {translated("rdr-anchor \"f/*\" all {\n  nat-anchor \"one\" all {\n    rdr on em0 inet proto tcp from any to any port = 80 -> 127.0.0.1 port 9001\n  }\n}\n"), true},
		"ipfw, to loopback, seen":            {IPFW("00100 fwd 127.0.0.1,9001 tcp from any to me 80 in\n00200 allow ip from any to any\n", anyIPFW()), true},
		"ipfw, to loopback over IPv6, seen":  {IPFW("00100 fwd ::1,9001 tcp from any to me6 80 in\n00200 allow ip from any to any\n", anyIPFW()), true},
		"ipfw, to where a table says":        {IPFW("00100 fwd tablearg tcp from table(1) to any\n", anyIPFW()), true},
		"ipfw, translated, seen":             {IPFW("00100 nat 1 ip from any to any\n00200 allow ip from any to any\n", anyIPFW()), true},
		"ipfw, to another host":              {IPFW("00100 fwd 198.51.100.9 udp from any to me 53\n00200 allow ip from any to any\n", anyIPFW()), false},
		"ipfw, turned off":                   {IPFW("00100 fwd 127.0.0.1,9001 tcp from any to me 80 in\n", IPFWHost{}), false},
		"ipfilter, to loopback":              {IPFilter("pass in all\n", "List of active MAP/Redirect filters:\nrdr em0 0/0 port 80 -> 127.0.0.1/32 port 9001 tcp\n", true), true},
		"ipfilter, to another host":          {IPFilter("pass in all\n", "List of active MAP/Redirect filters:\nmap em0 10.0.0.0/8 -> 0/32\nrdr em0 from 0/0 to 192.0.2.1/32 port = 82 -> 198.51.100.9/32 port 5 tcp/udp\n", true), false},
	} {
		if got := arrival.Any(host, tc.rules.ToLoopback); got != tc.want {
			t.Errorf("%s: %t, want %t", name, got, tc.want)
		}
	}
}

// One filter that blocks is enough, one that is unclear leaves what the others
// let in unclear, and one that sends a packet elsewhere has it go there where the
// others let it in.
func TestThrough(t *testing.T) {
	open, closed, unclear := PF("pass all\n", anyPF()), PF("block drop all\n", anyPF()), PF("block drop all probability 20%\n", anyPF())
	sent := PF("pass all\npass in all route-to 192.0.2.9\n", anyPF())
	for _, tc := range []struct {
		want    arrival.Fate
		filters []Rules
	}{
		{arrival.Accepted, []Rules{open, open}},
		{arrival.Blocked, []Rules{unclear, open, closed}},
		{arrival.Unclear, []Rules{open, unclear}},
		{arrival.Redirected, []Rules{open, sent, open}},
		{arrival.Blocked, []Rules{sent, closed}},
		{arrival.Unclear, []Rules{sent, unclear}},
		{arrival.Unclear, []Rules{unclear, sent}},
	} {
		for _, a := range arrival.Fates(host, func(p arrival.Packet) (arrival.Fate, bool) { return Through(tc.filters, p) }) {
			if got := a.Ports[0].Fate; got != tc.want {
				t.Errorf("%s: %s, want %s", a, got, tc.want)
			}
		}
	}
}

// A listing damaged anywhere is read to some answer, and never past its end.
func TestDamagedListings(t *testing.T) {
	random := rand.New(rand.NewPCG(5, 6)) // #nosec G404 -- damage to test with, not a secret
	whole := "block return in quick on ! em0 inet proto tcp from ! <b> to (em0) port 8000:8100 flags S/SA keep state (max 3) label \"a b\"\n" +
		"anchor \"x\" all {\n pass in from any port > 1023 to ! 10.0.0.0/8 tag y\n}\n" +
		"00100 prob 0.5 skipto 300 log logamount 5 { tcp or not udp } from not table(1) 1-5 to me,10.0.0.1 not 22,80-90 in { recv em0 or not via lo0 } limit src-addr 2 :default\n00300 call 100 ip from any to any\n"
	const junk = " \n{}()<>!,-:\"0a"
	for range 2000 {
		data := []byte(whole)
		for range 1 + random.IntN(6) {
			at := random.IntN(len(data))
			if random.IntN(3) == 0 {
				data = data[:at+1]
			} else {
				data[at] = junk[random.IntN(len(junk))]
			}
		}
		for _, rules := range []Rules{PF(string(data), anyPF()), IPFilter(string(data), "", true), IPFW(string(data), anyIPFW())} {
			arrival.Any(host, rules.Blocks)
			arrival.Fates(host, rules.Follow)
		}
	}
}
