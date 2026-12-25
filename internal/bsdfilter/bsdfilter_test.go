// internal/bsdfilter/bsdfilter_test.go

package bsdfilter

import (
	"math/rand/v2"
	"net/netip"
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
	{"ipfilter, no rules", IPFilter("# empty list for ipfilter(out)\n# empty list for ipfilter(in)\n", true), false, "aa aa"},
	{"ipfilter, passing all", IPFilter("pass in all\n", true), false, "aa aa"},
	{"ipfilter, blocking but for SSH", IPFilter("pass out all keep state\nblock in all\npass in quick proto tcp from any to any port = 22 keep state\n", true), true, "bb bb"},
	{"ipfilter, blocking a port", IPFilter("pass in all\nblock in quick proto tcp from any to any port = 23\n", true), true, "aa aa"},
	{"ipfilter, blocking TCP", IPFilter("block in quick proto tcp from any to any\n", true), true, "ba ba"},
	{"ipfilter, blocking a network", IPFilter("block in quick from 10.0.0.0/8 to any\n", true), true, "aa aa"},
	{"ipfilter, blocking all but a network", IPFilter("block in quick from !10.0.0.0/8 to any\n", true), true, "bb bb"},
	{"ipfilter, with groups", IPFilter("block in all head 100\npass in quick proto tcp from any to any group 100\n", true), true, "uu uu"},
	{"ipfilter, blocking by default", IPFilter("", false), true, "bb bb"},

	{"pf, passing all", PF("pass all flags S/SA keep state\n", nil), false, "aa aa"},
	{"pf, blocking what comes in", PF("block drop in all\npass out all flags S/SA keep state\n", nil), true, "bb bb"},
	{"pf, a ban table", PF("block drop in quick from <b> to any\npass all flags S/SA keep state\n", nil), true, "aa aa"},
	{"pf, a table allowed alone", PF("block drop in quick from ! <b> to any\npass all flags S/SA keep state\n", nil), true, "bb bb"},
	{"pf, IPv4 alone", PF("block drop in inet all\npass out all flags S/SA keep state\n", nil), true, "bb aa"},
	{"pf, IPv6 let in", PF("block drop in all\npass in inet6 all flags S/SA keep state\n", nil), true, "bb aa"},
	{"pf, a network a sample is of", PF("block drop in all\npass in from 203.0.113.0/24 to any flags S/SA keep state\n", nil), true, "bb bb"},
	{"pf, each half of the addresses", PF("block drop in inet from 0.0.0.0/1 to any\npass in inet from 128.0.0.0/1 to any flags S/SA keep state\n", nil), true, "uu aa"},
	{"pf, the last that applies", PF("block drop in all\npass in proto tcp all flags S/SA keep state\n", nil), true, "ab ab"},
	{"pf, quick ends it", PF("block drop in quick all\npass in all flags S/SA keep state\n", nil), true, "bb bb"},
	{"pf, passing over the interface", PF("block drop all\n", []string{"lo0", "em0"}), true, "aa aa"},
	{"pf, on another interface", PF("block drop in on ! em0 all\nblock drop in on em1 all\n", nil), true, "aa aa"},
	{"pf, high ports let in", PF("block drop all\npass in proto tcp from any to any port 1024:65535 flags S/SA keep state\n", nil), true, "bb bb"},
	{"pf, options in parentheses", PF("block drop in all\npass in quick on em0 proto tcp from any to (em0) port = 22 flags S/SA keep state (source-track rule, max-src-conn 10, overload <bad> flush global)\n", nil), true, "bb bb"},
	{"pf, a label that looks like a rule", PF("pass in all flags S/SA keep state label \"block in quick all\"\nblock drop out all\n", nil), false, "aa aa"},
	{"pf, tagged", PF("pass in all flags S/SA keep state tag x\nblock drop in all tagged x\n", nil), true, "bb bb"},
	{"pf, not tagged", PF("block drop in all ! tagged x\n", nil), true, "bb bb"},
	{"pf, flags of a packet under way", PF("block drop in proto tcp all flags A/A\n", nil), true, "aa aa"},
	{"pf, by chance", PF("block drop in all probability 20%\n", nil), true, "uu uu"},
	{"pf, a word of a later version", PF("block drop in all something-new 3\n", nil), true, "uu uu"},
	{"pf, anchors", PF("anchor \"f2b/*\" all {\n  anchor \"sshd\" all {\n    block drop in quick inet proto tcp from 198.51.100.9 to any port = 22\n  }\n}\n"+
		"anchor \"in\" in on em0 proto tcp all {\n  block drop quick all\n}\npass all flags S/SA keep state\n", nil), true, "ba ba"},
	{"pf, an anchor with nothing in it", PF("anchor \"f2b/*\" all\npass all flags S/SA keep state\n", nil), false, "aa aa"},

	{"ipfw, allowing all", IPFW("00100 allow ip from any to any\n65535 deny ip from any to any\n", true), false, "aa aa"},
	{"ipfw, allowing all past a skip", IPFW("00100 skipto 300 udp from any to any\n00200 allow ip from any to any\n00300 deny ip from any to any\n65535 deny ip from any to any\n", true), true, "ab ab"},
	{"ipfw, the rule skipped to", IPFW("00100 skipto 300 ip from any to any\n00200 allow ip from any to any\n00300 deny tcp from any to any\n00400 allow ip from any to any\n65535 deny ip from any to any\n", true), true, "ba ba"},
	{"ipfw, of type open", IPFW("00100 allow ip from any to any via lo0\n00200 deny ip from any to 127.0.0.0/8\n00300 deny ip from 127.0.0.0/8 to any\n65000 allow ip from any to any\n65535 deny ip from any to any\n", true), true, "aa aa"},
	{"ipfw, allowing SSH", IPFW("00100 allow ip from any to any via lo0\n00200 check-state :default\n00300 allow tcp from me to any setup keep-state :default\n00400 allow tcp from any to me 22,80,8000-8100 in setup keep-state :default\n65535 deny ip from any to any\n", true), true, "bb bb"},
	{"ipfw, IPv6 not filtered", IPFW("00100 allow ip from any to any out\n65535 deny ip from any to any\n", false), true, "bb aa"},
	{"ipfw, counting", IPFW("00100 count ip from any to any\n65535 allow ip from any to any\n", true), false, "aa aa"},
	{"ipfw, one of two", IPFW("00100 allow { tcp or udp } from any to { 192.0.2.1 or 192.0.2.9 } // a comment\n65535 deny ip from any to any\n", true), true, "aa bb"},
	{"ipfw, not a network", IPFW("00100 deny ip from not 10.0.0.0/8 to any in recv em0\n65535 allow ip from any to any\n", true), true, "bb bb"},
	{"ipfw, not a port", IPFW("00100 deny udp from any to me not 53\n65535 allow ip from any to any\n", true), true, "ab ab"},
	{"ipfw, call and return", IPFW("00100 call 500 tcp from any to any\n00200 deny ip from any to any\n00500 count ip from any to any\n00600 return ip from any to any\n65535 allow ip from any to any\n", true), true, "bb bb"},
	{"ipfw, calling round", IPFW("00100 call 100 ip from any to any\n65535 allow ip from any to any\n", true), false, "uu uu"},
	{"ipfw, by chance", IPFW("00100 prob 0.500000 deny ip from any to any\n65535 allow ip from any to any\n", true), true, "uu uu"},
	{"ipfw, handed to nat", IPFW("00100 nat 1 ip from any to any in\n65535 allow ip from any to any\n", true), true, "uu uu"},
	{"ipfw, a listing cut short", IPFW("00100 allow tcp from any to any 22\n", true), false, "uu uu"},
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
		if fates.String() != l.fates || l.rules.Blocks() != l.blocks {
			t.Errorf("%s: %q, blocks %t, want %q and %t", l.name, fates.String(), l.rules.Blocks(), l.fates, l.blocks)
		}
	}
}

// One filter that blocks is enough, and one that is unclear leaves what the
// others let in unclear.
func TestThrough(t *testing.T) {
	open, closed, unclear := PF("pass all\n", nil), PF("block drop all\n", nil), PF("block drop all probability 20%\n", nil)
	for want, filters := range map[arrival.Fate][]Rules{
		arrival.Accepted: {open, open},
		arrival.Blocked:  {unclear, open, closed},
		arrival.Unclear:  {open, unclear},
	} {
		for _, a := range arrival.Fates(host, func(p arrival.Packet) (arrival.Fate, bool) { return Through(filters, p) }) {
			if a.Fate != want {
				t.Errorf("%s: %s, want %s", a, a.Fate, want)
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
		for _, rules := range []Rules{PF(string(data), nil), IPFilter(string(data), true), IPFW(string(data), true)} {
			rules.Blocks()
			arrival.Fates(host, rules.Follow)
		}
	}
}
