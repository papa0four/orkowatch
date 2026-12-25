// internal/bsdfilter/kernel_openbsd_test.go

package bsdfilter

import (
	"math/rand/v2"
	"os"
	"testing"
)

const (
	// deviceGroup is the group the interface of the cable is in.
	deviceGroup = "pair"

	// pfAlone clears what a rule set left in the anchor t, which pfctl lists in
	// place of those under it. OpenBSD has no other filter to turn off.
	// pfAhead has pf pass over the other end of the cable, whose rules it
	// would be too.
	pfAlone = "pfctl -a t -F rules >/dev/null 2>&1 || true"
	pfAhead = "set skip on pair9\n"
)

var filterTests = map[string]filterTest{"pf": {append(fixedPF, fixedOpenBSD...), randomPF, loadPF}}

// TestKernel runs the comparisons across two routing domains.
func TestKernel(t *testing.T) {
	if os.Getenv(roleVariable) != "" || os.Getenv(requiredVariable) == "" {
		t.Skip("run only where " + requiredVariable + " is set, and not at one end")
	}
	// Each end is told the other's address on the cable, since a rule set that
	// blocks everything blocks asking for it too.
	if out, err := shell(`ifconfig pair8 create; ifconfig pair9 create rdomain 9; ifconfig pair8 patch pair9; ifconfig lo9 rdomain 9 127.0.0.1/8 up
		ifconfig pair8 lladdr 02:00:00:00:00:01; ifconfig pair9 lladdr 02:00:00:00:00:02
		ifconfig pair8 inet 192.0.2.1/24 up; ifconfig pair8 inet6 2001:db8::1/64 up
		ifconfig pair9 inet 192.0.2.2/24 up; ifconfig pair9 inet6 2001:db8::2/64 up
		sleep 3
		arp -s 192.0.2.2 02:00:00:00:00:02; ndp -s 2001:db8::2 02:00:00:00:00:02
		route -T9 exec arp -s 192.0.2.1 02:00:00:00:00:01; route -T9 exec ndp -s 2001:db8::1 02:00:00:00:00:01`); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	t.Cleanup(func() {
		if out, err := shell("pfctl -f /etc/pf.conf; ifconfig pair8 destroy; ifconfig pair9 destroy; ifconfig lo9 destroy"); err != nil {
			t.Logf("%v %s", err, out)
		}
	})
	run(t, nil, []string{"route", "-T9", "exec"}, "pair8")
}

// randomTranslations gives none, since OpenBSD's pf has none that come first.
func randomTranslations(*rand.Rand) string { return "" }

// randomRedirect is a rule that filters and sends packets elsewhere.
func randomRedirect(r *rand.Rand) string {
	return pick(r, "pass in", "pass in quick", "match in", "match in quick") + randomEnds(r, " rdr-to ")
}

// fixedOpenBSD are rule sets of forms only OpenBSD's pf reads, or follows as it
// does.
var fixedOpenBSD = []string{
	"block return\npass\nblock return in on ! lo0 proto tcp to port 6000:6010\nblock return out log proto { tcp udp } user _pbuild",
	"block in on any",
	"block in on rdomain 0",
	"block in on ! rdomain 0",
	"block in on rdomain 9",
	"block in received-on GROUP",
	"block in ! received-on GROUP",
	"block in proto tcp from 10.0.0.1 - 10.0.0.9",
	"block in from ! 10.0.0.1 - 10.0.0.9",
	"block in from { 10.0.0.1 10.0.0.2 10.0.0.3 10.0.0.4 10.0.0.5 10.0.0.6 10.0.0.7 }",
	"block in inet proto icmp icmp-type echoreq code 0",
	"block in\npass in max-pkt-rate 10000/10",
	"state limiter few id 1 limit 10000\nsource limiter each id 2 entries 100 limit 10000\nblock in\npass in proto tcp state limiter few\npass in proto udp source limiter each (no-match)",
	"pass in set (prio 5, tos 0x10)\nmatch in all scrub (no-df max-mss 1440)",
	"block in\npass in proto tcp to port 22 synproxy state",
	"block in\npass in proto tcp keep state (max 10000, source-track rule, max-src-conn-rate 10000/10)",
	"pass\npass in inet proto tcp to port 22 route-to 192.0.2.9",
	"pass\npass in inet proto tcp to port 22 rdr-to 198.51.100.9",
	"pass\npass in inet proto udp to port 22 divert-to 127.0.0.1 port 9",
	"pass\npass in inet6 af-to inet from 192.0.2.1 # " + notListening,
	"match in inet proto tcp to port 22 rdr-to 192.0.2.1 port 80\nblock in inet proto udp",
	"pass in no state\nmatch in inet proto tcp to port 22 rdr-to 198.51.100.9",
	"pass in\nmatch in inet proto tcp to port 22 rdr-to 192.0.2.1 port 80\nblock in inet proto tcp to port 22",
	"pass in\nmatch in inet proto udp to port 1:100 rdr-to 192.0.2.1 port 1000:1099\nblock in inet proto udp to port 1052:1100",
	"pass\npass in inet proto udp to port 22 rdr-to 198.51.100.9\npass in inet proto udp to port 22",
	"anchor \"q\" quick {\n pass in\n anchor \"r\" {\n  block in proto tcp\n }\n}\nblock in",
	"anchor \"q\" quick {\n anchor \"r\" {\n  pass in proto tcp\n }\n pass in proto udp\n}\nblock in",
	"anchor \"t/*\" quick\nblock in" + withinAnchor + "pass in proto tcp",
	"anchor {\n block in from any to 192.0.2.1\n}",
}
