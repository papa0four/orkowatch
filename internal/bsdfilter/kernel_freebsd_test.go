// internal/bsdfilter/kernel_freebsd_test.go

package bsdfilter

import (
	"context"
	"fmt"
	"math/rand/v2"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

const (
	// deviceGroup is the group the interface of the cable is in.
	deviceGroup = "epair"

	// pfAlone turns off the other filter, and pfAhead is what is loaded before
	// any rule.
	pfAlone = "sysctl net.inet.ip.fw.enable=0 net.inet6.ip6.fw.enable=0 >/dev/null"
	pfAhead = ""
)

var filterTests = map[string]filterTest{
	"pf":   {append(fixedPF, fixedFreeBSD...), randomPF, loadPF},
	"ipfw": {fixedIPFW, randomIPFW, loadIPFW},
}

// randomTranslations are rules that send packets elsewhere before others filter
// them.
func randomTranslations(r *rand.Rand) string {
	var b strings.Builder
	for range r.IntN(3) {
		if r.IntN(5) == 0 {
			b.WriteString("no rdr on DEV proto " + pick(r, "tcp", "udp") + " to port " + pick(r, "22", "53", "1:60") + "\n")
			continue
		}
		b.WriteString("rdr " + pick(r, "", "", "pass ") + pick(r, "on DEV", "on DEV", "on ! lo0", "on lo0") + randomEnds(r, " -> "))
	}
	return b.String()
}

// randomRedirect is one that filters and sends elsewhere, which pf refuses
// before FreeBSD 15.
func randomRedirect(r *rand.Rand) string {
	if !since15() {
		return ""
	}
	return pick(r, "pass in", "pass in quick", "match in") + randomEnds(r, " rdr-to ")
}

func since15() bool {
	release, err := number("kern.osreldate")
	return err == nil && release >= freebsd15
}

// fixedFreeBSD are rule sets of forms only FreeBSD's pf reads.
var fixedFreeBSD = []string{
	"scrub in all\nantispoof quick for DEV\npass",
	"no scrub in on lo0 all\npass",
	"block in on any # since 15",
	"rdr on DEV inet proto tcp to port 22 -> 192.0.2.1 port 80\nblock in\npass in proto tcp to port 80",
	"rdr pass on DEV inet proto tcp to port 22 -> 192.0.2.1 port 80\nblock in",
	"rdr pass on DEV inet proto tcp to port 22 -> 192.0.2.1 port 22\nblock in",
	"rdr on DEV inet proto udp to port 1:100 -> 192.0.2.1 port 1000\npass in no state",
	"no rdr on DEV proto tcp to port 22\nrdr on DEV inet proto tcp to port 1:100 -> 198.51.100.9\npass",
	"rdr on DEV inet proto tcp to port 22 tag sent -> 192.0.2.1 port 80\nblock in\npass in tagged sent",
	"binat on DEV inet from 198.51.100.9 to any -> 192.0.2.1\npass",
	"binat on DEV inet proto tcp from 198.51.100.9 to 10.0.0.0/8 -> 192.0.2.1\npass",
	"nat on DEV inet from 10.0.0.0/8 to any -> (DEV)\npass",
	"rdr-anchor \"r/*\"\nnat-anchor \"r/*\"\npass",
	"pass\npass in inet proto tcp to port 22 rdr-to 198.51.100.9 # since 15",
	"match in inet proto tcp to port 22 rdr-to 192.0.2.1 port 80 # since 15",
	"match in inet proto udp to port 22 rdr-to 192.0.2.1 port 80\nblock in inet proto udp to port 80 # since 15",
	"pass\npass in inet proto udp to port 22 rdr-to 198.51.100.9\npass in inet proto udp to port 22 # since 15",
}

// TestKernel runs the comparisons below in a jail.
func TestKernel(t *testing.T) {
	if os.Getenv(roleVariable) != "" || os.Getenv(requiredVariable) == "" {
		t.Skip("run only where " + requiredVariable + " is set, and not in the jail")
	}
	// ipfw denies everything once it is loaded, the host's own traffic too, so
	// it is turned off there at once. A jail has a switch of its own.
	if out, err := shell(`for m in if_epair pf; do kldstat -q -m $m || kldload $m; done
		kldstat -q -m ipfw || { kldload ipfw; sysctl net.inet.ip.fw.enable=0 net.inet6.ip6.fw.enable=0; }
		jail -c name=owatchhere vnet persist; jail -c name=owatchfar vnet persist`); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	near, err := shell("ifconfig epair create")
	if err != nil {
		t.Fatalf("%v %s", err, near)
	}
	t.Cleanup(func() {
		// The cable goes with the jails that hold its ends.
		if out, err := shell("jail -r owatchhere owatchfar"); err != nil {
			t.Logf("%v %s", err, out)
		}
	})
	far := strings.TrimSuffix(near, "a") + "b"
	// Each end is told the other's address on the cable, since a rule set that
	// blocks everything blocks asking for it too.
	if out, err := shell(fmt.Sprintf(`
		ifconfig %[1]s vnet owatchhere; ifconfig %[2]s vnet owatchfar
		jexec owatchhere sh -ec 'ifconfig lo0 up; ifconfig %[1]s ether 02:00:00:00:00:01; ifconfig %[1]s inet 192.0.2.1/24 up; ifconfig %[1]s inet6 2001:db8::1/64 no_dad -ifdisabled
			sysctl net.inet.ip.fw.enable=0; sysctl net.inet6.ip6.fw.enable=0'
		jexec owatchfar sh -ec 'ifconfig lo0 up; ifconfig %[2]s ether 02:00:00:00:00:02; ifconfig %[2]s inet 192.0.2.2/24 up; ifconfig %[2]s inet6 2001:db8::2/64 no_dad -ifdisabled
			sysctl net.inet.ip.fw.enable=0; sysctl net.inet6.ip6.fw.enable=0'
		sleep 1
		jexec owatchhere sh -ec 'arp -s 192.0.2.2 02:00:00:00:00:02; ndp -s 2001:db8::2 02:00:00:00:00:02; route add default 192.0.2.2; route -6 add default 2001:db8::2'
		jexec owatchfar sh -ec 'arp -s 192.0.2.1 02:00:00:00:00:01; ndp -s 2001:db8::1 02:00:00:00:00:01'`, near, far)); err != nil {
		t.Fatalf("%v %s", err, out)
	}

	// A jail starts at the root of the files and not where this one is.
	run(t, []string{"jexec", "owatchhere"}, []string{"jexec", "owatchfar"}, near)
}

// loadIPFW loads rules into ipfw, each a line of its own, and reads them back
// as it prints them. A line it refuses is left out, and so is one it asks a
// name server about, as it does for an address of the other family. What the
// host answers is let out, as loadPF does.
func loadIPFW(t *testing.T, rules string) (recording, error) {
	t.Helper()
	on := func(family string) string {
		if strings.Contains(rules, "# no "+family) {
			return "0"
		}
		return "1"
	}
	run := func(args ...string) error {
		// A name server that is asked and not reached answers in minutes.
		ctx, stop := context.WithTimeout(context.Background(), time.Second)
		defer stop()
		return exec.CommandContext(ctx, "ipfw", append([]string{"-q"}, args...)...).Run() // #nosec G204 -- a rule this file states
	}
	if out, err := shell("pfctl -d 2>/dev/null || true; ipfw -q -f flush; ipfw -q table 1 create 2>/dev/null || true; ipfw -q table 1 flush; ipfw -q table 1 add 198.51.100.7; ipfw -q table 2 create 2>/dev/null || true; ipfw -q table 2 flush; ipfw -q table 2 add 0.0.0.0/0; ipfw -q add 50 allow ip from any to any out"); err != nil {
		return recording{}, fmt.Errorf("%w %.300s", err, out)
	}
	for line := range strings.Lines(rules) {
		if line = strings.TrimSpace(line); line != "" && !strings.HasPrefix(line, "#") {
			if err := run(strings.Fields(line)...); err != nil && testing.Verbose() {
				t.Logf("left out: %s: %v", line, err)
			}
		}
	}
	if out, err := shell("sysctl net.inet.ip.fw.enable=" + on("ipv4") + " net.inet6.ip6.fw.enable=" + on("ipv6") + " >/dev/null"); err != nil {
		return recording{}, fmt.Errorf("%w %.300s", err, out)
	}
	listing, err := exec.Command("ipfw", "list").Output()
	if err != nil {
		t.Fatal(err)
	}
	of, err := ipfwHost(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return recording{Filter: "ipfw", Listing: string(listing), IPv4: of.IPv4, IPv6: of.IPv6, tables: of.HeldTables}, nil
}

var fixedIPFW = []string{
	"add 65000 allow ip from any to any",
	"add 100 allow ip from any to any via lo0\nadd 200 check-state\nadd 300 allow tcp from me to any setup keep-state\nadd 400 allow tcp from any to me 22 in setup keep-state",
	"add 100 deny ip from table(1) to me\nadd 65000 allow ip from any to any",
	"# no ipv6\nadd 100 deny ip from any to any",
	"add 100 count ip from any to any\nadd 200 allow ip from any to any",
	"add 100 skipto 300 tcp from any to any in\nadd 200 deny ip from any to any\nadd 300 allow ip from any to any",
	"add 100 deny ip from not 10.0.0.0/8 to any in\nadd 65000 allow ip from any to any",
	"add 100 allow ip from any to any out\nadd 200 allow tcp from any to me established\nadd 300 reset tcp from any to me 113",
	"add 100 deny tcp from any to any setup in recv DEV\nadd 65000 allow ip from any to any",
	"add 100 allow { tcp or udp } from any to me in",
	"add 100 deny ip from any to any not verrevpath in\nadd 65000 allow ip from any to any",
	"add 100 deny udp from any to me not 53\nadd 65000 allow ip from any to any",
	"add 100 reass ip from any to any in\nadd 200 allow tcp from any to me 22,1000-2000",
	"add 100 count ip from any to any\nadd 300 skipto 100 ip from any to any\nadd 400 allow ip from any to any",
	"add 100 deny ip from not table(2) to any in\nadd 65000 allow ip from any to any",
	"add 100 deny ip from table(2) to any in\nadd 65000 allow ip from any to any",
	"# no ipv4\nadd 100 deny ip from any to any",
	"add 100 allow tcp from any to me 1025-65535\nadd 200 allow udp from any to me 1025-65535",
}

func randomIPFW(r *rand.Rand, device string) string {
	var b strings.Builder
	if r.IntN(6) == 0 {
		b.WriteString("# no ipv6\n")
	}
	for i := range 1 + r.IntN(6) {
		does := pick(r, "allow", "allow", "deny", "deny", "count", "reset", "unreach port", "reass", "skipto 100", "allow log", "deny log", "skipto 350", "skipto 550", "call 900", "prob 0.5 deny")
		protocol := pick(r, "ip", "ip", "ip4", "ip6", "tcp", "tcp", "udp", "icmp", "{ tcp or udp }", "not tcp")
		from := pick(r, "any", "any", "any", "10.0.0.0/8", "not 10.0.0.0/8", "table(1)", "not table(1)", "table(2)", "not table(2)", "me", "not me", "10.0.0.0/8,198.51.100.7", "any 53", "any 1024-65535")
		to := pick(r, "any", "any", "me", "me", "not me", "192.0.2.1", "me 22", "me 22,80,8000-8100", "me 1000-65535", "any 1-99,8000-65535", "me not 22", "any not 53", "me6", "{ 192.0.2.1 or 192.0.2.9 }")
		options := pick(r, "", "", " in", " in", " out", " via DEV", " via lo0", " not via lo0", " in recv DEV", " in recv epair*", " setup", " established", " keep-state", " in setup keep-state", " frag", " not frag",
			" tcpflags syn,!ack", " tcpflags fin", " verrevpath", " not verrevpath in", " antispoof", " dst-port 22", " src-ip 10.0.0.0/8", " not src-ip 10.0.0.0/8", " { via lo0 or via DEV }", " limit src-addr 100", " icmptypes 8", " layer2", " not layer2", " MAC any any")
		switch keeps := strings.Contains(options, "keep-state") || strings.Contains(options, "limit"); {
		case keeps && !strings.HasPrefix(does, "allow") && does != "deny":
			// A rule that remembers a connection and then goes on, as skipto
			// does, was seen to leave the kernel of 15.1 answering
			// nothing, whatever it was asked.
			options = " in"
		case options == " established" && !strings.HasPrefix(does, "allow") && does != "count", options == " tcpflags syn,!ack" && strings.HasPrefix(does, "allow"):
			// A connection let in by its first packet, which another rule then
			// ends, is not judged.
			options = " in"
		}
		fmt.Fprintf(&b, "add %d %s %s from %s to %s%s\n", 100*(i+1), does, protocol, from, to, options)
	}
	fmt.Fprintf(&b, "add 900 %s\n", pick(r, "return ip from any to any", "deny ip from any to any", "count ip from any to any"))
	if r.IntN(5) < 3 {
		b.WriteString("add 65000 allow ip from any to any\n")
	}
	return strings.ReplaceAll(b.String(), "DEV", device)
}
