//go:build linux

// internal/netfilter/kernel_test.go

package netfilter

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// These tests hold the package to the kernel. The test program runs itself
// again in a network of its own, joined by a cable to a second one, where it
// loads rule sets, sends packets over the cable, and compares what arrives
// with what the package says. Nothing of the host's own network is touched.
//
// OWATCH_KERNEL_RULESETS is how many random rule sets to compare, and
// OWATCH_KERNEL_SEED the seed they are made from. With OWATCH_KERNEL_REQUIRED
// set, as CI sets it, a host that cannot run the tests fails them.

const (
	roleVariable     = "OWATCH_KERNEL_ROLE"
	rulesetsVariable = "OWATCH_KERNEL_RULESETS"
	seedVariable     = "OWATCH_KERNEL_SEED"
	requiredVariable = "OWATCH_KERNEL_REQUIRED"

	// The ports packets are sent to, one that no rule set names and a low one.
	unnamedPort = 40007
	lowPort     = 617

	// arrives is how long a packet is given to cross the cable.
	arrives = 40 * time.Millisecond

	// resends is how often packets said to be let in are sent again before
	// they are taken not to arrive.
	resends = 3

	defaultRulesets = 150
)

// probe is one packet sent: its protocol, its family, and its port.
type probe struct {
	protocol, family string
	port             int
}

var probes = func() []probe {
	var all []probe
	for _, family := range []string{"IPv4", "IPv6"} {
		for _, protocol := range []string{"TCP", "UDP"} {
			for _, port := range []int{unnamedPort, lowPort} {
				all = append(all, probe{protocol, family, port})
			}
		}
	}
	return all
}()

func (p probe) network() string {
	return strings.ToLower(p.protocol) + map[string]string{"IPv4": "4", "IPv6": "6"}[p.family]
}

func (p probe) address() string {
	return net.JoinHostPort(map[string]string{"IPv4": "192.0.2.1", "IPv6": "2001:db8::1"}[p.family], strconv.Itoa(p.port))
}

func TestMain(m *testing.M) {
	if os.Getenv(roleVariable) == "peer" {
		sendProbes()
		return
	}
	os.Exit(m.Run())
}

// sendProbes sends every probe each time a line is read, and says which
// connections were opened.
func sendProbes() {
	lines := bufio.NewScanner(os.Stdin)
	for lines.Scan() {
		opened := make([]chan bool, len(probes))
		for i, p := range probes {
			opened[i] = make(chan bool, 1)
			go func() {
				c, err := net.DialTimeout(p.network(), p.address(), arrives)
				if err == nil {
					if p.protocol == "UDP" {
						_, err = c.Write([]byte("x"))
					}
					err = errors.Join(err, c.Close())
				}
				opened[i] <- err == nil
			}()
		}
		var line strings.Builder
		for _, o := range opened {
			fmt.Fprintf(&line, "%t ", <-o)
		}
		fmt.Println(line.String())
	}
}

// TestKernel runs the comparisons below in a network of their own.
func TestKernel(t *testing.T) {
	if os.Getenv(roleVariable) != "" {
		t.Skip("this is the network of its own")
	}
	unable := t.Skipf
	if os.Getenv(requiredVariable) != "" {
		unable = t.Fatalf
	}
	if os.Geteuid() != 0 {
		unable("only root may read the older tables, and make a network without a user of its own")
	}
	for _, tool := range []string{"ip", "nft", "iptables", "ip6tables", "mount"} {
		if _, err := exec.LookPath(tool); err != nil {
			unable("%v", err)
		}
	}

	run := func(only string) ([]byte, error) {
		cmd := exec.Command(os.Args[0], "-test.run", only, "-test.v", "-test.timeout", "60m") // #nosec G204 -- this test program itself
		cmd.Env = append(os.Environ(), roleVariable+"=host")
		cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWNET | syscall.CLONE_NEWNS}
		return cmd.CombinedOutput()
	}
	if out, err := run("^$"); err != nil {
		unable("a network of its own could not be made: %v %s", err, out)
	}
	out, err := run("^TestInItsOwnNetwork$")
	t.Logf("%s", out)
	if err != nil {
		t.Fatal(err)
	}
}

// cable is the two networks: the peer that sends, and what listens here.
type cable struct {
	send    io.Writer
	answers *bufio.Scanner
	heard   map[probe]net.PacketConn
}

func shell(t *testing.T, script string) {
	t.Helper()
	if out, err := exec.Command("sh", "-ec", script).CombinedOutput(); err != nil { // #nosec G204 -- a script this file states
		t.Fatalf("%s: %v %s", script, err, out)
	}
}

func newCable(t *testing.T) *cable {
	t.Helper()
	if os.Getenv(roleVariable) != "host" {
		t.Skip("run by TestKernel")
	}
	// iptables locks a file of /run, which belongs to the host's root. Mounts
	// made here are kept from the host first: a new set of mounts still shares
	// them with the one it was copied from, and one over the host's own /run
	// would cut its programs off from their sockets.
	shell(t, "mount --make-rprivate / && ! grep -q ' / / .* shared:' /proc/self/mountinfo && mount -t tmpfs tmpfs /run")

	peer := exec.Command(os.Args[0]) // #nosec G204 -- this test program itself
	peer.Env = append(os.Environ(), roleVariable+"=peer")
	peer.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWNET, Pdeathsig: syscall.SIGKILL}
	send, errIn := peer.StdinPipe()
	answers, errOut := peer.StdoutPipe()
	if err := errors.Join(errIn, errOut, peer.Start()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := errors.Join(send.Close(), peer.Wait()); err != nil {
			t.Error(err)
		}
	})

	// Each end is told the other's address on the cable, since a rule set that
	// blocks everything blocks asking for it too.
	shell(t, fmt.Sprintf(`
		ip link set lo up
		ip link add eth0 address 02:00:00:00:00:01 type veth peer name far address 02:00:00:00:00:02
		ip link set far netns %[1]d
		ip addr add 192.0.2.1/24 dev eth0; ip addr add 2001:db8::1/64 dev eth0 nodad; ip link set eth0 up
		ip neigh replace 192.0.2.2 lladdr 02:00:00:00:00:02 dev eth0; ip neigh replace 2001:db8::2 lladdr 02:00:00:00:00:02 dev eth0
		nsenter -t %[1]d -n sh -ec '
			ip link set lo up; ip addr add 192.0.2.2/24 dev far; ip addr add 2001:db8::2/64 dev far nodad; ip link set far up
			ip neigh replace 192.0.2.1 lladdr 02:00:00:00:00:01 dev far; ip neigh replace 2001:db8::1 lladdr 02:00:00:00:00:01 dev far'
		ip route add default via 192.0.2.2; ip route add default via 2001:db8::2`, peer.Process.Pid))

	c := &cable{send: send, answers: bufio.NewScanner(answers), heard: make(map[probe]net.PacketConn)}
	for _, p := range probes {
		if p.protocol == "UDP" {
			l, err := net.ListenPacket(p.network(), p.address())
			if err != nil {
				t.Fatal(err)
			}
			c.heard[p] = l
			continue
		}
		l, err := net.Listen(p.network(), p.address())
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			for {
				taken, err := l.Accept()
				if err != nil {
					return
				}
				taken.Close() //nolint:errcheck,gosec // the connection was only to be opened
			}
		}()
	}
	return c
}

// arrived sends every probe, and gives which reached what listens here.
func (c *cable) arrived(t *testing.T) map[probe]bool {
	t.Helper()
	if _, err := fmt.Fprintln(c.send, "send"); err != nil {
		t.Fatal(err)
	}
	if !c.answers.Scan() {
		t.Fatalf("the peer stopped: %v", c.answers.Err())
	}
	got := make(map[probe]bool)
	for i, answer := range strings.Fields(c.answers.Text()) {
		p := probes[i]
		if p.protocol == "TCP" {
			got[p] = answer == "true"
			continue
		}
		if err := c.heard[p].SetReadDeadline(time.Now().Add(arrives / 4)); err != nil {
			t.Fatal(err)
		}
		_, _, err := c.heard[p].ReadFrom(make([]byte, 8))
		got[p] = err == nil
	}
	return got
}

// clearRules empties every table a rule set can have filled.
const clearRules = `nft flush ruleset
for t in iptables ip6tables; do
	command -v $t-legacy >/dev/null || continue
	for of in raw mangle nat filter; do $t-legacy -t $of -F; $t-legacy -t $of -X; done
	$t-legacy -P INPUT ACCEPT; $t-legacy -t raw -P PREROUTING ACCEPT
done 2>/dev/null || true`

// tally counts how the package's answers compare. split is the kinds of packet
// that arrived at one port and not at the other.
type tally struct{ rulesets, right, unclear, wrong, refused, split int }

// compare loads a rule set and holds what the package says to what arrives. A
// port that only some rules let by is told apart from the rest by them, so
// probes that disagree by port are not of a packet no rule names.
func (c *cable) compare(t *testing.T, name, script string, count *tally) {
	t.Helper()
	shell(t, clearRules)
	if out, err := exec.Command("sh", "-ec", script).CombinedOutput(); err != nil { // #nosec G204 -- a rule set this file states
		count.refused++
		t.Logf("%s: not loaded: %v %.200s", name, err, out)
		return
	}
	rules, err := Read()
	if err != nil {
		t.Errorf("%s: %v\n%s", name, err, script)
		return
	}
	count.rulesets++
	said := rules.Arrivals()
	if len(said) != 4 {
		t.Fatalf("%s: %+v, want TCP and UDP over IPv4 and IPv6", name, said)
	}
	got := c.arrived(t)
	for range resends {
		// One that arrived did, while one that did not may have been late.
		if !slices.ContainsFunc(said, func(a Arrival) bool { return a.Fate == Accepted && !got[probe{a.Protocol, a.Family, unnamedPort}] }) {
			break
		}
		for p, arrived := range c.arrived(t) {
			got[p] = got[p] || arrived
		}
	}
	filtered := len(rules.Filters()) > 0
	for _, a := range said {
		high, low := got[probe{a.Protocol, a.Family, unnamedPort}], got[probe{a.Protocol, a.Family, lowPort}]
		if !high && !filtered {
			t.Errorf("%s: %s over %s does not arrive, and no chain is said to filter\n%s", name, a.Protocol, a.Family, script)
		}
		switch {
		case high != low:
			count.split++
		case a.Fate == Unclear:
			count.unclear++
		case (a.Fate == Accepted) == high:
			count.right++
		default:
			count.wrong++
			t.Errorf("%s: %s over %s arrives: %t, and the package says %s\n%s", name, a.Protocol, a.Family, high, a.Fate, script)
		}
	}
}

// TestInItsOwnNetwork is what TestKernel runs, over one cable.
func TestInItsOwnNetwork(t *testing.T) {
	c := newCable(t)
	t.Run("rulesets", c.compareRulesets)
	t.Run("random", c.compareRandom)
	t.Run("damaged", damagedLegacy)
}

// damagedLegacy reads a table of the older form damaged anywhere: it is
// refused, or its chains can be followed.
func damagedLegacy(t *testing.T) {
	shell(t, clearRules)
	script, err := os.ReadFile("testdata/rulesets/legacy-chains.sh")
	if err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("sh", "-ec", string(script)).CombinedOutput(); err != nil { // #nosec G204 -- a rule set of testdata
		t.Skipf("no older tables here: %v %s", err, out)
	}
	random := rand.New(rand.NewPCG(3, 4)) // #nosec G404 -- damage to test with, not a secret
	devices, err := readDevices()
	if err != nil {
		t.Fatal(err)
	}
	for domain, level := range map[int]int{unix.AF_INET: unix.SOL_IP, unix.AF_INET6: unix.SOL_IPV6} {
		info, entries, err := readTable(domain, level, "filter")
		if err != nil {
			t.Fatal(err)
		}
		for range 20000 {
			damaged := [][]byte{slices.Clone(info), slices.Clone(entries)}
			for range 1 + random.IntN(3) {
				of := damaged[random.IntN(2)]
				of[random.IntN(len(of))] = byte(random.IntN(256)) // #nosec G115 -- below 256
			}
			bases, err := legacyChains(familyOf(domain), "filter", damaged[0], damaged[1])
			if err == nil {
				unnamedFate(bases, devices[0], familyOf(domain), unix.IPPROTO_TCP)
			}
		}
	}
}

// compareRulesets holds the package to the kernel on the rule sets
// of testdata/rulesets, each a script that loads one. Those are of the forms
// people and programs write, and each states in its first line which packets
// may be unclear, none by default.
func (c *cable) compareRulesets(t *testing.T) {
	files, err := filepath.Glob("testdata/rulesets/*.sh")
	if err != nil || len(files) == 0 {
		t.Fatalf("%d rule sets, %v", len(files), err)
	}
	for _, file := range files {
		script, err := os.ReadFile(file) // #nosec G304 -- a file of testdata
		if err != nil {
			t.Fatal(err)
		}
		var count tally
		c.compare(t, filepath.Base(file), string(script), &count)
		if strings.Contains(string(script), "needs iptables-legacy") && count.refused > 0 {
			continue
		}
		may, told := strings.HasPrefix(string(script), "# may be unclear"), count.unclear > 0 || count.split > 0
		if count.refused > 0 || count.unclear > 0 && !may || may && !told {
			t.Errorf("%s: %+v, and may be unclear: %t", file, count, may)
		}
	}
}

// compareRandom holds the package to the kernel on rule sets put
// together at random, of conditions whose outcome can be known. None may be
// judged wrongly, and an unclear answer is counted.
func (c *cable) compareRandom(t *testing.T) {
	number := func(variable string, otherwise int) int {
		if n, err := strconv.Atoi(os.Getenv(variable)); err == nil {
			return n
		}
		return otherwise
	}
	rulesets, seed := number(rulesetsVariable, defaultRulesets), number(seedVariable, int(time.Now().UnixNano()))
	t.Logf("%s=%d %s=%d", rulesetsVariable, rulesets, seedVariable, seed)

	var count tally
	random := rand.New(rand.NewPCG(uint64(seed), 0)) // #nosec G404 G115 -- rule sets to test with, not a secret
	for i := range rulesets {
		c.compare(t, fmt.Sprintf("random %d", i), randomRuleset(random), &count)
		if count.wrong > 10 {
			t.Fatalf("stopped after %+v", count)
		}
	}
	t.Logf("%+v", count)
	if count.refused*5 > rulesets || count.unclear*10 > count.right {
		t.Errorf("%+v: too few rule sets were loaded, or too many answers are unclear, to show anything", count)
	}
}

func pick(r *rand.Rand, from ...string) string { return from[r.IntN(len(from))] }

// randomRuleset is a script that loads rules through nft, iptables, or its
// older form.
func randomRuleset(r *rand.Rand) string {
	if r.IntN(5) < 3 {
		return randomNft(r)
	}
	return randomIptables(r)
}

func randomNft(r *rand.Rand) string {
	condition := func() string {
		return pick(r, "", "", "ip saddr 10.0.0.0/8", "ip saddr != 10.0.0.0/8", "ip saddr { 10.0.0.0/8, 198.51.100.7 }", "ip saddr != { 10.0.0.0/8, 198.51.100.7 }",
			"ip saddr @named", "ip saddr != @named", "ip saddr . tcp dport { 198.51.100.7 . 22, 198.51.100.8 . 80-90 }", "ip saddr . tcp dport != { 198.51.100.7 . 22 }",
			"ip6 saddr fd00::/8", "ip6 saddr != fd00::/8", "ip daddr 192.0.2.1", "ip6 daddr != 2001:db8::1",
			"tcp dport 22", "tcp dport != 22", "tcp dport { 22, 80, 8000-8100 }", "tcp dport != { 22, 80 }", "udp dport 53", "udp dport != 53", "th dport { 53, 443 }", "tcp dport 100-200", "tcp dport != 100-200",
			"tcp dport < 20", "tcp dport > 65500", "tcp flags syn / syn,ack", "tcp flags & (fin|syn) == (fin|syn)", "tcp sport 53", "udp sport != 53",
			`iifname "lo"`, `iifname "eth0"`, `iifname != "lo"`, `iifname "et*"`, `iifname { "eth0", "eth1" }`, `iifname != { "lo", "docker0" }`, `iif "lo"`, `iif != "lo"`, "iiftype ether", "iiftype loopback",
			"meta l4proto tcp", "meta l4proto != tcp", "meta l4proto { tcp, udp }", "meta l4proto icmp", "ip protocol icmp", "ip protocol udp", "ip6 nexthdr udp",
			"meta nfproto ipv4", "meta nfproto ipv6", "ct state new", "ct state established,related", "ct state != established", "ct state invalid", "ct state { new, untracked }", "ct state != { established, related }",
			"meta mark 5", "meta mark != 5", "meta mark & 0xf0 == 0x10", "ct mark 7", "ct mark 0", "ct direction original", "pkttype host", "meta pkttype { broadcast, multicast }",
			"fib daddr type local", "fib daddr type != local", "fib saddr . iif oif missing", "fib saddr . iif oif exists", "ip frag-off & 0x1fff != 0", "ip version 4", "exthdr frag exists", "ip dscp cs1", "limit rate 100/second",
			"ct original ip saddr 10.0.0.0/8", "meta l4proto tcp ct original proto-dst 22", "ct protocol tcp", "ether type ip", "ether saddr 02:00:00:00:00:99")
	}
	plain := func() string { return pick(r, "accept", "drop", "return", "counter", "reject", "log") }
	rule := func(does func() string) string {
		if r.IntN(8) == 0 {
			return pick(r, "ct state vmap { established : accept, related : accept, new : jump one }", "ct state vmap { invalid : drop, established : accept }",
				`iifname vmap { "lo" : accept, "eth0" : jump two }`, `iifname vmap { "docker0" : drop, "eth0" : goto one }`, "tcp dport vmap { 22 : accept, 23 : drop, 1000-2000 : jump one }",
				"meta l4proto vmap { tcp : jump one, udp : goto two, icmp : accept }", "meta nfproto vmap { ipv4 : jump one, ipv6 : drop }", "ip saddr vmap { 10.0.0.0/8 : drop, 198.51.100.0/24 : jump one }",
				"meta mark set 5", "meta mark set meta mark | 0x10", "ct mark set 7", "meta mark set ct mark", "meta mark set tcp dport map { 22 : 5, 23 : 6 }", "add @seen { ip saddr }", "notrack")
		}
		if r.IntN(3) == 0 {
			return condition() + " " + condition() + " " + does()
		}
		return condition() + " " + does()
	}

	family := pick(r, "inet", "inet", "inet", "ip", "ip6")
	var chains, rules strings.Builder
	add := func(chain, rule string) {
		// One the kernel or nft refuses, as reject on prerouting, is left out.
		fmt.Fprintf(&rules, "nft 'add rule %s t %s %s' 2>/dev/null || true\n", family, chain, rule)
	}
	for _, name := range []string{"one", "two"} {
		fmt.Fprintf(&chains, " chain %s {\n }\n", name)
		for range r.IntN(4) {
			does := plain()
			if name == "one" && r.IntN(4) == 0 {
				does = pick(r, "jump two", "goto two")
			}
			add(name, condition()+" "+does)
		}
	}
	for i := range 1 + r.IntN(2) {
		name := fmt.Sprintf("base%d", i)
		hook, priority := pick(r, "input", "input", "input", "prerouting"), pick(r, "0", "0", "-300", "-150", "10")
		fmt.Fprintf(&chains, " chain %s {\n  type filter hook %s priority %s; policy %s;\n }\n", name, hook, priority, pick(r, "accept", "accept", "drop"))
		for range 1 + r.IntN(5) {
			add(name, rule(func() string {
				return pick(r, "accept", "accept", "drop", "drop", "jump one", "goto two", "counter", "reject", "return")
			}))
		}
	}
	return fmt.Sprintf(`nft -f - <<'E'
table %s t {
 set named {
  type ipv4_addr; flags interval; auto-merge
  elements = { 198.51.100.7, 100.64.0.0/10 }
 }
 set seen {
  type ipv4_addr; flags dynamic; size 64
 }
%s}
E
%s`, family, chains.String(), rules.String())
}

func randomIptables(r *rand.Rand) string {
	tool, source := pick(r, "iptables", "iptables", "ip6tables"), "10.0.0.0/8"
	icmp, address := "icmp", "192.0.2.1"
	if tool == "ip6tables" {
		source, icmp, address = "fd00::/8", "icmpv6", "2001:db8::1"
	}
	if r.IntN(3) == 0 {
		tool += "-legacy"
	}
	condition := func() string {
		return pick(r, "", "", "-s "+source, "! -s "+source, "-d "+address, "! -d "+address, "-i lo", "! -i lo", "-i eth0", "-i eth+", "-i docker0", "! -i docker0",
			"-p tcp", "-p udp", "! -p tcp", "-p "+icmp, "! -p "+icmp, "-p tcp --dport 22", "-p tcp ! --dport 22", "-p udp --dport 53", "-p udp ! --dport 53", "-p tcp --dport 100:200", "-p tcp ! --dport 100:200",
			"-p tcp --syn", "-p tcp ! --syn", "-p tcp --tcp-flags ALL NONE", "-p tcp --sport 53", "-p tcp -m multiport --dports 22,80,8000:8100", "-p tcp -m multiport ! --dports 22,80", "-p udp -m multiport --ports 53,67",
			"-m conntrack --ctstate NEW", "-m conntrack --ctstate RELATED,ESTABLISHED", "-m conntrack ! --ctstate RELATED,ESTABLISHED", "-m conntrack --ctstate INVALID", "-m conntrack --ctstate NEW,UNTRACKED",
			"-m state --state NEW", "-m state ! --state NEW", "-m addrtype --dst-type LOCAL", "-m addrtype ! --dst-type LOCAL", "-m addrtype --src-type UNICAST", "-m addrtype --dst-type BROADCAST", "-m addrtype --dst-type MULTICAST",
			"-m mark --mark 5", "-m mark ! --mark 5", "-m mark --mark 0x10/0xf0", "-m connmark --mark 7", "-m comment --comment 'a -j DROP b'", "-m pkttype --pkt-type unicast", "-m pkttype ! --pkt-type broadcast",
			"-m recent --name r --set", "-m recent --name q --rcheck", "-m limit --limit 100/second")
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%[1]s -N one\n%[1]s -N two\n", tool)
	for _, name := range []string{"one", "two"} {
		for range r.IntN(4) {
			fmt.Fprintf(&b, "%s -A %s %s -j %s 2>/dev/null || true\n", tool, name, condition(), pick(r, "ACCEPT", "DROP", "RETURN", "REJECT", "LOG"))
		}
	}
	for range 1 + r.IntN(5) {
		fmt.Fprintf(&b, "%s -A INPUT %s %s 2>/dev/null || true\n", tool, condition(), pick(r, "-j ACCEPT", "-j ACCEPT", "-j DROP", "-j DROP", "-j one", "-g two", "-j REJECT", "-j RETURN", "-j LOG", ""))
	}
	if r.IntN(3) == 0 {
		fmt.Fprintf(&b, "%s -P INPUT DROP\n", tool)
	}
	if r.IntN(3) == 0 {
		fmt.Fprintf(&b, "%s -t %s %s %s 2>/dev/null || true\n", tool, pick(r, "raw", "mangle"), "-A PREROUTING "+condition(), pick(r, "-j DROP", "-j ACCEPT", "-j MARK --set-mark 5", "-j MARK --set-xmark 0x10/0xf0", "-j CONNMARK --set-mark 7"))
	}
	if r.IntN(6) == 0 {
		fmt.Fprintf(&b, "%s -t raw -A PREROUTING %s -j CT --notrack 2>/dev/null || true\n", tool, condition())
	}
	return b.String()
}
