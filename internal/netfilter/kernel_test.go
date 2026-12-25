//go:build linux

// internal/netfilter/kernel_test.go

package netfilter

import (
	"encoding/binary"
	"errors"
	"fmt"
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

	"github.com/papa0four/orkowatch/internal/arrival/arrivaltest"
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

	defaultRulesets = 150
)

func TestMain(m *testing.M) {
	if os.Getenv(roleVariable) == "peer" {
		if err := arrivaltest.Send(os.Stdin, os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	os.Exit(m.Run())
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

// cable is the two networks, and loads rule sets into this one. peer is the
// process in the other.
type cable struct {
	*arrivaltest.Cable
	peer int
}

func shell(t *testing.T, script string) {
	t.Helper()
	if out, err := exec.Command("sh", "-ec", script).CombinedOutput(); err != nil { // #nosec G204 -- a script this file states
		t.Fatalf("%s: %v %s", script, err, out)
	}
}

func newCable(t *testing.T) cable {
	t.Helper()
	if os.Getenv(roleVariable) != "host" {
		t.Skip("run by TestKernel")
	}
	// iptables locks a file of /run, which belongs to the host's root. Mounts
	// made here are kept from the host first: a new set of mounts still shares
	// them with the one it was copied from, and one over the host's own /run
	// would cut its programs off from their sockets. The kernel states the
	// interfaces of the network /sys was mounted in, so it is mounted here too.
	shell(t, "mount --make-rprivate / && ! grep -q ' / / .* shared:' /proc/self/mountinfo && mount -t tmpfs tmpfs /run && mount -t sysfs sysfs /sys")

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

	return cable{arrivaltest.Listen(t, send, answers), peer.Process.Pid}
}

// clearRules empties every table a rule set can have filled.
const clearRules = `nft flush ruleset
for t in iptables ip6tables; do
	command -v $t-legacy >/dev/null || continue
	for of in raw mangle nat filter; do $t-legacy -t $of -F; $t-legacy -t $of -X; done
	$t-legacy -P INPUT ACCEPT; $t-legacy -t raw -P PREROUTING ACCEPT
done 2>/dev/null || true`

// compare loads a rule set and holds what the package says to what arrives.
// It returns whether the package says that anything protects the host.
func (c cable) compare(t *testing.T, name, script string, count *arrivaltest.Tally) (protects bool) {
	t.Helper()
	shell(t, clearRules)
	forgetConnections(t)
	if out, err := exec.Command("sh", "-ec", script).CombinedOutput(); err != nil { // #nosec G204 -- a rule set this file states
		count.Refused++
		t.Logf("%s: not loaded: %v %.200s", name, err, out)
		return false
	}
	rules, err := Read()
	if err != nil {
		t.Errorf("%s: %v\n%s", name, err, script)
		return false
	}
	protects = len(rules.Filters()) > 0
	c.Compare(t, name+"\n"+script, rules.Arrivals(), protects, count)
	if unread, may := rules.Unread(), strings.Contains(script, "\n# not read: "); may != (len(unread) > 0) || may && !strings.Contains(script, "\n# not read: "+strings.Join(unread, ", ")+"\n") {
		t.Errorf("%s: not read %q\n%s", name, unread, script)
	}
	return protects
}

// forgetConnections empties the kernel's list of the connections it tracks. One
// left from an earlier rule set is known where a later one opens another from
// the same port, and a rule on new connections then passes it over.
func forgetConnections(t *testing.T) {
	t.Helper()
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_NETFILTER)
	if err != nil {
		t.Fatal(err)
	}
	const deletes = unix.NFNL_SUBSYS_CTNETLINK<<8 | 2 // IPCTNL_MSG_CT_DELETE, which with no attribute is of every one
	request := nfRequest(0, unix.NLM_F_ACK, unix.AF_UNSPEC, nil)
	binary.NativeEndian.PutUint16(request[4:], deletes)
	answer := make([]byte, 1<<12)
	err = unix.Sendto(fd, request, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK})
	if err == nil {
		var n int
		n, _, err = unix.Recvfrom(fd, answer, 0)
		if err == nil && n >= unix.SizeofNlMsghdr+4 {
			if code := int32(binary.NativeEndian.Uint32(answer[unix.SizeofNlMsghdr:])); code != 0 { // #nosec G115 -- the kernel sends a signed number in four bytes
				err = unix.Errno(-code)
			}
		}
	}
	// A kernel without this part tracks none that could be left.
	if err = errors.Join(err, unix.Close(fd)); err != nil && !errors.Is(err, unix.EINVAL) && !errors.Is(err, unix.ENOENT) {
		t.Fatal(err)
	}
}

// TestInItsOwnNetwork is what TestKernel runs, over one cable.
func TestInItsOwnNetwork(t *testing.T) {
	c := newCable(t)
	t.Run("rulesets", c.compareRulesets)
	t.Run("random", c.compareRandom)
	t.Run("damaged", damagedLegacy)
	t.Run("loopback", c.compareLoopback)
	t.Run("bridged", c.compareBridged)
}

// compareLoopback opens connections from the other network to a port nothing
// listens at but what rules send elsewhere, with a service that listens on
// loopback alone, and holds what the package says of loopback to whether one
// opens. local is whether the kernel is to route to loopback.
func (c cable) compareLoopback(t *testing.T) {
	// A program that is handed packets for others asks for them by this option.
	takes := net.ListenConfig{Control: func(_, _ string, raw syscall.RawConn) error {
		var err error
		if errControl := raw.Control(func(fd uintptr) { err = unix.SetsockoptInt(int(fd), unix.SOL_IP, unix.IP_TRANSPARENT, 1) }); errControl != nil {
			return errControl
		}
		return err
	}}
	for _, address := range []string{"127.0.0.1:9001", "[::1]:9001"} {
		l, err := takes.Listen(t.Context(), "tcp", address)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = l.Close() }) //nolint:errcheck // the test is over
	}

	const prerouting = "table inet t { chain c { type nat hook prerouting priority -100; "
	for name, tc := range map[string]struct {
		rules, to string
		local     bool
		reached   bool
	}{
		"nothing":                       {"true", "192.0.2.1", true, false},
		"sent to loopback":              {"nft '" + prerouting + "tcp dport 9000 dnat ip to 127.0.0.1:9001; }; }'", "192.0.2.1", true, true},
		"sent there, not routed":        {"nft '" + prerouting + "tcp dport 9000 dnat ip to 127.0.0.1:9001; }; }'", "192.0.2.1", false, false},
		"sent there from one address":   {"nft '" + prerouting + "ip saddr 192.0.2.2 tcp dport 9000 dnat ip to 127.0.0.1:9001; }; }'", "192.0.2.1", true, true},
		"sent where a map says":         {"nft '" + prerouting + "dnat ip to tcp dport map { 9000 : 127.0.0.1 . 9001 }; }; }' || nft '" + prerouting + "dnat ip addr . port to tcp dport map { 9000 : 127.0.0.1 . 9001 }; }; }'", "192.0.2.1", true, true},
		"sent to another port":          {"nft '" + prerouting + "tcp dport 9000 redirect to :9001; }; }'", "192.0.2.1", true, false},
		"sent to another host":          {"nft '" + prerouting + "tcp dport 9000 dnat ip to 198.51.100.9:9001; }; }'", "192.0.2.1", true, false},
		"sent to loopback over IPv6":    {"nft '" + prerouting + "tcp dport 9000 dnat ip6 to [::1]:9001; }; }'", "2001:db8::1", true, false},
		"by iptables":                   {"iptables -t nat -A PREROUTING -p tcp --dport 9000 -j DNAT --to-destination 127.0.0.1:9001", "192.0.2.1", true, true},
		"by iptables, to a port":        {"iptables -t nat -A PREROUTING -p tcp --dport 9000 -j REDIRECT --to-ports 9001", "192.0.2.1", true, false},
		"by iptables, to a host":        {"iptables -t nat -A PREROUTING -p tcp --dport 9000 -j DNAT --to-destination 198.51.100.9", "192.0.2.1", true, false},
		"handed to a proxy":             {"nft 'table inet t { chain c { type filter hook prerouting priority -150; meta nfproto ipv4 tcp dport 9000 tproxy ip to 127.0.0.1:9001 accept; }; }'", "192.0.2.1", false, true},
		"handed to a proxy over IPv6":   {"nft 'table inet t { chain c { type filter hook prerouting priority -150; meta nfproto ipv6 tcp dport 9000 tproxy ip6 to [::1]:9001 accept; }; }'", "2001:db8::1", false, true},
		"handed to a proxy by iptables": {"iptables -t mangle -A PREROUTING -p tcp --dport 9000 -j TPROXY --on-ip 127.0.0.1 --on-port 9001", "192.0.2.1", false, true},
	} {
		set := map[bool]string{false: "0", true: "1"}[tc.local]
		shell(t, clearRules+"\niptables -t nat -F; iptables -t mangle -F; echo "+set+" >/proc/sys/net/ipv4/conf/eth0/route_localnet\n"+tc.rules)
		forgetConnections(t)
		rules, err := Read()
		if err != nil {
			t.Fatal(err)
		}
		opens := exec.Command("nsenter", "-t", strconv.Itoa(c.peer), "-n", "timeout", "1", "bash", "-c", "exec 3<>/dev/tcp/"+tc.to+"/9000").Run() == nil // #nosec G204 -- an address this file states
		if said := rules.ToLoopback(); said != tc.reached || opens != tc.reached {
			t.Errorf("%s: a connection opens: %t, and the rules are said to send it to loopback: %t, want both %t", name, opens, said, tc.reached)
		}
	}
	shell(t, "echo 0 >/proc/sys/net/ipv4/conf/eth0/route_localnet")
}

// compareBridged puts the cable under a bridge, which the addresses move to,
// and holds the package to the kernel on rules that are on the port of it.
func (c cable) compareBridged(t *testing.T) {
	shell(t, clearRules+`
		ip link add br0 address 02:00:00:00:00:01 type bridge || exit 0
		ip addr flush dev eth0; ip link set eth0 addrgenmode none; ip link set eth0 master br0
		ip addr add 192.0.2.1/24 dev br0; ip addr add 2001:db8::1/64 dev br0 nodad; ip link set br0 addrgenmode none; ip link set br0 up
		ip neigh replace 192.0.2.2 lladdr 02:00:00:00:00:02 dev br0; ip neigh replace 2001:db8::2 lladdr 02:00:00:00:00:02 dev br0
		ip route replace default via 192.0.2.2; ip route replace default via 2001:db8::2`)
	if _, err := os.Stat("/sys/class/net/br0"); err != nil {
		t.Skip("no bridges here")
	}
	for name, tc := range map[string]struct {
		rules    string
		protects bool
	}{
		"nothing":            {"true", false},
		"a port of it":       {"nft 'table netdev t { chain c { type filter hook ingress device eth0 priority 0; policy accept; tcp dport 1000-2000 drop; }; }'", true},
		"one all is lost at": {"nft 'table netdev t { chain c { type filter hook ingress device eth0 priority 0; policy drop; }; }'", true},
		"another interface":  {"nft 'table netdev t { chain c { type filter hook ingress device lo priority 0; policy drop; }; }'", false},
	} {
		var count arrivaltest.Tally
		if protects := c.compare(t, name, tc.rules, &count); protects != tc.protects || count.Refused+count.Unclear > 0 {
			t.Errorf("%s: %+v, and said to protect the host: %t", name, count, protects)
		}
	}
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
				(&Rules{bases: bases, devices: devices}).Arrivals()
			}
		}
	}
}

// compareRulesets holds the package to the kernel on the rule sets
// of testdata/rulesets, each a script that loads one. Those are of the forms
// people and programs write, and each states whether packets may be unclear,
// none by default, and whether it protects nothing of the host.
func (c cable) compareRulesets(t *testing.T) {
	files, err := filepath.Glob("testdata/rulesets/*.sh")
	if err != nil || len(files) == 0 {
		t.Fatalf("%d rule sets, %v", len(files), err)
	}
	for _, file := range files {
		script, err := os.ReadFile(file) // #nosec G304 -- a file of testdata
		if err != nil {
			t.Fatal(err)
		}
		var count arrivaltest.Tally
		protects := c.compare(t, filepath.Base(file), string(script), &count)
		if strings.Contains(string(script), "needs iptables-legacy") && count.Refused > 0 {
			continue
		}
		may, told := strings.HasPrefix(string(script), "# may be unclear"), count.Unclear > 0
		if count.Refused > 0 || count.Unclear > 0 && !may || may && !told {
			t.Errorf("%s: %+v, and may be unclear: %t", file, count, may)
		}
		if nothing := strings.Contains(string(script), "\n# protects nothing\n"); protects == nothing {
			t.Errorf("%s: said to protect the host: %t", file, protects)
		}
	}
}

// compareRandom holds the package to the kernel on rule sets put
// together at random, of conditions whose outcome can be known. None may be
// judged wrongly, and an unclear answer is counted.
func (c cable) compareRandom(t *testing.T) {
	number := func(variable string, otherwise int) int {
		if n, err := strconv.Atoi(os.Getenv(variable)); err == nil {
			return n
		}
		return otherwise
	}
	rulesets, seed := number(rulesetsVariable, defaultRulesets), number(seedVariable, int(time.Now().UnixNano()))
	t.Logf("%s=%d %s=%d", rulesetsVariable, rulesets, seedVariable, seed)

	var count arrivaltest.Tally
	random := rand.New(rand.NewPCG(uint64(seed), 0)) // #nosec G404 G115 -- rule sets to test with, not a secret
	for i := range rulesets {
		c.compare(t, fmt.Sprintf("random %d", i), randomRuleset(random), &count)
		if count.Wrong > 400 {
			t.Fatalf("stopped after %+v", count)
		}
	}
	t.Logf("%+v", count)
	if count.Refused*5 > rulesets || count.Unclear*10 > count.Right {
		t.Errorf("%+v: too few rule sets were loaded, or too many answers are unclear, to show anything", count)
	}
}

func pick(r *rand.Rand, from ...string) string { return from[r.IntN(len(from))] }

// randomRuleset is a script that loads rules through nft, iptables, or its
// older form. Each chain on a hook lets by at once every packet of TCP that opens
// no connection: whether a connection is opened tells of the first packet, which
// is the one judged, only where the rest of them get through.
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
			"tcp dport < 20", "tcp dport > 65500", "tcp dport 1000-65535", "udp dport >= 1000", "tcp dport & 0xff00 == 0x1f00", "th dport != { 1-99, 8000-65535 }", "ip saddr . tcp dport { 0.0.0.0/0 . 80-200 }",
			"ip daddr . tcp dport { 192.0.2.1 . 22, 192.0.2.1 . 1000-2000 }", "ip daddr 192.0.2.9", "ip6 daddr 2001:db8::9", "tcp flags syn / syn,ack", "tcp flags & (fin|syn) == (fin|syn)", "tcp sport 53", "udp sport != 53",
			`iifname "lo"`, `iifname "eth0"`, `iifname != "lo"`, `iifname "et*"`, `iifname { "eth0", "eth1" }`, `iifname != { "lo", "docker0" }`, `iif "lo"`, `iif != "lo"`, "iiftype ether", "iiftype loopback",
			"meta l4proto tcp", "meta l4proto != tcp", "meta l4proto { tcp, udp }", "meta l4proto icmp", "ip protocol icmp", "ip protocol udp", "ip6 nexthdr udp",
			"meta nfproto ipv4", "meta nfproto ipv6", "ct state new", "ct state established,related", "ct state != established", "ct state invalid", "ct state { new, untracked }", "ct state != { established, related }",
			"meta mark 5", "meta mark != 5", "meta mark & 0xf0 == 0x10", "meta mark 1-20", "meta mark != 1-20", "ct mark 7", "ct mark 0", "ct direction original", "pkttype host", "meta pkttype { broadcast, multicast }",
			"fib daddr type local", "fib daddr type != local", "fib saddr . iif oif missing", "fib saddr . iif oif exists", "ip frag-off & 0x1fff != 0", "ip version 4", "exthdr frag exists", "ip dscp cs1", "limit rate 100/second",
			"ct original ip saddr 10.0.0.0/8", "meta l4proto tcp ct original proto-dst 22", "ct protocol tcp", "ether type ip", "ether saddr 02:00:00:00:00:99")
	}
	plain := func() string { return pick(r, "accept", "drop", "return", "counter", "reject", "log") }
	rule := func(does func() string) string {
		if r.IntN(8) == 0 {
			return pick(r, "ct state vmap { established : accept, related : accept, new : jump one }", "ct state vmap { invalid : drop, established : accept }",
				`iifname vmap { "lo" : accept, "eth0" : jump two }`, `iifname vmap { "docker0" : drop, "eth0" : goto one }`, "tcp dport vmap { 22 : accept, 23 : drop, 1000-2000 : jump one }",
				"meta l4proto vmap { tcp : jump one, udp : goto two, icmp : accept }", "meta nfproto vmap { ipv4 : jump one, ipv6 : drop }", "ip saddr vmap { 10.0.0.0/8 : drop, 198.51.100.0/24 : jump one }",
				"meta mark set 5", "meta mark set meta mark | 0x10", "ct mark set 7", "meta mark set ct mark", "meta mark set tcp dport map { 22 : 5, 23 : 6 }", "meta mark set tcp dport map { 1-99 : 5, 100-200 : 0x10 }", "meta mark set tcp dport", "udp dport vmap { 1-53 : drop, 1000-65535 : accept }", "add @seen { ip saddr }", "notrack")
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
		fmt.Fprintf(&chains, " chain %s {\n  type filter hook %s priority %s; policy %s;\n  tcp flags & syn == 0 accept\n }\n", name, hook, priority, pick(r, "accept", "accept", "drop"))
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
			"-p tcp", "-p udp", "! -p tcp", "-p "+icmp, "! -p "+icmp, "-p tcp --dport 22", "-p tcp ! --dport 22", "-p udp --dport 53", "-p udp ! --dport 53", "-p tcp --dport 100:200", "-p tcp ! --dport 100:200", "-p tcp --dport 1000:", "-p udp ! --dport :99",
			"-p tcp --syn", "-p tcp ! --syn", "-p tcp --tcp-flags ALL NONE", "-p tcp --sport 53", "-p tcp -m multiport --dports 22,80,8000:8100", "-p tcp -m multiport ! --dports 22,80", "-p udp -m multiport --ports 53,67",
			"-m conntrack --ctstate NEW", "-m conntrack --ctstate RELATED,ESTABLISHED", "-m conntrack ! --ctstate RELATED,ESTABLISHED", "-m conntrack --ctstate INVALID", "-m conntrack --ctstate NEW,UNTRACKED",
			"-m state --state NEW", "-m state ! --state NEW", "-m addrtype --dst-type LOCAL", "-m addrtype ! --dst-type LOCAL", "-m addrtype --src-type UNICAST", "-m addrtype --dst-type BROADCAST", "-m addrtype --dst-type MULTICAST",
			"-m mark --mark 5", "-m mark ! --mark 5", "-m mark --mark 0x10/0xf0", "-m connmark --mark 7", "-m comment --comment 'a -j DROP b'", "-m pkttype --pkt-type unicast", "-m pkttype ! --pkt-type broadcast",
			"-m recent --name r --set", "-m recent --name q --rcheck", "-m limit --limit 100/second")
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%[1]s -N one\n%[1]s -N two\n", tool)
	for _, chain := range []string{"INPUT", "PREROUTING -t raw", "PREROUTING -t mangle"} {
		fmt.Fprintf(&b, "%s -A %s -p tcp ! --syn -j ACCEPT\n", tool, chain)
	}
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
