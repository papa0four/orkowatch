//go:build freebsd

// internal/bsdfilter/kernel_test.go

package bsdfilter

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/papa0four/orkowatch/internal/arrival"
	"github.com/papa0four/orkowatch/internal/arrival/arrivaltest"
)

// These tests hold the package to FreeBSD's kernel. The test program makes two
// jails, each with a network of its own, joined by a cable. It runs itself
// again in both: one loads rule sets and listens, and the other sends. Nothing
// of the host's own network is touched, but for loading the modules of the
// filters, which a host that runs these tests is to be one that can be spared.
//
// OWATCH_KERNEL_RULESETS is how many random rule sets of each filter to
// compare, and OWATCH_KERNEL_SEED the seed they are made from. The tests run
// only where OWATCH_KERNEL_REQUIRED is set, since they load modules.

const (
	roleVariable     = "OWATCH_KERNEL_ROLE"
	rulesetsVariable = "OWATCH_KERNEL_RULESETS"
	seedVariable     = "OWATCH_KERNEL_SEED"
	requiredVariable = "OWATCH_KERNEL_REQUIRED"
	deviceVariable   = "OWATCH_KERNEL_DEVICE"

	// The first two files a process is given beside its own three.
	askedFile   = 3
	answersFile = 4

	defaultRulesets = 100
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

func shell(script string) (string, error) {
	out, err := exec.Command("sh", "-ec", script).CombinedOutput() // #nosec G204 -- a script this file states
	return strings.TrimSpace(string(out)), err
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
	itself, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	peer := exec.Command("jexec", "owatchfar", itself) // #nosec G204 -- this test program itself
	peer.Env = append(os.Environ(), roleVariable+"=peer")
	asked, tell, errAsk := os.Pipe()
	hear, answers, errAnswer := os.Pipe()
	peer.Stdin, peer.Stdout, peer.Stderr = asked, answers, os.Stderr
	if err := errors.Join(errAsk, errAnswer, peer.Start()); err != nil {
		t.Fatal(err)
	}
	limit := "60m"
	if ends, set := t.Deadline(); set {
		// It ends before this one is ended, which would leave it running.
		limit = (time.Until(ends) * 9 / 10).String()
	}
	here := exec.Command("jexec", "owatchhere", itself, "-test.run", "^TestInAJail$", "-test.v", "-test.timeout", limit) // #nosec G204 -- this test program itself
	here.Env = append(os.Environ(), roleVariable+"=host", deviceVariable+"="+near)
	here.ExtraFiles = []*os.File{tell, hear}
	here.Stdout, here.Stderr = os.Stdout, os.Stderr
	if err := here.Run(); err != nil {
		t.Error(err)
	}
	if err := errors.Join(tell.Close(), asked.Close(), peer.Process.Kill()); err != nil {
		t.Error(err)
	}
	_ = peer.Wait() //nolint:errcheck // it was killed, so it ends with an error
}

// jailed is the jail's end of the cable, and the interface it is.
type jailed struct {
	*arrivaltest.Cable
	device string
}

// filterTest is how one filter is held to the kernel: the rule sets people
// write, how others are made, and how one is loaded and read back.
type filterTest struct {
	fixed  []string
	random func(r *rand.Rand, device string) string
	load   func(t *testing.T, rules string) (Rules, error)
}

// TestInAJail is what TestKernel runs.
func TestInAJail(t *testing.T) {
	if os.Getenv(roleVariable) != "host" {
		t.Skip("run by TestKernel")
	}
	j := jailed{arrivaltest.Listen(t, os.NewFile(askedFile, "asked"), os.NewFile(answersFile, "answers")), os.Getenv(deviceVariable)}
	number := func(variable string, otherwise int) int {
		if n, err := strconv.Atoi(os.Getenv(variable)); err == nil {
			return n
		}
		return otherwise
	}
	rulesets, seed := number(rulesetsVariable, defaultRulesets), number(seedVariable, int(time.Now().UnixNano()))
	t.Logf("%s=%d %s=%d", rulesetsVariable, rulesets, seedVariable, seed)

	for name, filter := range map[string]filterTest{
		"pf":   {fixedPF, randomPF, loadPF},
		"ipfw": {fixedIPFW, randomIPFW, loadIPFW},
	} {
		t.Run(name, func(t *testing.T) { j.hold(t, filter, rulesets, seed) })
	}
}

// hold compares every fixed rule set, none of which may be unclear, and then
// random ones.
func (j jailed) hold(t *testing.T, filter filterTest, rulesets, seed int) {
	var count arrivaltest.Tally
	for _, text := range filter.fixed {
		j.compare(t, filter, strings.ReplaceAll(text, "DEV", j.device), &count)
	}
	if count.Refused > 0 || count.Unclear > 0 {
		t.Errorf("%+v: a fixed rule set was not loaded, or is unclear", count)
	}

	random := rand.New(rand.NewPCG(uint64(seed), 0)) // #nosec G404 G115 -- rule sets to test with, not a secret
	for range rulesets {
		j.compare(t, filter, filter.random(random, j.device), &count)
		if count.Wrong > 10 {
			t.Fatalf("stopped after %+v", count)
		}
	}
	t.Logf("%+v", count)
	if count.Refused*5 > rulesets || count.Unclear*5 > count.Right {
		t.Errorf("%+v: too few rule sets were loaded, or too many answers are unclear, to show anything", count)
	}
}

// compare loads one rule set and holds what the package says to what arrives.
func (j jailed) compare(t *testing.T, filter filterTest, text string, count *arrivaltest.Tally) {
	t.Helper()
	rules, err := filter.load(t, text)
	if err != nil {
		count.Refused++
		t.Logf("not loaded: %v\n%s", err, text)
		return
	}
	devices, err := arrival.Devices(map[string]bool{j.device: true})
	if err != nil {
		t.Fatal(err)
	}
	j.Compare(t, "\n"+text, arrival.Fates(devices, rules.Follow), rules.Blocks(), count)
}

// loadPF loads rules into pf and reads them back as it prints them. What the
// host answers is let out ahead of them: a packet let in whose answer is
// blocked opens no connection, and only the way in is judged.
func loadPF(t *testing.T, rules string) (Rules, error) {
	t.Helper()
	at := 0
	for line := range strings.Lines(rules) {
		if !strings.HasPrefix(line, "set ") && !strings.HasPrefix(line, "table ") && !strings.HasPrefix(line, "scrub ") {
			break
		}
		at += len(line)
	}
	rules = rules[:at] + "pass out quick all flags any no state\n" + rules[at:]
	out, err := shell("sysctl net.inet.ip.fw.enable=0 net.inet6.ip6.fw.enable=0 >/dev/null; pfctl -F all >/dev/null 2>&1; pfctl -f - <<'E'\n" + rules + "\nE\npfctl -e 2>/dev/null || true")
	if err != nil {
		return nil, fmt.Errorf("%w %.300s", err, out)
	}
	listing, errRules := exec.Command("pfctl", "-a", "*", "-sr").Output()
	interfaces, errInterfaces := exec.Command("pfctl", "-vvsI").Output()
	if err := errors.Join(errRules, errInterfaces); err != nil {
		t.Fatal(err)
	}
	var skipped []string
	for line := range strings.Lines(string(interfaces)) {
		if words := strings.Fields(line); len(words) > 1 && words[1] == "(skip)" {
			skipped = append(skipped, words[0])
		}
	}
	return PF(string(listing), skipped), nil
}

// loadIPFW loads rules into ipfw, each a line of its own, and reads them back
// as it prints them. A line it refuses is left out, and so is one it asks a
// name server about, as it does for an address of the other family. What the
// host answers is let out, as loadPF does.
func loadIPFW(t *testing.T, rules string) (Rules, error) {
	t.Helper()
	ipv6 := !strings.Contains(rules, "# no ipv6")
	run := func(args ...string) error {
		// A name server that is asked and not reached answers in minutes.
		ctx, stop := context.WithTimeout(context.Background(), time.Second)
		defer stop()
		return exec.CommandContext(ctx, "ipfw", append([]string{"-q"}, args...)...).Run() // #nosec G204 -- a rule this file states
	}
	if out, err := shell("pfctl -d 2>/dev/null || true; ipfw -q -f flush; ipfw -q table 1 create 2>/dev/null || true; ipfw -q table 1 flush; ipfw -q table 1 add 198.51.100.7; ipfw -q add 50 allow ip from any to any out"); err != nil {
		return nil, fmt.Errorf("%w %.300s", err, out)
	}
	for line := range strings.Lines(rules) {
		if line = strings.TrimSpace(line); line != "" && !strings.HasPrefix(line, "#") {
			if err := run(strings.Fields(line)...); err != nil && testing.Verbose() {
				t.Logf("left out: %s: %v", line, err)
			}
		}
	}
	if out, err := shell("sysctl net.inet.ip.fw.enable=1 net.inet6.ip6.fw.enable=" + map[bool]string{true: "1", false: "0"}[ipv6] + " >/dev/null"); err != nil {
		return nil, fmt.Errorf("%w %.300s", err, out)
	}
	listing, err := exec.Command("ipfw", "list").Output()
	if err != nil {
		t.Fatal(err)
	}
	return IPFW(string(listing), ipv6), nil
}

// fixedPF and fixedIPFW are rule sets of the forms people write. DEV stands
// for the interface.
var fixedPF = []string{
	"pass all",
	"block in all\npass out all\npass in proto tcp to port 22",
	"set skip on lo0\nblock return\npass out\npass in on DEV proto tcp to (DEV) port { 22, 80 }",
	"block in quick from <bad>\npass",
	"table <bad> { 198.51.100.7 }\nblock in quick from <bad>\npass in\npass out",
	"set skip on DEV\nblock all",
	"block in quick on DEV\npass all",
	"block in proto tcp to port 1:1023\npass out",
	"block in inet all",
	"pass in quick inet6\nblock in",
	"block in from ! 10.0.0.0/8",
	"block all\npass in proto tcp to port 1024:65535",
	"anchor \"in\" in on DEV {\n block quick proto tcp\n pass\n}\npass",
	"pass in tag seen\nblock in tagged seen",
	"scrub in all\nantispoof quick for DEV\npass",
	"block in proto udp",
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
}

func pick(r *rand.Rand, from ...string) string { return from[r.IntN(len(from))] }

func randomPF(r *rand.Rand, device string) string {
	rule := func() string {
		does := pick(r, "pass", "pass", "block", "block", "block return", "match")
		direction := pick(r, " in", " in", " in", "", " out")
		quick := pick(r, "", "", " quick")
		if does == "match" {
			quick = ""
		}
		on := pick(r, "", "", "", " on DEV", " on DEV", " on ! DEV", " on lo0", " on ! lo0")
		to := pick(r, "", "", " proto tcp", " proto udp", " proto { tcp, udp }", " inet", " inet6", " inet proto icmp", " inet6 proto ipv6-icmp",
			" proto tcp to port 22", " proto tcp to port != 22", " proto tcp to port { 22, 80 }", " proto udp to port 53", " proto udp to port != 53", " proto tcp to port 100:200", " proto tcp to port 100 >< 200",
			" proto tcp to port 100 <> 200", " proto tcp to port < 50", " proto udp to port > 65500", " proto tcp from any port 53", " proto tcp from any port > 1023",
			" inet from 10.0.0.0/8", " inet from ! 10.0.0.0/8", " inet6 from fd00::/8", " inet6 from ! fd00::/8", " from <named>", " from ! <named>", " inet to 192.0.2.1", " inet to ! 192.0.2.1", " inet6 to 2001:db8::1", " to (DEV)",
			" from no-route", " from urpf-failed", " proto tcp flags S/SA", " proto tcp flags A/A", " proto tcp flags any", " tagged x", " ! tagged x", " tag x", " tag y", " inet proto tcp from ! 10.0.0.0/8 to (DEV) port != 22",
			" label \"a block in b\"", " probability 50%")
		text := does + direction + quick + on + to
		if does == "pass" && r.IntN(5) == 0 && !strings.Contains(to, "tag") {
			text += " no state"
		}
		return text
	}
	var b strings.Builder
	if r.IntN(12) == 0 {
		b.WriteString("set skip on DEV\n")
	}
	b.WriteString("table <named> { 198.51.100.7, 100.64.0.0/10 }\n")
	for range 1 + r.IntN(6) {
		if r.IntN(8) == 0 {
			fmt.Fprintf(&b, "anchor \"a%d\"%s {\n", r.IntN(1000000), pick(r, "", " in", " in proto tcp", " on DEV", " inet"))
			for range 1 + r.IntN(3) {
				fmt.Fprintf(&b, " %s%s\n", pick(r, "pass", "block"), pick(r, "", " quick", " quick inet from ! 10.0.0.0/8", " from <named>", " quick inet"))
			}
			b.WriteString("}\n")
			continue
		}
		b.WriteString(rule() + "\n")
	}
	return strings.ReplaceAll(b.String(), "DEV", device)
}

func randomIPFW(r *rand.Rand, device string) string {
	var b strings.Builder
	if r.IntN(6) == 0 {
		b.WriteString("# no ipv6\n")
	}
	for i := range 1 + r.IntN(6) {
		does := pick(r, "allow", "allow", "deny", "deny", "count", "reset", "unreach port", "allow log", "deny log", "skipto 350", "skipto 550", "call 900", "prob 0.5 deny")
		protocol := pick(r, "ip", "ip", "ip4", "ip6", "tcp", "tcp", "udp", "icmp", "{ tcp or udp }", "not tcp")
		from := pick(r, "any", "any", "any", "10.0.0.0/8", "not 10.0.0.0/8", "table(1)", "not table(1)", "me", "not me", "10.0.0.0/8,198.51.100.7", "any 53", "any 1024-65535")
		to := pick(r, "any", "any", "me", "me", "not me", "192.0.2.1", "me 22", "me 22,80,8000-8100", "me not 22", "any not 53", "me6", "{ 192.0.2.1 or 192.0.2.9 }")
		options := pick(r, "", "", " in", " in", " out", " via DEV", " via lo0", " not via lo0", " in recv DEV", " in recv epair*", " setup", " established", " keep-state", " in setup keep-state", " frag", " not frag",
			" tcpflags syn,!ack", " tcpflags fin", " verrevpath", " not verrevpath in", " antispoof", " dst-port 22", " src-ip 10.0.0.0/8", " not src-ip 10.0.0.0/8", " { via lo0 or via DEV }", " limit src-addr 100", " icmptypes 8", " layer2", " not layer2", " MAC any any")
		switch keeps := strings.Contains(options, "keep-state") || strings.Contains(options, "limit"); {
		case keeps && !strings.HasPrefix(does, "allow") && does != "deny":
			// A rule that remembers a connection and then goes on, as skipto
			// does, was seen to leave the kernel of 15.1 answering
			// nothing, whatever it was asked.
			options = " in"
		case options == " established" && !strings.HasPrefix(does, "allow") && does != "count":
			// A rule that ends a connection already let in is not judged.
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
