//go:build freebsd || openbsd

// internal/bsdfilter/kernel_test.go

package bsdfilter

import (
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/papa0four/orkowatch/internal/arrival"
	"github.com/papa0four/orkowatch/internal/arrival/arrivaltest"
)

// These tests hold the package to the kernels of FreeBSD and OpenBSD. The test
// program makes two networks joined by a cable, each a jail's on FreeBSD, and a
// routing domain on OpenBSD. It runs itself again in both: one loads rule sets
// and listens, and the other sends. The filters are the host's own on OpenBSD,
// and on FreeBSD their modules are, so a host that runs these tests is to be
// one that can be spared.
//
// OWATCH_KERNEL_RULESETS is how many random rule sets of each filter to
// compare, and OWATCH_KERNEL_SEED the seed they are made from. With
// OWATCH_KERNEL_RECORD set to a file, what is compared is recorded there, for
// TestRecorded to hold the package to on every system. The tests run only where
// OWATCH_KERNEL_REQUIRED is set.

const (
	roleVariable     = "OWATCH_KERNEL_ROLE"
	rulesetsVariable = "OWATCH_KERNEL_RULESETS"
	seedVariable     = "OWATCH_KERNEL_SEED"
	requiredVariable = "OWATCH_KERNEL_REQUIRED"
	deviceVariable   = "OWATCH_KERNEL_DEVICE"
	recordVariable   = "OWATCH_KERNEL_RECORD"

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

// run has the test program run itself at both ends, as the words before it say
// each is run, and compares until the test is to end.
func run(t *testing.T, here, far []string, device string) {
	t.Helper()
	itself, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	at := func(within []string, role string, args ...string) *exec.Cmd {
		words := append(append(slices.Clone(within), itself), args...)
		c := exec.Command(words[0], words[1:]...) // #nosec G204 -- this test program itself
		c.Env = append(os.Environ(), roleVariable+"="+role, deviceVariable+"="+device)
		return c
	}
	peer := at(far, "peer")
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
	host := at(here, "host", "-test.run", "^TestAtOneEnd$", "-test.v", "-test.timeout", limit)
	host.ExtraFiles = []*os.File{tell, hear}
	host.Stdout, host.Stderr = os.Stdout, os.Stderr
	if err := host.Run(); err != nil {
		t.Error(err)
	}
	if err := errors.Join(tell.Close(), asked.Close(), peer.Process.Kill()); err != nil {
		t.Error(err)
	}
	_ = peer.Wait() //nolint:errcheck // it was killed, so it ends with an error
}

// cable is the end of it that listens, and the interface it is.
type cable struct {
	*arrivaltest.Cable
	device string
	record *json.Encoder
}

// filterTest is how one filter is held to the kernel: the rule sets people
// write, how others are made, and how one is loaded and read back.
type filterTest struct {
	fixed  []string
	random func(r *rand.Rand, device string) string
	load   func(t *testing.T, rules string) (recording, error)
}

// TestAtOneEnd is what TestKernel runs.
func TestAtOneEnd(t *testing.T) {
	if os.Getenv(roleVariable) != "host" {
		t.Skip("run by TestKernel")
	}
	j := cable{arrivaltest.Listen(t, os.NewFile(askedFile, "asked"), os.NewFile(answersFile, "answers")), os.Getenv(deviceVariable), nil}
	if file := os.Getenv(recordVariable); file != "" {
		into, err := os.Create(file) // #nosec G304 -- a file the one who runs the tests names
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := into.Close(); err != nil {
				t.Error(err)
			}
		})
		j.record = json.NewEncoder(into)
		j.record.SetEscapeHTML(false)
	}
	number := func(variable string, otherwise int) int {
		if n, err := strconv.Atoi(os.Getenv(variable)); err == nil {
			return n
		}
		return otherwise
	}
	rulesets, seed := number(rulesetsVariable, defaultRulesets), number(seedVariable, int(time.Now().UnixNano()))
	t.Logf("%s=%d %s=%d", rulesetsVariable, rulesets, seedVariable, seed)

	for name, filter := range filterTests {
		t.Run(name, func(t *testing.T) { j.hold(t, filter, rulesets, seed) })
	}
}

// hold compares every fixed rule set, none of which may be unclear, and then
// random ones.
func (j cable) hold(t *testing.T, filter filterTest, rulesets, seed int) {
	var count arrivaltest.Tally
	for _, text := range filter.fixed {
		before := count
		if j.compare(t, filter, strings.NewReplacer("DEV", j.device, "GROUP", deviceGroup).Replace(text), &count); count.Refused > before.Refused && !strings.Contains(text, "# since 15") || count.Unclear > before.Unclear {
			t.Errorf("not loaded, or unclear: %s", text)
		}
	}

	random := rand.New(rand.NewPCG(uint64(seed), 0)) // #nosec G404 G115 -- rule sets to test with, not a secret
	for range rulesets {
		j.compare(t, filter, filter.random(random, j.device), &count)
		if count.Wrong > 400 {
			t.Fatalf("stopped after %+v", count)
		}
	}
	t.Logf("%+v", count)
	if count.Refused*5 > rulesets || count.Unclear*5 > count.Right {
		t.Errorf("%+v: too few rule sets were loaded, or too many answers are unclear, to show anything", count)
	}
}

// compare loads one rule set and holds what the package says to what arrives.
func (j cable) compare(t *testing.T, filter filterTest, text string, count *arrivaltest.Tally) {
	t.Helper()
	read, err := filter.load(t, text)
	if err != nil {
		count.Refused++
		t.Logf("not loaded: %v\n%s", err, text)
		return
	}
	devices, err := arrival.Devices(map[string]bool{j.device: true})
	if err != nil {
		t.Fatal(err)
	}
	devices = slices.DeleteFunc(devices, func(d *arrival.Device) bool { return d.Name != j.device })
	read.Elsewhere = strings.Contains(text, notListening)
	count.Answered = !read.Elsewhere
	rules := read.rules()
	read.Device, read.Arrived = j.device, j.Compare(t, "\n"+text, arrival.Fates(devices, rules.Follow), arrival.Any(devices, rules.Blocks), count)
	if j.record != nil {
		read.Listing, read.Translations = numbered(read.Listing), numbered(read.Translations)
		if err := j.record.Encode(read); err != nil {
			t.Fatal(err)
		}
	}
}

// namedPort is a port FreeBSD prints by the name its services file gives it.
var namedPort = regexp.MustCompile(`port (!?=) ([a-z][\w-]*)`)

// numbered is a listing with each port by its number, as a system without that
// file is to read it.
func numbered(listing string) string {
	return namedPort.ReplaceAllStringFunc(listing, func(port string) string {
		words := strings.Fields(port)
		number, _ := portNumber(words[2])
		return fmt.Sprintf("port %s %d", words[1], number)
	})
}

// loadPF loads rules into pf and reads them back as it prints them. What the
// host answers is let out ahead of them: a packet let in whose answer is
// blocked opens no connection, and only the way in is judged.
func loadPF(t *testing.T, rules string) (recording, error) {
	t.Helper()
	at := 0
	for line := range strings.Lines(rules) {
		if !slices.ContainsFunc(ahead, func(kind string) bool { return strings.HasPrefix(line, kind) }) {
			break
		}
		at += len(line)
	}
	rules, within, _ := strings.Cut(rules, withinAnchor)
	rules = rules[:at] + "pass out quick all flags any no state\n" + rules[at:]
	out, err := shell(pfAlone + "; pfctl -F all >/dev/null 2>&1; pfctl -f - <<'E'\n" + pfAhead + rules + "\nE\npfctl -a t/one -f - <<'E'\n" + within + "\nE\npfctl -e 2>/dev/null || true")
	if err != nil {
		return recording{}, fmt.Errorf("%w %.300s", err, out)
	}
	listing, err := exec.Command("pfctl", "-a", "*", "-sr").Output()
	if err != nil {
		t.Fatal(err)
	}
	of, err := pfHost(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return recording{Filter: "pf", Listing: string(listing), Skipped: of.Skipped, Groups: of.Groups, Since15: of.Since15, OpenBSD: of.OpenBSD, Translations: of.Translations, tables: of.HeldTables}, nil
}

// notListening is the address of a host that does not answer, which rules send
// packets to.
const notListening = "198.51.100.9"

// ahead are the kinds of line that come before the rules that filter.
var ahead = []string{"set ", "table ", "scrub ", "no scrub ", "rdr", "no rdr ", "binat", "nat"}

// withinAnchor stands between the rules of pf's own and those a program loads
// into the anchor t/one, as fail2ban does into one of its own.
const withinAnchor = "\n# within\n"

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
	"block in proto udp",
	"anchor \"q\" quick on DEV {\n pass in\n}\nblock in on DEV",
	"anchor \"q\" quick {\n pass in inet proto udp\n}\nblock in",
	"anchor \"q\" quick {\n block in quick inet proto udp to port 53\n}\npass in",
	"anchor \"q\" quick {\n match in tag seen\n}\nblock in",
	"anchor \"q\" quick {\n anchor \"r\" {\n  pass in\n }\n block in\n}",
	"anchor \"q\" quick {\n match in tag seen\n}\nanchor \"r\" {\n pass in\n}\nblock in",
	"anchor \"t/*\"\npass in inet6" + withinAnchor + "table <within> { 0.0.0.0/0 }\nblock in from <within>",
	"table <world> { 0.0.0.0/0 }\nanchor \"t\" {\n block in from <world>\n}",
	"anchor \"none/*\" quick\nblock in",
	"anchor \"none/*\" quick\nanchor \"r\" {\n pass in\n}\nblock in",
	"anchor \"q\" all tagged seen {\n block in\n}\npass in",
	"anchor \"q\" all tag seen {\n pass in\n}\nblock in tagged seen",
	"anchor \"q\" quick {\n anchor \"r\" {\n  pass in proto tcp\n }\n}\nblock in",
	"pass in\nmatch in quick\nblock in",
	"pass in\nmatch in quick proto tcp to port 22\nblock in",
	"table <world> { 0.0.0.0/0 }\nblock in from <world>\npass in inet6",
	"table <everyone> { 0.0.0.0/0, ::/0 }\nblock in from ! <everyone>",
	"antispoof quick for DEV\npass",
	"block in on GROUP",
	"block in on em",
	"block in from any to self",
	"block in from any to (self)",
	"block in inet from any to 192.0.2.9",
	"block in proto tcp to port 1025:65535\nblock in proto udp to port >= 1025",
}

func pick(r *rand.Rand, from ...string) string { return from[r.IntN(len(from))] }

func randomPF(r *rand.Rand, device string) string {
	rule := func() string {
		does := pick(r, "pass", "pass", "block", "block", "block return", "match")
		direction := pick(r, " in", " in", " in", "", " out")
		quick := pick(r, "", "", " quick")
		on := pick(r, "", "", "", " on DEV", " on DEV", " on ! DEV", " on lo0", " on ! lo0", " on GROUP", " on ! GROUP")
		to := pick(r, "", "", " proto tcp", " proto udp", " proto { tcp, udp }", " inet", " inet6", " inet proto icmp", " inet6 proto ipv6-icmp",
			" proto tcp to port 22", " proto tcp to port != 22", " proto tcp to port { 22, 80 }", " proto udp to port 53", " proto udp to port != 53", " proto tcp to port 100:200", " proto tcp to port 100 >< 200",
			" proto tcp to port 100 <> 200", " proto tcp to port < 50", " proto udp to port > 65500", " proto tcp from any port 53", " proto tcp from any port > 1023",
			" inet from 10.0.0.0/8", " inet from ! 10.0.0.0/8", " inet6 from fd00::/8", " inet6 from ! fd00::/8", " from <named>", " from ! <named>", " from <world>", " from ! <world>", " to (self)", " proto tcp to port >= 1000", " proto udp to port 1000:65535", " inet to 192.0.2.1", " inet to ! 192.0.2.1", " inet6 to 2001:db8::1", " to (DEV)",
			" from no-route", " from urpf-failed", " proto tcp flags S/SA", " proto tcp flags A/A", " proto tcp flags any", " tagged x", " ! tagged x", " tag x", " tag y", " inet proto tcp from ! 10.0.0.0/8 to (DEV) port != 22",
			" label \"a block in b\"", " probability 50%")
		if strings.Contains(to, "A/A") {
			// One that decides on these takes over a connection let in by its first
			// packet, where nothing remembers it, and that is not judged.
			does = "match"
		}
		if strings.Contains(to, "S/SA") && does == "match" {
			quick = "" // which would leave the rest of the connection to others
		}
		text := does + direction + quick + on + to
		if does == "pass" && r.IntN(5) == 0 && !strings.Contains(to, "tag") && !strings.Contains(to, "flags") {
			text += " no state"
		}
		return text
	}
	var b strings.Builder
	if r.IntN(12) == 0 {
		b.WriteString("set skip on DEV\n")
	}
	b.WriteString("table <named> { 198.51.100.7, 100.64.0.0/10 }\ntable <world> { 0.0.0.0/0 }\n")
	redirects := r.IntN(3) == 0
	if redirects {
		b.WriteString(randomTranslations(r))
	}
	for range 1 + r.IntN(6) {
		if redirects && r.IntN(4) == 0 {
			b.WriteString(randomRedirect(r))
		}
		if r.IntN(8) == 0 {
			fmt.Fprintf(&b, "anchor \"a%d\"%s {\n", r.IntN(200), pick(r, "", " in", " in proto tcp", " on DEV", " inet", " quick", " in quick", " quick on DEV inet", " all tagged x", " all ! tagged y", " in all tag x", " quick proto udp"))
			for range 1 + r.IntN(3) {
				fmt.Fprintf(&b, " %s%s\n", pick(r, "pass", "block", "match"), pick(r, "", " quick", " proto tcp", " proto udp to port 53", " tag y", " all tagged x", " quick inet from ! 10.0.0.0/8", " from <named>", " quick inet"))
			}
			b.WriteString("}\n")
			continue
		}
		b.WriteString(rule() + "\n")
	}
	return strings.NewReplacer("DEV", device, "GROUP", deviceGroup).Replace(b.String())
}

// randomEnds is a packet by the port it is sent to, and where one is sent in
// place of that: to a port here that listens, or to where nothing does. as
// stands between them.
func randomEnds(r *rand.Rand, as string) string {
	to := pick(r, " inet proto tcp to port 22|192.0.2.1 port 80", " inet proto udp to port 53|192.0.2.1 port 2000", " inet proto udp to port 1:100|192.0.2.1 port 1000", " inet proto tcp to port 1:100|192.0.2.1 port 99:100",
		" inet proto tcp to 192.0.2.1 port 1000:8191|192.0.2.1 port 200:201", " inet proto tcp to port 22|198.51.100.9", " inet proto udp from ! 10.0.0.0/8 to any|198.51.100.9", " inet proto tcp to port != 22|192.0.2.1 port 22",
		" inet6 proto tcp to port 22|2001:db8::1 port 80", " inet6 proto udp to 2001:db8::1 port 50:8000|2001:db8::1 port 8191:8192", " inet6 proto tcp to port 80|2001:db8::1 port 80")
	return strings.Replace(to, "|", as, 1) + "\n"
}
