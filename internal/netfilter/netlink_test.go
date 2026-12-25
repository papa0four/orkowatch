//go:build linux

// internal/netfilter/netlink_test.go

package netfilter

import (
	"encoding/base64"
	"encoding/binary"
	"errors"
	"math/rand/v2"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/papa0four/orkowatch/internal/arrival"
)

// What the kernel of WSL, 6.18.58.1, answered in a network namespace of its
// own when asked for the tables and the chains of nf_tables, read from the
// netlink socket and in its byte order. nfTables and nfChains are of these
// rule sets together:
//
//	table ip filter, by iptables: chain INPUT, policy drop, one rule
//	table ip nat, by iptables: chain PREROUTING, one rule
//	table inet host: chain deny, on no hook; chain input, policy accept, two
//	rules; chain empty, on input, policy accept, no rule; chain forward,
//	policy drop
//	table ip6 six: chain input, policy drop
//	table inet asleep, dormant: chain input, policy drop
//
// nfEmpty is of none. nfRefused is what an account other than root is
// answered, and nfNoSubsystem what is answered for a part of netfilter the
// kernel does not have.
const (
	nfTables = "PAAAAAAKAgAAAAAA8wIAAAIAAAULAAEAZmlsdGVyAAAIAAMAAAAAAQwABAAAAAAAAAAAAQgAAgAAAAAAOAAAAAAKAgAAAAAA" +
		"8wIAAAIAAAUIAAEAbmF0AAgAAwAAAAABDAAEAAAAAAAAAAACCAACAAAAAAA8AAAAAAoCAAAAAADzAgAAAQAABQkAAQBob3N0" +
		"AAAAAAgAAwAAAAAEDAAEAAAAAAAAAAADCAACAAAAAAA4AAAAAAoCAAAAAADzAgAACgAABQgAAQBzaXgACAADAAAAAAEMAAQA" +
		"AAAAAAAAAAQIAAIAAAAAADwAAAAACgIAAAAAAPMCAAABAAAFCwABAGFzbGVlcAAACAADAAAAAAEMAAQAAAAAAAAAAAUIAAIA" +
		"AAAAARQAAAADAAIAAAAAAPMCAAAAAAAA"
	nfChains = "jAAAAAMKAgAAAAAA8wIAAAIAAAULAAEAZmlsdGVyAAAKAAMASU5QVVQAAAAMAAIAAAAAAAAAAAEUAAQACAABAAAAAAEIAAIA" +
		"AAAAAAgABQAAAAAACwAHAGZpbHRlcgAAHAAIAAwAAgAAAAAAAAAAAAwAAQAAAAAAAAAAAAgACgAAAAABCAAGAAAAAAFsAAAA" +
		"AwoCAAAAAADzAgAAAgAABQgAAQBuYXQADwADAFBSRVJPVVRJTkcAAAwAAgAAAAAAAAAAARQABAAIAAEAAAAAAAgAAgD///+c" +
		"CAAFAAAAAAEIAAcAbmF0AAgACgAAAAABCAAGAAAAAAFAAAAAAwoCAAAAAADzAgAAAQAABQkAAQBob3N0AAAAAAkAAwBkZW55" +
		"AAAAAAwAAgAAAAAAAAAAAQgABgAAAAACcAAAAAMKAgAAAAAA8wIAAAEAAAUJAAEAaG9zdAAAAAAKAAMAaW5wdXQAAAAMAAIA" +
		"AAAAAAAAAAIUAAQACAABAAAAAAEIAAIAAAAAAAgABQAAAAABCwAHAGZpbHRlcgAACAAKAAAAAAEIAAYAAAAAAnAAAAADCgIA" +
		"AAAAAPMCAAABAAAFCQABAGhvc3QAAAAACgADAGVtcHR5AAAADAACAAAAAAAAAAADFAAEAAgAAQAAAAABCAACAAAAAAEIAAUA" +
		"AAAAAQsABwBmaWx0ZXIAAAgACgAAAAABCAAGAAAAAABwAAAAAwoCAAAAAADzAgAAAQAABQkAAQBob3N0AAAAAAwAAwBmb3J3" +
		"YXJkAAwAAgAAAAAAAAAABBQABAAIAAEAAAAAAggAAgAAAAAACAAFAAAAAAALAAcAZmlsdGVyAAAIAAoAAAAAAQgABgAAAAAA" +
		"bAAAAAMKAgAAAAAA8wIAAAoAAAUIAAEAc2l4AAoAAwBpbnB1dAAAAAwAAgAAAAAAAAAAARQABAAIAAEAAAAAAQgAAgAAAAAA" +
		"CAAFAAAAAAALAAcAZmlsdGVyAAAIAAoAAAAAAQgABgAAAAAAcAAAAAMKAgAAAAAA8wIAAAEAAAULAAEAYXNsZWVwAAAKAAMA" +
		"aW5wdXQAAAAMAAIAAAAAAAAAAAEUAAQACAABAAAAAAEIAAIAAAAAAAgABQAAAAAACwAHAGZpbHRlcgAACAAKAAAAAAEIAAYA" +
		"AAAAABQAAAADAAIAAAAAAPMCAAAAAAAA"
	nfEmpty       = "FAAAAAMAAgAAAAAA5gIAAAAAAAA="
	nfRefused     = "KAAAAAIAAAAAAAAA2gIAAP////8UAAAABAoBAwAAAAAAAAAAAAAAAA=="
	nfNoSubsystem = "KAAAAAIAAAAAAAAA4QIAAOr///8UAAAAAQ0BAwAAAAAAAAAAAAAAAA=="
)

// captured is an answer's bytes, on a host of the byte order it was read in.
func captured(t *testing.T, answer string) []byte {
	t.Helper()
	if binary.NativeEndian.Uint16([]byte{1, 0}) != 1 {
		t.Skip("the answers were captured on a little-endian host")
	}
	data, err := base64.StdEncoding.DecodeString(answer)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// listed is the objects of a whole answer.
func listed(t *testing.T, answer string) []nfObject {
	t.Helper()
	objects, done, err := nfObjects(captured(t, answer))
	if err != nil || !done {
		t.Fatalf("done %t, %v", done, err)
	}
	return objects
}

// noElements is a set whose elements were not captured.
func noElements(tableName, string) func() ([]nfObject, error) {
	return func() ([]nfObject, error) { return nil, errNFMalformed }
}

// A chain can block what arrives when it is on a hook of a packet's way in,
// is of a table in use, and drops by policy or by a rule. The rules of these
// chains were not captured, so those that accept by policy block nothing.
func TestFiltersOfListedChains(t *testing.T) {
	bases, err := chainsOf(lists{tables: listed(t, nfTables), chains: listed(t, nfChains)}, noElements)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"table ip filter, chain INPUT: policy drop, rules: 0", "table ip6 six, chain input: policy drop, rules: 0"}
	if got := (&Rules{bases: bases}).Filters(); !slices.Equal(got, want) {
		t.Errorf("filters %q, want %q", got, want)
	}
	if _, err := chainsOf(lists{chains: listed(t, nfChains)}, noElements); !errors.Is(err, errNFChanged) {
		t.Errorf("chains of tables not listed gave %v", err)
	}
	if bases, err := chainsOf(lists{tables: listed(t, nfEmpty), chains: listed(t, nfEmpty), rules: listed(t, nfEmpty)}, noElements); err != nil || len(bases) != 0 {
		t.Errorf("%d chains, %v of a kernel that holds none", len(bases), err)
	}
}

// capturedSets are rule sets that ufw 0.36.1, firewalld 1.1.1, iptables 1.8.7,
// and fail2ban wrote on Ubuntu 22.04, as the kernel listed them, and the fate
// of a TCP packet over IPv4 that no rule of theirs names. firewalld decides by
// sets, whose elements were not captured, and queue hands packets to a program.
var capturedSets = map[string]arrival.Fate{
	"ufw": arrival.Blocked, "ufw-allow": arrival.Accepted, "firewalld": arrival.Unclear, "rhel-iptables": arrival.Blocked, "logdrop-iptables": arrival.Blocked, "f2b-iptables": arrival.Accepted, "queue": arrival.Unclear,
}

func capturedLists(t *testing.T, set string) [3][]byte {
	t.Helper()
	captured(t, "") // skips a host of another byte order
	var data [3][]byte
	for i, list := range []string{"tables", "chains", "rules"} {
		read, err := os.ReadFile(filepath.Join("testdata", "captured", set+"."+list))
		if err != nil {
			t.Fatal(err)
		}
		data[i] = read
	}
	return data
}

// fateOf judges the lists of a rule set, each an answer's bytes.
func fateOf(data [3][]byte) (arrival.Fate, error) {
	var parts [3][]nfObject
	for i, d := range data {
		objects, _, err := nfObjects(d)
		if err != nil {
			return arrival.Unclear, err
		}
		parts[i] = objects
	}
	bases, err := chainsOf(lists{tables: parts[0], chains: parts[1], rules: parts[2]}, noElements)
	if err != nil {
		return arrival.Unclear, err
	}
	inOrder(bases)
	d := &arrival.Device{Name: "eth0", Index: 2, Routed: true, Address: map[arrival.Family]netip.Addr{arrival.IPv4: netip.MustParseAddr("192.0.2.1")}}
	rules := &Rules{bases: bases, devices: map[*arrival.Device]*device{d: {Device: d}}}
	rules.Filters()
	return rules.Arrivals()[0].Fate, nil
}

func TestFateOfCapturedRules(t *testing.T) {
	for set, want := range capturedSets {
		if got, err := fateOf(capturedLists(t, set)); err != nil || got != want {
			t.Errorf("%s: %s, %v, want %s", set, got, err, want)
		}
	}
}

// An answer damaged anywhere is refused or judged, and never read past its
// end: the kernel is trusted, but not to be of a version known here.
func TestDamagedRulesAreRefusedOrJudged(t *testing.T) {
	random := rand.New(rand.NewPCG(1, 2)) // #nosec G404 -- damage to test with, not a secret
	for set := range capturedSets {
		whole := capturedLists(t, set)
		for range 4000 {
			data := whole
			which := random.IntN(len(data))
			data[which] = slices.Clone(data[which])
			for range 1 + random.IntN(4) {
				data[which][random.IntN(len(data[which]))] = byte(random.IntN(256)) // #nosec G115 -- below 256
			}
			_, _ = fateOf(data) //nolint:errcheck // either outcome is right, and a panic is the fault
		}
	}
}

// An answer that is an error is that error, and one cut anywhere is refused
// or is the start of a longer one: it is never read as a whole answer.
func TestNFObjectsRefuses(t *testing.T) {
	for answer, want := range map[string]error{nfRefused: unix.EPERM, nfNoSubsystem: unix.EINVAL} {
		if _, _, err := nfObjects(captured(t, answer)); !errors.Is(err, want) {
			t.Errorf("error %v, want %v", err, want)
		}
	}

	whole := captured(t, nfChains)
	for n := range whole {
		if _, done, err := nfObjects(whole[:n]); done && err == nil {
			t.Fatalf("the first %d of %d bytes were read as a whole answer", n, len(whole))
		}
	}

	changed := slices.Clone(whole)
	changed[6] |= unix.NLM_F_DUMP_INTR
	if _, _, err := nfObjects(changed); !errors.Is(err, errNFChanged) {
		t.Errorf("rules changed while they were read gave %v", err)
	}
	for _, at := range []int{0, unix.SizeofNlMsghdr + nfHeaderLen} {
		short := slices.Clone(whole)
		clear(short[at : at+2])
		if _, _, err := nfObjects(short); !errors.Is(err, errNFMalformed) {
			t.Errorf("a length of zero at byte %d gave %v", at, err)
		}
	}
}

// A condition on ports names the packet where it lets it by for its port, and
// not where every port is let by or the condition is turned about.
func TestPortsNameAPacket(t *testing.T) {
	ports := func(low, high uint16, inverted byte) []byte {
		info := make([]byte, 12)
		binary.NativeEndian.PutUint16(info[2:], 1<<16-1)
		binary.NativeEndian.PutUint16(info[4:], low)
		binary.NativeEndian.PutUint16(info[6:], high)
		info[11] = inverted
		return info
	}
	for name, tc := range map[string]struct {
		info  []byte
		met   condition
		named bool
	}{
		"its port":              {ports(40007, 40007, 0), always, true},
		"a range of it":         {ports(1024, 65535, 0), always, true},
		"every port":            {ports(0, 65535, 0), always, false},
		"another port":          {ports(22, 22, 0), never, false},
		"all but another":       {ports(22, 22, portsTargetInvert), always, false},
		"all but its port":      {ports(40007, 40007, portsTargetInvert), never, false},
		"a structure too short": {ports(22, 22, 0)[:5], perhaps, false},
	} {
		sample := arrival.Packet{Protocol: arrival.TCP, Port: 40007, Source: netip.MustParseAddr("203.0.113.77"), Target: netip.MustParseAddr("192.0.2.1")}
		m := machine{packet: newPacket(sample, &device{}), applies: always}
		m.match("tcp", 0, tc.info)
		if m.applies != tc.met || m.applies == always && m.named != tc.named {
			t.Errorf("%s: applies %d and names it %t, want %d and %t", name, m.applies, m.named, tc.met, tc.named)
		}
	}
}
