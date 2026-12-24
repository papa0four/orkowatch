//go:build linux

// internal/security/checker/nftables_linux_test.go

package checker

import (
	"encoding/base64"
	"encoding/binary"
	"errors"
	"slices"
	"testing"

	"golang.org/x/sys/unix"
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

// A chain filters what arrives when it is on the input hook, reaches IPv4, is
// of a table in use, and drops by policy or holds a rule. Those on another
// hook or none, of IPv6 alone, of a dormant table, or that accept with no
// rule do not.
func TestIngressChains(t *testing.T) {
	want := []string{
		"table inet host, chain input: policy accept, rules: 2",
		"table ip filter, chain INPUT: policy drop, rules: 1",
	}
	chains, err := ingressChains(listed(t, nfTables), listed(t, nfChains), nil)
	var got []string
	for _, chain := range chains {
		got = append(got, chain.text)
	}
	if err != nil || !slices.Equal(got, want) {
		t.Errorf("chains %q, %v, want %q", got, err, want)
	}
	if chains, err := ingressChains(listed(t, nfEmpty), listed(t, nfEmpty), listed(t, nfEmpty)); err != nil || len(chains) != 0 {
		t.Errorf("chains %v, %v of a kernel that holds none", chains, err)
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
