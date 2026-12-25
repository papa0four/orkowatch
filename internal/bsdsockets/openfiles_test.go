// internal/bsdsockets/openfiles_test.go

package bsdsockets

import (
	"cmp"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
)

// The files of testdata/openbsd-8.0 are the two tables of kern.file on OpenBSD
// 8.0, as root and as an account of uid 1000 a moment later, with the first four
// files that are no socket kept of each process table. Beside what the system
// starts, listeners were running on every address and on loopback alone, one held
// by two processes, two UDP sockets on one port, a connection, one lately closed,
// a raw socket of each version of IP, a divert one, and a program whose name
// holds a space.

// openBSD is what the package makes of the captures of one account, a line for
// each internet socket.
func openBSD(t *testing.T, account string) (Host, []string) {
	t.Helper()
	host, err := OpenBSD(read(t, "openbsd-8.0", account, "files"), read(t, "openbsd-8.0", account, "processes"), openFileLength)
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	for _, of := range []struct {
		name    string
		entries []Entry
	}{{"tcp", host.TCP}, {"udp", host.UDP}, {"divert", host.Divert}, {"raw", host.Raw}} {
		for i, s := range Of(of.name, of.entries, host.Held) {
			var by []string
			for _, h := range s.Holders {
				by = append(by, fmt.Sprintf("%s/%d", host.Commands[h.PID], h.UID))
			}
			local := s.Local.String()
			if s.Remote.Port() != 0 {
				local += " to " + s.Remote.String()
			}
			held := strings.Join(by, ",")
			if host.Alike[of.entries[i].Kernel] {
				held += "one of several"
			}
			lines = append(lines, fmt.Sprintf("%s %s state %d carries %d by %s", s.Protocol, local, s.State, s.Number, cmp.Or(held, "none")))
		}
	}
	slices.Sort(lines)
	return host, lines
}

// Every socket netstat listed is read, with the program fstat named.
func TestOpenBSD(t *testing.T) {
	want := []string{
		"divert 0.0.0.0:7020 state 0 carries 0 by hold/0,hold/0",
		"raw 0.0.0.0:0 state 0 carries 1 by ping/51", "raw [::]:0 state 0 carries 58 by ping6/51",
		"tcp 0.0.0.0:22 state 1 carries 0 by sshd/0", "tcp 0.0.0.0:7002 state 1 carries 0 by nc/0", "tcp 0.0.0.0:7010 state 1 carries 0 by nc/1000", "tcp 0.0.0.0:7021 state 1 carries 0 by hold/0,hold/0",
		"tcp 127.0.0.1:32235 to 127.0.0.1:7003 state 10 carries 0 by none", "tcp 127.0.0.1:5392 to 127.0.0.1:7007 state 4 carries 0 by nc/0",
		"tcp 127.0.0.1:25 state 1 carries 0 by smtpd-dispatcher/95", "tcp 127.0.0.1:7003 state 1 carries 0 by nc/0", "tcp 127.0.0.1:7007 to 127.0.0.1:5392 state 4 carries 0 by a b/0", "tcp 127.0.0.1:7007 state 1 carries 0 by a b/0",
		"tcp [::1]:25 state 1 carries 0 by smtpd-dispatcher/95", "tcp [::1]:7004 state 1 carries 0 by nc/0", "tcp [::]:22 state 1 carries 0 by sshd/0", "tcp [fe80::1%3]:25 state 1 carries 0 by smtpd-dispatcher/95",
		"udp 0.0.0.0:0 state 0 carries 0 by dhcpleased/0", "udp 0.0.0.0:0 state 0 carries 0 by dhcpleased/77", "udp 0.0.0.0:7005 state 0 carries 0 by nc/0",
		"udp 0.0.0.0:7022 state 0 carries 0 by hold/0,hold/0", "udp 0.0.0.0:7022 state 0 carries 0 by hold/0,hold/0", "udp 10.0.2.15:68 state 0 carries 0 by dhcpleased/77",
		"udp [::]:0 state 0 carries 0 by slaacd/0", "udp [::]:0 state 0 carries 0 by slaacd/115", "udp [::]:7006 state 0 carries 0 by nc/0",
	}
	slices.Sort(want)
	if _, got := openBSD(t, "root"); !slices.Equal(got, want) {
		t.Errorf("root:\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}

	// An account that is not root is shown the same sockets, and no program for
	// those that nothing tells apart.
	for i, line := range want {
		if socket, _, _ := strings.Cut(line, " by "); strings.HasPrefix(line, "udp") && (strings.Contains(line, ":0 ") || strings.Contains(line, ":7022 ")) {
			want[i] = socket + " by one of several"
		}
	}
	slices.Sort(want)
	if _, got := openBSD(t, "account"); !slices.Equal(got, want) {
		t.Errorf("account:\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// A unix socket has its path and its program for either account, and a pair of
// connected ones a program for root alone.
func TestOpenBSDUnix(t *testing.T) {
	for _, account := range []string{"root", "account"} {
		host, _ := openBSD(t, account)
		i := slices.IndexFunc(host.Unix, func(e UnixEntry) bool { return e.Path == "/tmp/c.sock" })
		if i < 0 || host.Unix[i].Connected || host.Unix[i].Type != 1 {
			t.Fatalf("%s: %+v, want /tmp/c.sock, a stream with no peer", account, host.Unix)
		}
		if held := host.Held[host.Unix[i].Kernel]; len(held) != 1 || host.Commands[held[0].PID] != "nc" {
			t.Errorf("%s: /tmp/c.sock is held by %v, want nc", account, held)
		}
		pair := slices.IndexFunc(host.Unix, func(e UnixEntry) bool { return e.Path == "" && e.Connected && e.Type == 1 })
		if pair < 0 {
			t.Fatalf("%s: %+v, want one connected and unnamed", account, host.Unix)
		}
		if known := len(host.Held[host.Unix[pair].Kernel]) > 0; known != (account == "root") || host.Alike[host.Unix[pair].Kernel] == known {
			t.Errorf("%s: a connected pair's program is known: %v", account, known)
		}
	}
}

// On a processor that aligns eight bytes to four, what follows the first number
// not aligned to eight is four bytes nearer.
func TestOpenBSD386(t *testing.T) {
	nearer := func(table []byte) (out []byte) {
		for r := range slices.Chunk(table, openFileLength) {
			out = append(append(out, r[:openRoutes+4]...), r[openRoutes+8:openFileLength-4]...)
		}
		return out
	}
	length := OpenFileLength("386")
	if length != 624 || OpenFileLength("amd64") != 632 {
		t.Fatalf("lengths %d and %d, want those the compiler gives, 624 and 632", length, OpenFileLength("amd64"))
	}
	host, err := OpenBSD(nearer(read(t, "openbsd-8.0", "root", "files")), nearer(read(t, "openbsd-8.0", "root", "processes")), length)
	if err != nil {
		t.Fatal(err)
	}
	if want, _ := openBSD(t, "root"); fmt.Sprint(host) != fmt.Sprint(want) {
		t.Errorf("%+v\nwant\n%+v", host, want)
	}
}

func TestOpenBSDRefuses(t *testing.T) {
	files, processes := read(t, "openbsd-8.0", "root", "files"), read(t, "openbsd-8.0", "root", "processes")
	for name, tables := range map[string][2][]byte{
		"sockets cut short":            {files[:len(files)-1], processes},
		"processes cut short":          {files, processes[:len(processes)-1]},
		"a file that is no socket":     {processes, processes},
		"structures of another length": {files[:openFileLength+8], processes},
	} {
		if _, err := OpenBSD(tables[0], tables[1], openFileLength); !errors.Is(err, errLayout) {
			t.Errorf("%s: %v, want it refused", name, err)
		}
	}
	if host, err := OpenBSD(nil, nil, openFileLength); err != nil || len(host.TCP) != 0 {
		t.Errorf("a host with no sockets: %+v, %v", host, err)
	}
}

// A process with a socket open twice is named once, by its account and not its
// group.
func TestOpenBSDHolderOnce(t *testing.T) {
	processes := slices.Clone(read(t, "openbsd-8.0", "root", "processes"))
	for r := range slices.Chunk(processes, openFileLength) {
		binary.NativeEndian.PutUint32(r[openUID+4:], 4242) // p_gid
	}
	host, err := OpenBSD(read(t, "openbsd-8.0", "root", "files"), append(processes, processes...), openFileLength)
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(host.TCP, func(e Entry) bool { return e.Local.Port() == 7010 })
	if held := host.Held[host.TCP[i].Kernel]; len(held) != 1 || held[0].UID != 1000 {
		t.Errorf("held by %v, want one process of uid 1000", held)
	}
}
