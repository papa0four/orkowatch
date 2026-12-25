// internal/bsdsockets/bsdsockets_test.go

package bsdsockets

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// The files of testdata are what sysctl -b and sockstat gave on FreeBSD 15.1 and
// 14.5, as root and, in hidden, as an account of uid 1001 with
// security.bsd.see_other_uids at 0. The same programs were running on both:
// listeners on every address and on loopback alone, over each version of IP and
// over both at once, two connections, a raw socket, an SCTP one, a unix one, and
// a program whose name holds a space.

// read is one of those files, on a host of the byte order they were made on.
func read(t *testing.T, parts ...string) []byte {
	t.Helper()
	if binary.NativeEndian.Uint16([]byte{1, 0}) != 1 {
		t.Skip("the tables were captured on a little-endian host")
	}
	data, err := os.ReadFile(filepath.Join(append([]string{"testdata"}, parts...)...)) // #nosec G304 -- a file of testdata
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// host is what the package makes of one capture's internet sockets, a line each.
func host(t *testing.T, release, account string) (all []Socket, lines []string) {
	t.Helper()
	held, err := Holders(read(t, release, account, "files"))
	if err != nil {
		t.Fatal(err)
	}
	for _, of := range []struct {
		name string
		read func([]byte) ([]Entry, error)
	}{{"tcp", TCP}, {"udp", Internet}, {"udplite", Internet}} {
		entries, err := of.read(read(t, release, account, of.name))
		if err != nil {
			t.Fatalf("%s: %v", of.name, err)
		}
		all = append(all, Of(of.name, entries, held)...)
	}
	listed, err := Sockstat(string(read(t, release, account, "sockstat")))
	if err != nil {
		t.Fatal(err)
	}
	all, commands := Combine(all, listed)
	for _, s := range all {
		var by []string
		for _, h := range s.Holders {
			by = append(by, fmt.Sprintf("%s/%d", commands[h.PID], h.UID))
		}
		remote := ""
		if s.Remote.Port() != 0 {
			remote = " connected"
		}
		local := s.Local.String()
		if remote != "" && s.Local.Port() > 7999 {
			local = s.Local.Addr().String() // a port the system picked
		}
		lines = append(lines, strings.TrimSpace(fmt.Sprintf("%s %s%s of %d state %d%s by %s from %d", s.Protocol, local, remote, s.UID, s.State, s.Named, strings.Join(by, ","), s.Source)))
	}
	slices.Sort(lines)
	return all, lines
}

// Every socket is read alike on both releases, with the account and the program
// that hold it, and the two sources agree on all but SCTP's, which sockstat
// alone lists.
func TestHost(t *testing.T) {
	want := []string{
		"sctp 127.0.0.1:7008 of 0 state 0LISTEN by nc/0 from 2",
		"tcp 0.0.0.0:7002 of 0 state 1 by nc/0 from 0", "tcp 0.0.0.0:7010 of 1001 state 1 by nc/1001 from 0",
		"tcp 127.0.0.1 connected of 0 state 4 by nc/0 from 0", "tcp 127.0.0.1:7001 connected of 0 state 4 by nc/0 from 0", "tcp 127.0.0.1:7001 of 0 state 1 by nc/0 from 0", "tcp 127.0.0.1:7007 of 0 state 1 by a b/0 from 0",
		"tcp ::1 connected of 0 state 4 by nc/0 from 0", "tcp [::1]:7004 connected of 0 state 4 by nc/0 from 0", "tcp [::1]:7004 of 0 state 1 by nc/0 from 0", "tcp [::]:7003 of 0 state 1 by nc/0 from 0", "tcp [::]:7006 of 0 state 1 by nc/0 from 0",
		"udp 0.0.0.0:514 of 0 state 0 by syslogd/0 from 0", "udp 0.0.0.0:7005 of 0 state 0 by nc/0 from 0", "udp 127.0.0.1 connected of 0 state 0 by nc/0 from 0", "udp [::]:514 of 0 state 0 by syslogd/0 from 0",
	}
	slices.Sort(want)
	for _, release := range []string{"15.1", "14.5"} {
		if _, got := host(t, release, "root"); !slices.Equal(got, want) {
			t.Errorf("%s:\n%s\nwant\n%s", release, strings.Join(got, "\n"), strings.Join(want, "\n"))
		}
	}
}

// An account the host hides others from is given its own sockets and no sign
// that there are more, but for SCTP's, with no process to hold them.
func TestHiddenHost(t *testing.T) {
	want := []string{"sctp 127.0.0.1:7008 of 0 state 0LISTEN by  from 2", "tcp 0.0.0.0:7010 of 1001 state 1 by nc/1001 from 0"}
	for _, release := range []string{"15.1", "14.5"} {
		if _, got := host(t, release, "hidden"); !slices.Equal(got, want) {
			t.Errorf("%s: %q, want %q", release, got, want)
		}
	}
}

func TestRawAndUnix(t *testing.T) {
	for _, release := range []string{"15.1", "14.5"} {
		raw, err := Internet(read(t, release, "root", "raw"))
		if err != nil || !slices.ContainsFunc(raw, func(e Entry) bool { return e.Protocol == 1 && e.IPv4 }) {
			t.Errorf("%s: %+v, %v, want one that carries ICMP", release, raw, err)
		}
		for name, path := range map[string]string{"stream": "/tmp/c.sock", "seqpacket": "/var/run/devd.seqpacket.pipe", "dgram": "/var/run/log"} {
			entries, err := Unix(read(t, release, "root", name))
			i := slices.IndexFunc(entries, func(e UnixEntry) bool { return e.Path == path })
			if err != nil || i < 0 || entries[i].Listening != (name != "dgram") || entries[i].Connected {
				t.Errorf("%s: %s: %+v, %v", release, name, entries, err)
			}
		}
		stream, err := Unix(read(t, release, "root", "stream"))
		if err != nil || !slices.ContainsFunc(stream, func(e UnixEntry) bool { return e.Connected && e.Path == "" }) {
			t.Errorf("%s: %+v, %v, want one connected and unnamed", release, stream, err)
		}
	}
}

// A socket one of the two lists alone says which, one held by several processes
// names each once, and a link-local address is the same however its interface is
// written.
func TestCombine(t *testing.T) {
	const heading = "USER COMMAND     PID FD PROTO LOCAL ADDRESS   FOREIGN ADDRESS CONN STATE\n"
	listed, err := Sockstat(heading + "0 sshd 10 3 tcp4 *:22 *:* LISTEN\n0 sshd 11 3 tcp4 *:22 *:* LISTEN\n0 sshd 11 4 tcp4 *:22 *:* LISTEN\n0 x 12 3 udp6 [fe80::1%em0]:53 *:* ??\n0 y 13 3 udplite4 *:9 *:* ??\n?? ?? ?? ?? toe4 192.0.2.1:9 192.0.2.2:80 TIME_WAIT\n")
	if err != nil {
		t.Fatal(err)
	}
	link := Entry{IPv6: true}
	raw := make(record, internetLength)
	copy(raw[localAddress:], []byte{0xfe, 0x80, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1})
	raw[localPort+1] = 53
	link.Local, link.Remote = link.end(raw, localAddress, localPort), link.end(raw, remoteAddress, remotePort)
	if got := link.Local.String(); got != "[fe80::1%2]:53" {
		t.Errorf("a link-local address is %s", got)
	}
	all, commands := Combine(Of("udp", []Entry{link, {IPv4: true, Local: listed[0].Local, Remote: listed[0].Remote}}, nil), listed)
	var got []string
	for _, s := range all {
		got = append(got, fmt.Sprintf("%s %s %d%s %d %d", s.Protocol, s.Local, s.State, s.Named, len(s.Holders), s.Source))
	}
	want := []string{"udp [fe80::1%2]:53 0 0 0", "udp 0.0.0.0:22 0 0 1", "tcp 0.0.0.0:22 1 2 2", "udplite 0.0.0.0:9 0 1 2", "tcp 192.0.2.1:9 10 0 2"}
	if !slices.Equal(got, want) || commands[10] != "sshd" {
		t.Errorf("%q, commands %v, want %q", got, commands, want)
	}
}

// An open file that is no socket holds none, whatever the kernel keeps where a
// socket's address is.
func TestHoldersAreOfSockets(t *testing.T) {
	file := func(kind uint16, pid uint32) []byte {
		f := make([]byte, fileLength)
		binary.NativeEndian.PutUint64(f, fileLength)
		binary.NativeEndian.PutUint32(f[filePID:], pid)
		binary.NativeEndian.PutUint16(f[fileType:], kind)
		binary.NativeEndian.PutUint64(f[fileData:], 0xabc)
		return f
	}
	held, err := Holders(slices.Concat(file(1, 7), file(typeIsSocket, 8), file(typeIsSocket, 8)))
	if err != nil || len(held) != 1 || !slices.Equal(held[0xabc], []Holder{{PID: 8}}) {
		t.Errorf("%v, %v, want the one process that holds a socket, once", held, err)
	}
}

// A table whose structures are of another length is refused, and so is output of
// sockstat in another form: neither is read from places it does not have.
func TestOtherLayoutsAreRefused(t *testing.T) {
	tcp, files := read(t, "15.1", "root", "tcp"), read(t, "15.1", "root", "files")
	longer := slices.Clone(tcp)
	binary.NativeEndian.PutUint64(longer[generationLength:], tcpLength+8)
	for name, err := range map[string]error{
		"a longer structure":        second(TCP(longer)),
		"one cut short":             second(TCP(tcp[:len(tcp)-1])),
		"another protocol's":        second(Internet(tcp)),
		"no generation":             second(TCP(tcp[generationLength:])),
		"a longer file":             second(Holders(append(binary.NativeEndian.AppendUint64(nil, fileLength+8), files[8:]...))),
		"files cut short":           second(Holders(files[:len(files)-1])),
		"a unix table of another's": second(Unix(tcp)),
	} {
		if !errors.Is(err, errLayout) {
			t.Errorf("%s gave %v", name, err)
		}
	}
	for _, printed := range []string{"", "usage: sockstat", "USER COMMAND PID FD PROTO LOCAL ADDRESS FOREIGN ADDRESS\nsomething else\n", "USER COMMAND PID FD PROTO LOCAL ADDRESS FOREIGN ADDRESS\n0 a 1 2 tcp4 *:x *:* LISTEN\n"} {
		if listed, err := Sockstat(printed); err == nil {
			t.Errorf("%q was read as %+v", printed, listed)
		}
	}
	for name, read := range map[string]func([]byte) ([]Entry, error){"TCP": TCP, "UDP": Internet} {
		if entries, err := read(nil); err != nil || len(entries) != 0 {
			t.Errorf("a kernel without %s gave %v, %v", name, entries, err)
		}
	}
}

func second[T any](_ T, err error) error { return err }

// A table damaged anywhere is refused or read, and never past its end.
func TestDamagedTables(t *testing.T) {
	random := rand.New(rand.NewPCG(9, 10)) // #nosec G404 -- damage to test with, not a secret
	whole := map[string][]byte{}
	for _, name := range []string{"tcp", "udp", "raw", "stream", "files", "sockstat"} {
		whole[name] = read(t, "14.5", "root", name)
	}
	for range 3000 {
		for name, data := range whole {
			data = slices.Clone(data[:len(data)-random.IntN(3)*random.IntN(len(data))/2])
			for range random.IntN(6) {
				if len(data) > 0 {
					data[random.IntN(len(data))] = byte(random.IntN(256)) // #nosec G115 -- below 256
				}
			}
			switch name {
			case "tcp":
				_, _ = TCP(data) //nolint:errcheck // either outcome is right, and a panic is the fault
			case "udp", "raw":
				_, _ = Internet(data) //nolint:errcheck // as above
			case "stream":
				_, _ = Unix(data) //nolint:errcheck // as above
			case "files":
				_, _ = Holders(data) //nolint:errcheck // as above
			default:
				_, _ = Sockstat(string(data)) //nolint:errcheck // as above
			}
		}
	}
}
