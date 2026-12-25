// internal/bsdsockets/openfiles.go

package bsdsockets

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net/netip"
	"slices"
)

type (
	// Host is an OpenBSD host's sockets, each internet table by its protocol.
	// Held is the processes that hold each socket, by its Kernel, and Commands
	// what the kernel calls each process. Alike are the sockets that nothing
	// tells from another for an account the kernel's addresses are kept from,
	// so which of them a process holds is not known.
	Host struct {
		TCP, UDP, Divert, Raw []Entry
		Unix                  []UnixEntry
		Held                  map[uint64][]Holder
		Alike                 map[uint64]bool
		Commands              map[int32]string
	}

	// openFile is what is read of a struct kinfo_file: a socket, and the process
	// that has it open where the table is of processes.
	openFile struct {
		identity
		state     int32
		connected bool
		pid       int32
		uid       uint32
		command   string
	}

	// identity tells a socket from others in both tables. pcb is the kernel's
	// address of it, which differs for each, and is the same for all where the
	// kernel does not show it.
	identity struct {
		pcb           uint64
		family        uint32
		kind          uint32
		protocol      uint32
		carries       uint8
		routes        uint32
		local, remote netip.AddrPort
		path          string
	}
)

// Where the fields read are in a struct kinfo_file, from sys/sysctl.h, which
// OpenBSD 7.9 and 8.0 have alike. The last three follow a number of eight bytes
// that begins four sooner on a processor that aligns one to four.
const (
	openFileLength = 632
	openType       = 16  // f_type
	openKind       = 272 // so_type
	openSocket     = 276 // so_state
	openPCB        = 280 // so_pcb
	openProtocol   = 288 // so_protocol
	openFamily     = 292 // so_family
	openLocalPort  = 304 // inp_lport
	openLocal      = 308 // inp_laddru
	openRemotePort = 324 // inp_fport
	openRemote     = 328 // inp_faddru
	openPID        = 376 // p_pid
	openUID        = 388 // p_uid
	openCommand    = 400 // p_comm
	openRoutes     = 424 // inp_rtableid
	openPath       = 488 // unp_path
	openCarries    = 592 // inp_proto
	openState      = 596 // t_state

	closerBy       = 4 // what the last three are nearer by, on such a processor
	openFileCloser = openFileLength - 2*closerBy

	commandLength = 24 // KI_MAXCOMLEN

	isConnected = 0x2 // SS_ISCONNECTED

	familyUnix  = 1  // AF_UNIX
	familyIPv4  = 2  // AF_INET
	familyIPv6  = 24 // AF_INET6 of OpenBSD
	protocolTCP = 6
	protocolUDP = 17
	divertTo    = 258 // IPPROTO_DIVERT
)

// OpenFileLength is the length of a struct kinfo_file on a processor, by Go's
// name for it. The kernel is asked for that many bytes of each.
func OpenFileLength(processor string) int {
	if processor == "386" {
		return openFileCloser
	}
	return openFileLength
}

// OpenBSD reads two tables of kern.file: every socket, and every file each
// process has open. length is that of a structure in both. Sockets that are of
// neither the internet nor unix, as those a program reads routes from, are left
// out, as netstat leaves them out.
func OpenBSD(sockets, processes []byte, length int) (Host, error) {
	host := Host{Held: make(map[uint64][]Holder), Alike: make(map[uint64]bool), Commands: make(map[int32]string)}
	listed, others, err := openSockets(sockets, length)
	if err != nil {
		return Host{}, err
	}
	if others > 0 {
		return Host{}, fmt.Errorf("%w: %d in a table of sockets are none", errLayout, others)
	}
	opened, _, err := openSockets(processes, length)
	if err != nil {
		return Host{}, err
	}

	// A number stands for the kernel's address, which not every account is shown.
	number := make(map[identity]uint64)
	for i, f := range listed {
		n := uint64(i) + 1 // #nosec G115 -- a place in a list
		if first, seen := number[f.identity]; seen {
			host.Alike[first], host.Alike[n] = true, true
		} else {
			number[f.identity] = n
		}
		host.add(n, f)
	}
	for _, f := range opened {
		n, known := number[f.identity]
		if !known || host.Alike[n] {
			continue
		}
		host.Commands[f.pid] = f.command
		if h := (Holder{PID: f.pid, UID: f.uid}); !slices.Contains(host.Held[n], h) {
			host.Held[n] = append(host.Held[n], h)
		}
	}
	return host, nil
}

// add lists a socket under its protocol.
func (h *Host) add(number uint64, f openFile) {
	if f.family == familyUnix {
		h.Unix = append(h.Unix, UnixEntry{Kernel: number, Type: int16(f.kind), Connected: f.connected, Path: f.path}) // #nosec G115 -- the kernel widened a short
		return
	}
	e := Entry{Kernel: number, Protocol: f.carries, IPv4: f.family == familyIPv4, IPv6: f.family == familyIPv6, State: f.state, Local: f.local, Remote: f.remote}
	switch f.protocol {
	case protocolTCP:
		h.TCP = append(h.TCP, e)
	case protocolUDP:
		h.UDP = append(h.UDP, e)
	case divertTo:
		h.Divert = append(h.Divert, e)
	default:
		h.Raw = append(h.Raw, e)
	}
}

// openSockets reads the sockets of a table, and counts what is none.
func openSockets(table []byte, length int) (sockets []openFile, others int, err error) {
	if len(table)%length != 0 {
		return nil, 0, fmt.Errorf("%w: %d bytes of files, of %d each", errLayout, len(table), length)
	}
	nearer := 0
	if length == openFileCloser {
		nearer = closerBy
	}
	for at := 0; at < len(table); at += length {
		r := record(table[at : at+length])
		if r.u32(openType) != typeIsSocket {
			others++
			continue
		}
		f := openFile{
			identity:  identity{pcb: r.u64(openPCB), family: r.u32(openFamily), kind: r.u32(openKind), protocol: r.u32(openProtocol)},
			connected: r.u32(openSocket)&isConnected != 0,
			pid:       int32(r.u32(openPID)), uid: r.u32(openUID), // #nosec G115 -- the kernel states a signed number
			command: r.text(openCommand, commandLength),
		}
		switch f.family {
		case familyUnix:
			f.path = r.text(openPath-nearer, unixPathLength)
		case familyIPv4, familyIPv6:
			f.carries, f.routes = uint8(r.u32(openCarries-nearer)), r.u32(openRoutes) // #nosec G115 -- the kernel widened a byte
			f.state = int32(r.u32(openState - nearer))                                // #nosec G115 -- the kernel widened a short
			f.local, f.remote = f.end(r, openLocal, openLocalPort), f.end(r, openRemote, openRemotePort)
		default:
			continue
		}
		sockets = append(sockets, f)
	}
	return sockets, others, nil
}

// end is one end of a socket. The kernel widens a port, which stays in the order
// of the network.
func (i identity) end(r record, address, port int) netip.AddrPort {
	number := binary.BigEndian.Uint16(binary.NativeEndian.AppendUint16(nil, uint16(r.u32(port)))) // #nosec G115 -- the kernel widened a short
	if i.family == familyIPv4 {
		return netip.AddrPortFrom(netip.AddrFrom4([4]byte(r[address:address+4])), number)
	}
	return netip.AddrPortFrom(ipv6([addressLength]byte(r[address:address+addressLength])), number)
}

// text is a string that ends at a zero byte, or fills its room.
func (r record) text(at, room int) string {
	text, _, _ := bytes.Cut(r[at:at+room], []byte{0})
	return string(text)
}
