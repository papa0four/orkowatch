// internal/bsdsockets/bsdsockets.go

// Package bsdsockets reads what FreeBSD and OpenBSD state of their sockets: the
// tables each kernel gives through sysctl, and what FreeBSD's sockstat prints of
// the same tables. It is given their bytes and asks the host for nothing, so
// what a host answered can be read again anywhere.
//
// The tables are structures of the kernels' headers. One of another length than
// is known here is refused: a field would be read from a place it is not at.
// Each of FreeBSD's states its own, and OpenBSD's kernel is asked for it.
package bsdsockets

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

type (
	// Entry is one socket of an internet table. Kernel is the address the
	// kernel knows it by, which a descriptor that holds it names too. Protocol
	// is the number IP gives what it carries. IPv4 and IPv6 are the versions it
	// takes, and State the number of a TCP socket's state.
	Entry struct {
		Kernel     uint64
		Protocol   uint8
		IPv4, IPv6 bool
		State      int32
		Local      netip.AddrPort
		Remote     netip.AddrPort
		UID        uint32
	}

	// UnixEntry is one unix socket: its type as a SOCK_ number, whether it
	// listens, which OpenBSD does not say, and is connected, and the path it is
	// bound to.
	UnixEntry struct {
		Kernel    uint64
		Type      int16
		Listening bool
		Connected bool
		Path      string
	}

	// Holder is a process that holds a socket open, and the account it runs
	// as.
	Holder struct {
		PID int32
		UID uint32
	}

	// record is the bytes of one structure.
	record []byte
)

// The states of a TCP socket, from tcp_fsm.h.
const (
	Closed int32 = iota
	Listen
	SynSent
	SynReceived
	Established
	CloseWait
	FinWait1
	Closing
	LastAck
	FinWait2
	TimeWait
)

// The lengths of the structures and where the fields read are, from
// netinet/in_pcb.h, netinet/tcp_var.h, sys/socketvar.h, sys/unpcb.h, and
// sys/file.h, which FreeBSD 14 and 15 have alike.
const (
	generationLength     = 64 // struct xinpgen, which begins and ends an internet table
	unixGenerationLength = 32 // struct xunpgen
	generationCounter    = 16 // xig_gen

	internetLength = 400 // struct xinpcb
	tcpLength      = 744 // struct xtcpcb
	tcpInternet    = 8   // xt_inp, a struct xinpcb
	tcpState       = 568 // t_state

	socketOffset  = 8   // xi_socket, a struct xsocket
	socketLength  = 240 // struct xsocket
	socketKernel  = 8   // xso_so
	socketUID     = 120 // so_uid
	socketType    = 156 // so_type
	socketOptions = 158 // so_options

	remotePort       = 252 // inp_inc.inc_ie.ie_fport
	localPort        = 254 // ie_lport
	remoteAddress    = 256 // ie_dependfaddr
	localAddress     = 272 // ie_dependladdr
	socketGeneration = 288 // inp_gencnt
	versions         = 392 // inp_vflag
	protocolNumber   = 394 // inp_ip_p

	unixLength     = 904 // struct xunpcb
	unixPeer       = 24  // unp_conn
	unixAddress    = 152 // xu_addr, a struct sockaddr_un
	unixPath       = 2   // sun_path, after its length and its family
	unixPathLength = 104
	unixSocket     = 664 // xu_socket, a struct xsocket

	fileLength = 128 // struct xfile
	filePID    = 8   // xf_pid
	fileUID    = 12  // xf_uid
	fileType   = 32  // xf_type
	fileData   = 56  // xf_data, the kernel's address of the socket

	addressLength = 16
	mappedOffset  = 12 // an IPv4 address is in the last four bytes of the sixteen

	takesIPv4     = 0x1 // INP_IPV4
	takesIPv6     = 0x2 // INP_IPV6
	acceptsConn   = 0x2 // SO_ACCEPTCONN
	typeIsSocket  = 2   // DTYPE_SOCKET
	lengthOfFirst = 8   // each structure begins with its length
)

// errLayout is a table whose structures are not of the length known here.
var errLayout = errors.New("the kernel's table is of a form that is not known")

func (r record) u16(at int) uint16 { return binary.NativeEndian.Uint16(r[at:]) }
func (r record) u32(at int) uint32 { return binary.NativeEndian.Uint32(r[at:]) }
func (r record) u64(at int) uint64 { return binary.NativeEndian.Uint64(r[at:]) }

// records splits a table into its structures, which lie between two of the
// kernel's generation, and gives the counter the first states. An empty table
// is that of a kernel without sockets of the kind.
func records(table []byte, generation, length int) (all []record, counter uint64, err error) {
	if len(table) == 0 {
		return nil, 0, nil
	}
	if len(table) < 2*generation || record(table).u64(0) != uint64(generation) || (len(table)-2*generation)%length != 0 { // #nosec G115 -- one of the lengths above
		return nil, 0, fmt.Errorf("%w: %d bytes, beginning with a structure not of %d", errLayout, len(table), generation)
	}
	counter = record(table).u64(generationCounter)
	for at := generation; at < len(table)-generation; at += length {
		r := record(table[at : at+length])
		if stated := r.u64(0); stated != uint64(length) { // #nosec G115 -- one of the lengths above
			return nil, 0, fmt.Errorf("%w: a structure of %d bytes where one of %d was looked for", errLayout, stated, length)
		}
		all = append(all, r)
	}
	return all, counter, nil
}

// TCP reads net.inet.tcp.pcblist.
func TCP(table []byte) ([]Entry, error) {
	return internet(table, tcpLength, func(r record) (record, int32) {
		return r[tcpInternet:], int32(r.u32(tcpState)) // #nosec G115 -- the kernel states a signed number
	})
}

// Internet reads a table of sockets that are not TCP's, as
// net.inet.udp.pcblist and net.inet.raw.pcblist are.
func Internet(table []byte) ([]Entry, error) {
	return internet(table, internetLength, func(r record) (record, int32) { return r, Closed })
}

// internet reads a table of either. A socket opened since the table was begun
// states a later generation, and is left out as netstat leaves it out.
func internet(table []byte, length int, within func(record) (record, int32)) ([]Entry, error) {
	all, counter, err := records(table, generationLength, length)
	if err != nil {
		return nil, err
	}
	entries := make([]Entry, 0, len(all))
	for _, whole := range all {
		r, state := within(whole)
		if r.u64(socketGeneration) > counter {
			continue
		}
		takes := r[versions]
		e := Entry{
			Kernel: r.u64(socketOffset + socketKernel), Protocol: r[protocolNumber], UID: r.u32(socketOffset + socketUID),
			IPv4: takes&takesIPv4 != 0, IPv6: takes&takesIPv6 != 0, State: state,
		}
		e.Local, e.Remote = e.end(r, localAddress, localPort), e.end(r, remoteAddress, remotePort)
		entries = append(entries, e)
	}
	return entries, nil
}

// end is one end of a socket. A port is in the order of the network.
func (e Entry) end(r record, address, port int) netip.AddrPort {
	number := binary.BigEndian.Uint16(r[port:])
	if !e.IPv6 {
		return netip.AddrPortFrom(netip.AddrFrom4([4]byte(r[address+mappedOffset:address+addressLength])), number)
	}
	return netip.AddrPortFrom(ipv6([addressLength]byte(r[address:address+addressLength])), number)
}

// ipv6 is an address as the kernels keep one: the interface of a link-local
// address is inside it, where it is taken from.
func ipv6(raw [addressLength]byte) netip.Addr {
	a := netip.AddrFrom16(raw)
	if zone := binary.BigEndian.Uint16(raw[2:]); a.IsLinkLocalUnicast() && zone != 0 {
		raw[2], raw[3] = 0, 0
		a = netip.AddrFrom16(raw).WithZone(fmt.Sprint(zone))
	}
	return a
}

// Unix reads net.local.stream.pcblist, or that of dgram or seqpacket.
func Unix(table []byte) ([]UnixEntry, error) {
	all, _, err := records(table, unixGenerationLength, unixLength)
	if err != nil {
		return nil, err
	}
	entries := make([]UnixEntry, 0, len(all))
	for _, r := range all {
		socket := r[unixSocket : unixSocket+socketLength]
		e := UnixEntry{
			Kernel: socket.u64(socketKernel), Type: int16(socket.u16(socketType)), // #nosec G115 -- the kernel states a signed number
			Listening: socket.u16(socketOptions)&acceptsConn != 0, Connected: r.u64(unixPeer) != 0,
		}
		if length := int(r[unixAddress]); length > unixPath {
			path := string(r[unixAddress+unixPath : unixAddress+min(length, unixPath+unixPathLength)])
			e.Path, _, _ = strings.Cut(path, "\x00")
		}
		entries = append(entries, e)
	}
	return entries, nil
}

// Holders reads kern.file, the files every process has open, and gives the
// processes that hold each socket, by the kernel's address of it, each process
// once.
func Holders(table []byte) (map[uint64][]Holder, error) {
	if len(table)%fileLength != 0 {
		return nil, fmt.Errorf("%w: %d bytes of files, of %d each", errLayout, len(table), fileLength)
	}
	held := make(map[uint64][]Holder)
	seen := make(map[uint64]map[Holder]bool)
	for at := 0; at < len(table); at += fileLength {
		r := record(table[at : at+fileLength])
		if stated := r.u64(0); stated != fileLength {
			return nil, fmt.Errorf("%w: a file of %d bytes where one of %d was looked for", errLayout, stated, fileLength)
		}
		if r.u16(fileType) != typeIsSocket {
			continue
		}
		socket, holder := r.u64(fileData), Holder{PID: int32(r.u32(filePID)), UID: r.u32(fileUID)} // #nosec G115 -- the kernel states a signed number
		if seen[socket] == nil {
			seen[socket] = make(map[Holder]bool)
		}
		if !seen[socket][holder] {
			seen[socket][holder] = true
			held[socket] = append(held[socket], holder)
		}
	}
	return held, nil
}
