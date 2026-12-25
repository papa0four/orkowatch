//go:build freebsd

// internal/sockets/read_freebsd.go

package sockets

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"path"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/papa0four/orkowatch/internal/bsdsockets"
	"github.com/papa0four/orkowatch/internal/elevation"
	"github.com/papa0four/orkowatch/internal/hostcmd"
	"github.com/papa0four/orkowatch/internal/radix"
)

const (
	noteKernelAlone   = "listed by the kernel and not by sockstat, which was asked a moment later"
	noteSockstatAlone = "listed by sockstat alone"

	hiddenAccounts = "this host does not show an account the sockets of others (%s is 0), and says nothing of those it leaves out; run owatch as root for the whole list"
)

// tcpStates names the states of a TCP socket as every platform's report does.
var tcpStates = map[int32]string{
	bsdsockets.Closed: StateClose, bsdsockets.Listen: StateListen, bsdsockets.SynSent: StateSynSent, bsdsockets.SynReceived: StateSynRecv,
	bsdsockets.Established: StateEstablished, bsdsockets.CloseWait: StateCloseWait, bsdsockets.FinWait1: StateFinWait1, bsdsockets.Closing: StateClosing,
	bsdsockets.LastAck: StateLastAck, bsdsockets.FinWait2: StateFinWait2, bsdsockets.TimeWait: StateTimeWait,
}

// unixTypes names the types of a unix socket by their SOCK_ numbers.
var unixTypes = map[int16]string{unix.SOCK_STREAM: "stream", unix.SOCK_DGRAM: "dgram", unix.SOCK_SEQPACKET: "seqpacket"}

// hidingSysctls each keep some sockets from an account that is not root where
// they are 0: those of other accounts, and of accounts of other groups.
var hidingSysctls = []string{"security.bsd.see_other_uids", "security.bsd.see_other_gids"}

// reader is one read of the host's sockets: who asks, how accounts and processes
// are named, and who holds each socket.
type reader struct {
	privileged bool
	userName   func(uid string) string
	held       map[uint64][]bsdsockets.Holder
	commands   map[int32]string
	described  map[int32]holder
}

// holder is a process and, where its program could not be named, why.
type holder struct {
	process Process
	gap     string
}

// Read returns the host's sockets: those of the kernel's own tables, and any
// that sockstat, which reads them too, lists beside. Neither says that it left
// a socket out, so what the host is set to hide is asked of it.
func Read(ctx context.Context) (View, error) {
	r := reader{privileged: elevation.AdministratorInEffect(), userName: cachedAccountName(), described: make(map[int32]holder)}
	files, err := table("kern.file")
	if err != nil {
		return View{}, err
	}
	if r.held, err = bsdsockets.Holders(files); err != nil {
		return View{}, fmt.Errorf("sockets: kern.file: %w", err)
	}

	internet, err := r.internet()
	if err != nil {
		return View{}, err
	}
	raw, err := r.table("net.inet.raw.pcblist", Raw, bsdsockets.Internet)
	if err != nil {
		return View{}, err
	}

	incomplete := ""
	listed, err := sockstat(ctx)
	if err != nil {
		incomplete = "sockstat was not read, so sockets of SCTP are left out: " + err.Error()
	} else {
		internet, r.commands = bsdsockets.Combine(internet, listed)
	}
	sockets, err := r.local()
	if err != nil {
		return View{}, err
	}
	for _, s := range internet {
		sockets = append(sockets, r.socket(s))
	}
	for _, s := range raw {
		sockets = append(sockets, r.raw(s))
	}
	slices.SortStableFunc(sockets, compareSockets)
	v := NewView(sockets)
	v.NotRead, v.Incomplete, v.Hidden = []string{CategoryPacket}, incomplete, r.hidden()
	return v, nil
}

// tableTries is how often a table is asked for again that grew past what the
// kernel said it holds.
const tableTries = 5

// table asks the kernel for a table, which is empty where it has none of the
// name, as a kernel without a protocol does.
func table(name string) (data []byte, err error) {
	for range tableTries {
		if data, err = unix.SysctlRaw(name); !errors.Is(err, unix.ENOMEM) {
			break
		}
	}
	if errors.Is(err, unix.ENOENT) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("sockets: %s: %w", name, err)
	}
	return data, nil
}

// table reads one internet table, of a protocol.
func (r reader) table(name, protocol string, read func([]byte) ([]bsdsockets.Entry, error)) ([]bsdsockets.Socket, error) {
	data, err := table(name)
	if err != nil {
		return nil, err
	}
	entries, err := read(data)
	if err != nil {
		return nil, fmt.Errorf("sockets: %s: %w", name, err)
	}
	return bsdsockets.Of(protocol, entries, r.held), nil
}

// internet reads the tables whose sockets sockstat lists too.
func (r reader) internet() ([]bsdsockets.Socket, error) {
	var all []bsdsockets.Socket
	for _, of := range []struct {
		name, protocol string
		read           func([]byte) ([]bsdsockets.Entry, error)
	}{
		{"net.inet.tcp.pcblist", TCP, bsdsockets.TCP},
		{"net.inet.udp.pcblist", UDP, bsdsockets.Internet},
		{"net.inet.udplite.pcblist", UDPLite, bsdsockets.Internet},
		{"net.inet.divert.pcblist", "divert", bsdsockets.Internet},
	} {
		read, err := r.table(of.name, of.protocol, of.read)
		if err != nil {
			return nil, err
		}
		all = append(all, read...)
	}
	return all, nil
}

// local reads the unix sockets of each type.
func (r reader) local() ([]Socket, error) {
	var all []Socket
	for _, name := range []string{"net.local.stream.pcblist", "net.local.dgram.pcblist", "net.local.seqpacket.pcblist"} {
		data, err := table(name)
		if err != nil {
			return nil, err
		}
		entries, err := bsdsockets.Unix(data)
		if err != nil {
			return nil, fmt.Errorf("sockets: %s: %w", name, err)
		}
		for _, e := range entries {
			s := Socket{Protocol: Unix, Type: unixTypes[e.Type], State: StateUnconnected, Local: e.Path}
			switch {
			case e.Listening:
				s.State = StateListen
			case e.Connected:
				s.State = StateEstablished
			}
			r.attribute(&s, r.held[e.Kernel])
			all = append(all, s)
		}
	}
	return all, nil
}

// sockstat runs sockstat and reads what it printed.
func sockstat(ctx context.Context) ([]bsdsockets.Listed, error) {
	printed, err := hostcmd.RunProgram(ctx, "sockstat", bsdsockets.SockstatArguments...)
	if err != nil {
		return nil, err
	}
	return bsdsockets.Sockstat(printed)
}

// socket is s as a report states it.
func (r reader) socket(s bsdsockets.Socket) Socket {
	out := Socket{Protocol: s.Protocol, State: s.Named, Local: end(s.Local), Scope: scopeOf(net.IP(s.Local.Addr().AsSlice()))}
	if s.IPv6 {
		out.Protocol += "6"
	}
	if remote := s.Remote; !remote.Addr().IsUnspecified() || remote.Port() != 0 {
		out.Remote = end(remote)
	}
	switch {
	case s.Protocol == TCP:
		out.State = cmp.Or(tcpStates[s.State], strconv.Itoa(int(s.State)))
	case s.Named != "":
	case out.Remote == "":
		out.State = StateUnconnected
	default:
		out.State = StateEstablished
	}
	switch s.Source {
	case bsdsockets.KernelAlone:
		out.Note = noteKernelAlone
	case bsdsockets.SockstatAlone:
		out.Note = noteSockstatAlone
	}
	if s.Source != bsdsockets.SockstatAlone {
		out.Owner = r.userName(strconv.FormatUint(uint64(s.UID), radix.Decimal))
	}
	r.attribute(&out, s.Holders)
	if out.State == StateTimeWait {
		out.Gap = GapNoOwner
	}
	return out
}

// raw is s, a raw socket, whose port is the number of the protocol it carries,
// as Linux lists one.
func (r reader) raw(s bsdsockets.Socket) Socket {
	s.Local = netip.AddrPortFrom(s.Local.Addr(), uint16(s.Number))
	out := r.socket(s)
	out.State = StateUnconnected
	return out
}

// end is an address and a port. The interface of a link-local address, which the
// kernel numbers, is named.
func end(a netip.AddrPort) string {
	address := a.Addr()
	if index, err := strconv.Atoi(address.Zone()); err == nil {
		if on, err := net.InterfaceByIndex(index); err == nil {
			address = address.WithZone(on.Name)
		}
	}
	return netip.AddrPortFrom(address, a.Port()).String()
}

// attribute fills in the processes that hold s, or states why it cannot. The
// list of open files is of every process an account may see, so only root can
// conclude that none holds one.
func (r reader) attribute(s *Socket, held []bsdsockets.Holder) {
	for _, h := range held {
		described := r.describe(h)
		s.Processes = append(s.Processes, described.process)
		s.Gap = cmp.Or(s.Gap, described.gap)
	}
	switch {
	case len(held) > 0:
	case r.privileged:
		s.Gap = GapNoOwner
	default:
		s.Gap = GapUndetermined
	}
}

// describe names a process: its program by the path the kernel ran, and by what
// sockstat calls it where it has none, as one of the kernel's own has.
func (r reader) describe(h bsdsockets.Holder) holder {
	if known, ok := r.described[h.PID]; ok {
		return known
	}
	d := holder{process: Process{PID: int(h.PID), User: r.userName(strconv.FormatUint(uint64(h.UID), radix.Decimal)), Name: r.commands[h.PID]}}
	program, err := unix.SysctlArgs("kern.proc.pathname", int(h.PID))
	switch {
	case err == nil:
		d.process.Path = program
		d.process.Name = path.Base(program)
	case errors.Is(err, unix.ESRCH):
		d.gap = GapExited
	case errors.Is(err, unix.EPERM) && r.privileged:
		d.gap = GapUnreadable
	case errors.Is(err, unix.EPERM):
		d.gap = GapNotPermitted
	}
	r.described[h.PID] = d
	return d
}

// hidden is why the host keeps the sockets of others from this run, and empty
// where it does not.
func (r reader) hidden() string {
	if r.privileged {
		return ""
	}
	var off []string
	for _, name := range hidingSysctls {
		if shown, err := unix.SysctlUint32(name); err == nil && shown == 0 {
			off = append(off, name)
		}
	}
	if len(off) == 0 {
		return ""
	}
	return fmt.Sprintf(hiddenAccounts, strings.Join(off, " and "))
}
