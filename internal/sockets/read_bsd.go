//go:build freebsd || openbsd

// internal/sockets/read_bsd.go

package sockets

import (
	"cmp"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"

	"golang.org/x/sys/unix"

	"github.com/papa0four/orkowatch/internal/bsdsockets"
	"github.com/papa0four/orkowatch/internal/radix"
)

// tcpStates names the states of a TCP socket as every platform's report does.
var tcpStates = map[int32]string{
	bsdsockets.Closed: StateClose, bsdsockets.Listen: StateListen, bsdsockets.SynSent: StateSynSent, bsdsockets.SynReceived: StateSynRecv,
	bsdsockets.Established: StateEstablished, bsdsockets.CloseWait: StateCloseWait, bsdsockets.FinWait1: StateFinWait1, bsdsockets.Closing: StateClosing,
	bsdsockets.LastAck: StateLastAck, bsdsockets.FinWait2: StateFinWait2, bsdsockets.TimeWait: StateTimeWait,
}

// unixTypes names the types of a unix socket by their SOCK_ numbers.
var unixTypes = map[int16]string{unix.SOCK_STREAM: "stream", unix.SOCK_DGRAM: "dgram", unix.SOCK_SEQPACKET: "seqpacket"}

type (
	// reader is what a read of either host's sockets shares: how accounts and
	// processes are named, and who holds each socket.
	reader struct {
		userName func(uid string) string
		describe func(bsdsockets.Holder) holder
		held     map[uint64][]bsdsockets.Holder
	}

	// holder is a process and, where it could not be read, why.
	holder struct {
		process Process
		gap     string
	}
)

// tableTries is how often a table is asked for again that grew past what the
// kernel said it holds.
const tableTries = 5

// table asks the kernel for a table, which is empty where it has none of the
// name, as a kernel without a protocol does.
func table(name string, args ...int) (data []byte, err error) {
	for range tableTries {
		if data, err = unix.SysctlRaw(name, args...); !errors.Is(err, unix.ENOMEM) {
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

// account names an account by its number.
func (r reader) account(uid uint32) string {
	return r.userName(strconv.FormatUint(uint64(uid), radix.Decimal))
}

// socket is s as a report states it. seesAll is whether the run was shown every
// process that could hold it.
func (r reader) socket(s bsdsockets.Socket, seesAll bool) Socket {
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
	r.attribute(&out, s.Holders, seesAll)
	if out.State == StateTimeWait {
		out.Gap = GapNoOwner
	}
	return out
}

// raw is s, a raw socket, whose port is the number of the protocol it carries,
// as Linux lists one.
func (r reader) raw(s bsdsockets.Socket, seesAll bool) Socket {
	s.Local = netip.AddrPortFrom(s.Local.Addr(), uint16(s.Number))
	out := r.socket(s, seesAll)
	out.State = StateUnconnected
	return out
}

// local is e, a unix socket, as a report states it.
func (r reader) local(e bsdsockets.UnixEntry, seesAll bool) Socket {
	s := Socket{Protocol: Unix, Type: unixTypes[e.Type], State: StateUnconnected, Local: e.Path}
	switch {
	case e.Listening:
		s.State = StateListen
	case e.Connected:
		s.State = StateEstablished
	}
	r.attribute(&s, r.held[e.Kernel], seesAll)
	return s
}

// attribute fills in the processes that hold s, or states why it cannot. Only a
// run that was shown every process can conclude that none holds it.
func (r reader) attribute(s *Socket, held []bsdsockets.Holder, seesAll bool) {
	for _, h := range held {
		described := r.describe(h)
		s.Processes = append(s.Processes, described.process)
		s.Gap = cmp.Or(s.Gap, described.gap)
	}
	switch {
	case len(held) > 0:
	case seesAll:
		s.Gap = GapNoOwner
	default:
		s.Gap = GapUndetermined
	}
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
