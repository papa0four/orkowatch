// internal/bsdsockets/combine.go

package bsdsockets

import (
	"cmp"
	"net/netip"
	"slices"
)

type (
	// Source is which of the two a socket was read from.
	Source uint8

	// Socket is an internet socket of the host, of a protocol named without the
	// version of IP. State is a TCP socket's by its number, and Named a state
	// sockstat gave in words, for a protocol whose table is not read. Number is
	// that of the protocol it carries, which a raw socket is opened for.
	Socket struct {
		Protocol string
		Number   uint8
		IPv6     bool
		State    int32
		Named    string
		Local    netip.AddrPort
		Remote   netip.AddrPort
		UID      uint32
		Holders  []Holder
		Source   Source
	}

	// ends identify a socket to both: neither gives the other's number for it.
	ends struct {
		protocol string
		ipv6     bool
		local    netip.AddrPort
		remote   netip.AddrPort
	}
)

// Where a socket was read from.
const (
	Both Source = iota
	KernelAlone
	SockstatAlone
)

// tcpWords is what sockstat calls each state of a TCP socket, by its number, from
// tcpstates in netinet/tcp_fsm.h.
var tcpWords = []string{"CLOSED", "LISTEN", "SYN_SENT", "SYN_RCVD", "ESTABLISHED", "CLOSE_WAIT", "FIN_WAIT_1", "CLOSING", "LAST_ACK", "FIN_WAIT_2", "TIME_WAIT"}

// Of is a table's entries as sockets of a protocol, each with the processes that
// hold it, by process.
func Of(protocol string, entries []Entry, held map[uint64][]Holder) []Socket {
	all := make([]Socket, len(entries))
	for i, e := range entries {
		holders := slices.Clone(held[e.Kernel])
		slices.SortFunc(holders, func(a, b Holder) int { return cmp.Compare(a.PID, b.PID) })
		all[i] = Socket{Protocol: protocol, Number: e.Protocol, IPv6: e.IPv6, State: e.State, Local: e.Local, Remote: e.Remote, UID: e.UID, Holders: holders}
	}
	return all
}

// Combine is the kernel's sockets and those sockstat alone lists, each once,
// with which of the two gave it. The two read the same tables a moment apart, so
// one of them alone gives a socket opened or closed between, and sockstat alone
// one of SCTP, whose table is not read here. commands is what sockstat calls each
// process.
func Combine(kernel []Socket, listed []Listed) (all []Socket, commands map[int32]string) {
	known, commands := make(map[ends]bool), make(map[int32]string)
	for _, l := range listed {
		known[l.ends()] = true
		if l.PID != 0 {
			commands[l.PID] = l.Command
		}
	}
	all = slices.Clone(kernel)
	from := make(map[ends]bool)
	for i, s := range all {
		from[s.ends()] = true
		if !known[s.ends()] {
			all[i].Source = KernelAlone
		}
	}

	at := make(map[ends]int)
	for _, l := range listed {
		e := l.ends()
		if from[e] {
			continue
		}
		i, seen := at[e]
		if !seen {
			i = len(all)
			at[e] = i
			s := Socket{Protocol: e.protocol, IPv6: l.IPv6, Named: l.State, Local: l.Local, Remote: l.Remote, Source: SockstatAlone}
			if number := slices.Index(tcpWords, l.State); e.protocol == "tcp" && number >= 0 {
				s.State, s.Named = int32(number), "" // #nosec G115 -- a place in a list of eleven
			}
			all = append(all, s)
		}
		if h := (Holder{PID: l.PID, UID: l.UID}); l.PID != 0 && !slices.Contains(all[i].Holders, h) {
			all[i].Holders = append(all[i].Holders, h)
		}
	}
	return all, commands
}

// withoutZone is an end as both write it: sockstat names the interface of a
// link-local address and the kernel numbers it.
func withoutZone(a netip.AddrPort) netip.AddrPort {
	return netip.AddrPortFrom(a.Addr().WithZone(""), a.Port())
}

func (s Socket) ends() ends {
	return ends{protocol: s.Protocol, ipv6: s.IPv6, local: withoutZone(s.Local), remote: withoutZone(s.Remote)}
}

func (l Listed) ends() ends {
	protocol := l.Protocol
	if protocol == "toe" {
		// TCP carried on by the network adapter, which the kernel lists as TCP.
		protocol = "tcp"
	}
	return ends{protocol: protocol, ipv6: l.IPv6, local: withoutZone(l.Local), remote: withoutZone(l.Remote)}
}
