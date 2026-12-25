// internal/bsdsockets/sockstat.go

package bsdsockets

import (
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

// Listed is a socket as sockstat prints it: the protocol without the versions
// of IP, which IPv4 and IPv6 say, its ends, a TCP socket's state, and the
// process that holds it, whose Command is cut short, and PID zero for none.
type Listed struct {
	Protocol   string
	IPv4, IPv6 bool
	Local      netip.AddrPort
	Remote     netip.AddrPort
	State      string
	PID        int32
	UID        uint32
	Command    string
}

// SockstatArguments ask sockstat for every internet socket, with its state, its
// addresses whole, and accounts by number, in columns FreeBSD 14 and 15 print
// alike.
var SockstatArguments = []string{"-4", "-6", "-n", "-s", "-w"}

// sockstatHeading is how the first line begins, and sockstatLine a line under
// it: the account, the command, which can hold spaces, the process and the
// descriptor, each a question mark for a socket no process holds, the protocol
// with the versions of IP it takes, its two ends, and the state of one that has
// one, which for SCTP can follow the state of its path. FreeBSD 15 writes two
// question marks where 14 writes one or nothing.
var (
	sockstatHeading = regexp.MustCompile(`^USER +COMMAND +PID +FD +PROTO +LOCAL ADDRESS +FOREIGN ADDRESS`)
	sockstatFurther = regexp.MustCompile(`^( |\?+ +\?+ +\?+ +\?+ +\?+ )`)
	sockstatLine    = regexp.MustCompile(`^(\S+) +(\S.*?) +(\d+|\?+) +(\d+|\?+) +([a-z]+)(4|6|46) +(\S+) +(\S+)(?: +([A-Z0-9_]+|\?+))*$`)
)

// Sockstat reads what sockstat printed when given SockstatArguments. A further
// end of a socket that has several, as SCTP's can, is on a line of its own that
// names no protocol, and is passed over. A line of any other form is refused,
// since what it says is not known.
func Sockstat(printed string) ([]Listed, error) {
	heading, rest, _ := strings.Cut(printed, "\n")
	if !sockstatHeading.MatchString(heading) {
		return nil, fmt.Errorf("sockstat printed %q where its heading was looked for", heading)
	}
	var all []Listed
	for line := range strings.Lines(rest) {
		line = strings.TrimRight(line, " \n")
		if line == "" || sockstatFurther.MatchString(line) {
			continue
		}
		m := sockstatLine.FindStringSubmatch(line)
		if m == nil {
			return nil, fmt.Errorf("sockstat printed a line of a form that is not known: %q", line)
		}
		l := Listed{Command: m[2], Protocol: m[5], IPv4: strings.Contains(m[6], "4"), IPv6: strings.Contains(m[6], "6"), State: strings.Trim(m[9], "?")}
		if pid, err := strconv.ParseInt(m[3], 10, 32); err == nil {
			l.PID = int32(pid)
		}
		if uid, err := strconv.ParseUint(m[1], 10, 32); err == nil {
			l.UID = uint32(uid)
		}
		var errLocal, errRemote error
		l.Local, errLocal = printedEnd(m[7], l.IPv6)
		l.Remote, errRemote = printedEnd(m[8], l.IPv6)
		if errLocal != nil || errRemote != nil {
			return nil, fmt.Errorf("sockstat printed an address of a form that is not known: %q", line)
		}
		all = append(all, l)
	}
	return all, nil
}

// printedEnd reads an address and a port, either of which is a star for any.
func printedEnd(text string, ipv6 bool) (netip.AddrPort, error) {
	at := strings.LastIndex(text, ":")
	if at < 0 {
		return netip.AddrPort{}, strconv.ErrSyntax
	}
	address, port := strings.Trim(text[:at], "[]"), text[at+1:]
	number := uint64(0)
	if port != "*" {
		var err error
		if number, err = strconv.ParseUint(port, 10, 16); err != nil {
			return netip.AddrPort{}, err
		}
	}
	a := netip.IPv4Unspecified()
	if ipv6 {
		a = netip.IPv6Unspecified()
	}
	if address != "*" {
		var err error
		if a, err = netip.ParseAddr(address); err != nil {
			return netip.AddrPort{}, err
		}
	}
	return netip.AddrPortFrom(a, uint16(number)), nil
}
