//go:build freebsd

// internal/sockets/read_freebsd.go

package sockets

import (
	"context"
	"errors"
	"fmt"
	"path"
	"slices"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/papa0four/orkowatch/internal/bsdsockets"
	"github.com/papa0four/orkowatch/internal/elevation"
	"github.com/papa0four/orkowatch/internal/hostcmd"
)

const (
	noteKernelAlone   = "listed by the kernel and not by sockstat, which was asked a moment later"
	noteSockstatAlone = "listed by sockstat alone"

	hiddenAccounts = "this host does not show an account the sockets of others (%s is 0), and says nothing of those it leaves out; run owatch as root for the whole list"
)

// hidingSysctls each keep some sockets from an account that is not root where
// they are 0: those of other accounts, and of accounts of other groups.
var hidingSysctls = []string{"security.bsd.see_other_uids", "security.bsd.see_other_gids"}

// freeBSD is a read of FreeBSD's sockets: what sockstat calls each process, and
// those that were named, as one can hold many sockets.
type freeBSD struct {
	reader
	privileged bool
	commands   map[int32]string
	described  map[int32]holder
}

// Read returns the host's sockets: those of the kernel's own tables, and any
// that sockstat, which reads them too, lists beside. Neither says that it left
// a socket out, so what the host is set to hide is asked of it.
func Read(ctx context.Context) (View, error) {
	r := &freeBSD{reader: reader{userName: cachedAccountName()}, privileged: elevation.AdministratorInEffect(), described: make(map[int32]holder)}
	r.describe = r.process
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
	sockets, err := r.unix()
	if err != nil {
		return View{}, err
	}
	for _, s := range internet {
		sockets = append(sockets, r.stated(s, r.socket(s, r.privileged)))
	}
	for _, s := range raw {
		sockets = append(sockets, r.stated(s, r.raw(s, r.privileged)))
	}
	slices.SortStableFunc(sockets, compareSockets)
	v := NewView(sockets)
	v.NotRead, v.Incomplete, v.Hidden = []string{CategoryPacket}, incomplete, r.hidden()
	return v, nil
}

// table reads one internet table, of a protocol.
func (r *freeBSD) table(name, protocol string, read func([]byte) ([]bsdsockets.Entry, error)) ([]bsdsockets.Socket, error) {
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
func (r *freeBSD) internet() ([]bsdsockets.Socket, error) {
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

// unix reads the unix sockets of each type.
func (r *freeBSD) unix() ([]Socket, error) {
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
			all = append(all, r.local(e, r.privileged))
		}
	}
	return all, nil
}

// stated is out with what the kernel states of s beside: the account it is of,
// and which of the two sources gave it.
func (r *freeBSD) stated(s bsdsockets.Socket, out Socket) Socket {
	switch s.Source {
	case bsdsockets.KernelAlone:
		out.Note = noteKernelAlone
	case bsdsockets.SockstatAlone:
		out.Note = noteSockstatAlone
		return out
	}
	out.Owner = r.account(s.UID)
	return out
}

// sockstat runs sockstat and reads what it printed.
func sockstat(ctx context.Context) ([]bsdsockets.Listed, error) {
	printed, err := hostcmd.RunProgram(ctx, "sockstat", bsdsockets.SockstatArguments...)
	if err != nil {
		return nil, err
	}
	return bsdsockets.Sockstat(printed)
}

// process names one that holds a socket: its program by the path the kernel ran, and by what
// sockstat calls it where it has none, as one of the kernel's own has.
func (r *freeBSD) process(h bsdsockets.Holder) holder {
	if known, ok := r.described[h.PID]; ok {
		return known
	}
	d := holder{process: Process{PID: int(h.PID), User: r.account(h.UID), Name: r.commands[h.PID]}}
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
func (r *freeBSD) hidden() string {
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
