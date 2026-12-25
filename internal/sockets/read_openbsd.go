//go:build openbsd

// internal/sockets/read_openbsd.go

package sockets

import (
	"context"
	"errors"
	"fmt"
	"math"
	"runtime"
	"slices"

	"golang.org/x/sys/unix"

	"github.com/papa0four/orkowatch/internal/bsdsockets"
)

const (
	noteMayListen = "OpenBSD does not say whether a unix socket listens"

	// What kern.file is asked for, from sys/sysctl.h: the files of one type, or
	// those every process has open.
	filesOfType     = 1  // KERN_FILE_BYFILE
	filesOfProcess  = 2  // KERN_FILE_BYPID
	typeSocket      = 2  // DTYPE_SOCKET
	everyProcess    = -1 // of KERN_FILE_BYPID
	openFilesSysctl = "kern.file"
)

// Read returns the host's sockets, from the table netstat and fstat read too.
// The kernel shows every account all of them and every process that holds one,
// but shows root alone what tells two with the same ends apart.
func Read(context.Context) (View, error) {
	files, err := openFiles(filesOfType, typeSocket)
	if err != nil {
		return View{}, err
	}
	processes, err := openFiles(filesOfProcess, everyProcess)
	if err != nil {
		return View{}, err
	}
	host, err := bsdsockets.OpenBSD(files, processes, bsdsockets.OpenFileLength(runtime.GOARCH))
	if err != nil {
		return View{}, fmt.Errorf("sockets: %s: %w", openFilesSysctl, err)
	}

	r := reader{userName: cachedAccountName(), held: host.Held}
	r.describe = func(h bsdsockets.Holder) holder {
		return holder{process: Process{PID: int(h.PID), Name: host.Commands[h.PID], User: r.account(h.UID)}}
	}
	var sockets []Socket
	for _, e := range host.Unix {
		s := r.local(e, !host.Alike[e.Kernel])
		if s.State == StateUnconnected && s.Local != "" && e.Type != unix.SOCK_DGRAM {
			s.Note = noteMayListen
		}
		sockets = append(sockets, s)
	}
	for _, of := range []struct {
		protocol string
		entries  []bsdsockets.Entry
		as       func(bsdsockets.Socket, bool) Socket
	}{{TCP, host.TCP, r.socket}, {UDP, host.UDP, r.socket}, {"divert", host.Divert, r.socket}, {Raw, host.Raw, r.raw}} {
		for i, s := range bsdsockets.Of(of.protocol, of.entries, host.Held) {
			sockets = append(sockets, of.as(s, !host.Alike[of.entries[i].Kernel]))
		}
	}
	slices.SortStableFunc(sockets, compareSockets)
	v := NewView(sockets)
	v.NotRead = []string{CategoryPacket}
	return v, nil
}

// openFiles asks for open files, each as a structure of the length known here.
// The kernel refuses to give more bytes of one than it has, so one it would give
// a byte more of is not the structure that is known.
func openFiles(by, of int) ([]byte, error) {
	length := bsdsockets.OpenFileLength(runtime.GOARCH)
	if _, err := table(openFilesSysctl, by, of, length+1, math.MaxInt32); !errors.Is(err, unix.EINVAL) {
		return nil, fmt.Errorf("sockets: %s: the kernel's table is of a form that is not known: its structures are longer than %d bytes", openFilesSysctl, length)
	}
	return table(openFilesSysctl, by, of, length, math.MaxInt32)
}
