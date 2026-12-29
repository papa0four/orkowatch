//go:build darwin || freebsd || openbsd || netbsd

// internal/fspath/links_bsd.go

package fspath

// maxLinks is the most links these systems cross on one path: MAXSYMLINKS in
// sys/param.h of FreeBSD, NetBSD, and XNU, and SYMLOOP_MAX in sys/syslimits.h
// of OpenBSD.
const maxLinks = 32
