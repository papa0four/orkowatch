//go:build linux

// internal/fspath/links_linux.go

package fspath

// maxLinks is the most links Linux crosses on one path (MAXSYMLINKS,
// include/linux/namei.h).
const maxLinks = 40
