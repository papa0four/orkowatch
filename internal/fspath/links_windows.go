//go:build windows

// internal/fspath/links_windows.go

package fspath

// maxLinks is the most reparse points Windows allows on one path, as its
// page on reparse points gives it and as Windows 11 was seen to keep it for
// links that hold a name and links that hold a whole path. The page says the
// limit "can be reduced depending on the length of the reparse point", so a
// path the walk follows to its end may still be one Windows refuses to open.
const maxLinks = 63
