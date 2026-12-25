//go:build darwin || netbsd || windows

// internal/security/checker/loopback_none.go

package checker

import "context"

// LoopbackRedirect gives false. What Windows forwards with netsh interface
// portproxy is taken by a service that listens on the network, and so is listed
// as one, and the filters of the others are not read.
func LoopbackRedirect(context.Context) (bool, error) { return false, nil }
