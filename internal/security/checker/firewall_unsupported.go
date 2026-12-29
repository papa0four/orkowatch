//go:build darwin || netbsd

// internal/security/checker/firewall_unsupported.go

package checker

import (
	"context"
	"errors"
)

// firewallTools lists none: no packet filter of these platforms has been
// observed on a host here, and they define no firewall rule, so the check is
// not run on them.
func firewallTools() []firewallTool { return nil }

// readKernelFilter reads nothing, for the same reason.
func readKernelFilter() kernelFilter { return kernelFilter{} }

// errFilterNotRead is why LoopbackRedirect has no answer on these platforms.
var errFilterNotRead = errors.New("the packet filter of this platform is not read")

// LoopbackRedirect reports errFilterNotRead: a filter that is not read may
// send other hosts to loopback, so what listens there alone is not known to be
// out of their reach.
func LoopbackRedirect(context.Context) (bool, error) { return false, errFilterNotRead }
