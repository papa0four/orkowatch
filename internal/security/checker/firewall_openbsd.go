//go:build openbsd

// internal/security/checker/firewall_openbsd.go

package checker

import (
	"context"

	"github.com/papa0four/orkowatch/internal/security/finding"
)

// firewallTools lists pf, the one packet filter OpenBSD has, which is part of
// its kernel.
func firewallTools() []firewallTool { return []firewallTool{pfTool} }

// inUse gives nothing: no vulnerability the registry asks about is of OpenBSD's
// pf.
func inUse(context.Context, string, []string) *finding.InUse { return nil }
