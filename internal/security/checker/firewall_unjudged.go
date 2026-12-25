//go:build linux || darwin || openbsd || netbsd

// internal/security/checker/firewall_unjudged.go

package checker

import (
	"context"

	"github.com/papa0four/orkowatch/internal/arrival"
	"github.com/papa0four/orkowatch/internal/security/finding"
)

// hostDevices gives none: no manager of these platforms lists rules that are
// judged. Linux's kernel states its own, and the interfaces with them.
func hostDevices(context.Context) ([]*arrival.Device, error) { return nil, nil }

// inUse gives nothing, for the same reason.
func inUse(context.Context, string, []string) *finding.InUse { return nil }
