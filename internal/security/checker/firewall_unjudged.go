//go:build linux || darwin || openbsd || netbsd

// internal/security/checker/firewall_unjudged.go

package checker

import (
	"context"

	"github.com/papa0four/orkowatch/internal/arrival"
	"github.com/papa0four/orkowatch/internal/bsdfilter"
)

// arrivalsThrough gives none: no manager of these platforms lists rules that
// are judged. Linux's kernel states its own.
func arrivalsThrough(context.Context, []bsdfilter.Rules) ([]arrival.Arrival, error) { return nil, nil }
