//go:build darwin || openbsd || netbsd

// internal/security/checker/pam_none.go

package checker

import (
	"context"

	"github.com/papa0four/orkowatch/internal/security/registry"
)

// hostPAM is the PAM configuration the users check reads, which is none
// here: no rule of these platforms judges one.
type hostPAM = struct{}

// newHostPAM returns nothing to read.
func newHostPAM(context.Context, []registry.Distro) hostPAM { return hostPAM{} }
