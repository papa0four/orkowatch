//go:build darwin || freebsd || openbsd || netbsd

// internal/security/checker/permissions_plain.go

package checker

import (
	"context"

	"github.com/papa0four/orkowatch/internal/security/registry"
)

// platformPermissionRules are none: these platforms define no rule beyond those
// every Unix check judges.
var platformPermissionRules []registry.FindingKey

func checkPlatformPermissions(context.Context, registry.OSContext, string, *report) {}
