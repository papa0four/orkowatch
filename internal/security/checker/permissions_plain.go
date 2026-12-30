//go:build darwin || openbsd || netbsd

// internal/security/checker/permissions_plain.go

package checker

import (
	"context"

	"github.com/papa0four/orkowatch/internal/security/registry"
)

// platformPermissionRules are none: these platforms define no rule beyond those
// every Unix check judges.
func platformPermissionRules(registry.OSContext) []registry.FindingKey { return nil }

func checkPlatformPermissions(context.Context, registry.OSContext, string, *report) {}
