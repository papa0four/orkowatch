//go:build !linux

// internal/softwarelist/carried_unrecorded.go

package softwarelist

import "context"

// carryingSnaps gives none: snapd runs on Linux alone.
func carryingSnaps(context.Context) ([]SoftwareEntry, bool, error) {
	return nil, false, nil
}
