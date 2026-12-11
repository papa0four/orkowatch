//go:build !linux && !freebsd

// internal/softwarelist/owners_unrecorded.go

package softwarelist

import "context"

// platformOwners names no package: nothing read here records which package
// installs a file.
func platformOwners(context.Context, []string) (map[string][]SoftwareEntry, error) {
	return nil, nil
}
