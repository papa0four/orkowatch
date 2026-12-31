// cmd/commands/matching/inventory.go

package matching

import (
	"context"

	"github.com/papa0four/orkowatch/internal/osfingerprint"
	"github.com/papa0four/orkowatch/internal/softwarelist"
)

// Inventory is the host's software inventory as a run reads it, once, for
// everything that needs it, and how it divides between the host's system and
// its software: a package that installs a kernel, and one of FreeBSD's base
// system, is the system's, and is no package of the software. Read reads the
// inventory, held apart so a test can give its own; nil reads the host's.
type Inventory struct {
	Read func(context.Context) ([]softwarelist.SoftwareEntry, error)

	done    bool
	entries []softwarelist.SoftwareEntry
	err     error
}

// Get reads the inventory the first time and gives the same result after.
func (r *Inventory) Get(ctx context.Context) ([]softwarelist.SoftwareEntry, error) {
	if !r.done {
		read := r.Read
		if read == nil {
			read = softwarelist.GetInstalledSoftwareList
		}
		r.entries, r.err = read(ctx)
		r.done = true
	}
	return r.entries, r.err
}

// System is the host's fingerprint with what of its system the inventory
// holds: on Linux the packages that install a kernel, and on FreeBSD the
// packages its base system is installed as. An inventory that could not be
// read does not fail it: the system says why it has neither.
func (r *Inventory) System(ctx context.Context) (*osfingerprint.OSInfo, error) {
	host, err := osfingerprint.GetOSFingerprint(ctx)
	if err != nil {
		return nil, err
	}
	if host.OS == osfingerprint.OSLinux {
		host.Kernels = r.kernels(ctx)
	}
	if host.FreeBSD != nil {
		host.FreeBSD.Packages, host.FreeBSD.PackagesNotRead = r.basePackages(ctx)
	}
	return host, nil
}

// kernels is the packages of the inventory that install a kernel, or why the
// inventory could not be read.
func (r *Inventory) kernels(ctx context.Context) *osfingerprint.Kernels {
	entries, err := r.Get(ctx)
	if err != nil {
		return &osfingerprint.Kernels{NotRead: err.Error()}
	}
	kernels := &osfingerprint.Kernels{}
	for _, e := range entries {
		if e.Kernel != "" {
			kernels.Installed = append(kernels.Installed, e)
		}
	}
	return kernels
}

// basePackages is the packages of the inventory that FreeBSD's base system
// is installed as, or why the inventory could not be read.
func (r *Inventory) basePackages(ctx context.Context) ([]softwarelist.SoftwareEntry, string) {
	entries, err := r.Get(ctx)
	if err != nil {
		return nil, err.Error()
	}
	var base []softwarelist.SoftwareEntry
	for _, e := range entries {
		if e.OfFreeBSDBase() {
			base = append(base, e)
		}
	}
	return base, ""
}

// Software is the packages of the inventory that are not the system's, or
// why the inventory could not be read.
func (r *Inventory) Software(ctx context.Context) ([]softwarelist.SoftwareEntry, error) {
	entries, err := r.Get(ctx)
	if err != nil {
		return nil, err
	}
	software := make([]softwarelist.SoftwareEntry, 0, len(entries))
	for _, e := range entries {
		if e.Kernel == "" && !e.OfFreeBSDBase() {
			software = append(software, e)
		}
	}
	return software, nil
}
