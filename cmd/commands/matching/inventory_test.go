// cmd/commands/matching/inventory_test.go

package matching

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/papa0four/orkowatch/cmd/commands/matching/matchingtest"
	"github.com/papa0four/orkowatch/internal/softwarelist"
)

// A run reads the host's inventory once, and what it read is left as it was.
// A package of it that installs a kernel, and one of FreeBSD's base system,
// is the system's: the system's kernel packages and base packages are those,
// or why the inventory was not read, and the software is the rest.
func TestInventoryIsReadOnceAndDivided(t *testing.T) {
	kernel := softwarelist.SoftwareEntry{Name: "linux-image-6.1.0-57-amd64", Version: "6.1.192-3", Manager: "dpkg", Kernel: "6.1.0-57-amd64"}
	base := softwarelist.SoftwareEntry{Name: "FreeBSD-runtime", Version: "15.1p8", Manager: softwarelist.ManagerPkg, Source: "base/FreeBSD-runtime"}
	entries := append(matchingtest.Installed("3.0.11-1"), kernel, base)
	ctx, reads := context.Background(), 0
	inventory := &Inventory{Read: func(context.Context) ([]softwarelist.SoftwareEntry, error) {
		reads++
		return slices.Clone(entries), nil
	}}
	if software, err := inventory.Software(ctx); err != nil || !slices.EqualFunc(software, matchingtest.Installed("3.0.11-1"), softwarelist.SoftwareEntry.Equal) {
		t.Errorf("the software is %+v, %v", software, err)
	}
	if kernels := inventory.Kernels(ctx); kernels.NotRead != "" || !slices.EqualFunc(kernels.Installed, []softwarelist.SoftwareEntry{kernel}, softwarelist.SoftwareEntry.Equal) {
		t.Errorf("the system's kernel packages are %+v", kernels)
	}
	if packages, notRead := inventory.BasePackages(ctx); notRead != "" || !slices.EqualFunc(packages, []softwarelist.SoftwareEntry{base}, softwarelist.SoftwareEntry.Equal) {
		t.Errorf("the base system's packages are %+v, %q", packages, notRead)
	}
	if got, err := inventory.Get(ctx); err != nil || !slices.EqualFunc(got, entries, softwarelist.SoftwareEntry.Equal) || reads != 1 {
		t.Errorf("the inventory was read %d times and is %+v, %v", reads, got, err)
	}

	const why = "software enumeration failed: no package manager"
	failed := &Inventory{Read: func(context.Context) ([]softwarelist.SoftwareEntry, error) {
		reads++
		return nil, errors.New(why)
	}}
	if kernels := failed.Kernels(ctx); kernels.NotRead != why || len(kernels.Installed) != 0 {
		t.Errorf("with the inventory not read the kernel packages are %+v", kernels)
	}
	if packages, notRead := failed.BasePackages(ctx); notRead != why || packages != nil {
		t.Errorf("with the inventory not read the base packages are %+v, %q", packages, notRead)
	}
	if software, err := failed.Software(ctx); err == nil || err.Error() != why || software != nil || reads != 2 {
		t.Errorf("with the inventory not read the software is %+v, %v, after %d reads", software, err, reads)
	}
}
