// internal/pkgversion/order_test.go

package pkgversion

import (
	"reflect"
	"testing"

	"github.com/papa0four/orkowatch/internal/softwarelist"
)

// Each manager whose versions owatch compares has its own order, and one no
// dataset matching reads names, as pacman, has none.
func TestForNamesEachManagersOrder(t *testing.T) {
	for manager, want := range map[string]Compare{
		softwarelist.ManagerDpkg:    Dpkg,
		softwarelist.ManagerRPM:     RPM,
		softwarelist.ManagerAPK:     APK,
		softwarelist.ManagerPkg:     Pkg,
		softwarelist.ManagerWindows: Windows,

		softwarelist.ManagerLinuxKernel: LinuxKernel,
		softwarelist.ManagerWSL:         WSL,
		softwarelist.ManagerMacOS:       MacOS,

		softwarelist.ManagerApplication: Application,
	} {
		if compare, ok := For(manager); !ok || reflect.ValueOf(compare).Pointer() != reflect.ValueOf(want).Pointer() {
			t.Errorf("%s is not given its own order", manager)
		}
	}
	for _, manager := range []string{softwarelist.ManagerPacman, "", "unknown"} {
		if _, ok := For(manager); ok {
			t.Errorf("%q has an order", manager)
		}
	}
}

// The newest of the candidates above a version is the highest in the order,
// the version itself when none is above it, and never a candidate that cannot
// be ordered.
func TestNewest(t *testing.T) {
	for name, c := range map[string]struct {
		candidates []string
		want       string
	}{
		"none":                  {nil, "6.1.192-3"},
		"only older":            {[]string{"6.1.190-1", "6.1.191-2"}, "6.1.192-3"},
		"the same version":      {[]string{"6.1.192-3"}, "6.1.192-3"},
		"one above":             {[]string{"6.1.190-1", "6.1.193-1"}, "6.1.193-1"},
		"the highest of two":    {[]string{"6.1.195-1", "6.1.193-1", "6.1.194-1"}, "6.1.195-1"},
		"one that has no order": {[]string{"", "6.1.193-1", "\x00"}, "6.1.193-1"},
	} {
		if got := Newest(Dpkg, "6.1.192-3", c.candidates); got != c.want {
			t.Errorf("%s: the newest is %q, want %q", name, got, c.want)
		}
	}
}
