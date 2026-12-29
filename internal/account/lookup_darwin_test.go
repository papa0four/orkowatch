//go:build darwin

// internal/account/lookup_darwin_test.go

package account

import (
	"context"
	"errors"
	"os"
	"slices"
	"testing"
)

// The accounts and the group every Mac holds, and an identifier and a name
// none does.
const (
	nobodyID    = 4294967294
	adminGID    = 80
	unheldID    = 99999
	unheldName  = "no-such-account-owatch"
	libinfoOff  = "XBS_DISABLE_LIBINFO"
	libinfoOffs = "YES"
)

// lookups asks Directory Services for the account running the test by its
// identifier and by its name, and for root and nobody, whose identifier
// dscacheutil prints signed.
func lookups(t *testing.T) {
	t.Helper()
	ctx := context.Background()

	uid := uint32(os.Getuid()) // #nosec G115 -- an identifier is 32 bits on macOS
	self, err := ByID(ctx, uid)
	if err != nil || self.UID != uid || self.Name == "" || self.Home == "" {
		t.Fatalf("ByID(%d) gave %+v, %v", uid, self, err)
	}
	if named, err := ByName(ctx, self.Name); err != nil || named != self {
		t.Errorf("ByName(%q) gave %+v, %v, want %+v", self.Name, named, err, self)
	}
	if root, err := ByID(ctx, 0); err != nil || root.Name != "root" {
		t.Errorf("ByID(0) gave %+v, %v, want root", root, err)
	}
	if nobody, err := ByName(ctx, "nobody"); err != nil || nobody.UID != nobodyID || nobody.GID != nobodyID {
		t.Errorf("ByName(nobody) gave %+v, %v, want the identifier and group %d", nobody, err, nobodyID)
	}
	if nobody, err := ByID(ctx, nobodyID); err != nil || nobody.Name != "nobody" {
		t.Errorf("ByID(%d) gave %+v, %v, want nobody", nobodyID, nobody, err)
	}
}

// Directory Services answers for the accounts it holds, and names none for
// an identifier or a name it does not hold.
func TestLookupAsksDirectoryServices(t *testing.T) {
	lookups(t)

	ctx := context.Background()
	if got, err := ByID(ctx, unheldID); !errors.Is(err, ErrNotFound) {
		t.Errorf("ByID(%d) gave %+v, %v, want ErrNotFound", unheldID, got, err)
	}
	if got, err := ByName(ctx, unheldName); !errors.Is(err, ErrNotFound) {
		t.Errorf("ByName(%q) gave %+v, %v, want ErrNotFound", unheldName, got, err)
	}
	// A name made of digits is asked as a name, so it is not answered with
	// the account whose identifier it spells.
	if got, err := ByName(ctx, "0"); !errors.Is(err, ErrNotFound) {
		t.Errorf("ByName(0) gave %+v, %v, want ErrNotFound", got, err)
	}
}

// Every account is answered for at once, each name once, and each as a
// lookup by its name answers.
func TestAllHoldsEveryAccount(t *testing.T) {
	ctx := context.Background()
	all, err := All(ctx)
	if err != nil {
		t.Fatalf("All: %v", err)
	}
	seen := map[string]bool{}
	for _, a := range all {
		if seen[a.Name] {
			t.Errorf("%s is given twice", a.Name)
		}
		seen[a.Name] = true
	}
	for _, name := range []string{"root", "nobody", "daemon"} {
		named, err := ByName(ctx, name)
		if err != nil || !slices.Contains(all, named) {
			t.Errorf("%s is %+v, %v by its name, and is not among all %d accounts as that", name, named, err, len(all))
		}
	}
}

// Every group is answered for at once, with the members a lookup by its name
// lists among those its records list.
func TestAllGroupsHoldsEveryGroup(t *testing.T) {
	ctx := context.Background()
	all, err := AllGroups(ctx)
	if err != nil {
		t.Fatalf("AllGroups: %v", err)
	}
	for _, name := range []string{"wheel", "admin", "staff"} {
		named, err := GroupByName(ctx, name)
		if err != nil {
			t.Fatalf("GroupByName(%s): %v", name, err)
		}
		var listed []string
		for _, g := range all {
			if g.Name == name && g.GID == named.GID {
				listed = append(listed, g.Members...)
			}
		}
		for _, member := range named.Members {
			if !slices.Contains(listed, member) {
				t.Errorf("%s holds %s by its name, and not among all %d groups: %q", name, member, len(all), listed)
			}
		}
	}
}

// The variable that turns Directory Services off in the process that holds
// it changes no answer, the lookup being asked of a process with no
// environment.
func TestLookupIgnoresTheEnvironment(t *testing.T) {
	t.Setenv(libinfoOff, libinfoOffs)
	lookups(t)
}

// A group is found by its identifier and by its name, with the members it
// lists, and one Directory Services does not hold is none.
func TestGroupLookups(t *testing.T) {
	ctx := context.Background()

	admin, err := GroupByName(ctx, "admin")
	if err != nil || admin.GID != adminGID || !slices.Contains(admin.Members, "root") {
		t.Fatalf("GroupByName(admin) gave %+v, %v, want the group %d with root in it", admin, err, adminGID)
	}
	if byID, err := GroupByID(ctx, adminGID); err != nil || byID.Name != "admin" {
		t.Errorf("GroupByID(%d) gave %+v, %v, want admin", adminGID, byID, err)
	}
	if got, err := GroupByID(ctx, unheldID); !errors.Is(err, ErrGroupNotFound) {
		t.Errorf("GroupByID(%d) gave %+v, %v, want ErrGroupNotFound", unheldID, got, err)
	}
	if got, err := GroupByName(ctx, unheldName); !errors.Is(err, ErrGroupNotFound) {
		t.Errorf("GroupByName(%q) gave %+v, %v, want ErrGroupNotFound", unheldName, got, err)
	}
}
