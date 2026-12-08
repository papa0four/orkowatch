//go:build linux || freebsd || openbsd || netbsd

// internal/security/checker/accountdb_test.go

package checker

import (
	"context"
	"testing"
)

// An identifier the name service holds is known, and one it answers it does
// not hold, by getent's not-found status, is unknown and no error: that
// status is an answer, not a failed lookup.
func TestNameServiceKnows(t *testing.T) {
	const unheld = 4294967
	for _, tt := range []struct {
		kind identityKind
		id   uint32
		want bool
	}{
		{identityKindUser, rootUID, true},
		{identityKindGroup, rootGID, true},
		{identityKindUser, unheld, false},
		{identityKindGroup, unheld, false},
	} {
		if got, err := nameServiceKnows(context.Background(), tt.kind, tt.id); err != nil || got != tt.want {
			t.Errorf("%s %d: known %v, %v, want %v", tt.kind, tt.id, got, err, tt.want)
		}
	}
}
