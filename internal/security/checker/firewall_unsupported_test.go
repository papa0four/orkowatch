//go:build darwin || netbsd

// internal/security/checker/firewall_unsupported_test.go

package checker

import (
	"context"
	"errors"
	"testing"

	"github.com/papa0four/orkowatch/internal/security/finding"
	"github.com/papa0four/orkowatch/internal/sockets"
)

// TestLoopbackRedirectIsNotKnown fails if a platform whose packet filter is not
// read answers that nothing is sent to loopback, or if a service that listens
// there alone is then recorded as out of reach of other hosts.
func TestLoopbackRedirectIsNotKnown(t *testing.T) {
	redirected, err := LoopbackRedirect(context.Background())
	if redirected || !errors.Is(err, errFilterNotRead) {
		t.Fatalf("LoopbackRedirect gave %v, %v, want false and errFilterNotRead", redirected, err)
	}

	view := sockets.NewView([]sockets.Socket{{Protocol: sockets.TCP, State: sockets.StateListen, Local: "127.0.0.1:22", Scope: sockets.ScopeLoopback}})
	r := newReport(checkIdentity{})
	ask := func() (bool, error) { return LoopbackRedirect(context.Background()) }
	got := factValue(listeningEvidence(r, "host", Listeners{View: &view, Redirected: ask}, nil), finding.FactListening)
	if got != finding.ListeningUndetermined {
		t.Errorf("listening is %q, want %q", got, finding.ListeningUndetermined)
	}
}
