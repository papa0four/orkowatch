// internal/security/checker/listening_test.go

package checker

import (
	"slices"
	"strings"
	"testing"

	"github.com/papa0four/orkowatch/internal/security/finding"
	"github.com/papa0four/orkowatch/internal/sockets"
)

// Where a host listens is undetermined where it kept sockets from the run, since
// none that is missing left a sign, but for a listener that is reached from the
// network, which is one whatever else there is.
func TestListeningWhereSocketsAreHidden(t *testing.T) {
	const hidden = "the host does not show the sockets of others"
	loopback := sockets.Socket{Protocol: sockets.TCP, State: sockets.StateListen, Local: "127.0.0.1:22", Scope: sockets.ScopeLoopback}
	network := sockets.Socket{Protocol: sockets.SCTP, State: sockets.StateListen, Local: "0.0.0.0:22", Scope: sockets.ScopeWildcard}
	for name, tc := range map[string]struct {
		listed []sockets.Socket
		hidden string
		want   string
	}{
		"nothing listens":               {nil, "", finding.ListeningNone},
		"nothing is shown to listen":    {nil, hidden, finding.ListeningUndetermined},
		"on loopback alone":             {[]sockets.Socket{loopback}, "", finding.ListeningLoopbackOnly},
		"shown on loopback alone":       {[]sockets.Socket{loopback}, hidden, finding.ListeningUndetermined},
		"on the network":                {[]sockets.Socket{loopback, network}, "", finding.ListeningNetwork},
		"on the network, others hidden": {[]sockets.Socket{loopback, network}, hidden, finding.ListeningNetwork},
	} {
		v := sockets.NewView(tc.listed)
		v.Hidden = tc.hidden
		r := newReport(checkIdentity{})
		got := listeningEvidence(r, "host", Listeners{View: &v}, nil)
		if !slices.Contains(got.Facts, finding.Fact{Name: finding.FactListening, Value: tc.want}) {
			t.Errorf("%s: %+v, want %s", name, got.Facts, tc.want)
		}
		if said := strings.Contains(strings.Join(r.result.Details, "\n"), hidden); said != (tc.want == finding.ListeningUndetermined) {
			t.Errorf("%s: why it is undetermined is stated: %t", name, said)
		}
	}
}
