// internal/sockets/listening_test.go

package sockets

import "testing"

// A UDP socket that is bound to no port, as the BSDs list one a program opened
// and has not used, takes nothing from anyone.
func TestListening(t *testing.T) {
	for _, tc := range []struct {
		s    Socket
		want bool
	}{
		{Socket{Protocol: TCP, State: StateListen, Local: "0.0.0.0:22"}, true},
		{Socket{Protocol: TCP, State: StateEstablished, Local: "192.0.2.1:22"}, false},
		{Socket{Protocol: UDP, State: StateUnconnected, Local: "0.0.0.0:514"}, true},
		{Socket{Protocol: UDP6, State: StateUnconnected, Local: "[::]:546"}, true},
		{Socket{Protocol: UDP, State: StateEstablished, Local: "192.0.2.1:514"}, false},
		{Socket{Protocol: UDP, State: StateUnconnected, Local: "0.0.0.0:0"}, false},
		{Socket{Protocol: UDP6, State: StateUnconnected, Local: "[::]:0"}, false},
		{Socket{Protocol: Raw, State: StateUnconnected, Local: "0.0.0.0:1"}, false},
	} {
		if got := tc.s.Listening(); got != tc.want {
			t.Errorf("%+v listens: %v, want %v", tc.s, got, tc.want)
		}
	}
}
