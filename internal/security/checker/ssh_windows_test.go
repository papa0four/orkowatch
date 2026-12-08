//go:build windows

// internal/security/checker/ssh_windows_test.go

package checker

import (
	"fmt"
	"maps"
	"os"
	"slices"
	"testing"

	winreg "golang.org/x/sys/windows/registry"
)

// A service the system always runs is registered in a state Windows names,
// and one no service is named is not registered, which is no error.
func TestServiceState(t *testing.T) {
	state, registered, err := serviceState("EventLog")
	if err != nil || !registered || !slices.Contains(slices.Collect(maps.Values(serviceStates)), state) {
		t.Errorf("EventLog: %q, registered %v, %v", state, registered, err)
	}
	if state, registered, err := serviceState("owatch-no-such-service"); err != nil || registered || state != "" {
		t.Errorf("a service not registered: %q, registered %v, %v", state, registered, err)
	}
}

// The saved sessions are the subkeys of the key, by name and in order, and a
// key that is not there holds none.
func TestSavedSessions(t *testing.T) {
	base := fmt.Sprintf(`Software\owatch-test-%d`, os.Getpid())
	path := base + `\Sessions`
	for _, name := range []string{"b", "a%20session"} {
		key, _, err := winreg.CreateKey(winreg.CURRENT_USER, path+`\`+name, winreg.WRITE)
		if err != nil {
			t.Fatal(err)
		}
		key.Close() //nolint:errcheck // a key the test made; the reads below fail if it is not there
	}
	t.Cleanup(func() {
		for _, key := range []string{path + `\b`, path + `\a%20session`, path, base} {
			if err := winreg.DeleteKey(winreg.CURRENT_USER, key); err != nil {
				t.Errorf("%s was not removed: %v", key, err)
			}
		}
	})

	if got, err := savedSessions(path); err != nil || !slices.Equal(got, []string{"a%20session", "b"}) {
		t.Errorf("sessions %q, %v", got, err)
	}
	if got, err := savedSessions(base + `\Absent`); err != nil || got != nil {
		t.Errorf("a key that is not there: %q, %v", got, err)
	}
}
