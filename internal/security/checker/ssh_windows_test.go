//go:build windows

// internal/security/checker/ssh_windows_test.go

package checker

import (
	"context"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	winreg "golang.org/x/sys/windows/registry"

	"github.com/papa0four/orkowatch/internal/security/finding"
	"github.com/papa0four/orkowatch/internal/security/registry"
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

// sshRulesOfWindows is how many rules of the SSH check Windows defines.
const sshRulesOfWindows = 5

// On a host with the OpenSSH server, each of its rules rests on OpenSSH
// for Windows; on one without it they do not apply and rest on nothing.
func TestWindowsSSHRulesRestOnTheServer(t *testing.T) {
	checker := NewSSHChecker(registry.OSContext{Platform: registry.PlatformWindows}, func(context.Context) Listeners { return Listeners{} })
	result := checker.Check(context.Background())
	want := []finding.RestsOn{{Kind: finding.RestComponent, Name: "openssh-for-windows", Title: "OpenSSH for Windows"}}
	rules := 0
	for _, condition := range result.Conditions {
		if !strings.HasPrefix(condition.Key, "ssh.") {
			continue
		}
		rules++
		switch {
		case condition.Result == finding.ResultNotApplicable && condition.Reason == "OpenSSH Server is not installed":
			if condition.RestsOn != nil {
				t.Errorf("%s does not apply and rests on %+v", condition.Key, condition.RestsOn)
			}
		case !slices.Equal(condition.RestsOn, want):
			t.Errorf("%s (%s) rests on %+v, want %+v", condition.Key, condition.Result, condition.RestsOn, want)
		}
	}
	if rules != sshRulesOfWindows {
		t.Errorf("%d ssh rules concluded, want %d: %+v", rules, sshRulesOfWindows, result.Conditions)
	}
}

// Each form of an Include is read where OpenSSH 9.5 on Windows was seen to
// read it, and the forms it matches nothing with set nothing. One on a
// network path, which sshd reads, is not read here and leaves the
// configuration unread to its end.
func TestIncludeFormsOfWindows(t *testing.T) {
	dir := writeConfig(t, map[string]string{"x.conf": "PermitRootLogin yes\n", "d/.keep": ""})
	volume := filepath.VolumeName(dir)
	from := filepath.ToSlash(dir[len(volume):])
	read := func(include string) (string, error) {
		if err := os.WriteFile(filepath.Join(dir, "sshd_config"), []byte("Include "+include+"\nPermitRootLogin no\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		config, err := parseIn(t, dir)
		return config.global[keywordRootLogin].value, err
	}
	for include, want := range map[string]string{
		"x.conf":                                       "yes",
		from + "/x.conf":                               "yes",
		from + "//x.conf":                              "yes",
		from + "/d/../x.conf":                          "yes",
		from + "/absent/../x.conf":                     "yes",
		"/" + volume + from + "/x.conf":                "yes",
		"/" + strings.ToLower(volume) + from + "/x.c*": "yes",
		from + "/x.conf/":                              "no",
		from + "/x.c*/":                                "no",
		"/" + volume + from + "/x.conf/":               "no",
		volume + from + "/x.conf":                      "no",
		"/" + volume + "x.conf":                        "no",
	} {
		if got, err := read(include); err != nil || got != want {
			t.Errorf("Include %s: PermitRootLogin = %q, %v, want %q", include, got, err, want)
		}
	}
	const share = "//server.example/share/x.conf"
	if _, err := read(share); err == nil || !strings.Contains(err.Error(), share) || !strings.Contains(err.Error(), "it is not on ") {
		t.Errorf("Include %s: %v, want it stated as not read", share, err)
	}
}
