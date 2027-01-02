//go:build windows

// internal/fspath/share_windows_test.go

package fspath

import "testing"

// A path names a share by two separators of either kind, or through a device
// namespace, and a drive or a device does not.
func TestShare(t *testing.T) {
	for path, want := range map[string][2]string{
		`\\192.0.2.1\share\x.conf`:           {"192.0.2.1", "share"},
		`//192.0.2.1/share/d/*.conf`:         {"192.0.2.1", "share"},
		`\\Server\Share`:                     {"Server", "Share"},
		`\\?\UNC\server\share\x`:             {"server", "share"},
		`\\.\unc\server\share\x`:             {"server", "share"},
		`\\server`:                           {},
		`\\server\`:                          {},
		`C:\ProgramData\ssh\sshd_config`:     {},
		`\\?\C:\ProgramData\ssh\sshd_config`: {},
		`\\.\pipe\x`:                         {},
		`\ProgramData\ssh`:                   {},
		`x.conf`:                             {},
		``:                                   {},
	} {
		server, name, ok := Share(path)
		if got := [2]string{server, name}; got != want || ok != (want != [2]string{}) {
			t.Errorf("Share(%q) = %q, %q, %v, want %q", path, server, name, ok, want)
		}
	}
}
