//go:build windows

// internal/fspath/share_windows.go

package fspath

import (
	"path/filepath"
	"strings"
)

// uncDevices begin a path that names a share through the device namespaces.
var uncDevices = []string{`\\?\UNC\`, `\\.\UNC\`}

// Share is the server and the share a path names, where it names one:
// \\server\share and what is under it, with either separator, or the same
// through a device namespace. Nothing is opened to tell, so a drive letter
// mapped to a share is not one here.
func Share(path string) (server, name string, ok bool) {
	volume := filepath.FromSlash(filepath.VolumeName(path))
	named, unc := strings.CutPrefix(volume, `\\`)
	for _, device := range uncDevices {
		if len(volume) >= len(device) && strings.EqualFold(volume[:len(device)], device) {
			named, unc = volume[len(device):], true
		}
	}
	if !unc || strings.ContainsAny(named[:min(len(named), 1)], "?.") {
		return "", "", false
	}
	if server, name, _ = strings.Cut(named, `\`); server == "" || name == "" {
		return "", "", false
	}
	return server, name, true
}
