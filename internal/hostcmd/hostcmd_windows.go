// internal/hostcmd/hostcmd_windows.go

package hostcmd

import "github.com/papa0four/orkowatch/internal/winfolder"

// systemDirectories is the Windows system folder, as Windows names it and
// not as an environment variable does. A program in a folder of its own
// under it, as PowerShell is, is named by its path.
func systemDirectories() ([]string, error) {
	dir, err := winfolder.System.Path()
	if err != nil {
		return nil, err
	}
	return []string{dir}, nil
}
