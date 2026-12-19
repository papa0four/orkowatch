//go:build linux || darwin || freebsd || openbsd || netbsd

// internal/report/report_unix.go

package report

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"syscall"

	"github.com/papa0four/orkowatch/internal/account"
	"github.com/papa0four/orkowatch/internal/elevation"
	"github.com/papa0four/orkowatch/internal/fspath"
)

// systemRoots are the system locations a report is never written into: the
// system's configuration, programs, and libraries, the kernel's views of
// itself, the superuser's home, and where services and scheduled jobs are
// started from.
var systemRoots = []string{
	"/etc", "/usr", "/bin", "/sbin", "/lib", "/lib64",
	"/boot", "/sys", "/proc", "/dev", "/root",
	"/run", "/var/run", "/var/spool/cron",
	"/System", "/Library/LaunchDaemons", "/Library/LaunchAgents",
}

// userPersistence are the locations under a home a report is never written
// into: what a login or a session runs, and the keys an account is reached
// with, which an attacker would use for persistence.
var userPersistence = []string{
	".ssh", ".config/autostart", ".config/systemd/user",
	".bashrc", ".bash_profile", ".profile", ".zshrc",
	"Library/LaunchAgents",
}

// refusedBases resolves every refused location: the system's, and those
// under the home of the account running the process and of the user behind
// sudo or doas. The homes are the ones the account records state, so the
// environment a run was started with cannot move them.
func refusedBases() ([]string, error) {
	homes, err := operatorHomes()
	if err != nil {
		return nil, err
	}
	return resolveLocations(locationsUnder(homes))
}

// operatorHomes returns the recorded home of the account running the process
// and, under sudo or doas, of the user behind it. An account with no record
// has no home to protect.
func operatorHomes() ([]string, error) {
	homes := make([]string, 0, maxOperatorHomes)
	uid, ok := account.ParseID(strconv.Itoa(os.Geteuid()))
	if !ok {
		return nil, errors.New("the account running owatch has no identifier an account record holds")
	}
	switch own, err := account.ByID(context.Background(), uid); {
	case errors.Is(err, account.ErrNotFound):
	case err != nil:
		return nil, fmt.Errorf("the account running owatch could not be read: %w", err)
	case own.Home != "":
		homes = append(homes, own.Home)
	}
	if invoker, ok := elevation.InvokingOperator(); ok {
		homes = append(homes, invoker.Home)
	}
	return homes, nil
}

// locationsUnder returns the refused locations as they are written: the
// system's, then those under each of homes.
func locationsUnder(homes []string) []string {
	locations := append([]string(nil), systemRoots...)
	for _, home := range homes {
		for _, rel := range userPersistence {
			locations = append(locations, filepath.Join(home, rel))
		}
	}
	return locations
}

// resolveLocations returns each of locations with its links resolved, as the
// destination it is compared with is, so a location is refused however it or
// the destination is reached. One that does not exist is left out, since
// nothing can be written in it; one that cannot be resolved for another
// reason is an error, since whether a destination lies in it is unknown.
func resolveLocations(locations []string) ([]string, error) {
	bases := make([]string, 0, len(locations))
	for _, location := range locations {
		real, err := fspath.Real(location)
		switch {
		case errors.Is(err, fs.ErrNotExist), errors.Is(err, syscall.ENOTDIR):
		case err != nil:
			return nil, fmt.Errorf("refused location %s could not be resolved: %w", location, err)
		default:
			bases = append(bases, real)
		}
	}
	return bases, nil
}
