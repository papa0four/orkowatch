// internal/report/write.go

package report

import (
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/papa0four/orkowatch/internal/elevation"
	"github.com/papa0four/orkowatch/internal/fspath"
)

type (
	// Options carries caller decisions that affect write policy.
	Options struct {
		// AllowElevatedWrite is set when --allow-elevated-write is passed.
		// The flag is the operator's whole confirmation; nothing prompts, so
		// an unattended run behaves the same as an interactive one.
		AllowElevatedWrite bool
	}
)

const (
	// maxOperatorHomes bounds the operator identities a write is judged
	// against: the effective user's and, on Unix under sudo, the invoking
	// user's. Windows has no effective/invoking split, but the same bound
	// covers its cwd-plus-home allowlist roots.
	maxOperatorHomes = 2

	// reportFileMode keeps a report, which describes what is weak on the
	// host, to the account that wrote it.
	reportFileMode = 0600

	// maxHostnameLen is the longest a single DNS label can be (RFC 1035
	// section 2.3.4). A host name longer than that is cut to it.
	maxHostnameLen = 63
)

// Sentinel errors returned by Write for unsafe destinations.
var (
	ErrParentMissing       = errors.New("destination directory does not exist")
	ErrRefusedLocation     = errors.New("destination is a protected location")
	ErrElevatedWriteDenied = errors.New("elevated write outside allowlisted roots requires explicit confirmation")
	ErrElevatedExposedDir  = errors.New("elevated write refused: destination directory is exposed to other users")

	// hostnameRe matches every character that is not safe in a filename on
	// all supported platforms; ResolveHostname replaces each with a hyphen.
	hostnameRe = regexp.MustCompile(`[^a-zA-Z0-9\-.]`)
)

// Write validates path through the full guard pipeline and writes data to it.
// A caller that asked ValidateDir before its run is judged again here, since
// the directory can change while the run goes on.
func Write(path string, data []byte, opts Options) error {
	target, err := destination(path, opts)
	if err != nil {
		return err
	}
	return openAndWrite(fspath.CreateNew, target, data)
}

// destination is where a report at path is written, with every link of its
// directory resolved, or why it may not be written there.
func destination(path string, opts Options) (string, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", fmt.Errorf("resolve path: %w", err)
	}

	// Resolve the parent against the real filesystem so a symlinked
	// directory is judged by where it leads
	parent := filepath.Dir(abs)
	realParent, err := fspath.Real(parent)
	switch {
	case errors.Is(err, fspath.ErrDevicePath):
		return "", fmt.Errorf("%w: %w", ErrRefusedLocation, err)
	case absent(err):
		return "", fmt.Errorf("%w: %s", ErrParentMissing, parent)
	case err != nil:
		return "", fmt.Errorf("destination directory could not be resolved: %w", err)
	}

	info, err := os.Stat(realParent)
	if err != nil || !info.IsDir() {
		return "", fmt.Errorf("%w: %s", ErrParentMissing, parent)
	}

	target := filepath.Join(realParent, filepath.Base(abs))

	if reason := refusedReason(target); reason != "" {
		return "", fmt.Errorf("%w: %s", ErrRefusedLocation, reason)
	}

	if elevation.Elevated() {
		if err := guardElevatedWrite(target, realParent, opts); err != nil {
			return "", err
		}
	}

	return target, nil
}

// refusedBases resolves the platform's refused locations. It is the one
// place they are resolved, so no platform compares a location as written
// with a destination that is resolved.
func refusedBases() ([]string, error) {
	locations, err := refusedLocations()
	if err != nil {
		return nil, err
	}
	return resolveLocations(locations)
}

// absent reports whether err says a path does not exist: nothing is there,
// or a file stands where one of its directories would be.
func absent(err error) bool {
	return errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR)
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
		case absent(err):
		case err != nil:
			return nil, fmt.Errorf("refused location %s could not be resolved: %w", location, err)
		default:
			bases = append(bases, real)
		}
	}
	return bases, nil
}

// refusedReason names the refused location target lies in, or returns empty
// when it lies in none. target and the locations are compared as the
// filesystem resolves them. A location that cannot be resolved refuses the
// write: whether target lies in it is unknown.
func refusedReason(target string) string {
	bases, err := refusedBases()
	if err != nil {
		return err.Error()
	}
	for _, base := range bases {
		if fspath.Within(target, base) {
			return base
		}
	}
	return ""
}

// guardElevatedWrite applies the refusals that exist only because the process
// is privileged: a root write must not land in a directory other users can
// control, nor outside the allowlisted roots. Both are the operator's to
// override, because a guard with no way to say yes makes a deliberately
// shared destination impossible; the refusal names what failed so that the
// override is an informed one.
func guardElevatedWrite(target, realParent string, opts Options) error {
	if opts.AllowElevatedWrite {
		return nil
	}

	reason, err := elevation.Exposure(realParent)
	if err != nil {
		return fmt.Errorf("inspect destination directory: %w", err)
	}
	if reason != "" {
		return fmt.Errorf("%w: %s is %s", ErrElevatedExposedDir, realParent, reason)
	}

	if !withinAllowlist(target) {
		return ErrElevatedWriteDenied
	}
	return nil
}

// withinAllowlist permits an elevated write only under roots the operator
// clearly owns, so a privileged run cannot silently write elsewhere. A root
// that cannot be resolved admits nothing.
func withinAllowlist(target string) bool {
	for _, root := range allowlistRoots() {
		real, err := fspath.Real(root)
		if err != nil {
			continue
		}
		if fspath.Within(target, real) {
			return true
		}
	}
	return false
}

// allowlistRoots are the working directory and the operator's home: on Unix
// that of the user behind sudo, on Windows the profile of the account running
// the process.
func allowlistRoots() []string {
	roots := make([]string, 0, maxOperatorHomes)
	if cwd, err := os.Getwd(); err == nil {
		roots = append(roots, cwd)
	}
	if invoker, ok := elevation.InvokingOperator(); ok {
		roots = append(roots, invoker.Home)
	}
	return roots
}

// openAndWrite creates target with create and writes data to it. The name is
// generated per run, so nothing legitimate is ever there already, and the
// file is created only where nothing is: a link or FIFO planted to redirect
// a privileged write is refused. A file the write or the close fails on is
// removed, so no part of a report is left under a report's name.
func openAndWrite(create func(string, os.FileMode) (*os.File, error), target string, data []byte) error {
	f, err := create(target, reportFileMode)
	if err != nil {
		return fmt.Errorf("create destination: %w", err)
	}

	_, err = f.Write(data)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return errors.Join(fmt.Errorf("write report: %w", err), os.Remove(target))
	}
	return nil
}

// checkPattern names the empty file ValidateDir creates to tell whether a
// directory can be written, with a random part so it is never one that is
// there.
const checkPattern = ".owatch-check-*"

// ValidateDir confirms path is an existing directory a report can be written
// into under opts, by the guards Write applies and by creating an empty file
// in it, which it removes: permissions alone do not tell on every platform.
// A caller asks it before a run, so a destination that would be refused does
// not cost the run its report. The filename is generated inside it, so the
// caller supplies only the destination directory. Errors describe the
// condition without naming a flag, so the caller supplies its own flag prefix.
func ValidateDir(path string, opts Options) error {
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("directory is not accessible: %w", err)
	}
	if !info.IsDir() {
		return fmt.Errorf("%s is not a directory", path)
	}
	target, err := destination(filepath.Join(path, checkPattern), opts)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(target), checkPattern)
	if err != nil {
		return fmt.Errorf("directory cannot be written: %w", err)
	}
	if err := errors.Join(f.Close(), os.Remove(f.Name())); err != nil {
		return fmt.Errorf("the empty file that checked the directory could not be removed: %w", err)
	}
	return nil
}

// DefaultPath returns the full path for a generated report file inside dir.
// The filename follows the pattern owatch-<hostname>-<codes>-<timestamp>.<ext>
// where codes is the category-prefixed segment string produced by selection.Codes
// (e.g. "m.os-c.fpsu"), and is left out of the name when it is empty. ext
// is the filename extension without a leading dot, which the caller derives
// from the encoding it chose. dir must be an existing directory; the caller
// is responsible for validating it.
func DefaultPath(dir, hostname, codes, ext string) string {
	stamp := time.Now().UTC().Format("20060102T150405Z")
	var name string
	if codes != "" {
		name = fmt.Sprintf("owatch-%s-%s-%s.%s", hostname, codes, stamp, ext)
	} else {
		name = fmt.Sprintf("owatch-%s-%s.%s", hostname, stamp, ext)
	}
	return filepath.Join(dir, name)
}

// ResolveHostname returns a filename-safe host identifier using a fallback
// chain: sanitized os.Hostname(), then unknown-<mac> using the first valid
// non-loopback MAC address (hex, no separators), then unknown.
//
// Exempt from the single-reader rule that makes internal/osfingerprint the
// sole source of host identity: report naming must succeed even when
// fingerprinting was skipped or failed, so it cannot depend on fingerprint
// data existing.
func ResolveHostname() string {
	if h, err := os.Hostname(); err == nil && h != "" {
		sanitized := hostnameRe.ReplaceAllString(h, "-")
		if len(sanitized) > maxHostnameLen {
			sanitized = sanitized[:maxHostnameLen]
		}
		if sanitized != "" {
			return sanitized
		}
	}

	ifaces, err := net.Interfaces()
	if err == nil {
		for _, iface := range ifaces {
			if iface.Flags&net.FlagLoopback != 0 {
				continue
			}
			if len(iface.HardwareAddr) == 0 {
				continue
			}
			mac := strings.ReplaceAll(iface.HardwareAddr.String(), ":", "")
			if mac != "" {
				return "unknown-" + mac
			}
		}
	}

	return "unknown"
}
