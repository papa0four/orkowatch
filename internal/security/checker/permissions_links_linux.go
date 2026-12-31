//go:build linux

// internal/security/checker/permissions_links_linux.go

package checker

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"

	"github.com/papa0four/orkowatch/internal/fspath"
	"github.com/papa0four/orkowatch/internal/security/finding"
	"github.com/papa0four/orkowatch/internal/security/registry"
)

// ruleSymlinks is the rule on a kernel that follows another account's
// symbolic link in a sticky directory every account can write to.
const ruleSymlinks registry.FindingKey = "permissions.symlinks_unprotected"

// procSys is where the kernel states its settings, each at its name with a
// slash for each dot (proc_sys(5)).
const procSys = "/proc/sys/"

// The values the kernel documents for a link protection
// (Documentation/admin-guide/sysctl/fs.rst).
const (
	linkProtectionOn  = "1"
	linkProtectionOff = "0"
)

// linuxSysctlPlaces are the places systemd-sysctl, procps, and Alpine's
// start script read between them (sysctl.d(5), sysctl(8)).
var linuxSysctlPlaces = sysctlPlaces{
	files: []string{"etc/sysctl.conf"},
	dirs:  []string{"etc/sysctl.d", "run/sysctl.d", "usr/local/lib/sysctl.d", "usr/lib/sysctl.d", "lib/sysctl.d"},

	assignment: sysctlDAssignment,
	patterns:   true,
}

// sysctlDAssignment reads one line as sysctl.d(5) gives it: a name, =, and a
// value, with a line that begins with # or ; a comment. The name is returned
// with dots between its parts, whichever of dots and slashes the line has
// there, and without the hyphen that tells the reader to pass over a value it
// cannot set.
func sysctlDAssignment(line string) (key, value string, ok bool) {
	text := strings.TrimSpace(line)
	if text == "" || text[0] == '#' || text[0] == ';' {
		return "", "", false
	}
	key, value, ok = strings.Cut(text, "=")
	if !ok {
		return "", "", false
	}
	key = strings.TrimSpace(strings.TrimPrefix(key, "-"))
	if first := strings.IndexAny(key, "/."); first >= 0 && key[first] == '/' {
		key = strings.Map(func(r rune) rune {
			switch r {
			case '.':
				return '/'
			case '/':
				return '.'
			}
			return r
		}, key)
	}
	return key, strings.TrimSpace(value), key != ""
}

// linkProtection is one of the kernel's link protections: its rule, and the
// name of the setting that turns it on.
type linkProtection struct {
	rule registry.FindingKey
	name string
}

var linkProtections = []linkProtection{
	{ruleHardLinks, "fs.protected_hardlinks"},
	{ruleSymlinks, "fs.protected_symlinks"},
}

// checkLinkProtections concludes both rules by the values the kernel states.
func checkLinkProtections(ctx context.Context, root string, r *report) {
	if !judgesKernel(root, guestKernel(), "link protection", r, ruleHardLinks, ruleSymlinks) {
		return
	}
	var names []string
	for _, p := range linkProtections {
		names = append(names, p.name)
	}
	files := readSysctlFiles(fspath.Host(ctx, "/"), linuxSysctlPlaces, names...)
	for _, why := range files.unread {
		r.note(finding.SymbolWarning, "%s", why)
	}
	for _, p := range linkProtections {
		value, err := os.ReadFile(procSys + strings.ReplaceAll(p.name, ".", "/")) // #nosec G304 -- one of two fixed paths of the kernel's own
		p.conclude(strings.TrimSpace(string(value)), err, files.sets[p.name], r)
	}
}

// conclude concludes the rule by value, the kernel's own word, or by why it
// could not be read. lines are the lines of files that set it: one that
// turns off a protection the kernel has on is warned of, whichever file the
// host's reader takes last.
func (p linkProtection) conclude(value string, err error, lines []sysctlLine, r *report) {
	switch {
	case errors.Is(err, fs.ErrNotExist):
		r.inconclusive(finding.ResultUnknown, "the kernel states no "+p.name, p.rule)
	case err != nil:
		r.inconclusive(finding.ResultError, fmt.Sprintf("%s could not be read: %v", p.name, err), p.rule)
	case value == linkProtectionOff:
		r.observed(p.rule, kernelValueEvidence(p.name, kernelStateOff, value, lines)...)
	case value == linkProtectionOn:
		for _, line := range lines {
			switch {
			case line.value != linkProtectionOff:
			case line.pattern != "":
				r.note(finding.SymbolWarning, "%s is %s now, and %s sets the pattern %s to %s", p.name, value, line.at(), line.pattern, line.value)
			default:
				r.note(finding.SymbolWarning, "%s is %s now, and %s sets it to %s", p.name, value, line.at(), line.value)
			}
		}
		r.passOn(kernelValueEvidence(p.name, kernelStateOn, value, lines), p.rule)
	default:
		r.inconclusive(finding.ResultUnknown, fmt.Sprintf("%s is %q, which is no value the kernel documents", p.name, value), p.rule)
	}
}
