//go:build linux

// internal/security/checker/permissions_selinux_linux.go

package checker

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"slices"
	"strings"

	"github.com/papa0four/orkowatch/internal/osfingerprint"
	"github.com/papa0four/orkowatch/internal/security/finding"
	"github.com/papa0four/orkowatch/internal/security/registry"
)

// ruleSELinux is the rule on SELinux not enforcing, which only the families that
// ship it on define.
const ruleSELinux registry.FindingKey = "permissions.selinux_disabled"

// Where the kernel states whether SELinux enforces, where it states the label
// of the process that asks, the file that sets the mode at start, and the
// arguments the kernel was started with, two of which overrule that file.
const (
	selinuxEnforce = "/sys/fs/selinux/enforce"
	selinuxLabel   = "/proc/self/attr/current"
	selinuxConfig  = "/etc/selinux/config"
	kernelCmdline  = "/proc/cmdline"
)

// selinuxArguments are the kernel's arguments that turn SELinux off, or leave
// it permissive, whatever its file says.
var selinuxArguments = []string{"selinux=0", "enforcing=0"}

const (
	selinuxEnforcing  = "enforcing"
	selinuxPermissive = "permissive"
	selinuxOff        = "disabled"
)

// selinuxStatus is what the host shows of SELinux: each file, and why the
// kernel's own word could not be read. boot holds the kernel's arguments that
// overrule the file. container is whether the host is one, whose kernel is
// another's to set.
type selinuxStatus struct {
	enforce, label, config string
	boot                   []string
	enforceErr             error
	container              bool
}

func readSELinux() selinuxStatus {
	var s selinuxStatus
	enforce, err := os.ReadFile(selinuxEnforce)
	s.enforce, s.enforceErr = strings.TrimSpace(string(enforce)), err
	label, err := os.ReadFile(selinuxLabel)
	if err == nil {
		s.label = strings.TrimRight(string(label), "\x00\n")
	}
	config, err := os.ReadFile(selinuxConfig)
	if err == nil {
		s.config = configuredMode(string(config))
	}
	if cmdline, err := os.ReadFile(kernelCmdline); err == nil {
		for _, argument := range strings.Fields(string(cmdline)) {
			if slices.Contains(selinuxArguments, argument) {
				s.boot = append(s.boot, argument)
			}
		}
	}
	s.container = osfingerprint.ContainerOf(func(path string) bool {
		_, err := os.Stat(path)
		return err == nil
	}) != nil
	return s
}

// configuredMode is the mode selinux_config(5) says the host starts in, or empty
// where the file states none.
func configuredMode(config string) string {
	mode := ""
	for line := range strings.Lines(config) {
		if value, ok := strings.CutPrefix(strings.TrimSpace(line), "SELINUX="); ok {
			mode = strings.ToLower(strings.TrimSpace(value))
		}
	}
	return mode
}

// conclude concludes the rule by the mode the kernel is in. The filesystem it
// states that in is not there where SELinux is off, nor in most containers,
// where a label on this process shows that it is on. A label of SELinux has
// colons between its parts: a host with SELinux turned off by its file was seen
// to give the one word kernel, and one turned off by the kernel's argument none.
func (s selinuxStatus) conclude(r *report) {
	mode := ""
	switch {
	case s.container:
		r.inconclusive(finding.ResultNotApplicable, "a container is confined by its host's kernel, whose SELinux mode is the host's to set", ruleSELinux)
		return
	case errors.Is(s.enforceErr, fs.ErrNotExist) && strings.Count(s.label, ":") > 1:
		r.inconclusive(finding.ResultUnknown, "SELinux is on, and the host does not show whether it enforces", ruleSELinux)
		return
	case errors.Is(s.enforceErr, fs.ErrNotExist):
		mode = selinuxOff
	case s.enforceErr != nil:
		r.inconclusive(finding.ResultError, fmt.Sprintf("the SELinux mode could not be read: %v", s.enforceErr), ruleSELinux)
		return
	case s.enforce == "1":
		mode = selinuxEnforcing
	case s.enforce == "0":
		mode = selinuxPermissive
	default:
		r.inconclusive(finding.ResultUnknown, fmt.Sprintf("%s states %q, which is no SELinux mode", selinuxEnforce, s.enforce), ruleSELinux)
		return
	}

	if mode != selinuxEnforcing {
		var set []string
		if s.config != "" {
			set = append(set, "SELINUX="+s.config+" in "+selinuxConfig)
		}
		for _, argument := range s.boot {
			set = append(set, argument+" on the kernel command line")
		}
		r.observed(ruleSELinux, evidence(finding.KindSetting, "SELinux", fact(finding.FactState, mode), fact(finding.FactValue, strings.Join(set, "; "))))
		return
	}
	if s.config != "" && s.config != selinuxEnforcing {
		r.note(finding.SymbolWarning, "SELinux enforces now, and %s sets it to %s when the host starts next", selinuxConfig, s.config)
	}
	r.pass(ruleSELinux)
}

// checkSELinux concludes the rule on a host of a family that defines it. The
// mode is the whole host's, so a scan narrowed to one tree does not judge it.
func checkSELinux(osCtx registry.OSContext, root string, r *report) {
	if _, defined := registry.Lookup(osCtx, ruleSELinux); !defined {
		return
	}
	if root != "/" {
		r.inconclusive(finding.ResultNotApplicable, "the SELinux mode is the whole host's, and the scan is of "+root, ruleSELinux)
		return
	}
	readSELinux().conclude(r)
}
