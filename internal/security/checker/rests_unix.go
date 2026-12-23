//go:build linux || darwin || freebsd || openbsd || netbsd

// internal/security/checker/rests_unix.go

package checker

import (
	"github.com/papa0four/orkowatch/internal/hostcmd"
	"github.com/papa0four/orkowatch/internal/security/registry"
)

// restsOnInstalled records that each of rules rests on program, where the
// host has it: a rule whose program is not installed has nothing of it for
// a vulnerability to be in.
func (r *report) restsOnInstalled(program string, rules ...registry.FindingKey) {
	path, err := hostcmd.Find(program)
	if err != nil {
		return
	}
	for _, rule := range rules {
		r.restsOnProgram(rule, path)
	}
}
