//go:build linux || darwin || freebsd || openbsd || netbsd

// internal/security/checker/shell_unix.go

package checker

import (
	"errors"
	"io/fs"
	"path/filepath"
	"slices"

	"github.com/papa0four/orkowatch/internal/fspath"
)

type (
	// shellVerdict is what a shell path gives an account. refuses is the
	// program the path acts as where that gives no session, and empty
	// otherwise. leads says where a path named as a refusing program leads
	// when it is not one, or why the walk to it did not finish. dead is a
	// path that leads to no file, which the system cannot run.
	shellVerdict struct {
		refuses string
		leads   string
		dead    bool
	}

	// shellVerdicts holds the verdict of each shell path, as written.
	shellVerdicts map[string]shellVerdict
)

// uutilsBin is where Ubuntu keeps the coreutils written in Rust, which the
// programs of the system directories link to.
const uutilsBin = "/usr/lib/cargo/bin/coreutils"

// manyNamed are the programs that serve many names and act by the one they
// are run under, as the supported systems ship them.
var manyNamed = []string{"busybox", "coreutils", "systemctl"}

// session reports whether the path gives a session.
func (v shellVerdict) session() bool {
	return v.refuses == "" && !v.dead
}

// judgeShells walks each distinct shell path of accounts once.
func judgeShells(accounts []userAccount, follow func(name string) (fspath.Trail, error)) shellVerdicts {
	verdicts := shellVerdicts{}
	for _, account := range accounts {
		if _, judged := verdicts[account.shell]; judged {
			continue
		}
		// login searches PATH for a shell that is not absolute, which no walk
		// models, and an empty field is /bin/sh.
		if !filepath.IsAbs(account.shell) {
			verdicts[account.shell] = shellVerdict{}
			continue
		}
		trail, err := follow(account.shell)
		verdicts[account.shell] = judgeShell(account.shell, trail, err)
	}
	return verdicts
}

// judgeShell judges shell by the file trail leads to and by its last
// element, the name the system runs that file under. A refusing program
// refuses under any name, and a program of many names as the name says.
// Every other file gives a session as far as can be told, a walk that did
// not finish as well.
func judgeShell(shell string, trail fspath.Trail, err error) shellVerdict {
	name := filepath.Base(shell)
	named := slices.Contains(refusingShells, name)
	switch {
	case errors.Is(err, fs.ErrNotExist), errors.Is(err, fspath.ErrLoop):
		verdict := shellVerdict{dead: true}
		if named {
			verdict.refuses = name
		}
		return verdict
	case err != nil:
		return shellVerdict{leads: "not determined: " + fspath.Cause(err).Error()}
	}

	dir, program := filepath.Dir(trail.File), filepath.Base(trail.File)
	info, reached := trail.Reached()
	regular := reached && info.Mode().IsRegular()
	installed := regular && slices.Contains(systemBins, dir)
	switch {
	case regular && slices.Contains(refusingShells, program) && (installed || dir == uutilsBin):
		return shellVerdict{refuses: program}
	case named && installed && slices.Contains(manyNamed, program):
		return shellVerdict{refuses: name}
	case named && trail.File != filepath.Clean(shell):
		return shellVerdict{leads: trail.File}
	}
	return shellVerdict{}
}
