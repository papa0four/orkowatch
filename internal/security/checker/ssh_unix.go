//go:build linux || darwin || freebsd || openbsd || netbsd

// internal/security/checker/ssh_unix.go

package checker

import (
	"context"

	"github.com/papa0four/orkowatch/internal/fspath"
	"github.com/papa0four/orkowatch/internal/hostcmd"
	"github.com/papa0four/orkowatch/internal/security/finding"
	"github.com/papa0four/orkowatch/internal/security/registry"
)

// sshdConfigPath is where OpenSSH reads its server configuration on every
// Unix-like platform; macOS resolves it through the /private symlink.
const sshdConfigPath = "/etc/ssh/sshd_config"

// sshdPaths judges who controls each component of the way to the files sshd
// reads, where the platform defines the rule that reports it.
type sshdPaths struct {
	rule registry.FindingKey
	held *controlledPaths
}

// newSSHDPaths returns the judgment recorded under rule, or one that judges
// nothing where rule is empty.
func newSSHDPaths(ctx context.Context, rule registry.FindingKey) sshdPaths {
	if rule == "" {
		return sshdPaths{}
	}
	control := pathControl{groups: readHostGroups(ctx), regular: regularAccount(), owner: hostOwner}
	return sshdPaths{rule: rule, held: newControlledPaths(control)}
}

// add judges each component of the trail that reading led through.
func (s sshdPaths) add(reading string, trail fspath.Trail) {
	if s.held != nil {
		s.held.add(reading, trail)
	}
}

// conclude records the rule by what was held.
func (s sshdPaths) conclude(r *report) {
	if s.held != nil {
		s.held.conclude(r, s.rule)
	}
}

// UnixSSHChecker implements SSHChecker for Unix-like systems. listeners
// returns the host's sockets, from which where sshd listens is recorded.
type UnixSSHChecker struct {
	checkIdentity
	listeners ListenersFunc
}

// NewSSHChecker returns the SSH configuration checker for Unix-like hosts.
func NewSSHChecker(osCtx registry.OSContext, listeners ListenersFunc) *UnixSSHChecker {
	return &UnixSSHChecker{
		checkIdentity: checkIdentity{
			domain:   "SSH Configuration",
			analyzes: "SSH configuration and security settings",
			osCtx:    osCtx,
		},
		listeners: listeners,
	}
}

// Check implements SSHChecker interface for Unix systems. Every rule rests
// on the server the configuration is read by, where one is installed: a
// host with the file and no sshd has nothing a vulnerability can be in.
func (s *UnixSSHChecker) Check(ctx context.Context) finding.AuditResult {
	r := newReport(s.checkIdentity)
	platform := sshdPlatformFor(s.osCtx)
	r.restsOnInstalled(sshdSubject, append(platform.directives(), ruleSSHDNoConfig, platform.pathControlled)...)
	checkSSHDConfig(ctx, r, sshdConfigPath, platform, hostSSHD(), s.listeners(ctx))
	return r.finish(ctx)
}

// hostSSHD is the sshd in the system's own directories, run with no
// environment.
func hostSSHD() sshdHost {
	path, err := hostcmd.Find(sshdSubject)
	return sshdAt(path, nil, err)
}
