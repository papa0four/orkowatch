//go:build linux || darwin || freebsd || openbsd || netbsd

// internal/security/checker/ssh_unix.go

package checker

import (
	"context"
	"slices"

	"github.com/papa0four/orkowatch/internal/hostcmd"
	"github.com/papa0four/orkowatch/internal/security/finding"
	"github.com/papa0four/orkowatch/internal/security/registry"
)

// sshdConfigPath is where OpenSSH reads its server configuration on every
// Unix-like platform; macOS resolves it through the /private symlink.
const sshdConfigPath = "/etc/ssh/sshd_config"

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
	r.restsOnInstalled(sshdSubject, slices.Concat(platform.directives(), []registry.FindingKey{ruleSSHDNoConfig}, platform.paths.keys())...)
	checkSSHDConfig(ctx, r, sshdConfigPath, platform, hostSSHD(), s.listeners(ctx))
	return r.finish(ctx)
}

// hostSSHD is the sshd in the system's own directories, run with no
// environment.
func hostSSHD() sshdHost {
	path, err := hostcmd.Find(sshdSubject)
	return sshdAt(path, nil, err)
}
