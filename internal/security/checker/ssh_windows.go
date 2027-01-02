//go:build windows

// internal/security/checker/ssh_windows.go

package checker

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"

	"golang.org/x/sys/windows"
	winreg "golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/papa0four/orkowatch/internal/hostcmd"
	"github.com/papa0four/orkowatch/internal/security/finding"
	"github.com/papa0four/orkowatch/internal/security/registry"
	"github.com/papa0four/orkowatch/internal/winfolder"
)

// ruleSSHDNotRunning is the rule the Windows SSH check concludes beside those
// the configuration decides.
const ruleSSHDNotRunning registry.FindingKey = "ssh.server_not_running"

// componentOpenSSH is the registry's name for the OpenSSH server Windows
// provides, which every server rule rests on where it is installed.
const componentOpenSSH = "openssh-for-windows"

// WindowsSSHChecker implements SSHChecker for Windows systems. listeners
// returns the host's sockets, from which where sshd listens is recorded.
type WindowsSSHChecker struct {
	checkIdentity
	listeners ListenersFunc
}

// NewSSHChecker returns the SSH configuration checker for Windows hosts.
func NewSSHChecker(osCtx registry.OSContext, listeners ListenersFunc) *WindowsSSHChecker {
	return &WindowsSSHChecker{
		checkIdentity: checkIdentity{
			domain:   "SSH Configuration",
			analyzes: "SSH configuration and security settings",
			osCtx:    osCtx,
		},
		listeners: listeners,
	}
}

// Check implements SSHChecker interface for Windows systems. A host without
// the OpenSSH server has nothing for the server rules to apply to, and one
// whose server could not be looked for is not said to lack it. The server
// reads its configuration from the ssh folder under ProgramData, wherever
// Windows has put that folder. Windows defines no rule for an unset
// directive and states no default, which is how sshdPlatformFor describes it.
// Where the server is installed, its rules rest on it.
func (s *WindowsSSHChecker) Check(ctx context.Context) finding.AuditResult {
	r := newReport(s.checkIdentity)
	platform := sshdPlatformFor(s.osCtx)
	configured := slices.Concat(platform.directives(), []registry.FindingKey{ruleSSHDNoConfig}, platform.paths.keys())
	server := append(configured[:len(configured):len(configured)], ruleSSHDNotRunning)

	present, err := s.reportSSHDPresence(r)
	switch {
	case err != nil:
		r.inconclusive(finding.ResultError, err.Error(), server...)
	case !present:
		r.inconclusive(finding.ResultNotApplicable, "OpenSSH Server is not installed", server...)
	default:
		for _, rule := range server {
			r.restsOnComponent(rule, componentOpenSSH)
		}
		if config, err := winfolder.ProgramData.Path("ssh", "sshd_config"); err != nil {
			r.inconclusive(finding.ResultError, "OpenSSH configuration could not be located: "+err.Error(), configured...)
		} else {
			checkSSHDConfig(ctx, r, config, platform, hostSSHD(), s.listeners(ctx))
		}
	}
	s.checkPuTTY(r)

	return r.finish(ctx)
}

// reportSSHDPresence concludes whether the OpenSSH server is running and
// reports whether it is present at all, which is whether the configuration is
// worth reading. The service manager is asked of the sshd service; the
// binary, in the OpenSSH folder under System, is a fallback for hosts where
// the server is installed but the service is not registered. An error means
// neither could be looked for.
func (s *WindowsSSHChecker) reportSSHDPresence(r *report) (bool, error) {
	state, registered, err := serviceState(sshdService)
	switch {
	case err != nil:
		return false, fmt.Errorf("OpenSSH Server presence could not be determined: %w", err)
	case registered:
		switch state {
		case "Running":
			r.pass(ruleSSHDNotRunning)
		case "Stopped":
			r.observed(ruleSSHDNotRunning, evidence(finding.KindService, sshdService, fact(finding.FactStatus, state)))
		default:
			r.inconclusive(finding.ResultUnknown, "OpenSSH Server service state is "+state, ruleSSHDNotRunning)
		}
		return true, nil
	}

	binary, pathErr := sshdBinary()
	if pathErr != nil {
		return false, fmt.Errorf("OpenSSH Server presence could not be determined: %w", pathErr)
	}
	switch _, err := os.Stat(binary); {
	case err == nil:
		r.inconclusive(finding.ResultNotChecked,
			"OpenSSH Server binary found but no sshd service is registered", ruleSSHDNotRunning)
		return true, nil
	case errors.Is(err, os.ErrNotExist):
		return false, nil
	default:
		return false, fmt.Errorf("OpenSSH Server presence could not be determined: %w", err)
	}
}

// sshdBinary is where Windows installs the OpenSSH server it ships.
func sshdBinary() (string, error) {
	return winfolder.System.Path("OpenSSH", "sshd.exe")
}

// hostSSHD is the sshd Windows ships. A server installed elsewhere is not
// asked, which leaves its answers not had. OpenSSH for Windows 9.5 printed
// nothing for -V without ProgramData and ended on an access violation
// without PATH, so it is given both.
func hostSSHD() sshdHost {
	binary, err := sshdBinary()
	if err != nil {
		return sshdAt("", nil, err)
	}
	path, err := hostcmd.SystemPath()
	if err != nil {
		return sshdAt("", nil, err)
	}
	data, err := winfolder.ProgramData.Path()
	if err != nil {
		return sshdAt("", nil, err)
	}
	return sshdAt(binary, []string{path, "ProgramData=" + data}, nil)
}

// checkPuTTY records PuTTY presence and any saved sessions. Both are context
// for an operator rather than the outcome of a rule. PuTTY is looked for in
// both program folders, because its 32-bit installer uses the x86 one.
func (s *WindowsSSHChecker) checkPuTTY(r *report) {
	installed := false
	for _, folder := range []winfolder.Folder{winfolder.ProgramFiles, winfolder.ProgramFilesX86} {
		binary, err := folder.Path("PuTTY", "putty.exe")
		if err != nil {
			r.note(finding.SymbolWarning, "PuTTY was not looked for in %s: %v", folder.Name(), err)
			continue
		}
		if _, err := os.Stat(binary); err == nil {
			installed = true
		}
	}
	if !installed {
		return
	}

	r.note(finding.SymbolInfo, "PuTTY is installed")

	sessions, err := savedSessions(puttySessionsKey)
	switch {
	case err != nil:
		r.note(finding.SymbolWarning, "PuTTY's saved sessions could not be read: %v", err)
	case len(sessions) > 0:
		r.note(finding.SymbolInfo, "PuTTY configured sessions:")
		for _, name := range sessions {
			r.lines(" - " + name)
		}
	}
}

// puttySessionsKey is the key, under the current user's, PuTTY saves each
// session beneath as a subkey of the session's name.
const puttySessionsKey = `Software\SimonTatham\PuTTY\Sessions`

// savedSessions are the names of the subkeys of the current user's key at
// path, in order; a key that is not there holds none.
func savedSessions(path string) ([]string, error) {
	key, err := winreg.OpenKey(winreg.CURRENT_USER, path, winreg.ENUMERATE_SUB_KEYS)
	switch {
	case errors.Is(err, winreg.ErrNotExist):
		return nil, nil
	case err != nil:
		return nil, err
	}
	defer key.Close() //nolint:errcheck // a key opened to read; its close error changes nothing read
	names, err := key.ReadSubKeyNames(-1)
	slices.Sort(names)
	return names, err
}

// sshdService is the name OpenSSH Server registers its service under.
const sshdService = "sshd"

// serviceStates name each state the service manager reports a service in,
// as Windows' own tools name them.
var serviceStates = map[uint32]string{
	windows.SERVICE_STOPPED:          "Stopped",
	windows.SERVICE_START_PENDING:    "StartPending",
	windows.SERVICE_STOP_PENDING:     "StopPending",
	windows.SERVICE_RUNNING:          "Running",
	windows.SERVICE_CONTINUE_PENDING: "ContinuePending",
	windows.SERVICE_PAUSE_PENDING:    "PausePending",
	windows.SERVICE_PAUSED:           "Paused",
}

// serviceState is the state the service manager reports the service name in,
// or not registered where no service of that name is.
func serviceState(name string) (state string, registered bool, err error) {
	registered, err = withService(name, windows.SERVICE_QUERY_STATUS, func(service windows.Handle) error {
		var status windows.SERVICE_STATUS
		if err := windows.QueryServiceStatus(service, &status); err != nil {
			return fmt.Errorf("the %s service's state: %w", name, err)
		}
		var known bool
		if state, known = serviceStates[status.CurrentState]; !known {
			state = fmt.Sprintf("unknown (%d)", status.CurrentState)
		}
		return nil
	})
	return state, registered, err
}

// serviceAccount is the account the service name is set to run as, which a
// service that is not registered has none of. Windows gives it to an
// administrator and to an account logged on at the host.
func serviceAccount(name string) (account string, err error) {
	_, err = withService(name, windows.SERVICE_QUERY_CONFIG, func(service windows.Handle) error {
		config, err := (&mgr.Service{Name: name, Handle: service}).Config()
		if err != nil {
			return fmt.Errorf("the %s service's configuration: %w", name, err)
		}
		account = config.ServiceStartName
		return nil
	})
	return account, err
}

// withService hands read the service name, opened with access and no more,
// and reports whether a service of that name is registered.
func withService(name string, access uint32, read func(service windows.Handle) error) (registered bool, err error) {
	manager, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return false, fmt.Errorf("the service manager: %w", err)
	}
	defer windows.CloseServiceHandle(manager) //nolint:errcheck // a handle opened to read; its close error changes nothing read

	service, err := windows.OpenService(manager, windows.StringToUTF16Ptr(name), access)
	switch {
	case errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST):
		return false, nil
	case err != nil:
		return false, fmt.Errorf("the %s service: %w", name, err)
	}
	defer windows.CloseServiceHandle(service) //nolint:errcheck // a handle opened to read; its close error changes nothing read

	return true, read(service)
}
