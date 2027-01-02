//go:build windows

// internal/security/checker/shares_network_windows.go

package checker

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"github.com/go-ole/go-ole"
	"github.com/go-ole/go-ole/oleutil"
	winreg "golang.org/x/sys/windows/registry"

	"github.com/papa0four/orkowatch/internal/fspath"
	"github.com/papa0four/orkowatch/internal/treewalk"
)

const (
	// smbNamespace holds smbClientClass, whose GetConfiguration method
	// returns the SMB client's settings as they are in effect, a policy or a
	// default of the edition among them, which no one registry value says.
	smbNamespace   = `root\Microsoft\Windows\SMB`
	smbClientClass = "MSFT_SmbClientConfiguration"

	// hardenedPathsKey holds the Hardened UNC Paths policy: a value for each
	// path, named by it, whose data is what access to it requires.
	hardenedPathsKey = `SOFTWARE\Policies\Microsoft\Windows\NetworkProvider\HardenedPaths`

	// comInitialized is S_FALSE from CoInitializeEx: the thread was
	// initialized before, which is no failure and is balanced like a success.
	comInitialized = 0x00000001

	// comUnknownName is DISP_E_UNKNOWNNAME: the object has no member of the
	// name asked for.
	comUnknownName = 0x80020006

	// anyName stands for every server, or every share, in the name of a
	// hardened path.
	anyName = "*"
)

type (
	// shareJudge judges the paths of a check by the volume each names, which
	// Windows has no table of: a share is another machine's files, told by
	// the text of the path alone. No name is resolved and no share is
	// opened. client states the SMB client's settings, and hardened reads
	// the hardened path policy.
	shareJudge struct {
		client   func() (string, error)
		hardened func() (map[string]string, error)
	}

	// smbSetting is a setting of the SMB client that decides what a server
	// is trusted with, and what it is stated as where it is on and off.
	smbSetting struct{ property, on, off string }
)

// volumeUnknown stands as the filesystem of a volume that is neither one a
// check walked nor a share, for the judgment to say why it is not judged.
const volumeUnknown = "not known to be this host's, as a drive letter can be mapped to a share"

// smbSettings are the settings stated. A server that is not made to sign can
// be answered for by another machine, one that takes a guest logon was not
// authenticated at all, and what is not encrypted can be read on the network.
var smbSettings = []smbSetting{
	{"RequireSecuritySignature", "signing is required", "signing is not required"},
	{"EnableInsecureGuestLogons", "guest logons without authentication are allowed", "guest logons without authentication are refused"},
	{"RequireEncryption", "encryption is required", "encryption is not required"},
}

// hostNetwork judges by the shares the paths name, stated with the host's own
// SMB client settings and hardened path policy.
func hostNetwork(ctx context.Context) networkJudge {
	return shareJudge{client: func() (string, error) { return smbClient(ctx) }, hardened: hardenedPaths}
}

// judge implements networkJudge by the mounts the paths themselves name.
func (j shareJudge) judge(c *controlledPaths) controlJudgment {
	return mountTable(func() ([]mount, bool, error) { return j.mounts(c), true, nil }).judge(c)
}

// mounts are the volumes the paths of c name, each once: a share as a mount
// another machine serves, with what protects the connection to it, a volume
// a check walked as this host's, and any other as one that is not known. A
// drive letter can be mapped to a share in the logon session of sshd and in
// no other, so one that was not walked is not taken for a disk of this host.
func (j shareJudge) mounts(c *controlledPaths) []mount {
	var mounts []mount
	var protect func(server, name string) string
	volume := func(path string, walked bool) {
		if mountAt(mounts, path) != noMount {
			return
		}
		root := filepath.VolumeName(path) + string(filepath.Separator)
		server, name, named := fspath.Share(path)
		switch {
		case named:
			if protect == nil {
				protect = j.protection()
			}
			mounts = append(mounts, mount{
				point: `\\` + server + `\` + name, source: "//" + server + "/" + name,
				kind: mountNetwork, serves: serverElsewhere, protection: protect(server, name),
			})
		case walked:
			mounts = append(mounts, mount{point: root, kind: mountLocal})
		default:
			mounts = append(mounts, mount{point: root, fstype: volumeUnknown})
		}
	}
	for _, path := range c.order {
		volume(path, true)
	}
	for _, placed := range c.placed {
		volume(placed.path, false)
	}
	return mounts
}

// protection reads the host's settings once and returns what they say
// protects the connection to a share. What could not be read is said not to
// have been, which passes no share.
func (j shareJudge) protection() func(server, name string) string {
	client, err := j.client()
	if err != nil {
		client = fmt.Sprintf("the settings of the SMB client could not be read (%v)", err)
	}
	entries, err := j.hardened()
	return func(server, name string) string {
		if err != nil {
			return fmt.Sprintf("%s; the hardened path policy could not be read (%v)", client, err)
		}
		return client + "; " + hardenedFor(entries, server, name)
	}
}

// hardenedFor states each entry of the hardened path policy that names the
// share: the share itself, every share of its server, or the share on every
// server. Windows takes each property from the most specific of them, so all
// are given as stored. Names are matched without regard to case, as Windows
// takes the names of servers and shares.
func hardenedFor(entries map[string]string, server, name string) string {
	naming := []string{`\\` + server + `\` + name, `\\` + server + `\` + anyName, `\\` + server, `\\` + anyName + `\` + name}
	var stated []string
	for _, entry := range slices.Sorted(maps.Keys(entries)) {
		if slices.ContainsFunc(naming, func(form string) bool { return strings.EqualFold(form, entry) }) {
			stated = append(stated, fmt.Sprintf("hardened path %s requires %q", entry, entries[entry]))
		}
	}
	if len(stated) == 0 {
		return "no hardened path policy names it"
	}
	return strings.Join(stated, ", ")
}

// hardenedPaths reads the hardened path policy, which holds nothing where
// none is set.
func hardenedPaths() (map[string]string, error) {
	key, err := winreg.OpenKey(winreg.LOCAL_MACHINE, hardenedPathsKey, winreg.QUERY_VALUE|winreg.WOW64_64KEY)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer key.Close() //nolint:errcheck // a key opened to read; its close error changes nothing read
	names, err := key.ReadValueNames(-1)
	if err != nil {
		return nil, err
	}
	entries := make(map[string]string, len(names))
	for _, name := range names {
		if entries[name], _, err = key.GetStringValue(name); err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
	}
	return entries, nil
}

// smbClient states the settings of the SMB client in effect, the read held
// to treewalk.ReadBound like any other that waits on the system.
func smbClient(ctx context.Context) (string, error) {
	type read struct {
		stated string
		err    error
	}
	got, answered := treewalk.Within(ctx, treewalk.ReadBound, func(func()) read {
		var stated string
		err := withWMI(smbNamespace, func(services *ole.IDispatch) (err error) {
			stated, err = smbClientOf(services)
			return err
		})
		return read{stated, err}
	})
	if !answered {
		return "", cmp.Or(ctx.Err(), treewalk.ErrNoAnswer)
	}
	return got.stated, got.err
}

// withWMI hands read the services of a WMI namespace of this host. COM is
// initialized for a thread, so the goroutine keeps its thread until read
// returns.
func withWMI(namespace string, read func(services *ole.IDispatch) error) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := ole.CoInitializeEx(0, ole.COINIT_MULTITHREADED); err != nil && comCode(err) != comInitialized {
		return err
	}
	defer ole.CoUninitialize()

	unknown, err := oleutil.CreateObject("WbemScripting.SWbemLocator")
	if err != nil {
		return err
	}
	defer unknown.Release()
	locator, err := unknown.QueryInterface(ole.IID_IDispatch)
	if err != nil {
		return err
	}
	defer locator.Release()
	services, err := oleutil.CallMethod(locator, "ConnectServer", nil, namespace)
	if err != nil {
		return err
	}
	defer services.Clear() //nolint:errcheck // a value read and done with
	object, err := objectOf(services)
	if err != nil {
		return err
	}
	return read(object)
}

// objectOf is the object value holds, which a call on nothing would not
// survive.
func objectOf(value *ole.VARIANT) (*ole.IDispatch, error) {
	if object := value.ToIDispatch(); object != nil {
		return object, nil
	}
	return nil, errors.New("WMI returned no object")
}

// smbMethod calls a method of an object value holds, with its arguments.
func smbMethod(value *ole.VARIANT, method string, args ...any) (*ole.VARIANT, error) {
	object, err := objectOf(value)
	if err != nil {
		return nil, err
	}
	return oleutil.CallMethod(object, method, args...)
}

// smbClientOf asks services for the SMB client's settings and states them.
func smbClientOf(services *ole.IDispatch) (string, error) {
	class, err := oleutil.CallMethod(services, "Get", smbClientClass)
	if err != nil {
		return "", err
	}
	defer class.Clear() //nolint:errcheck // a value read and done with
	result, err := smbMethod(class, "ExecMethod_", "GetConfiguration")
	if err != nil {
		return "", err
	}
	defer result.Clear() //nolint:errcheck // a value read and done with
	answer, err := objectOf(result)
	if err != nil {
		return "", err
	}
	status, err := oleutil.GetProperty(answer, "ReturnValue")
	if err != nil {
		return "", err
	}
	if code := status.Value(); code != int32(0) {
		return "", fmt.Errorf("GetConfiguration returned %v", code)
	}
	output, err := oleutil.GetProperty(answer, "Output")
	if err != nil {
		return "", err
	}
	defer output.Clear() //nolint:errcheck // a value read and done with
	settings, err := objectOf(output)
	if err != nil {
		return "", err
	}
	return stateSMBClient(func(property string) (any, error) {
		value, err := oleutil.GetProperty(settings, property)
		if err != nil {
			return nil, err
		}
		return value.Value(), nil
	})
}

// stateSMBClient states each of smbSettings by what value gives for its
// property. A release of Windows without a setting has no such property, or
// one that holds nothing, and is said not to have it.
func stateSMBClient(value func(property string) (any, error)) (string, error) {
	var stated []string
	for _, setting := range smbSettings {
		held, err := value(setting.property)
		switch on, set := held.(bool); {
		case err != nil && comCode(err) != comUnknownName:
			return "", fmt.Errorf("%s: %w", setting.property, err)
		case !set:
			stated = append(stated, fmt.Sprintf("this Windows has no %s setting", setting.property))
		case on:
			stated = append(stated, fmt.Sprintf("%s (%s)", setting.on, setting.property))
		default:
			stated = append(stated, fmt.Sprintf("%s (%s)", setting.off, setting.property))
		}
	}
	return strings.Join(stated, ", "), nil
}

// comCode is the result code of an error from COM, and zero for any other.
func comCode(err error) uintptr {
	var failed *ole.OleError
	if errors.As(err, &failed) {
		return failed.Code()
	}
	return 0
}
