//go:build linux

// internal/security/checker/directory_linux_test.go

package checker

import (
	"context"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/papa0four/orkowatch/internal/hostcmd"
	"github.com/papa0four/orkowatch/internal/security/finding"
	"github.com/papa0four/orkowatch/internal/security/registry"
)

// A library is found in each directory by each of its names, in a directory
// of a directory pattern as Debian's is, and once for a file that two names
// or a link lead to; a name that matches nothing finds nothing.
func TestInstalledLibraries(t *testing.T) {
	root := t.TempDir()
	lib, lib64, arch := filepath.Join(root, "lib"), filepath.Join(root, "lib64"), filepath.Join(root, "lib", "x86_64-linux-gnu")
	for _, dir := range []string{lib64, arch} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, file := range []string{filepath.Join(arch, "libldap-2.5.so.0.1.8"), filepath.Join(lib64, "libldap.so.2.0.200"), filepath.Join(lib, "libkrb5.so.3.3")} {
		if err := os.WriteFile(file, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for link, to := range map[string]string{
		filepath.Join(arch, "libldap-2.5.so.0"): "libldap-2.5.so.0.1.8",
		filepath.Join(lib64, "libldap.so.2"):    "libldap.so.2.0.200",
		filepath.Join(lib, "libkrb5.so.3"):      "libkrb5.so.3.3",
	} {
		if err := os.Symlink(to, link); err != nil {
			t.Fatal(err)
		}
	}
	dirs := []string{lib, lib64, filepath.Join(lib, "*")}
	if got, want := installedLibraries(t.Context(), dirs, ldapLibraries), []string{filepath.Join(lib64, "libldap.so.2"), filepath.Join(arch, "libldap-2.5.so.0")}; !slices.Equal(got, want) {
		t.Errorf("the LDAP libraries are %q, want %q", got, want)
	}
	if got, want := installedLibraries(t.Context(), dirs, krb5Libraries), []string{filepath.Join(lib, "libkrb5.so.3")}; !slices.Equal(got, want) {
		t.Errorf("the Kerberos libraries are %q, want %q", got, want)
	}
	if got := installedLibraries(t.Context(), dirs, []string{"libnone.so.1"}); got != nil {
		t.Errorf("a library that is not installed is found as %q", got)
	}
}

// On this host each directory client's rules rest on what installs the
// daemon or the library that reads what they judge, naming the file its path
// leads to, whatever they concluded, and on nothing where the host has
// neither.
func TestDirectoryRulesRestOnDaemonAndLibrary(t *testing.T) {
	result := NewUserChecker(registry.DetectOS(t.Context())).Check(context.Background())
	judged := 0
	for _, condition := range result.Conditions {
		files, directory := directoryInstalls(t.Context(), condition.Key)
		if !directory {
			continue
		}
		judged++
		for i, path := range files {
			files[i] = fileOf(t, path)
		}
		if stated := statedFiles(t, condition); !slices.Equal(stated, files) {
			t.Errorf("%s (%s) rests on what installs %q, want %q: %+v", condition.Key, condition.Result, stated, files, condition.RestsOn)
		}
	}
	if judged == 0 {
		t.Errorf("no directory rule was concluded: %+v", result.Conditions)
	}
}

// directoryInstalls is the files on this host that a directory rule rests
// on, and whether key is one.
func directoryInstalls(ctx context.Context, key string) ([]string, bool) {
	for prefix, program := range map[string]string{"users.sssd_": "sssd", "users.nslcd_": "nslcd"} {
		if strings.HasPrefix(key, prefix) {
			if path, err := hostcmd.Find(program); err == nil {
				return []string{path}, true
			}
			return nil, true
		}
	}
	switch {
	case strings.HasPrefix(key, "users.ldap_"):
		return installedLibraries(ctx, libraryDirs, ldapLibraries), true
	case strings.HasPrefix(key, "users.krb5_"), strings.HasPrefix(key, "users.kerberos_"):
		return installedLibraries(ctx, libraryDirs, krb5Libraries), true
	}
	return nil, false
}

// statedFiles is the files a condition states it rests on what installs,
// each once, a package being of a name and a manager, and a program being
// the file its path leads to.
func statedFiles(t *testing.T, condition finding.Condition) []string {
	t.Helper()
	var stated []string
	for _, on := range condition.RestsOn {
		file := on.File
		switch {
		case on.Kind == finding.RestProgram:
			file = fileOf(t, on.Name)
		case on.Name == "" || on.Manager == "":
			t.Errorf("%s rests on a package with no name or manager: %+v", condition.Key, on)
		}
		if !slices.Contains(stated, file) {
			stated = append(stated, file)
		}
	}
	return stated
}

// The sssd account of the hosts below, and a file that gives it to them.
const (
	sssdUID      = 990
	sssdAccounts = "root:x:0:0::/root:/bin/sh\nsssd:x:990:990::/:/sbin/nologin\n"
)

var bySSSD = owned{uid: sssdUID, gid: sssdUID}

// clientPaths is what the path rule of each directory client concluded on
// fsys, judged as checkDirectoryClients judges them.
func clientPaths(t *testing.T, fsys fs.ReadLinkFS) (nslcd, sssd finding.Condition) {
	t.Helper()
	got := clientPathsOn(t, fsys, onRoot())
	return got[ruleNslcdPaths], got[ruleSSSDPaths]
}

// clientPathsOn is what every path rule concluded on fsys with the mounts.
func clientPathsOn(t *testing.T, fsys fs.ReadLinkFS, mounts mountTable) map[registry.FindingKey]finding.Condition {
	t.Helper()
	linux := registry.OSContext{Platform: registry.PlatformLinux, Families: []registry.Distro{registry.DistroGeneric}}
	r := &report{osCtx: linux, index: make(map[registry.FindingKey]int)}
	control := testControl()
	nslcdConf, nslcdErr := readNslcdConfig(fsys)
	recordClientPaths(r, nslcdPathRules, nslcdConf.walked, nslcdErr, nslcdAbsent, control, mounts)
	sssdConf, sssdErr := readSSSDConfig(fsys)
	control.service = sssdOwner(fsys)
	recordClientPaths(r, sssdPathRules, sssdConf.walked, sssdErr, sssdAbsent, control, mounts)
	got := conditions(r)
	for _, rule := range append(nslcdPathRules.keys(), sssdPathRules.keys()...) {
		if _, concluded := got[rule]; !concluded {
			t.Fatalf("%s was not concluded: %+v", rule, got)
		}
	}
	return got
}

// subjects are the components a condition names, in order.
func subjects(c finding.Condition) []string {
	var names []string
	for _, e := range c.Evidence {
		names = append(names, e.Subject)
	}
	return names
}

// The path rule of nslcd passes on a configuration as installed, fails with
// the component an account controls, the file itself and the directory a
// link leads through among them, was not checked on a host with no
// configuration, fails there where an account controls where it would be,
// and is in error where the file could not be read.
func TestNslcdConfigPathControlled(t *testing.T) {
	conf := func(by owned) *fstest.MapFile {
		return &fstest.MapFile{Data: []byte("uri ldap://dir.example.com/\n"), Mode: 0o640, Sys: by}
	}
	for name, tc := range map[string]struct {
		fsys     fs.ReadLinkFS
		want     finding.Result
		subjects []string
		reason   string
	}{
		"as installed":      {fsys: rootOwned(fstest.MapFS{nslcdConfFile: conf(byRoot)}), want: finding.ResultPass},
		"an account's file": {fsys: rootOwned(fstest.MapFS{nslcdConfFile: conf(byAlice)}), want: finding.ResultFail, subjects: []string{nslcdConfPath}},
		"a link to root's file in an account's directory": {
			fsys: rootOwned(fstest.MapFS{
				nslcdConfFile:           ownedLink("/home/alice/nslcd.conf", byRoot),
				"home/alice":            {Mode: fs.ModeDir | 0o755, Sys: byAlice},
				"home/alice/nslcd.conf": conf(byRoot),
			}),
			want: finding.ResultFail, subjects: []string{"/home/alice"},
		},
		"no configuration": {fsys: rootOwned(fstest.MapFS{"etc/passwd": rootFile()}), want: finding.ResultNotChecked, reason: nslcdAbsent},
		"no configuration in an account's directory": {
			fsys: fstest.MapFS{".": rootDir(), "etc": {Mode: fs.ModeDir | 0o755, Sys: byAlice}},
			want: finding.ResultFail, subjects: []string{"/etc"},
		},
		"a file that cannot be read": {
			fsys: unreadable{rootOwned(fstest.MapFS{nslcdConfFile: conf(byRoot)})},
			want: finding.ResultError, reason: fs.ErrPermission.Error(),
		},
	} {
		got, _ := clientPaths(t, tc.fsys)
		if got.Result != tc.want || !slices.Equal(subjects(got), tc.subjects) || !strings.Contains(got.Reason, tc.reason) {
			t.Errorf("%s: %s %q naming %q, want %s %q naming %q", name, got.Result, got.Reason, subjects(got), tc.want, tc.reason, tc.subjects)
		}
	}
}

// The network rule of a client whose configuration is absent says nothing of
// the mounts /etc is on, and names any other its path leads to: a link to
// nothing on one, and a directory SSSD reads a snippet from at its next start.
// Where the configuration is there, the mount /etc is on is named too.
func TestClientPathsOnANetworkMount(t *testing.T) {
	present := fstest.MapFS{nslcdConfFile: rootFile(), sssdConfFile: {Data: []byte("[sssd]\n"), Mode: 0o600, Sys: byRoot}}
	absent := fstest.MapFS{"etc/passwd": rootFile(), sssdSnippetDir: rootDir(), "net": rootDir()}
	with := func(name string, file *fstest.MapFile) fstest.MapFS {
		files := maps.Clone(absent)
		files[name] = file
		return files
	}
	snippets := "/" + sssdSnippetDir
	rootOn := func(after ...mount) mountTable {
		return func() ([]mount, bool, error) { return append([]mount{share("/")}, after...), true, nil }
	}
	type outcome struct {
		result finding.Result
		at     string
	}
	unchecked := outcome{finding.ResultNotChecked, ""}
	for name, tc := range map[string]struct {
		files       fstest.MapFS
		unseen      string
		mounts      mountTable
		nslcd, sssd outcome
	}{
		"present, the root on it":          {files: present, mounts: rootOn(), nslcd: outcome{finding.ResultFail, "/"}, sssd: outcome{finding.ResultFail, "/"}},
		"absent, the root on it":           {files: absent, mounts: rootOn(), nslcd: unchecked, sssd: unchecked},
		"absent, /etc on it":               {files: absent, mounts: onRoot(share("/etc")), nslcd: unchecked, sssd: unchecked},
		"absent, the root on it, not /etc": {files: absent, mounts: rootOn(local("/etc", "/", fsDisk)), nslcd: unchecked, sssd: unchecked},
		"absent, /etc on a type not known": {files: absent, mounts: onRoot(other("/etc", "oddfs", mountUnjudged)), nslcd: unchecked, sssd: unchecked},
		"absent, an empty conf.d on it":    {files: absent, mounts: onRoot(share(snippets)), nslcd: unchecked, sssd: outcome{finding.ResultFail, snippets}},
		"absent, and both on it":           {files: absent, mounts: rootOn(share(snippets)), nslcd: unchecked, sssd: outcome{finding.ResultFail, snippets}},
		"absent, the directory on it":      {files: absent, mounts: onRoot(share("/" + sssdConfDir)), nslcd: unchecked, sssd: outcome{finding.ResultFail, "/" + sssdConfDir}},
		"nslcd.conf a link to nothing":     {files: with(nslcdConfFile, ownedLink("/net/gone", byRoot)), mounts: onRoot(share("/net")), nslcd: outcome{finding.ResultFail, "/net"}, sssd: unchecked},
		"sssd.conf a link to nothing":      {files: with(sssdConfFile, ownedLink("/net/gone", byRoot)), mounts: onRoot(share("/net")), nslcd: unchecked, sssd: outcome{finding.ResultFail, "/net"}},
		"a snippet a link to nothing":      {files: with(sssdSnippetDir+"/a.conf", ownedLink("/net/gone", byRoot)), mounts: onRoot(share("/net")), nslcd: unchecked, sssd: outcome{finding.ResultFail, "/net"}},
		"conf.d on a silent server":        {files: absent, unseen: sssdSnippetDir, mounts: onRoot(share(snippets)), nslcd: unchecked, sssd: outcome{finding.ResultFail, snippets}},
	} {
		got := clientPathsOn(t, refusing{MapFS: rootOwned(tc.files), unseen: tc.unseen}, tc.mounts)
		for rule, want := range map[registry.FindingKey]outcome{nslcdPathRules.network: tc.nslcd, sssdPathRules.network: tc.sssd} {
			if c := got[rule]; c.Result != want.result || strings.Join(subjects(c), ", ") != want.at {
				t.Errorf("%s: %s is %s (%s) at %q, want %s at %q", name, rule, c.Result, c.Reason, subjects(c), want.result, want.at)
			}
		}
	}
}

// The path rule of SSSD accepts the account SSSD runs as for its own
// directory and what is under it, as AlmaLinux 9 ships them, and for nothing
// outside it, and for nothing on a host with no such account. conf.d is
// judged though it holds no snippet, and a host with no configuration and
// nothing an account controls was not checked, which is AlmaLinux 9 with
// the package installed and nothing configured.
func TestSSSDConfigPathControlled(t *testing.T) {
	dir := func(by owned) *fstest.MapFile { return &fstest.MapFile{Mode: fs.ModeDir | 0o711, Sys: by} }
	accounts := &fstest.MapFile{Data: []byte(sssdAccounts), Mode: 0o644, Sys: byRoot}
	conf := &fstest.MapFile{Data: []byte("[sssd]\n"), Mode: 0o600, Sys: byRoot}
	for name, tc := range map[string]struct {
		fsys     fstest.MapFS
		unseen   string
		want     finding.Result
		subjects []string
	}{
		"as root installs it": {
			fsys: fstest.MapFS{"etc/passwd": accounts, sssdConfFile: conf, sssdSnippetDir: rootDir()},
			want: finding.ResultPass,
		},
		"the directory and conf.d are the service account's and hold no file": {
			fsys: fstest.MapFS{"etc/passwd": accounts, sssdConfDir: dir(bySSSD), sssdSnippetDir: dir(bySSSD)},
			want: finding.ResultNotChecked,
		},
		"the directory, conf.d, and the file are the service account's": {
			fsys: fstest.MapFS{
				"etc/passwd": accounts, sssdConfDir: dir(bySSSD), sssdSnippetDir: dir(bySSSD),
				sssdConfFile: {Data: conf.Data, Mode: 0o600, Sys: bySSSD},
			},
			want: finding.ResultPass,
		},
		"a directory outside its own is the service account's": {
			fsys: fstest.MapFS{"etc/passwd": accounts, "etc": dir(bySSSD), sssdConfFile: conf},
			want: finding.ResultFail, subjects: []string{"/etc"},
		},
		"the host has no such account": {
			fsys: fstest.MapFS{sssdConfDir: dir(bySSSD), sssdConfFile: conf},
			want: finding.ResultFail, subjects: []string{"/" + sssdConfDir},
		},
		"conf.d is an account's and holds no snippet": {
			fsys: fstest.MapFS{"etc/passwd": accounts, sssdConfFile: conf, sssdSnippetDir: dir(byAlice)},
			want: finding.ResultFail, subjects: []string{"/" + sssdSnippetDir},
		},
		"no configuration": {fsys: fstest.MapFS{"etc/passwd": accounts}, want: finding.ResultNotChecked},
		"no configuration, and conf.d could not be examined": {
			fsys: fstest.MapFS{"etc/passwd": accounts, sssdConfDir: rootDir()}, unseen: sssdSnippetDir, want: finding.ResultError,
		},
	} {
		_, got := clientPaths(t, refusing{MapFS: rootOwned(tc.fsys), unseen: tc.unseen})
		if got.Result != tc.want || !slices.Equal(subjects(got), tc.subjects) {
			t.Errorf("%s: %s %q naming %q, want %s naming %q", name, got.Result, got.Reason, subjects(got), tc.want, tc.subjects)
		}
	}
}
