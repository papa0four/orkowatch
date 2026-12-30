//go:build linux

// internal/security/checker/directory_linux_test.go

package checker

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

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
