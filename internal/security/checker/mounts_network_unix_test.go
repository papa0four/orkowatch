//go:build linux || freebsd

// internal/security/checker/mounts_network_unix_test.go

package checker

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/papa0four/orkowatch/internal/fspath"
	"github.com/papa0four/orkowatch/internal/security/finding"
	"github.com/papa0four/orkowatch/internal/security/registry"
)

// share is an NFS mount from another machine.
func share(point string) mount {
	return mount{point: point, fstype: "nfs4", shows: "/", source: "192.0.2.1:/srv", protection: "sec=sys",
		fsid: fsOther, kind: mountNetwork, serves: serverElsewhere}
}

// over is an overlay or an alias that shows the files of layers.
func over(point string, layers ...string) mount {
	return mount{point: point, fstype: "overlay", shows: "/", fsid: fsDisk, kind: mountLocal, layers: layers}
}

// judgedMounts is what the rule comes to for the paths read on fsys, each as
// it is named on a host with fsys at its root.
func judgedMounts(t *testing.T, fsys fs.ReadLinkFS, mounts mountTable, reads ...string) controlJudgment {
	t.Helper()
	paths := newControlledPaths(testControl(), mounts)
	for _, read := range reads {
		trail, err := fspath.Follow(fsys, strings.TrimPrefix(read, "/"))
		paths.add(read, trail.OnHost("/"), err)
	}
	return mounts.judge(paths)
}

// A mount another machine serves is reported once with the paths read
// through it, however they come to it, and a mount that is not one, is
// hidden, or is served by a virtual machine's own host is not. One that
// cannot be told is neither reported nor passed.
func TestPathsOnANetworkMount(t *testing.T) {
	host := rootOwned(fstest.MapFS{
		"etc/conf": rootFile(), "etc/other": rootFile(), "etc/d/conf": rootFile(), "net/conf": rootFile(), "net/sub/conf": rootFile(),
		"etc/linked": ownedLink("/net/conf", byRoot), "etc/dead": ownedLink("/net/gone", byRoot),
	})
	with := func(m mount, change func(*mount)) mount { change(&m); return m }
	for name, tc := range map[string]struct {
		mounts mountTable
		reads  []string
		want   map[string]string
		unread string
	}{
		"a local file":                       {mounts: onRoot(share("/net")), reads: []string{"/etc/conf"}},
		"a file on it":                       {mounts: onRoot(share("/net")), reads: []string{"/net/conf"}, want: map[string]string{"/net": "/net/conf"}},
		"a link onto it":                     {mounts: onRoot(share("/net")), reads: []string{"/etc/linked"}, want: map[string]string{"/net": "/etc/linked"}},
		"a link to nothing on it":            {mounts: onRoot(share("/net")), reads: []string{"/etc/dead"}, want: map[string]string{"/net": "/etc/dead"}},
		"a name that is not there":           {mounts: onRoot(share("/net")), reads: []string{"/net/gone"}, want: map[string]string{"/net": "/net/gone"}},
		"one file mounted":                   {mounts: onRoot(share("/etc/conf")), reads: []string{"/etc/conf", "/etc/other"}, want: map[string]string{"/etc/conf": "/etc/conf"}},
		"two files on it":                    {mounts: onRoot(share("/net")), reads: []string{"/net/conf", "/net/sub/conf"}, want: map[string]string{"/net": "/net/conf, /net/sub/conf"}},
		"the root on it":                     {mounts: func() ([]mount, bool, error) { return []mount{share("/")}, true, nil }, reads: []string{"/etc/conf", "/etc/other"}, want: map[string]string{"/": "/etc/conf, /etc/other"}},
		"a local mount on it":                {mounts: onRoot(share("/net"), local("/net/sub", "/", fsDisk)), reads: []string{"/net/sub/conf"}, want: map[string]string{"/net": "/net/sub/conf"}},
		"a sibling's name":                   {mounts: onRoot(share("/et")), reads: []string{"/etc/conf"}},
		"one that is hidden":                 {mounts: onRoot(with(share("/etc"), func(m *mount) { m.hidden = true })), reads: []string{"/etc/conf"}},
		"a virtual machine's own":            {mounts: onRoot(with(share("/net"), func(m *mount) { m.serves = serverOwnHost })), reads: []string{"/net/conf"}},
		"a server not known":                 {mounts: onRoot(with(share("/net"), func(m *mount) { m.serves, m.fstype = serverUnknown, "9p" })), reads: []string{"/net/conf"}, unread: "/net/conf (the filesystem at /net is 9p)"},
		"a type not known":                   {mounts: onRoot(other("/net", "oddfs", mountUnjudged)), reads: []string{"/net/conf"}, unread: "/net/conf (the filesystem at /net is oddfs)"},
		"a FUSE program not known":           {mounts: onRoot(other("/net", "fuse.odd", mountFUSE)), reads: []string{"/net/conf"}, unread: "fuse.odd"},
		"a pseudo-filesystem":                {mounts: onRoot(other("/net", "autofs", mountPseudo)), reads: []string{"/net/conf"}},
		"no mount at all":                    {mounts: func() ([]mount, bool, error) { return nil, true, nil }, reads: []string{"/etc/conf"}, unread: "/etc/conf (on no mount the table lists)"},
		"an overlay of it":                   {mounts: onRoot(share("/net"), over("/etc", "/local", "/net/lower")), reads: []string{"/etc/conf"}, want: map[string]string{"/net": "/etc/conf"}},
		"an overlay of an overlay of it":     {mounts: onRoot(share("/net"), over("/mid", "/net/lower"), over("/etc", "/mid")), reads: []string{"/etc/conf"}, want: map[string]string{"/net": "/etc/conf"}},
		"an overlay that covers it":          {mounts: onRoot(with(share("/etc"), func(m *mount) { m.hidden = true }), over("/etc", "/etc")), reads: []string{"/etc/conf"}, want: map[string]string{"/etc": "/etc/conf"}},
		"an overlay, and it mounted later":   {mounts: onRoot(over("/etc", "/net/lower"), share("/net")), reads: []string{"/etc/conf"}},
		"an overlay of local directories":    {mounts: onRoot(share("/net"), over("/etc", "/a", "/b")), reads: []string{"/etc/conf"}},
		"an overlay at the root, of its own": {mounts: func() ([]mount, bool, error) { return []mount{over("/", "/var/l")}, true, nil }, reads: []string{"/etc/conf"}},
		"an overlay with a layer not known":  {mounts: onRoot(with(over("/etc"), func(m *mount) { m.layersUnread = "one is not named" })), reads: []string{"/etc/conf"}, unread: "the filesystem at /etc: one is not named"},
		"seen on the mount and beneath an overlay": {
			mounts: onRoot(share("/net"), over("/etc", "/net/lower")), reads: []string{"/etc/conf", "/net/conf"}, want: map[string]string{"/net": "/etc/conf, /net/conf"},
		},
	} {
		got := judgedMounts(t, host, tc.mounts, tc.reads...)
		if len(got.held) != len(tc.want) {
			t.Errorf("%s: %+v, want %v", name, got.held, tc.want)
			continue
		}
		for _, e := range got.held {
			if source := factValue(e, finding.FactSource); e.Kind != finding.KindMount || source != tc.want[e.Subject] {
				t.Errorf("%s: %s %s read for %q, want %v", name, e.Kind, e.Subject, source, tc.want)
			}
		}
		if (got.unread == "") != (tc.unread == "") || !strings.Contains(got.unread, tc.unread) {
			t.Errorf("%s: unread %q, want %q", name, got.unread, tc.unread)
		}
	}
}

// The evidence of a mount states what the table does, says where it lies
// beneath another, and never says an unstated protection is none. The account
// a server is mounted as is left out, and nothing else of the source is.
func TestNetworkMountEvidence(t *testing.T) {
	host := rootOwned(fstest.MapFS{"etc/conf": rootFile()})
	m := share("/net")
	m.source, m.protection = "alice@192.0.2.1:/srv/a@b", ""
	got := judgedMounts(t, host, onRoot(m, over("/etc", "/net")), "/etc/conf").held
	if len(got) != 1 {
		t.Fatalf("evidence %+v, want one mount", got)
	}
	for fact, want := range map[finding.FactName]string{
		finding.FactDescription: "network mount beneath the mount at /etc", finding.FactFilesystem: "nfs4",
		finding.FactServer: "192.0.2.1:/srv/a@b", finding.FactProtection: protectionUnstated,
	} {
		if value := factValue(got[0], fact); value != want {
			t.Errorf("%s %q, want %q", fact, value, want)
		}
	}
	for source, want := range map[string]string{
		"//192.0.2.1/a@b": "//192.0.2.1/a@b", "alice@0a.fs=/": "0a.fs=/", "alice@[2001:db8::1]:/srv": "[2001:db8::1]:/srv", "host": "host", "": "",
	} {
		if value := withoutAccount(source); value != want {
			t.Errorf("%q without its account is %q, want %q", source, value, want)
		}
	}
}

// A walk stopped at a mount whose server does not answer names the mount
// beside the path that was not walked to its end, and a table that cannot be
// read, or that the platform does not read, is not a host without mounts.
func TestNetworkMountNotRead(t *testing.T) {
	host := refusing{MapFS: rootOwned(fstest.MapFS{"net/conf": rootFile()}), unseen: "net"}
	got := judgedMounts(t, host, onRoot(share("/net")), "/net/conf")
	if len(got.held) != 1 || got.held[0].Subject != "/net" || !strings.Contains(got.unread, "not walked to its end: /net/conf") {
		t.Errorf("a stopped walk: %+v", got)
	}
	failed := func() ([]mount, bool, error) { return nil, true, errors.New("no table") }
	unjudged := func() ([]mount, bool, error) { return nil, false, nil }
	for want, table := range map[string]mountTable{"no table": failed, errMountsUnread.Error(): unjudged} {
		if got := judgedMounts(t, host, table, "/net/conf"); len(got.held) != 0 || !strings.Contains(got.unread, want) {
			t.Errorf("%s: %+v", want, got)
		}
	}
}

// A critical path's own file is judged by the mount it lies on, though who
// controls it is judged apart from its components.
func TestCriticalPathOnItsOwnMount(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "conf")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	paths := newControlledPaths(testControl(), onRoot(share(file)))
	linux := registry.OSContext{Platform: registry.PlatformLinux, Families: []registry.Distro{registry.DistroGeneric}}
	pathJudge{regular: func(uint32) bool { return true }}.check(fspath.OnHost(t.Context()), criticalPath{path: file, expected: 0o644}, paths, newReport(checkIdentity{osCtx: linux}))
	if held := paths.network.judge(paths).held; len(held) != 1 || held[0].Subject != file {
		t.Errorf("evidence %+v, want the mount at %s", held, file)
	}
	if slices.Contains(paths.order, file) {
		t.Errorf("%s is judged twice for who controls it", file)
	}
}

// The SSH check and the check of the critical paths conclude the network rule
// beside the path rule, each by this host's own mount table.
func TestChecksConcludeTheNetworkRule(t *testing.T) {
	linux := registry.OSContext{Platform: registry.PlatformLinux, Families: []registry.Distro{registry.DistroGeneric}}
	dir := writeConfig(t, map[string]string{"sshd_config": "PermitRootLogin no\n"})
	r := newReport(checkIdentity{osCtx: linux})
	checkSSHDConfig(t.Context(), r, filepath.Join(dir, "sshd_config"), sshdPlatformFor(linux), noSSHD(), Listeners{})
	if _, concluded := conditions(r)[sshPathRules.network]; !concluded {
		t.Errorf("%s was not concluded", sshPathRules.network)
	}

	if _, concluded := conditions(judgedCritical(t, "/", "/etc/passwd"))[rulePathNetwork]; !concluded {
		t.Errorf("%s was not concluded", rulePathNetwork)
	}
}
