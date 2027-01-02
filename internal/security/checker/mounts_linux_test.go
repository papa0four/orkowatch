//go:build linux

// internal/security/checker/mounts_linux_test.go

package checker

import (
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/papa0four/orkowatch/internal/mounttable"
)

// The mount table and filesystem list of an Ubuntu 22.04 host, read whole.
func ubuntuMounts(t *testing.T) []mount {
	t.Helper()
	filesystems, err := os.ReadFile("testdata/mounts/ubuntu.filesystems")
	if err != nil {
		t.Fatal(err)
	}
	table, err := os.ReadFile("testdata/mounts/ubuntu.mountinfo")
	if err != nil {
		t.Fatal(err)
	}
	return judged(t, string(table), blockBacked(string(filesystems)))
}

// judged reads a mountinfo table and judges its mounts, with the types in
// backed as those that need a block device.
func judged(t *testing.T, table string, backed map[string]bool) []mount {
	t.Helper()
	entries, err := mounttable.Parse(table)
	if err != nil || len(entries) == 0 {
		t.Fatalf("read %d mounts, %v", len(entries), err)
	}
	return judgeMounts(entries, backed)
}

// The plan for a whole host: every local and memory filesystem is walked
// once, and each mount left out is left out for the reason observed on the
// host the table was read from.
func TestPlanFromUbuntuMountTable(t *testing.T) {
	plan := planScan("/", ubuntuMounts(t))

	wantStarts := []string{
		"/dev",
		"/dev/shm",
		"/init",
		"/mnt/wsl",
		"/mnt/wslg",
		"/mnt/wslg/doc",
		"/mnt/wslg/versions.txt",
		"/run",
		"/run/lock",
		"/run/user/1000",
		"/snap",
		"/snap/bare/5",
		"/snap/core22/2139",
		"/snap/core22/2163",
		"/snap/gtk-common-themes/1535",
		"/snap/snapd/25577",
		"/snap/snapd/27738",
		"/snap/ubuntu-desktop-installer/1284",
		"/snap/ubuntu-desktop-installer/1286",
		"/usr/lib/modules/6.18.58.1-microsoft-standard-WSL2",
		"/usr/lib/wsl/lib",
		"/usr/src/linux-headers-6.18.58.1-microsoft-standard-WSL2",
		"/var/lib/docker",
	}
	if !slices.Equal(plan.starts, wantStarts) {
		t.Errorf("walked from:\n  %s\nwant:\n  %s", strings.Join(plan.starts, "\n  "), strings.Join(wantStarts, "\n  "))
	}

	wantLeft := []string{
		"/dev/hugepages: pseudo-filesystem",
		"/dev/mqueue: pseudo-filesystem",
		"/dev/pts: pseudo-filesystem",
		"/mnt/c: network filesystem",
		"/mnt/wslg/distro: same filesystem as another path, walked at /",
		"/mnt/wslg/run/user/1000: same filesystem as another path, walked at /run/user/1000",
		"/proc/sys/fs/binfmt_misc/status: same filesystem as another path, walked at /run",
		"/proc/sys/fs/binfmt_misc: pseudo-filesystem",
		"/proc: pseudo-filesystem",
		"/run/shm: same filesystem as another path, walked at /dev/shm",
		"/run/user: hidden beneath another mount",
		"/run/user: same filesystem as another path, walked at /mnt/wslg",
		"/sys/fs/cgroup: pseudo-filesystem",
		"/sys/fs/fuse/connections: pseudo-filesystem",
		"/sys/kernel/debug: pseudo-filesystem",
		"/sys/kernel/tracing: pseudo-filesystem",
		"/sys: pseudo-filesystem",
		"/tmp/.X11-unix: same filesystem as another path, walked at /mnt/wslg",
		"/usr/lib/wsl/drivers: network filesystem",
	}
	if got := left(plan); !slices.Equal(got, wantLeft) {
		t.Errorf("left out:\n  %s\nwant:\n  %s", strings.Join(got, "\n  "), strings.Join(wantLeft, "\n  "))
	}
}

// What a line says of a mount is what the mount is judged with.
func TestJudgeMountFromItsLine(t *testing.T) {
	got := judged(t, `605 85 7:0 /sub\040dir /mnt/my\040disk rw,relatime shared:1 master:2 - ext4 /dev/loop0 rw`, map[string]bool{"ext4": true})
	want := []mount{{point: "/mnt/my disk", fstype: "ext4", shows: "/sub dir", source: "/dev/loop0", fsid: 7 << 32, kind: mountLocal}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("judged %+v, want %+v", got, want)
	}
}

// A type that needs a block device is local on the kernel's word; one that
// does not is judged by name, and a name nothing judges is left unjudged.
func TestLinuxKind(t *testing.T) {
	backed := blockBacked("nodev\tsysfs\nnodev\ttmpfs\n\text4\n\tfuseblk\nnodev\tfuse\n\tbtrfs\n")
	for fstype, want := range map[string]mountKind{
		"ext4":       mountLocal,
		"btrfs":      mountLocal,
		"tmpfs":      mountLocal,
		"devtmpfs":   mountLocal,
		"overlay":    mountLocal,
		"zfs":        mountLocal,
		"sysfs":      mountPseudo,
		"cgroup2":    mountPseudo,
		"rpc_pipefs": mountPseudo,
		"nfs":        mountNetwork,
		"nfs4":       mountNetwork,
		"cifs":       mountNetwork,
		"smb3":       mountNetwork,
		"9p":         mountNetwork,
		"oddfs":      mountUnjudged,
	} {
		if got := linuxKind(fstype, "rw", backed); got != want {
			t.Errorf("linuxKind(%q) = %d, want %d", fstype, got, want)
		}
	}
	if got := linuxKind("btrfs", "rw", map[string]bool{}); got != mountUnjudged {
		t.Errorf("btrfs on a kernel that does not list it = %d, want unjudged", got)
	}
}

// A FUSE mount is judged by who mounted it and who is let in, which the
// kernel records, and by its subtype only where root made the mount. Each
// line is the type and options of a mount read on a host: the snap image on
// Ubuntu under WSL, the two session mounts on Ubuntu 26.04, the rest on
// Debian 13, the last of them a remote share a regular account mounted under
// the name the snap images carry.
func TestLinuxKindOfFUSE(t *testing.T) {
	backed := blockBacked("\tfuseblk\nnodev\tfuse\n\text4\n")
	tests := []struct {
		fstype, options string
		want            mountKind
	}{
		{"fuse.snapfuse", "ro,user_id=0,group_id=0,allow_other", mountLocal},
		{"fuse.squashfuse", "rw,user_id=0,group_id=0", mountLocal},
		{"fuse.archivemount", "rw,user_id=0,group_id=0,default_permissions", mountLocal},
		{"fuse.fuse-overlayfs", "rw,user_id=0,group_id=0,default_permissions,allow_other", mountLocal},
		{"fuse.gocryptfs", "rw,user_id=0,group_id=0,max_read=1048576", mountLocal},
		{"fuse.encfs", "rw,user_id=0,group_id=0,default_permissions", mountLocal},
		{"fuse.mergerfs", "rw,user_id=0,group_id=0,default_permissions,allow_other", mountLocal},
		{"fuse.lxcfs", "rw,user_id=0,group_id=0,allow_other", mountPseudo},
		{"fuse.sshfs", "rw,user_id=0,group_id=0", mountNetwork},
		{"fuse.rclone", "rw,user_id=0,group_id=0", mountNetwork},

		// No subtype, as bindfs and ntfs-3g on an image give, and one
		// nothing here has observed.
		{"fuse", "rw,user_id=0,group_id=0,default_permissions,allow_other", mountFUSE},
		{"fuse.oddfs", "rw,user_id=0,group_id=0,allow_other", mountFUSE},

		// Another account's mount, kept to itself and opened to others.
		{"fuse.portal", "rw,user_id=1000,group_id=1000", mountPrivate},
		{"fuse.gvfsd-fuse", "rw,user_id=1000,group_id=1000", mountPrivate},
		{"fuse.snapfuse", "rw,user_id=1000,group_id=1000", mountPrivate},
		{"fuse.snapfuse", "rw,user_id=1000,group_id=1000,allow_other", mountFUSE},
		{"fuse", "rw,user_id=1000,group_id=1000,default_permissions,allow_other", mountFUSE},

		// On a block device, which holds the files whatever serves them.
		{"fuseblk", "rw,user_id=0,group_id=0,allow_other,blksize=4096", mountLocal},
		{"fuseblk.ntfs", "rw,user_id=0,group_id=0,allow_other", mountLocal},
		{"fuseblk", "rw,user_id=1000,group_id=1000", mountPrivate},
		{"fuseblk", "rw,user_id=1000,group_id=1000,allow_other", mountFUSE},

		// No mounter given, or one that is no number: nothing to judge by.
		{"fuse.snapfuse", "ro,allow_other", mountFUSE},
		{"fuse.snapfuse", "ro,user_id=root,allow_other", mountFUSE},
		{"fuse.snapfuse", "", mountFUSE},
	}
	for _, tt := range tests {
		if got := linuxKind(tt.fstype, tt.options, backed); got != tt.want {
			t.Errorf("linuxKind(%q, %q) = %d, want %d", tt.fstype, tt.options, got, tt.want)
		}
	}

	// The mount's own options, which say nosuid and not who mounted it, are
	// not the filesystem's.
	m := judged(t, `873 535 0:88 / /run/user/1000/doc rw,user_id=0,allow_other - fuse.snapfuse snapfuse rw,user_id=1000,group_id=1000`, backed)[0]
	if m.kind != mountPrivate {
		t.Errorf("judged %+v, want a mount kept to its account", m)
	}
}

// A mount is hidden by one made over its mount point, by one made over a
// directory above it, and with any mount it lies in that is itself hidden.
func TestHiddenMounts(t *testing.T) {
	table := strings.Join([]string{
		`1 0 8:1 / / rw - ext4 /dev/sda1 rw`,
		`2 1 0:20 / /run rw - tmpfs none rw`,
		`3 2 0:21 / /run/user rw - tmpfs none rw`,
		`4 3 0:22 / /run/user rw - tmpfs none rw`,
		`5 1 0:23 / /srv/data/deep rw - tmpfs none rw`,
		`6 5 0:24 / /srv/data/deep/er rw - tmpfs none rw`,
		`7 1 8:2 / /srv/data rw - ext4 /dev/sda2 rw`,
		`8 1 8:3 / /srv/database rw - ext4 /dev/sda3 rw`,
	}, "\n")
	mounts := judged(t, table, map[string]bool{"ext4": true})

	var hidden []string
	for _, m := range mounts {
		if m.hidden {
			hidden = append(hidden, m.point+" "+m.fstype)
		}
	}
	want := []string{"/run/user tmpfs", "/srv/data/deep tmpfs", "/srv/data/deep/er tmpfs"}
	if !slices.Equal(hidden, want) {
		t.Errorf("hidden mounts %q, want %q", hidden, want)
	}
	if mounts[3].hidden {
		t.Error("the mount made over /run/user is itself hidden")
	}
}

// The host the tests run on has a mount table the reading accepts, with its
// root filesystem in it.
func TestReadMountsOnThisHost(t *testing.T) {
	mounts, judged, err := readMounts()
	if err != nil || !judged {
		t.Fatalf("readMounts() judged=%v, err=%v", judged, err)
	}
	if !slices.ContainsFunc(mounts, func(m mount) bool { return m.point == "/" && !m.hidden }) {
		t.Errorf("no mount at / among %d mounts", len(mounts))
	}
}

// What was mounted, which machine answers, and what is stated of the
// connection, from lines the kernel wrote on Debian 13 (6.12) with the
// addresses and names replaced. Only options that bear on the connection are
// kept: a Ceph and an SMB line name the account.
func TestNetworkMountsSayTheirServer(t *testing.T) {
	for name, tc := range map[string]struct {
		line, source, protection string
		serves                   mountServer
	}{
		"nfs": {
			`61 30 0:50 / /mnt/n rw,relatime - nfs4 192.0.2.1:/srv/x\040y rw,vers=4.2,rsize=1048576,hard,proto=tcp,sec=sys,clientaddr=192.0.2.2,local_lock=none,addr=192.0.2.1`,
			"192.0.2.1:/srv/x y", "sec=sys", serverElsewhere,
		},
		"nfs over tls": {
			`61 30 0:50 / /mnt/n rw - nfs4 192.0.2.1:/srv rw,proto=tcp,sec=krb5p,xprtsec=mtls,addr=192.0.2.1`,
			"192.0.2.1:/srv", "sec=krb5p, xprtsec=mtls", serverElsewhere,
		},
		"smb that states nothing": {
			`61 30 0:50 / /mnt/c rw - cifs //192.0.2.1/share rw,vers=3.1.1,cache=strict,username=alice,uid=0,addr=192.0.2.1`,
			"//192.0.2.1/share", "", serverElsewhere,
		},
		"smb encrypted": {
			`61 30 0:50 / /mnt/c rw - cifs //192.0.2.1/share rw,vers=3.1.1,sec=ntlmsspi,username=alice,seal`,
			"//192.0.2.1/share", "sec=ntlmsspi, seal", serverElsewhere,
		},
		"ceph":               {`61 30 0:50 / /mnt/c rw - ceph alice@0a.fs=/ rw,name=alice,secret=<hidden>,acl`, "alice@0a.fs=/", "", serverElsewhere},
		"sshfs":              {`61 30 0:50 / /mnt/s rw - fuse.sshfs alice@192.0.2.1:/srv rw,user_id=0,group_id=0,allow_other`, "alice@192.0.2.1:/srv", "", serverElsewhere},
		"9p over tcp":        {`61 30 0:50 / /mnt/p rw - 9p 192.0.2.1 rw,access=user,trans=tcp,port=5640`, "192.0.2.1", "trans=tcp", serverElsewhere},
		"9p from the host":   {`61 30 0:50 / /mnt/p rw - 9p share rw,access=client,trans=virtio`, "share", "trans=virtio", serverOwnHost},
		"9p over a socket":   {`61 30 0:50 / /mnt/p rw - 9p share rw,trans=fd,rfd=5,wfd=5`, "share", "trans=fd", serverUnknown},
		"9p that says none":  {`61 30 0:50 / /mnt/p rw - 9p share rw`, "share", "", serverUnknown},
		"virtiofs":           {`61 30 0:50 / /mnt/v rw - virtiofs share rw`, "share", "", serverOwnHost},
		"afs, an empty line": {`61 30 0:50 / /afs rw - afs #root.cell. rw`, "#root.cell.", "", serverElsewhere},
	} {
		m := judged(t, tc.line, nil)[0]
		if m.kind != mountNetwork || m.source != tc.source || m.protection != tc.protection || m.serves != tc.serves {
			t.Errorf("%s: %+v; want %q, %q, and server %d", name, m, tc.source, tc.protection, tc.serves)
		}
	}
}

// The directories an overlay shows are read as the kernel writes them: a
// colon in a name after a backslash, which is itself escaped, two before a
// layer of data alone, each in an option of its own, and a comma escaped.
// One named by no whole path is not known, but for the root's.
func TestOverlayLayers(t *testing.T) {
	for name, tc := range map[string]struct {
		point, options string
		want           []string
		unread         bool
	}{
		"each of a list":   {"/etc", "rw,lowerdir=/a:/b::/c,upperdir=/u,workdir=/w", []string{"/a", "/b", "/c", "/u"}, false},
		"a colon in one":   {"/etc", `ro,lowerdir=/a\134:b:/c\040d\054e`, []string{"/a:b", "/c d,e"}, false},
		"one to an option": {"/etc", `rw,lowerdir+=/a:b,lowerdir+=/c,datadir+=/d`, []string{"/a:b", "/c", "/d"}, false},
		"not a whole path": {"/etc", "ro,lowerdir=/a:b", []string{"/a"}, true},
		"so at the root":   {"/", "ro,lowerdir=l/A:l/B,upperdir=/var/u", []string{"/var/u"}, false},
	} {
		layers, unread := overlayLayers(tc.point, tc.options)
		if !slices.Equal(layers, tc.want) || (unread != "") != tc.unread {
			t.Errorf("%s: %q, %q; want %q", name, layers, unread, tc.want)
		}
	}
}
