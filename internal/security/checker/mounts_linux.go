//go:build linux

// internal/security/checker/mounts_linux.go

package checker

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/papa0four/orkowatch/internal/account"
	"github.com/papa0four/orkowatch/internal/fspath"
	"github.com/papa0four/orkowatch/internal/radix"
)

// Where the kernel lists the mounts of this process's namespace and the
// filesystem types it supports, and the layout of a mountinfo line as proc(5)
// gives it: fixed fields, then optional ones up to a lone hyphen, then the
// filesystem type.
const (
	mountInfoFile   = "/proc/self/mountinfo"
	filesystemsFile = "/proc/filesystems"

	mountInfoID       = 0
	mountInfoParent   = 1
	mountInfoDevice   = 2
	mountInfoRoot     = 3
	mountInfoPoint    = 4
	mountInfoOptional = 6
	mountInfoEnd      = "-"

	// After the hyphen: the filesystem type, the source, and the options of
	// the filesystem itself.
	mountInfoType    = 1
	mountInfoSource  = 2
	mountInfoOptions = 3

	// The two types FUSE registers, and the options the kernel writes for
	// each of their mounts: the account that mounted it, and whether any
	// other account is let in.
	fuseType      = "fuse"
	fuseBlockType = "fuseblk"
	fuseMounter   = "user_id="
	fuseOpen      = "allow_other"

	octalEscape = 3
	byteBits    = 8
	deviceBits  = 32
)

// nodevKinds judges the filesystem types that need no block device, which is
// all the kernel says of them: a memory filesystem, a pseudo-filesystem and a
// network filesystem are alike there. A type that needs a block device is
// local on the kernel's word and is not listed. tmpfs, devtmpfs, rootfs,
// overlay, 9p, FUSE and the pseudo-filesystems proc, sysfs, devpts, cgroup2,
// binfmt_misc, hugetlbfs, mqueue, debugfs, tracefs and fusectl were mounted
// on the Ubuntu host this was written against; the other pseudo-filesystems
// are named by its /proc/filesystems. nfs, nfs4, cifs, smb3 and zfs were not
// on that host, and neither were ceph, afs, pvfs2, which is OrangeFS, and
// coda: the names are the ones their sources register, fs/nfs,
// fs/smb/client, fs/ceph, fs/afs, fs/orangefs, and fs/coda in the kernel and
// zpl_super.c in OpenZFS.
// rpc_pipefs, through which the kernel's NFS client speaks to its helpers, was
// mounted on AlmaLinux 9.9 as it is installed.
//
// FUSE is not here: fuseKind judges its mounts.
var nodevKinds = map[string]mountKind{
	"tmpfs":    mountLocal,
	"devtmpfs": mountLocal,
	"ramfs":    mountLocal,
	"rootfs":   mountLocal,
	"overlay":  mountLocal,
	"zfs":      mountLocal,

	"proc":        mountPseudo,
	"sysfs":       mountPseudo,
	"devpts":      mountPseudo,
	"cgroup":      mountPseudo,
	"cgroup2":     mountPseudo,
	"cpuset":      mountPseudo,
	"binfmt_misc": mountPseudo,
	"hugetlbfs":   mountPseudo,
	"mqueue":      mountPseudo,
	"debugfs":     mountPseudo,
	"tracefs":     mountPseudo,
	"fusectl":     mountPseudo,
	"configfs":    mountPseudo,
	"securityfs":  mountPseudo,
	"bpf":         mountPseudo,
	"pstore":      mountPseudo,
	"efivarfs":    mountPseudo,
	"selinuxfs":   mountPseudo,
	"autofs":      mountPseudo,
	"rpc_pipefs":  mountPseudo,

	"9p":       mountNetwork,
	"virtiofs": mountNetwork,
	"nfs":      mountNetwork,
	"nfs4":     mountNetwork,
	"cifs":     mountNetwork,
	"smb3":     mountNetwork,
	"ceph":     mountNetwork,
	"afs":      mountNetwork,
	"pvfs2":    mountNetwork,
	"coda":     mountNetwork,
}

// The network filesystems a virtual machine's own host can serve, and the
// option in which the kernel states the transport of a 9p mount.
const (
	plan9Type     = "9p"
	virtioType    = "virtiofs"
	plan9Carrier  = "trans="
	overlayType   = "overlay"
	optionDivider = ","
)

// plan9Servers are which machine is at the other end of a 9p transport, by
// the name the kernel writes it under. tcp and rdma take a network address,
// and virtio, xen, and vsock lead to the host of a virtual machine. fd and
// unix, which are left out, take whatever a program on this host has opened,
// and the table does not say what that is.
var plan9Servers = map[string]mountServer{
	"tcp":    serverElsewhere,
	"rdma":   serverElsewhere,
	"virtio": serverOwnHost,
	"xen":    serverOwnHost,
	"vsock":  serverOwnHost,
}

// protectionOptions are the options of a network filesystem that say how the
// connection to its server is protected, as the kernel writes them: sec and
// xprtsec for NFS (fs/nfs/super.c), sec, seal, and signloosely for SMB
// (fs/smb/client/cifsfs.c), and trans for 9p (net/9p/client.c). The others
// are left out of a report, and some name an account.
var protectionOptions = []string{"sec", "xprtsec", "seal", "signloosely", "trans"}

// fuseServers judges the programs that serve a FUSE mount, by the subtype
// each gives its mounts. Each was mounted and read on a host before it was
// written here: snapfuse on Ubuntu under WSL, the rest on Debian 13. The ones
// judged local hold their files on this host, in an image, an archive, or
// other directories. A subtype is whatever the mounting program says, so the
// table is asked only of a mount root made.
var fuseServers = map[string]mountKind{
	"snapfuse":       mountLocal,
	"squashfuse":     mountLocal,
	"archivemount":   mountLocal,
	"fuse-overlayfs": mountLocal,
	"gocryptfs":      mountLocal,
	"encfs":          mountLocal,
	"mergerfs":       mountLocal,

	"lxcfs": mountPseudo,

	"sshfs":  mountNetwork,
	"rclone": mountNetwork,
}

// mountInfoLine is one mount with its place in the mount tree, which is what
// says whether a later mount hides it.
type mountInfoLine struct {
	mount
	id     int
	parent int
}

// readMounts reads the mounts of this process's namespace and judges each by
// its filesystem type.
func readMounts() (mounts []mount, judged bool, err error) {
	types, err := os.ReadFile(filesystemsFile)
	if err != nil {
		return nil, true, err
	}
	table, err := os.ReadFile(mountInfoFile)
	if err != nil {
		return nil, true, err
	}
	mounts, err = parseMountInfo(string(table), blockBacked(string(types)))
	return mounts, true, err
}

// blockBacked returns the filesystem types /proc/filesystems lists without
// nodev, which proc(5) says are the ones that need a block device.
func blockBacked(filesystems string) map[string]bool {
	backed := make(map[string]bool)
	for _, line := range strings.Split(filesystems, "\n") {
		if fields := strings.Fields(line); len(fields) == 1 {
			backed[fields[0]] = true
		}
	}
	return backed
}

// linuxKind judges a mount by its filesystem type, written type or
// type.subtype, and for a FUSE mount by the options of the filesystem too.
// served reports a FUSE mount, whatever it was judged.
func linuxKind(fstype, options string, backed map[string]bool) (kind mountKind, served bool) {
	base, subtype, _ := strings.Cut(fstype, ".")
	switch {
	case base == fuseType || base == fuseBlockType:
		return fuseKind(base, subtype, options), true
	case backed[base]:
		return mountLocal, false
	}
	return nodevKinds[base], false
}

// fuseKind judges a FUSE mount by what the kernel itself records of it: who
// mounted it and whether other accounts are let in. Its subtype and source
// are text the mounting program chose, and are believed only of a mount root
// made. A mount another account made and keeps to itself is refused to every
// other account, root among them, so nothing on it is exposed and nothing
// could read it. One it opened to others stays unjudged: what it serves is
// known only on its own word. A mount on a block device holds its files
// there.
func fuseKind(base, subtype, options string) mountKind {
	mounter, open, stated := fuseAccess(options)
	switch {
	case !stated:
		return mountFUSE
	case mounter != rootUID && !open:
		return mountPrivate
	case mounter != rootUID:
		return mountFUSE
	case base == fuseBlockType:
		return mountLocal
	}
	if kind, known := fuseServers[subtype]; known {
		return kind
	}
	return mountFUSE
}

// fuseAccess reads who mounted a FUSE filesystem and whether other accounts
// are let in from its options. stated is false where the mounter is not
// given, which leaves nothing to judge by.
func fuseAccess(options string) (mounter uint32, open, stated bool) {
	for _, option := range strings.Split(options, ",") {
		if id, found := strings.CutPrefix(option, fuseMounter); found {
			mounter, stated = account.ParseID(id)
		}
		open = open || option == fuseOpen
	}
	return mounter, open, stated
}

// linuxServer is which machine answers for a network filesystem.
func linuxServer(fstype, options string) mountServer {
	switch fstype {
	case virtioType:
		return serverOwnHost
	case plan9Type:
		for option := range strings.SplitSeq(options, optionDivider) {
			if carrier, found := strings.CutPrefix(option, plan9Carrier); found {
				return plan9Servers[carrier]
			}
		}
		return serverUnknown
	}
	return serverElsewhere
}

// statedProtection is those of options that say how a network filesystem's
// connection is protected.
func statedProtection(options string) string {
	var stated []string
	for option := range strings.SplitSeq(options, optionDivider) {
		if name, _, _ := strings.Cut(option, "="); slices.Contains(protectionOptions, name) {
			stated = append(stated, option)
		}
	}
	return strings.Join(stated, ", ")
}

// overlayLayers are the directories an overlay at point shows the files of,
// from the options the kernel writes for it. The layers of an overlay that is
// the root are named from before it was, or by the host of a container, so
// one that is no whole path is passed over there and is a layer that is not
// known anywhere else.
func overlayLayers(point, options string) (layers []string, unread string) {
	for option := range strings.SplitSeq(options, optionDivider) {
		name, value, _ := strings.Cut(option, "=")
		value = unescapeMountInfo(value)
		var named []string
		switch name {
		case "lowerdir":
			named = splitLayers(value)
		case "lowerdir+", "datadir+", "upperdir":
			named = []string{value}
		}
		for _, layer := range named {
			switch {
			case filepath.IsAbs(layer):
				layers = append(layers, filepath.Clean(layer))
			case point != "/":
				unread = fmt.Sprintf("the layer %s is not named by a whole path", layer)
			}
		}
	}
	return layers, unread
}

// splitLayers splits a lowerdir option as overlayfs does: at each colon, two
// before a layer that holds data alone, with a backslash before a colon or a
// backslash that is part of a name.
func splitLayers(value string) []string {
	var layers []string
	var layer strings.Builder
	end := func() {
		if layer.Len() > 0 {
			layers = append(layers, layer.String())
		}
		layer.Reset()
	}
	escaped := false
	for _, c := range []byte(value) {
		switch {
		case !escaped && c == '\\':
			escaped = true
			continue
		case !escaped && c == ':':
			end()
			continue
		}
		layer.WriteByte(c)
		escaped = false
	}
	end()
	return layers
}

// parseMountInfo reads a mountinfo table. A line it cannot read fails the
// whole table rather than dropping a mount the scan would then walk into
// unjudged.
func parseMountInfo(table string, backed map[string]bool) ([]mount, error) {
	var lines []mountInfoLine
	for _, text := range strings.Split(table, "\n") {
		if strings.TrimSpace(text) == "" {
			continue
		}
		line, err := parseMountInfoLine(text, backed)
		if err != nil {
			return nil, err
		}
		lines = append(lines, line)
	}

	mounts := make([]mount, 0, len(lines))
	for _, line := range lines {
		line.hidden = hiddenMount(line, lines)
		mounts = append(mounts, line.mount)
	}
	return mounts, nil
}

// parseMountInfoLine reads one mount. The device is what stat reports for
// files on the filesystem, so two mounts of one filesystem share it, and the
// root is the directory of the filesystem the mount shows. The kernel puts one
// space between fields and escapes a space, a tab, a newline, and a backslash
// in a path, so any other white space is part of the path it is in.
func parseMountInfoLine(text string, backed map[string]bool) (mountInfoLine, error) {
	malformed := func(what string) (mountInfoLine, error) {
		return mountInfoLine{}, fmt.Errorf("mountinfo: %s in %q", what, text)
	}

	fields := strings.Split(text, " ")
	end := mountInfoOptional
	for end < len(fields) && fields[end] != mountInfoEnd {
		end++
	}
	if end+1 >= len(fields) {
		return malformed("no filesystem type")
	}

	id, err := strconv.Atoi(fields[mountInfoID])
	if err != nil {
		return malformed("no mount identifier")
	}
	parent, err := strconv.Atoi(fields[mountInfoParent])
	if err != nil {
		return malformed("no parent identifier")
	}
	major, minor, ok := strings.Cut(fields[mountInfoDevice], ":")
	high, errHigh := strconv.ParseUint(major, radix.Decimal, deviceBits)
	low, errLow := strconv.ParseUint(minor, radix.Decimal, deviceBits)
	if !ok || errHigh != nil || errLow != nil {
		return malformed("no device")
	}

	fstype := fields[end+mountInfoType]
	var source, options string
	if end+mountInfoOptions < len(fields) {
		source, options = unescapeMountInfo(fields[end+mountInfoSource]), fields[end+mountInfoOptions]
	}
	m := mount{
		point:  unescapeMountInfo(fields[mountInfoPoint]),
		fstype: fstype,
		shows:  unescapeMountInfo(fields[mountInfoRoot]),
		source: source,
		fsid:   high<<deviceBits | low,
	}
	m.kind, m.served = linuxKind(fstype, options, backed)
	switch {
	case m.kind == mountNetwork:
		m.serves, m.protection = linuxServer(fstype, options), statedProtection(options)
	case fstype == overlayType:
		m.layers, m.layersUnread = overlayLayers(m.point, options)
	}
	return mountInfoLine{id: id, parent: parent, mount: m}, nil
}

// unescapeMountInfo restores the characters the kernel writes as a backslash
// and three octal digits so that a path holds no field separator.
func unescapeMountInfo(field string) string {
	if !strings.Contains(field, `\`) {
		return field
	}
	var path strings.Builder
	for i := 0; i < len(field); i++ {
		if field[i] == '\\' && i+octalEscape < len(field) {
			if code, err := strconv.ParseUint(field[i+1:i+1+octalEscape], radix.Octal, byteBits); err == nil {
				path.WriteByte(byte(code))
				i += octalEscape
				continue
			}
		}
		path.WriteByte(field[i])
	}
	return path.String()
}

// hiddenMount reports whether the path a mount was made at no longer leads
// to it. A mount made over another's mount point becomes its child at the
// same path and hides it. A mount made over a directory above another's
// mount point stays its sibling and hides it too, and whatever hides a mount
// hides the mounts beneath it.
func hiddenMount(line mountInfoLine, lines []mountInfoLine) bool {
	for _, other := range lines {
		if other.parent == line.id && other.id != line.id && other.point == line.point {
			return true
		}
	}
	return coveredMount(line, lines, len(lines))
}

// coveredMount reports whether a sibling mounted above line's mount point,
// or above any mount line lies in, covers the path to it. depth bounds the
// climb so a table whose parents form a cycle cannot hold it.
func coveredMount(line mountInfoLine, lines []mountInfoLine, depth int) bool {
	if depth == 0 {
		return false
	}
	for _, other := range lines {
		switch {
		case other.id == line.id:
		case other.parent == line.parent && other.point != line.point && fspath.Within(line.point, other.point):
			return true
		case other.id == line.parent && other.id != other.parent:
			if coveredMount(other, lines, depth-1) {
				return true
			}
		}
	}
	return false
}
