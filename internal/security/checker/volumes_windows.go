//go:build windows

// internal/security/checker/volumes_windows.go

// Which volumes the permissions scan walks on Windows. Windows states each
// volume once, with the drive letters and folders it is mounted at; the plan
// made from them is the one the Unix scan makes from its mount table.

package checker

import (
	"cmp"
	"errors"
	"fmt"
	"slices"
	"strings"

	"golang.org/x/sys/windows"

	"github.com/papa0four/orkowatch/internal/fspath"
)

type (
	// volume is one volume as Windows states it. name is its volume path,
	// \\?\Volume{...}\, by which any process reaches it whether or not it has
	// a drive letter. points are the drive letters and folders it is mounted
	// at. acls is whether its filesystem keeps access control lists, and err
	// why that could not be asked, as of a volume that is locked.
	volume struct {
		name   string
		points []string
		drive  uint32
		label  string
		fstype string
		acls   bool
		err    error
	}

	// volumeScan is what one scan covers: the plan of what its descent stops
	// at and leaves, whose mount points are folded to lower case, the roots it
	// walks, each a volume's or the path the operator named, and of the
	// volumes left the ones that keep no access control lists and can be
	// reached by a path, which are reported whole. labels are the names the
	// volumes were given, by where each is mounted. err is why the volumes
	// could not be listed, where the scan walks its one root without a plan.
	volumeScan struct {
		scanPlan
		roots  []string
		labels map[string]string
		open   []leftMount
		err    error
	}
)

// volumeNamePrefix begins a volume path.
const volumeNamePrefix = `\\?\Volume{`

// maxVolumePaths is as many UTF-16 units as the paths of one volume are first
// read into, grown where Windows asks for more.
const maxVolumePaths = 1024

// readVolumes lists the host's volumes.
func readVolumes() ([]volume, error) {
	name := make([]uint16, windows.MAX_PATH+1)
	search, err := windows.FindFirstVolume(&name[0], uint32(len(name))) // #nosec G115 -- a fixed length
	if err != nil {
		return nil, fmt.Errorf("list volumes: %w", err)
	}
	defer windows.FindVolumeClose(search) //nolint:errcheck // the search is over, and nothing is done with a handle that will not close

	var volumes []volume
	for {
		volumes = append(volumes, readVolume(windows.UTF16ToString(name), &name[0]))
		err := windows.FindNextVolume(search, &name[0], uint32(len(name))) // #nosec G115 -- a fixed length
		if errors.Is(err, windows.ERROR_NO_MORE_FILES) {
			return volumes, nil
		}
		if err != nil {
			return nil, fmt.Errorf("list volumes: %w", err)
		}
	}
}

// readVolume asks Windows about the volume named.
func readVolume(name string, namePtr *uint16) volume {
	v := volume{name: name, drive: windows.GetDriveType(namePtr)}

	paths := make([]uint16, maxVolumePaths)
	var needed uint32
	err := windows.GetVolumePathNamesForVolumeName(namePtr, &paths[0], uint32(len(paths)), &needed) // #nosec G115 -- a fixed length
	if errors.Is(err, windows.ERROR_MORE_DATA) {
		paths = make([]uint16, needed)
		err = windows.GetVolumePathNamesForVolumeName(namePtr, &paths[0], needed, &needed)
	}
	if err == nil {
		v.points = multiString(paths)
	}

	label, fstype := make([]uint16, windows.MAX_PATH+1), make([]uint16, windows.MAX_PATH+1)
	var flags uint32
	v.err = windows.GetVolumeInformation(namePtr, &label[0], uint32(len(label)), nil, nil, &flags, &fstype[0], uint32(len(fstype))) // #nosec G115 -- fixed lengths
	v.label, v.fstype = windows.UTF16ToString(label), windows.UTF16ToString(fstype)
	v.acls = flags&windows.FILE_PERSISTENT_ACLS != 0
	return v
}

// multiString is the strings of a list Windows ends each of with a NUL, and
// the whole with another.
func multiString(list []uint16) []string {
	var all []string
	for len(list) > 0 && list[0] != 0 {
		end := slices.Index(list, 0)
		if end < 0 {
			end = len(list)
		}
		all = append(all, windows.UTF16ToString(list[:end]))
		list = list[min(end+1, len(list)):]
	}
	return all
}

// networkDrives lists the drive letters that are another host's shares, which
// are no volume of this one.
func networkDrives() []string {
	letters, err := windows.GetLogicalDrives()
	if err != nil {
		return nil
	}
	var remote []string
	for i := range 26 {
		if letters&(1<<i) == 0 {
			continue
		}
		root := string(rune('A'+i)) + `:\`
		if p, err := windows.UTF16PtrFromString(root); err == nil && windows.GetDriveType(p) == windows.DRIVE_REMOTE {
			remote = append(remote, root)
		}
	}
	return remote
}

// kind judges a volume by what Windows calls its drive and whether it keeps
// access control lists. A RAM disk is as local as a fixed disk.
func (v volume) kind() mountKind {
	switch v.drive {
	case windows.DRIVE_REMOVABLE:
		return mountRemovable
	case windows.DRIVE_CDROM:
		return mountOptical
	case windows.DRIVE_REMOTE:
		return mountNetwork
	case windows.DRIVE_FIXED, windows.DRIVE_RAMDISK:
		switch {
		case v.err != nil:
			return mountUnread
		case !v.acls:
			return mountOpen
		}
		return mountLocal
	}
	return mountUnjudged
}

// volumeMounts is the volumes as the mounts a scan is planned from: one for
// each place a volume is mounted, and for a volume mounted nowhere one at its
// volume path. remote are the drives of other hosts. labels are the names the
// volumes were given, by each place one is mounted.
func volumeMounts(volumes []volume, remote []string) (mounts []mount, labels map[string]string) {
	labels = make(map[string]string)
	for i, v := range volumes {
		points := v.points
		if len(points) == 0 {
			points = []string{v.name}
		}
		for _, point := range points {
			mounts = append(mounts, mount{point: mountPoint(point), fstype: v.fstype, shows: "/", fsid: uint64(i) + 1, kind: v.kind()}) // #nosec G115 -- an index
			labels[mountPoint(point)] = v.label
		}
	}
	for i, root := range remote {
		mounts = append(mounts, mount{point: root, shows: "/", fsid: uint64(len(volumes)+i) + 1, kind: mountNetwork}) // #nosec G115 -- an index
	}
	return mounts, labels
}

// mountPoint is a mount point as a path is compared with it: a folder without
// the backslash Windows ends it with, and a drive or a volume path with it.
func mountPoint(point string) string {
	if isTopLevel(point) {
		return point
	}
	return strings.TrimSuffix(point, `\`)
}

// isVolumeName reports whether a path is a volume path.
func isVolumeName(path string) bool { return strings.HasPrefix(path, volumeNamePrefix) }

// isTopLevel reports whether a mount point lies beneath no other: a drive's
// root, or a volume path.
func isTopLevel(point string) bool {
	return isVolumeName(point) && strings.Count(point, `\`) == strings.Count(volumeNamePrefix, `\`)+1 ||
		len(point) == len(`C:\`) && point[1] == ':' && point[2] == '\\'
}

// volumePlanner plans one scan from the host's mounts. entered is where each
// volume that is walked is walked from, and where one without access control
// lists is reported.
type volumePlanner struct {
	mounts  []mount
	scan    volumeScan
	entered map[uint64]string
}

// planVolumes decides every volume. With a scan root, the root is walked and
// so is each local volume mounted beneath it. With none, every local volume
// is walked once: from its drive letter where it has one, from a folder it is
// mounted in where it has no letter, and from its volume path where it has
// neither. system is the root of the volume Windows is on, which is walked
// first. A volume that keeps no access control lists is not walked, since
// there is nothing on it to read, and is reported whole where a path leads to
// it.
func planVolumes(mounts []mount, labels map[string]string, scanRoot, system string) volumeScan {
	p := volumePlanner{mounts: mounts, entered: make(map[uint64]string)}
	p.scan.labels, p.scan.stops, p.scan.stray = labels, make(map[string]struct{}), leftUnlisted

	if scanRoot != "" {
		// A root the operator named is stated as it was named.
		p.scan.labels = nil
		over := mountOver(mounts, scanRoot)
		if over.kind == mountOpen {
			over.point = scanRoot
			p.scan.leave(over, leftNoACLs, "")
			p.scan.open = p.scan.left
			return p.scan
		}
		p.walk(over, scanRoot)
		p.beneath(scanRoot)
		p.scan.reportOpen()
		return p.scan
	}

	p.tops(system)
	for _, root := range slices.Clone(p.scan.roots) {
		p.beneath(root)
	}
	// A volume mounted only in a folder of one that is not walked is reached
	// by no root above, and is walked from that folder.
	for _, m := range mounts {
		if _, walked := p.entered[m.fsid]; m.kind == mountLocal && !walked {
			p.walk(m, m.point)
			p.beneath(m.point)
		}
	}
	p.scan.reportOpen()
	return p.scan
}

// walk has a volume walked from a root.
func (p *volumePlanner) walk(m mount, root string) {
	p.entered[m.fsid] = root
	p.scan.roots = append(p.scan.roots, root)
}

// beneath plans what lies under a root that is walked: the descent stops at
// each mount point there, and a local volume mounted at one is walked from it
// unless it is walked already.
func (p *volumePlanner) beneath(root string) {
	plan := planScan(root, p.mounts)
	for stop := range plan.stops {
		p.scan.stops[strings.ToLower(stop)] = struct{}{}
	}
	for _, l := range plan.left {
		// A volume without access control lists is reported at one path.
		if m := p.at(l.point); l.reason == leftNoACLs {
			if at, reported := p.entered[m.fsid]; reported {
				l.reason, l.detail = leftSame, "reported at "+at
			}
			p.entered[m.fsid] = cmp.Or(p.entered[m.fsid], l.point)
		}
		p.scan.left = append(p.scan.left, l)
	}
	for _, start := range plan.starts {
		m := p.at(start)
		if at, walked := p.entered[m.fsid]; walked {
			p.scan.leave(m, leftSame, "walked at "+at)
			continue
		}
		p.walk(m, start)
	}
}

// at is the mount at a mount point.
func (p *volumePlanner) at(point string) mount {
	return p.mounts[slices.IndexFunc(p.mounts, func(m mount) bool { return m.point == point })]
}

// tops decides the mounts that lie beneath no other, the drives and the
// volumes mounted nowhere: the system's first, then the other drives by their
// letters, then the volumes that have only their volume path.
func (p *volumePlanner) tops(system string) {
	order := func(m mount) int {
		switch {
		case strings.EqualFold(m.point, system):
			return 0
		case isVolumeName(m.point):
			return 2
		}
		return 1
	}
	tops := slices.DeleteFunc(slices.Clone(p.mounts), func(m mount) bool { return !isTopLevel(m.point) })
	slices.SortStableFunc(tops, func(a, b mount) int {
		return cmp.Or(cmp.Compare(order(a), order(b)), strings.Compare(a.point, b.point))
	})
	for _, m := range tops {
		at, walked := p.entered[m.fsid]
		switch {
		case m.kind == mountOpen && !walked:
			p.entered[m.fsid] = m.point
			p.scan.leave(m, leftNoACLs, "")
		case m.kind == mountOpen:
			p.scan.leave(m, leftSame, "reported at "+at)
		case m.kind != mountLocal:
			p.scan.leave(m, m.kind.reason(), "")
		case walked:
			p.scan.leave(m, leftSame, "walked at "+at)
		default:
			p.walk(m, m.point)
		}
	}
}

// mountOver is the mount a path lies on, the deepest that holds it, and one of
// no known kind where none does.
func mountOver(mounts []mount, path string) mount {
	var over mount
	for _, m := range mounts {
		if fspath.Within(path, m.point) && len(m.point) >= len(over.point) {
			over = m
		}
	}
	return over
}

// reportOpen picks, of the volumes left for keeping no access control lists,
// those a path leads to. One with only its volume path is said to have no
// other: Windows 11 was seen to deny its EFI system partition, which is such a
// volume, to a process that was not elevated.
func (s *volumeScan) reportOpen() {
	for i, l := range s.left {
		switch {
		case l.reason != leftNoACLs:
		case isVolumeName(l.point):
			s.left[i].detail = "no drive letter or folder leads to it"
		default:
			s.open = append(s.open, l)
		}
	}
}

// named lists the roots as a report names them, each with the label its volume
// was given.
func (s volumeScan) named() string {
	var names []string
	for _, root := range s.roots {
		if label := s.labels[root]; label != "" && isTopLevel(root) {
			root += " (" + label + ")"
		}
		names = append(names, root)
	}
	return strings.Join(names, ", ")
}

// isVolumeMountPoint reports whether a folder is where a volume is mounted,
// and not a junction or a link, which are reparse points too.
func isVolumeMountPoint(path string) bool {
	folder, err := windows.UTF16PtrFromString(path + `\`)
	if err != nil {
		return false
	}
	name := make([]uint16, windows.MAX_PATH+1)
	return windows.GetVolumeNameForVolumeMountPoint(folder, &name[0], uint32(len(name))) == nil // #nosec G115 -- a fixed length
}
