//go:build windows

// internal/security/checker/volumes_windows_test.go

package checker

import (
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/windows"

	"github.com/papa0four/orkowatch/internal/winfolder"
)

const (
	recoveryVolume = `\\?\Volume{11111111-1111-1111-1111-111111111111}\`
	efiVolume      = `\\?\Volume{22222222-2222-2222-2222-222222222222}\`
)

// hostVolumes is a host with every kind of volume: the system's, a data volume
// with a letter and a folder, one mounted in a folder alone, a recovery volume
// and an EFI system partition with neither, a volume without access control
// lists that has a letter and a folder, a removable drive with a volume mounted in a folder of it, an
// optical drive, a locked volume, and another host's share.
func hostVolumes() ([]mount, map[string]string) {
	return volumeMounts([]volume{
		{name: `\\?\Volume{0}\`, points: []string{`C:\`}, drive: windows.DRIVE_FIXED, label: "Windows", fstype: "NTFS", acls: true},
		{name: `\\?\Volume{1}\`, points: []string{`D:\`, `C:\mnt\d\`}, drive: windows.DRIVE_FIXED, label: "Data", fstype: "NTFS", acls: true},
		{name: `\\?\Volume{2}\`, points: []string{`C:\mnt\e\`}, drive: windows.DRIVE_FIXED, fstype: "ReFS", acls: true},
		{name: recoveryVolume, drive: windows.DRIVE_FIXED, label: "Recovery", fstype: "NTFS", acls: true},
		{name: efiVolume, drive: windows.DRIVE_FIXED, fstype: "FAT32"},
		{name: `\\?\Volume{5}\`, points: []string{`F:\`, `C:\mnt\f\`}, drive: windows.DRIVE_FIXED, fstype: "exFAT"},
		{name: `\\?\Volume{6}\`, points: []string{`G:\`}, drive: windows.DRIVE_REMOVABLE, fstype: "FAT32"},
		{name: `\\?\Volume{7}\`, points: []string{`G:\m\`}, drive: windows.DRIVE_FIXED, fstype: "NTFS", acls: true},
		{name: `\\?\Volume{8}\`, points: []string{`H:\`}, drive: windows.DRIVE_CDROM},
		{name: `\\?\Volume{9}\`, points: []string{`L:\`}, drive: windows.DRIVE_FIXED, err: errors.New("locked")},
	}, []string{`Z:\`})
}

// left is what a scan leaves, each as its point and its reason.
func left(scan volumeScan) []string {
	var all []string
	for _, l := range scan.left {
		all = append(all, strings.TrimSpace(l.point+" "+leftReasons[l.reason].text+" "+l.detail))
	}
	slices.Sort(all)
	return all
}

// With no root, every local volume is walked once: the system's first, each by
// its letter where it has one, by a folder where it has no letter, and by its
// volume path where it has neither. The rest are named with why, and of those
// without access control lists only the one a path leads to is reported.
func TestPlanVolumesOfTheWholeSystem(t *testing.T) {
	mounts, labels := hostVolumes()
	scan := planVolumes(mounts, labels, "", `C:\`)

	wantRoots := []string{`C:\`, `D:\`, recoveryVolume, `C:\mnt\e`, `G:\m`}
	if !slices.Equal(scan.roots, wantRoots) {
		t.Errorf("roots %q, want %q", scan.roots, wantRoots)
	}
	wantLeft := []string{
		`C:\mnt\d same filesystem as another path walked at D:\`,
		`C:\mnt\f same filesystem as another path reported at F:\`,
		`F:\ keeps no access control lists`,
		`G:\ removable drive`,
		`H:\ CD or DVD drive`,
		`L:\ the volume could not be read`,
		`Z:\ network filesystem`,
		efiVolume + ` keeps no access control lists no drive letter or folder leads to it`,
	}
	if got := left(scan); !slices.Equal(got, wantLeft) {
		t.Errorf("left %q, want %q", got, wantLeft)
	}
	if len(scan.open) != 1 || scan.open[0].point != `F:\` || scan.open[0].fstype != "exFAT" {
		t.Errorf("reported whole: %+v, want F: alone", scan.open)
	}
	for _, stop := range []string{`c:\mnt\d`, `c:\mnt\e`} {
		if _, stops := scan.stops[stop]; !stops {
			t.Errorf("the descent does not stop at %s: %v", stop, scan.stops)
		}
	}
	if want := `C:\ (Windows), D:\ (Data), ` + recoveryVolume + ` (Recovery), C:\mnt\e, G:\m`; scan.named() != want {
		t.Errorf("named %q, want %q", scan.named(), want)
	}
}

// With a root, the root is walked whatever its volume is, with each local
// volume mounted beneath it, though another path leads to that volume too. A
// root on a volume without access control lists is reported whole and not
// walked.
func TestPlanVolumesBeneathARoot(t *testing.T) {
	for root, want := range map[string]struct {
		roots []string
		left  []string
		open  int
	}{
		`C:\mnt`:        {[]string{`C:\mnt`, `C:\mnt\d`, `C:\mnt\e`}, []string{`C:\mnt\f keeps no access control lists`}, 1},
		`C:\Users`:      {[]string{`C:\Users`}, nil, 0},
		`D:\`:           {[]string{`D:\`}, nil, 0},
		`G:\`:           {[]string{`G:\`, `G:\m`}, nil, 0},
		`Z:\share`:      {[]string{`Z:\share`}, nil, 0},
		`F:\files`:      {nil, []string{`F:\files keeps no access control lists`}, 1},
		`X:\not listed`: {[]string{`X:\not listed`}, nil, 0},
	} {
		mounts, labels := hostVolumes()
		scan := planVolumes(mounts, labels, root, `C:\`)
		if named := strings.Join(want.roots, ", "); scan.named() != named {
			t.Errorf("%s: named %q, want %q", root, scan.named(), named)
		}
		if !slices.Equal(scan.roots, want.roots) || !slices.Equal(left(scan), want.left) || len(scan.open) != want.open {
			t.Errorf("%s: roots %q, left %q, reported whole %d; want %q, %q, %d", root, scan.roots, left(scan), len(scan.open), want.roots, want.left, want.open)
		}
	}
}

// A volume both lettered twice is walked by its first letter, and one mounted
// in itself is not walked again from there. One without access control lists
// that is lettered twice is reported at its first letter alone.
func TestPlanVolumesWalksAVolumeOnce(t *testing.T) {
	mounts, labels := volumeMounts([]volume{
		{name: `\\?\Volume{0}\`, points: []string{`C:\`, `C:\self\`}, drive: windows.DRIVE_FIXED, fstype: "NTFS", acls: true},
		{name: `\\?\Volume{1}\`, points: []string{`E:\`, `D:\`}, drive: windows.DRIVE_FIXED, fstype: "NTFS", acls: true},
		{name: `\\?\Volume{2}\`, points: []string{`G:\`, `F:\`}, drive: windows.DRIVE_FIXED, fstype: "exFAT"},
	}, nil)
	scan := planVolumes(mounts, labels, "", `C:\`)
	if want := []string{`C:\`, `D:\`}; !slices.Equal(scan.roots, want) {
		t.Errorf("roots %q, want %q", scan.roots, want)
	}
	want := []string{
		`C:\self same filesystem as another path walked at C:\`,
		`E:\ same filesystem as another path walked at D:\`,
		`F:\ keeps no access control lists`,
		`G:\ same filesystem as another path reported at F:\`,
	}
	if got := left(scan); !slices.Equal(got, want) {
		t.Errorf("left %q, want %q", got, want)
	}
	if len(scan.open) != 1 || scan.open[0].point != `F:\` {
		t.Errorf("reported whole: %+v, want F: alone", scan.open)
	}
}

// The volume Windows is on is walked first, whatever its letter.
func TestPlanVolumesWalksTheSystemFirst(t *testing.T) {
	mounts, labels := hostVolumes()
	if scan := planVolumes(mounts, labels, "", `D:\`); len(scan.roots) < 2 || scan.roots[0] != `D:\` || scan.roots[1] != `C:\` {
		t.Errorf("roots %q, want D: and then C:", scan.roots)
	}
}

func TestVolumeKind(t *testing.T) {
	for want, v := range map[mountKind]volume{
		mountLocal:     {drive: windows.DRIVE_FIXED, acls: true},
		mountOpen:      {drive: windows.DRIVE_RAMDISK},
		mountUnread:    {drive: windows.DRIVE_FIXED, acls: true, err: errors.New("locked")},
		mountRemovable: {drive: windows.DRIVE_REMOVABLE, acls: true},
		mountOptical:   {drive: windows.DRIVE_CDROM},
		mountNetwork:   {drive: windows.DRIVE_REMOTE, acls: true},
		mountUnjudged:  {drive: windows.DRIVE_NO_ROOT_DIR, acls: true},
	} {
		if got := v.kind(); got != want {
			t.Errorf("%+v: kind %d, want %d", v, got, want)
		}
	}
}

func TestVolumePaths(t *testing.T) {
	for point, top := range map[string]bool{`C:\`: true, recoveryVolume: true, `C:\mnt\d\`: false, recoveryVolume + `Recovery\`: false, `\\server\share\`: false} {
		if got := isTopLevel(point); got != top {
			t.Errorf("%s is top level: %t, want %t", point, got, top)
		}
	}
	for point, want := range map[string]string{`C:\`: `C:\`, `C:\mnt\d\`: `C:\mnt\d`, recoveryVolume: recoveryVolume} {
		if got := mountPoint(point); got != want {
			t.Errorf("mount point %q, want %q", got, want)
		}
	}
	list := windows.StringToUTF16(`C:\`)
	list = append(append(list, windows.StringToUTF16(`C:\mnt\d\`)...), 0)
	if got, want := multiString(list), []string{`C:\`, `C:\mnt\d\`}; !slices.Equal(got, want) {
		t.Errorf("paths %q, want %q", got, want)
	}
	if got := multiString([]uint16{0}); got != nil {
		t.Errorf("no paths: %q", got)
	}
}

// Windows states the volume it is installed on as a fixed one with a drive
// letter and access control lists, and a folder that is no mount point is told
// from one that is.
func TestReadVolumesOfThisHost(t *testing.T) {
	windowsDir, err := winfolder.Windows.Path()
	if err != nil {
		t.Fatal(err)
	}
	system := filepath.VolumeName(windowsDir) + `\`
	volumes, err := readVolumes()
	if err != nil {
		t.Fatal(err)
	}
	at := slices.IndexFunc(volumes, func(v volume) bool { return slices.Contains(v.points, system) })
	if at < 0 {
		t.Fatalf("no volume is mounted at %s: %+v", system, volumes)
	}
	if v := volumes[at]; v.kind() != mountLocal || !isVolumeName(v.name) || v.fstype == "" {
		t.Errorf("the system volume: %+v", v)
	}
	if !isVolumeMountPoint(strings.TrimSuffix(system, `\`)) || isVolumeMountPoint(windowsDir) {
		t.Errorf("%s is a mount point and %s is none", system, windowsDir)
	}
}
