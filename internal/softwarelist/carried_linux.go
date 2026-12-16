//go:build linux

// internal/softwarelist/carried_linux.go

package softwarelist

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"regexp"
	"syscall"

	"gopkg.in/yaml.v3"
)

// Where a snap records the distribution packages it was built from, under
// its mount. A base lists every package of its file system in snapDpkgList,
// and snapcraft writes in snapManifest the release it built on and the
// packages it staged that are in the snap. snapRecordLimit bounds what is
// read of either, several times the largest a published snap holds.
const (
	snapDpkgList    = "usr/share/snappy/dpkg.yaml"
	snapManifest    = "snap/manifest.yaml"
	snapRecordLimit = 4 << 20
)

// Why a snap lists no package.
const (
	carriedNotRecorded = "it records no packages"
	carriedNoneListed  = "its manifest lists no package"
)

// What a snap's records are held to, since a snap's publisher wrote them and
// they are stated in a report. carriedPackage is a line of either list: the
// package as Debian policy names one, its architecture after a colon where
// the list states one, an equals sign, and a version in the characters
// deb-version(7) allows. carriedWord is the characters os-release(5) allows
// an ID and a VERSION_ID.
var (
	carriedPackage = regexp.MustCompile(`^([a-z0-9][a-z0-9+.-]+)(?::([a-z0-9-]+))?=([0-9A-Za-z.+~:-]+)$`)
	carriedWord    = regexp.MustCompile(`^[a-z0-9._-]+$`)
)

// The parts of carriedPackage.
const (
	carriedName = iota + 1
	carriedArch
	carriedVersion
)

// readSnapsCarrying is readSnaps with what each revision records of the
// packages it was built from. A revision whose records cannot be read says
// so on its entry and is still listed: it is installed either way.
func readSnapsCarrying(ctx context.Context) ([]SoftwareEntry, bool, error) {
	entries, present, err := readSnaps(ctx)
	if err != nil {
		return nil, present, err
	}
	for i := range entries {
		if err := ctx.Err(); err != nil {
			return nil, true, err
		}
		carries, err := carried(entries[i].Path)
		if err != nil {
			carries = Carried{NotListed: err.Error()}
		}
		entries[i].Carries = &carries
	}
	return entries, present, nil
}

// carried reads what the snap mounted at mount records: the packages of
// snapDpkgList, or of the manifest where that lists none, as of the release
// the manifest names. Nothing outside mount is read, whatever a path or a
// link in it names.
func carried(mount string) (c Carried, err error) {
	root, err := os.OpenRoot(mount)
	if err != nil {
		return Carried{}, err
	}
	defer func() { err = errors.Join(err, root.Close()) }()

	var list struct {
		Packages []string `yaml:"packages"`
	}
	if _, err := readSnapRecord(root, snapDpkgList, &list); err != nil {
		return Carried{}, err
	}
	var built struct {
		Distribution string   `yaml:"snapcraft-os-release-id"`
		Release      string   `yaml:"snapcraft-os-release-version-id"`
		Primed       []string `yaml:"primed-stage-packages"`
	}
	manifest, err := readSnapRecord(root, snapManifest, &built)
	if err != nil {
		return Carried{}, err
	}

	source, stated := snapDpkgList, list.Packages
	if len(stated) == 0 {
		source, stated = snapManifest, built.Primed
	}
	switch {
	case len(stated) == 0 && manifest:
		return Carried{NotListed: carriedNoneListed}, nil
	case len(stated) == 0:
		return Carried{NotListed: carriedNotRecorded}, nil
	}
	for _, word := range []string{built.Distribution, built.Release} {
		if word != "" && !carriedWord.MatchString(word) {
			return Carried{}, fmt.Errorf("%s names a release that is not in the characters of one", snapManifest)
		}
	}
	c = Carried{Distribution: built.Distribution, Release: built.Release, Packages: make([]SoftwareEntry, 0, len(stated))}
	for i, line := range stated {
		parts := carriedPackage.FindStringSubmatch(line)
		if parts == nil {
			return Carried{}, fmt.Errorf("%s: package %d of its list is not a name and a version", source, i+1)
		}
		c.Packages = append(c.Packages, SoftwareEntry{
			Name: parts[carriedName], Version: parts[carriedVersion], Manager: ManagerDpkg, Architecture: parts[carriedArch],
		})
	}
	return c, nil
}

// readSnapRecord reads the YAML of the file name under root into into, and
// reports whether the snap has the file. Only a regular file of no more than
// snapRecordLimit is read, and the open does not wait on a FIFO. What the
// parser says of a file it cannot read quotes the file, so it is not passed
// on.
func readSnapRecord(root *os.Root, name string, into any) (present bool, err error) {
	f, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return false, nil
	case err != nil:
		return false, err
	}
	defer func() { err = errors.Join(err, f.Close()) }()

	info, err := f.Stat()
	if err != nil {
		return false, err
	}
	if !info.Mode().IsRegular() {
		return false, fmt.Errorf("%s is not a regular file", name)
	}
	data, err := io.ReadAll(io.LimitReader(f, snapRecordLimit+1))
	if err != nil {
		return false, fmt.Errorf("%s: %w", name, err)
	}
	if len(data) > snapRecordLimit {
		return false, fmt.Errorf("%s is larger than the %d bytes read of one", name, snapRecordLimit)
	}
	if yaml.Unmarshal(data, into) != nil {
		return false, fmt.Errorf("%s is not YAML of the form read", name)
	}
	return true, nil
}
