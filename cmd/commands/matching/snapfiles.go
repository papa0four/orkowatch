// cmd/commands/matching/snapfiles.go

package matching

import (
	"context"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/papa0four/orkowatch/cmd/commands/held"
	"github.com/papa0four/orkowatch/internal/dataset"
	"github.com/papa0four/orkowatch/internal/osfingerprint"
	"github.com/papa0four/orkowatch/internal/render"
	"github.com/papa0four/orkowatch/internal/security/finding"
	"github.com/papa0four/orkowatch/internal/softwarelist"
	"github.com/papa0four/orkowatch/internal/vulnmatch"
)

// snapFile is a file inside a snap whose package is asked of the file
// lists: the revision that holds it, the release that revision's packages
// are of, and the file's path beneath the revision's mount, as a list
// writes one.
type snapFile struct {
	snap    softwarelist.SoftwareEntry
	release softwarelist.Release
	path    string
}

// SnapFiles states on v, the match of what, the package inside a snap that
// installs each of files, the files inside snaps an audit's conditions rest
// on as the host names them, with the revision that holds the file, or why
// the package is not known, with what was read of the file lists. A snap holds no
// package manager's record of its files, so the package is the one the
// lists of its release say installs a file at that path which the snap
// itself lists. The lists are read once, in part, and not at all when no file is one
// they could name. host picks the dataset. With no files v is left as it is.
func (m Matching) SnapFiles(ctx context.Context, data *held.Run, host *osfingerprint.OSInfo, what Judged, files []string, v *vulnmatch.View) {
	if len(files) == 0 {
		return
	}
	named, asked := make([]vulnmatch.SnapFile, len(files)), make([]snapFile, len(files))
	wanted := map[softwarelist.Release][]string{}
	for i, file := range files {
		named[i].File = file
		if asked[i], named[i].Inside.NotKnown = m.snapFile(host, what, file); named[i].Inside.NotKnown == "" {
			wanted[asked[i].release] = append(wanted[asked[i].release], asked[i].path)
		}
	}
	v.SnapFiles = named
	if len(wanted) == 0 {
		return
	}

	var found map[softwarelist.Release]map[string][]string
	var holds []softwarelist.Release
	use := data.ReadPart(ctx, m.Files, host, func(data io.ReaderAt, at int64, index []byte) (facts dataset.Facts, err error) {
		facts, found, holds, err = m.Files.Files(data, at, index, host, wanted)
		return facts, err
	})
	v.SnapFileData = &use
	for i, f := range asked {
		switch {
		case named[i].Inside.NotKnown != "":
		case use.NotDone != "":
			named[i].Inside.NotKnown = use.NotDone
		case !slices.Contains(holds, f.release):
			named[i].Inside.NotKnown = fmt.Sprintf("the file list of %s is not held; fetch it with owatch data refresh", f.release)
		default:
			if named[i].Inside = f.installedBy(found[f.release][f.path]); named[i].Inside.Package != "" {
				named[i].Snap, named[i].Revision = f.snap.Name, f.snap.Revision
			}
		}
	}
}

// snapFile is file as the file lists are asked of it, or why they are not:
// what's inventory was not read or lists no snap mounted above the file,
// the snap does not say what release its packages are of, no dataset lists
// the files of that release for host, or the lists keep no file there.
func (m Matching) snapFile(host *osfingerprint.OSInfo, what Judged, file string) (snapFile, string) {
	if !what.Inventoried {
		return snapFile{}, "the installed software was not read"
	}
	at := slices.IndexFunc(what.Packages, func(e softwarelist.SoftwareEntry) bool {
		return e.Manager == softwarelist.ManagerSnap && e.Path != "" && strings.HasPrefix(file, e.Path+"/")
	})
	if at < 0 {
		return snapFile{}, "the inventory lists no snap mounted where the file lies"
	}
	f := snapFile{snap: what.Packages[at], path: strings.TrimPrefix(file, what.Packages[at].Path+"/")}
	var why string
	if f.release, why = listedRelease(f.snap); why != "" {
		return snapFile{}, why
	}
	if m.Files == nil || !m.Files.Lists(host, f.release) {
		return snapFile{}, fmt.Sprintf("no dataset owatch knows lists the files of %s for this host", f.release)
	}
	return f, m.Files.NotKept(f.path)
}

// installedBy is the package of f's snap that installs f, of packages, those
// the lists of its release say install a file at its path, or why it is not
// known: none does, the snap lists none of them, or it lists more than one.
func (f snapFile) installedBy(packages []string) finding.Inside {
	var listed []softwarelist.SoftwareEntry
	for _, pkg := range f.snap.Carries.Packages {
		if slices.Contains(packages, pkg.Name) {
			listed = append(listed, pkg)
		}
	}
	switch {
	case len(packages) == 0:
		return finding.Inside{NotKnown: fmt.Sprintf("no package of %s installs a file at that path", f.release)}
	case len(listed) == 0:
		return finding.Inside{NotKnown: fmt.Sprintf("the snap lists none of the packages of %s that install a file at that path: %s", f.release, render.List(packages))}
	case len(listed) > 1:
		names := make([]string, len(listed))
		for i, pkg := range listed {
			names[i] = pkg.Name + " " + pkg.Version
		}
		return finding.Inside{NotKnown: "the snap lists more than one package that installs a file at that path: " + render.List(names)}
	}
	return finding.Inside{Package: listed[0].Name, Version: listed[0].Version, Release: f.release.String()}
}

// FileReads is what a run that audits host and inventories it reads to name
// the packages inside its snaps that install what conditions rest on.
func (m Matching) FileReads(host *osfingerprint.OSInfo) []dataset.Dataset {
	if m.Files == nil || !m.Files.AppliesTo(host) {
		return nil
	}
	return []dataset.Dataset{m.Files}
}
