// internal/softwarelist/owners.go

package softwarelist

import (
	"context"
	"errors"
	"fmt"
	"io/fs"

	"github.com/papa0four/orkowatch/internal/fspath"
)

// Owned is the file a path leads to and the packages that install it.
type Owned struct {
	File     string
	Packages []SoftwareEntry
}

// Owners is, for each of paths, the file it leads to and the packages the
// host's package managers say install that file. A link is followed, since
// the file it leads to is the one a manager records, and the file is stated
// so a caller reads the path the packages were decided by. A path that names
// no file, or a file no package installs, has no entry.
func Owners(ctx context.Context, paths ...string) (map[string]Owned, error) {
	asked := make(map[string][]string, len(paths))
	var files []string
	host := fspath.OnHost(ctx)
	for _, path := range paths {
		trail, err := host.Follow(path)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			continue
		case err != nil:
			return nil, fmt.Errorf("owner of %s: %w", path, err)
		}
		file := trail.File
		if _, seen := asked[file]; !seen {
			files = append(files, file)
		}
		asked[file] = append(asked[file], path)
	}
	if len(files) == 0 {
		return nil, nil
	}
	found, err := platformOwners(ctx, files)
	if err != nil {
		return nil, err
	}
	owners := make(map[string]Owned, len(found))
	for file, packages := range found {
		for _, path := range asked[file] {
			owners[path] = Owned{File: file, Packages: packages}
		}
	}
	return owners, nil
}
