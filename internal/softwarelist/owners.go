// internal/softwarelist/owners.go

package softwarelist

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
)

// Owners is, for each of paths, the packages the host's package managers say
// install the file it names. A link is followed to the file it leads to,
// which is the one a manager records. A path that names no file, or a file
// no package installs, has no entry.
func Owners(ctx context.Context, paths ...string) (map[string][]SoftwareEntry, error) {
	asked := make(map[string][]string, len(paths))
	var files []string
	for _, path := range paths {
		file, err := filepath.EvalSymlinks(path)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			continue
		case err != nil:
			return nil, fmt.Errorf("owner of %s: %w", path, err)
		}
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
	owners := make(map[string][]SoftwareEntry, len(found))
	for file, packages := range found {
		for _, path := range asked[file] {
			owners[path] = packages
		}
	}
	return owners, nil
}
