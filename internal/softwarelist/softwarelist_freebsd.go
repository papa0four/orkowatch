//go:build freebsd

// internal/softwarelist/softwarelist_freebsd.go

package softwarelist

import (
	"context"
	"fmt"
	"strings"

	"github.com/papa0four/orkowatch/internal/hostcmd"
)

const (
	// pkgFormat asks pkg for what pkg-query(8) names: %n the "name of the
	// matched package", %v its version, %o its origin and %q its
	// architecture.
	pkgFormat = "%n\t%v\t%o\t%q"

	fieldSeparator = "\t"
)

// The fields of one line of the answer.
const (
	pkgName = iota
	pkgVersion
	pkgOrigin
	pkgArch
	pkgFields
)

// getPlatformSoftwareList asks pkg for every installed package. On a host
// whose base system is installed as packages, those are among them.
func getPlatformSoftwareList(ctx context.Context) ([]SoftwareEntry, error) {
	output, err := hostcmd.RunProgram(ctx, "pkg", "query", "-a", pkgFormat)
	if err != nil {
		return nil, fmt.Errorf("pkg query: %w", err)
	}
	return parsePkgQuery(output)
}

// parsePkgQuery reads the answer. The origin is where the package was built
// from, a category and name in the Ports Collection or the base system, and
// stands as the source of the package.
func parsePkgQuery(output string) ([]SoftwareEntry, error) {
	var entries []SoftwareEntry
	for _, line := range strings.Split(output, "\n") {
		if line == "" {
			continue
		}
		fields := strings.Split(line, fieldSeparator)
		if len(fields) != pkgFields || fields[pkgName] == "" {
			return nil, fmt.Errorf("pkg query: unexpected line %q", line)
		}
		entries = append(entries, SoftwareEntry{
			Name:         fields[pkgName],
			Version:      fields[pkgVersion],
			Manager:      ManagerPkg,
			Architecture: fields[pkgArch],
			Source:       fields[pkgOrigin],
		})
	}
	return entries, nil
}

// notOwned is the exit status pkg which gives for a file no package
// installs, and the one pkg gives on a host it is not installed on, where no
// package installs anything.
const notOwned = 1

// platformOwners asks pkg which package installs each of files, and then
// for that package as the inventory reads it. On a host whose base system is
// installed as packages, a file of the base has one.
func platformOwners(ctx context.Context, files []string) (map[string][]SoftwareEntry, error) {
	owners := make(map[string][]SoftwareEntry)
	for _, file := range files {
		named, err := hostcmd.RunProgram(ctx, "pkg", "which", "-q", file)
		if code, exited := hostcmd.ExitCode(err); exited && code == notOwned {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("pkg which: %w", err)
		}
		for _, name := range strings.Fields(named) {
			output, err := hostcmd.RunProgram(ctx, "pkg", "query", pkgFormat, name)
			if err != nil {
				return nil, fmt.Errorf("pkg query: %w", err)
			}
			packages, err := parsePkgQuery(output)
			if err != nil {
				return nil, err
			}
			owners[file] = append(owners[file], packages...)
		}
	}
	return owners, nil
}
