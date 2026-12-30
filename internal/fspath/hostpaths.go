// internal/fspath/hostpaths.go

package fspath

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// HostPaths walks paths of the host for one reader. Each volume is read
// through one Host for as long as the HostPaths is used, so a path that has
// stopped answering is waited for once however many paths lead through it.
// It is for one goroutine.
type HostPaths struct {
	ctx     context.Context
	volumes map[string]fs.ReadLinkFS
}

// OnHost returns the paths of the host, read until ctx ends.
func OnHost(ctx context.Context) *HostPaths {
	return &HostPaths{ctx: ctx, volumes: map[string]fs.ReadLinkFS{}}
}

// volume is the file system under root, made the first time root is asked
// for.
func (p *HostPaths) volume(root string) fs.ReadLinkFS {
	fsys, made := p.volumes[root]
	if !made {
		fsys = Host(p.ctx, root)
		p.volumes[root] = fsys
	}
	return fsys
}

// Follow is Follow for a path of the host, with the trail in paths of the
// host. A path that is not absolute is taken from the working directory. Two
// periods in it are read as the system reads them, which path/filepath.Clean
// does on Windows alone.
func (p *HostPaths) Follow(name string) (Trail, error) {
	if !filepath.IsAbs(name) {
		dir, err := os.Getwd()
		if err != nil {
			return Trail{}, err
		}
		name = dir + string(filepath.Separator) + name
	}
	root := filepath.VolumeName(name) + string(filepath.Separator)
	onHost := func(name string) string { return filepath.Join(root, filepath.FromSlash(name)) }
	within := filepath.ToSlash(linkText(strings.TrimPrefix(name, root)))
	trail, err := follow(p.volume(root), name, elements(within))
	for i := range trail.Steps {
		trail.Steps[i].Path = onHost(trail.Steps[i].Path)
	}
	if trail.Dead != "" {
		trail.Dead = onHost(trail.Dead)
	}
	if err != nil {
		return trail, err
	}
	trail.File = onHost(trail.File)
	return trail, nil
}

// Glob is Glob for a pattern that is a path of the host. A pattern that is
// not absolute is taken from the working directory.
func (p *HostPaths) Glob(pattern string) ([]string, error) {
	root, within, err := Rooted(pattern)
	if err != nil {
		return nil, err
	}
	matches, err := Glob(p.volume(root), within)
	for i, match := range matches {
		matches[i] = filepath.Join(root, filepath.FromSlash(match))
	}
	return matches, err
}
