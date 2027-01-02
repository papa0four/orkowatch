// internal/fspath/hostpaths.go

package fspath

import (
	"context"
	"io/fs"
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
// host, split as Rooted splits it.
func (p *HostPaths) Follow(name string) (Trail, error) {
	root, within, err := Rooted(name)
	if err != nil {
		return Trail{}, err
	}
	trail, err := follow(p.volume(root), name, elements(within))
	return trail.OnHost(root), err
}

// OnHost is the trail of a walk in Host(root), in paths of the host, what
// each link holds among them. A trail that led to no file names none.
func (t Trail) OnHost(root string) Trail {
	onHost := func(name string) string {
		if name == "" {
			return ""
		}
		return HostPath(root, name)
	}
	on := Trail{
		File: onHost(t.File), Dead: onHost(t.Dead), Stopped: onHost(t.Stopped), Steps: make([]Step, len(t.Steps)),
		Absent: Absent{In: onHost(t.Absent.In), Sought: t.Absent.Sought},
	}
	for i, step := range t.Steps {
		step.Path = onHost(step.Path)
		if whole, ok := strings.CutPrefix(step.Link, "/"); ok {
			step.Link = HostPath(root, whole)
		} else {
			step.Link = filepath.FromSlash(step.Link)
		}
		on.Steps[i] = step
	}
	return on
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
		matches[i] = HostPath(root, match)
	}
	return matches, err
}
