//go:build linux

// internal/softwarelist/softwarelist_linux.go

package softwarelist

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/papa0four/orkowatch/internal/fspath"
	"github.com/papa0four/orkowatch/internal/hostcmd"
)

// Where the package managers that are read from their own files keep what is
// installed, and how the ones that are asked are asked.
const (
	// dpkgFormat asks dpkg-query for the fields dpkg-query(1) names: the
	// package and its version, its architecture, "the source package name
	// for this binary package" and "the source package version for this
	// binary package", and "the package status word".
	dpkgFormat = "${Package}\t${Version}\t${Architecture}\t${source:Package}\t${source:Version}\t${db:Status-Status}\n"

	// dpkgInstalled is the status word of a package that is installed. A
	// package removed with its configuration left behind stays in dpkg's
	// database under another word, and is not software on the host.
	dpkgInstalled = "installed"

	// rpmFormat asks rpm for rpmTags, tags every rpm knows, one line a
	// package. rpmModuleFormat asks for rpmModuleTag after them, the module
	// a package was built for, which rpm before 4.14 does not know: it
	// refuses a format that names a tag it does not know, so the tag is
	// asked for only where rpm --querytags lists it. A tag with no value
	// prints as rpmNone.
	rpmTags         = "%{NAME}\t%{EPOCH}\t%{VERSION}\t%{RELEASE}\t%{ARCH}\t%{SOURCERPM}"
	rpmFormat       = rpmTags + "\n"
	rpmModuleTag    = "MODULARITYLABEL"
	rpmModuleFormat = rpmTags + "\t%{" + rpmModuleTag + "}\n"
	rpmNone         = "(none)"

	// rpmLabelParts are the parts of a module label, module, stream,
	// version, and context, each set off by a colon, of which the first two
	// name the stream.
	rpmLabelParts = 4

	// rpmPublicKey is the name rpm gives an imported signing key, which it
	// keeps in the package database with no architecture and no source. It
	// is a key, not software.
	rpmPublicKey = "gpg-pubkey"

	// rpmSourceSuffixes end the file name of a source package, and the two
	// fields before them, each set off by a hyphen, are its version and
	// release.
	rpmSourceSuffix   = ".src.rpm"
	rpmNoSourceSuffix = ".nosrc.rpm"
	rpmSourceFields   = 2

	// apkInstalled is apk's database of installed packages: records apart
	// by a blank line, each line a letter, a colon and a value. The letters
	// are the ones apk-package(5) gives: P the name, V the version, A the
	// architecture, and o the origin, "Package's source package name".
	apkInstalled = "/lib/apk/db/installed"

	// pacmanLocal is pacman's database of installed packages: a directory
	// for each, holding a desc file of sections, each a name between
	// percent signs on one line and its value on the next.
	pacmanLocal = "/var/lib/pacman/local"
	pacmanDesc  = "desc"

	// bootDir is where dpkg's and rpm's kernel packages install a kernel's
	// image, named imagePrefix and the release. apk's install theirs in
	// apkBoot named imagePrefix and the flavor, and the release is the
	// directory directly under apkModules that the same package installs.
	bootDir     = "/boot"
	imagePrefix = "vmlinuz-"
	apkBoot     = "boot"
	apkModules  = "lib/modules/"

	// notOwned is the exit status dpkg-query -S, rpm -qf, apk info
	// --who-owns, and pacman -Qo give for a file no package installs, and
	// dpkgDiversion begins a line of dpkg-query -S
	// that names a diversion rather than a package.
	notOwned      = 1
	dpkgDiversion = "diversion by "

	// dpkgAsked bounds what one dpkg-query -S is asked: half the 32 pages
	// of 4 KiB that execve(2) says a command's arguments and environment
	// always have, each argument counted with the byte that ends it and the
	// pointer to it.
	dpkgAsked   = 64 << 10
	argOverhead = 1 + 8

	// usrDir is the directory /bin, /sbin, and /lib are links into on a
	// host that has merged them.
	usrDir = "/usr"

	// dpkgBuiltUsing asks dpkg-query for the sources a package states it was
	// built using, each as name (= version). Debian's and Ubuntu's kernel
	// images are built by a signing source and state the kernel's source,
	// the one their security records name, as their only such source.
	dpkgBuiltUsing = "-f=${Built-Using}"

	fieldSeparator = "\t"

	// snapdSocket is where snapd answers the snap program, which a host
	// whose snapd does not run does not have: such a host has no snap
	// mounted. snapMount begins the line of snap debug paths that states
	// where snapd mounts its snaps, a directory of each snap's name holding
	// one of each revision.
	snapdSocket = "/run/snapd.socket"
	snapMount   = "SNAPD_MOUNT="

	// snapHeader is the first line of snap list, which names its columns,
	// and snapDisabled the one of a revision's notes, which are apart by
	// commas, that says it is not in use; a note of more than a word comes
	// after it. snapNone is what
	// a column with nothing to state holds, and snapBadge what snap ends
	// the name of a verified or a starred publisher with.
	snapHeader   = "Name Version Rev Tracking Publisher Notes"
	snapDisabled = "disabled"
	snapNone     = "-"
	snapBadge    = "*"
)

// The fields of one line of each manager's answer.
const (
	snapName = iota
	snapVersion
	snapRevision
	snapTracking
	snapPublisher
	snapNotes
	snapFields
)

const (
	dpkgName = iota
	dpkgVersion
	dpkgArch
	dpkgSource
	dpkgSourceVersion
	dpkgStatus
	dpkgFields
)

const (
	rpmName = iota
	rpmEpoch
	rpmVersion
	rpmRelease
	rpmArch
	rpmSourceRPM
	rpmFields

	// rpmModule is the field that follows where the module tag is asked for.
	rpmModule = rpmFields
)

// getPlatformSoftwareList reads every package manager the host has, since a
// host can carry more than one. A manager that is not there is passed over; a
// manager that is there and cannot be read fails the inventory, because a
// list missing a manager's packages would read as a host without them.
func getPlatformSoftwareList(ctx context.Context) ([]SoftwareEntry, error) {
	readers := []func(context.Context) ([]SoftwareEntry, bool, error){readDpkg, readRPM, readAPK, readPacman, carryingSnaps}

	var entries []SoftwareEntry
	var found bool
	for _, read := range readers {
		list, present, err := read(ctx)
		if err != nil {
			return nil, err
		}
		found = found || present
		entries = append(entries, list...)
	}
	if !found {
		return nil, errors.New("no supported package manager found: dpkg, rpm, apk, pacman, and snap are read")
	}

	slices.SortFunc(entries, listed)
	return entries, nil
}

// listed is the order a list holds its entries in. rpm lists packages in no
// order of its own, and a report must not change from run to run, so no two
// entries a host can hold are left in no order: two revisions of a snap can
// be of one version.
func listed(a, b SoftwareEntry) int {
	return cmp.Or(strings.Compare(a.Manager, b.Manager), strings.Compare(a.Name, b.Name),
		strings.Compare(a.Architecture, b.Architecture), strings.Compare(a.Version, b.Version),
		strings.Compare(a.Revision, b.Revision))
}

// readDpkg asks dpkg-query for every package it knows.
func readDpkg(ctx context.Context) ([]SoftwareEntry, bool, error) {
	output, present, err := ask(ctx, "dpkg-query", "-W", "-f="+dpkgFormat)
	if err != nil || !present {
		return nil, present, err
	}
	entries, err := parseDpkg(string(output))
	if err != nil {
		return nil, true, err
	}
	if err := markKernels(ctx, entries, bootDir, dpkgOwners); err != nil {
		return nil, true, err
	}
	return entries, true, kernelSources(ctx, entries, dpkgBuiltUsingOf)
}

// readSnaps asks snap for every revision of every snap snapd has installed.
func readSnaps(ctx context.Context) ([]SoftwareEntry, bool, error) {
	return snapsAt(ctx, snapdSocket)
}

// snapsAt is readSnaps of a snapd that answers at socket. snap is asked with
// no words or marks of a terminal's, and with no environment it answers in
// English.
func snapsAt(ctx context.Context, socket string) ([]SoftwareEntry, bool, error) {
	if _, err := os.Stat(socket); errors.Is(err, fs.ErrNotExist) {
		return nil, false, nil
	}
	paths, present, err := ask(ctx, "snap", "debug", "paths")
	if err != nil || !present {
		return nil, present, err
	}
	listed, _, err := ask(ctx, "snap", "list", "--all", "--unicode=never", "--color=never")
	if err != nil {
		return nil, true, err
	}
	entries, err := parseSnaps(string(paths), string(listed))
	return entries, true, err
}

// parseSnaps reads snap list's answer, a line of columns for each revision,
// as entries mounted where paths, snap debug paths' answer, states, in the
// directory of the snap's name and then of its revision. A host with no
// snaps is answered with nothing. A mount that is no absolute path, as the placeholder snap states
// when it could not tell, a first line that does not name the columns read,
// and a name or revision that is not one directory's name are refused: what
// was read would not be the snap's.
func parseSnaps(paths, listed string) ([]SoftwareEntry, error) {
	var mount string
	for _, line := range strings.Split(paths, "\n") {
		if at, ok := strings.CutPrefix(line, snapMount); ok {
			mount = at
		}
	}
	if !filepath.IsAbs(mount) {
		return nil, fmt.Errorf("snap: it mounts its snaps at %q, which is no absolute path", mount)
	}
	var entries []SoftwareEntry
	for i, line := range strings.Split(strings.TrimSuffix(listed, "\n"), "\n") {
		fields := strings.Fields(line)
		switch {
		case i == 0 && line == "":
			return nil, nil
		case i == 0 && strings.Join(fields, " ") != snapHeader:
			return nil, fmt.Errorf("snap: its list begins %q, not with the columns %s", line, snapHeader)
		case i == 0:
			continue
		case len(fields) < snapFields:
			return nil, fmt.Errorf("snap: unexpected line %q", line)
		}
		for _, part := range []string{fields[snapName], fields[snapRevision]} {
			if part == "." || part == ".." || filepath.Base(part) != part {
				return nil, fmt.Errorf("snap: revision %q of %q is not named as a directory is", fields[snapRevision], fields[snapName])
			}
		}
		stated := func(field string) string {
			if field == snapNone {
				return ""
			}
			return field
		}
		entries = append(entries, SoftwareEntry{
			Name: fields[snapName], Version: stated(fields[snapVersion]), Manager: ManagerSnap, Revision: fields[snapRevision],
			Disabled:  slices.Contains(strings.Split(fields[snapNotes], ","), snapDisabled),
			Publisher: strings.TrimRight(stated(fields[snapPublisher]), snapBadge),
			Path:      filepath.Join(mount, fields[snapName], fields[snapRevision]),
		})
	}
	return entries, nil
}

// readRPM asks rpm for every package in its database, with the module each
// was built for where rpm knows that tag.
func readRPM(ctx context.Context) ([]SoftwareEntry, bool, error) {
	tags, present, err := ask(ctx, "rpm", "--querytags")
	if err != nil || !present {
		return nil, present, err
	}
	output, _, err := ask(ctx, "rpm", "-qa", "--queryformat", rpmInventoryFormat(string(tags)))
	if err != nil {
		return nil, true, err
	}
	entries, err := parseRPM(string(output))
	if err != nil {
		return nil, true, err
	}
	return entries, true, markKernels(ctx, entries, bootDir, rpmOwners)
}

// markKernels sets Kernel on each of entries whose package installs a kernel
// image in dir, as owners names the packages that install a file. An image
// no package installs, as a kernel built by hand, marks nothing, and a host
// with no dir, as a container, has no kernel of its own.
func markKernels(ctx context.Context, entries []SoftwareEntry, dir string, owners func(context.Context, []string) (map[string][]SoftwareEntry, error)) error {
	files, err := os.ReadDir(dir)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil
	case err != nil:
		return fmt.Errorf("kernel images: %w", err)
	}
	releases := make(map[string]string)
	var images []string
	for _, file := range files {
		release, image := strings.CutPrefix(file.Name(), imagePrefix)
		if !image || release == "" || file.IsDir() {
			continue
		}
		path := filepath.Join(dir, file.Name())
		releases[path] = release
		images = append(images, path)
	}
	if len(images) == 0 {
		return nil
	}
	owned, err := owners(ctx, images)
	if err != nil {
		return err
	}
	for image, packages := range owned {
		for i := range entries {
			if slices.ContainsFunc(packages, func(o SoftwareEntry) bool { return isOwner(o, entries[i]) }) {
				entries[i].Kernel = releases[image]
			}
		}
	}
	return nil
}

// isOwner reports whether owner, a package as an owner query names it, is
// e: of its name, and of its version and architecture where the query names
// them.
func isOwner(owner, e SoftwareEntry) bool {
	return owner.Name == e.Name && (owner.Version == "" || owner.Version == e.Version) &&
		(owner.Architecture == "" || owner.Architecture == e.Architecture)
}

// dpkgLiteral writes a path so dpkg-query -S, which reads what it is asked
// for as a pattern, reads it as that path alone.
var dpkgLiteral = strings.NewReplacer(`\`, `\\`, "*", `\*`, "?", `\?`, "[", `\[`)

// platformOwners asks every package manager the host has which packages
// install each of files. A file under a snap's mount is that revision's,
// which no other manager knows, so the others are not asked about it. dpkg,
// apk, and pacman answer with a package's name alone, so their owners are
// taken from the manager's inventory, where each has its version; rpm answers
// in the form its inventory is read in.
func platformOwners(ctx context.Context, files []string) (map[string][]SoftwareEntry, error) {
	snaps, _, err := readSnaps(ctx)
	if err != nil {
		return nil, err
	}
	owners, files := snapOwners(snaps, files)
	for _, manager := range []struct {
		owners    func(context.Context, []string) (map[string][]SoftwareEntry, error)
		inventory func(context.Context) ([]SoftwareEntry, bool, error)
	}{{dpkgOwners, readDpkg}, {rpmOwners, nil}, {apkOwners, readAPK}, {pacmanOwners, readPacman}} {
		found, err := manager.owners(ctx, files)
		if err != nil {
			return nil, err
		}
		if len(found) > 0 && manager.inventory != nil {
			installed, _, err := manager.inventory(ctx)
			if err != nil {
				return nil, err
			}
			inventoried(found, installed)
		}
		for file, packages := range found {
			owners[file] = append(owners[file], packages...)
		}
	}
	return owners, nil
}

// inventoried replaces each owner by the entry installed holds for it: the
// one of its manager and name, and of its architecture where the owner
// states one. An owner installed does not hold is left as it was named.
func inventoried(owners map[string][]SoftwareEntry, installed []SoftwareEntry) {
	for _, packages := range owners {
		for i, owner := range packages {
			at := slices.IndexFunc(installed, func(e SoftwareEntry) bool {
				return e.Manager == owner.Manager && e.Name == owner.Name &&
					(owner.Architecture == "" || e.Architecture == owner.Architecture)
			})
			if at >= 0 {
				packages[i] = installed[at]
			}
		}
	}
}

// snapOwners is, for each of files that lies under the mount of one of
// snaps, that revision, and the files that lie under none.
func snapOwners(snaps []SoftwareEntry, files []string) (owners map[string][]SoftwareEntry, rest []string) {
	owners = make(map[string][]SoftwareEntry)
	for _, file := range files {
		at := slices.IndexFunc(snaps, func(snap SoftwareEntry) bool {
			return strings.HasPrefix(file, snap.Path+string(filepath.Separator))
		})
		if at < 0 {
			rest = append(rest, file)
			continue
		}
		owners[file] = []SoftwareEntry{snaps[at]}
	}
	return owners, rest
}

// owned asks a manager's program which packages install the files args
// name, and gives what it printed. A manager that is not installed prints
// nothing. none says the program exited with notOwned, as each does for a
// file no package installs, which is no failure.
func owned(ctx context.Context, program string, args ...string) (printed string, none bool, err error) {
	path, err := hostcmd.Find(program)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return "", true, nil
	case err != nil:
		return "", false, err
	}
	printed, err = hostcmd.Run(ctx, path, args...)
	if code, exited := hostcmd.ExitCode(err); exited && code == notOwned {
		return printed, true, nil
	}
	if err != nil {
		return "", false, fmt.Errorf("%s: %w", program, err)
	}
	return printed, false, nil
}

// dpkgOwners asks dpkg-query which packages install each of files, as many
// at a time as one command holds. Each line it prints names the path it
// answers, so a file with no owner among those asked leaves the others their
// answers. A file is asked for by its unmerged path too, and that path's
// owners are its own.
func dpkgOwners(ctx context.Context, files []string) (map[string][]SoftwareEntry, error) {
	var args []string
	aliases := make(map[string]string)
	paths := fspath.OnHost(ctx)
	for _, file := range files {
		args = append(args, dpkgLiteral.Replace(file))
		if alias, ok := unmerged(paths, file); ok {
			aliases[file] = alias
			args = append(args, dpkgLiteral.Replace(alias))
		}
	}
	var printed string
	for _, asked := range batches(args, dpkgAsked) {
		answer, _, err := owned(ctx, "dpkg-query", append([]string{"-S"}, asked...)...)
		if err != nil {
			return nil, err
		}
		printed += answer
	}
	owners := make(map[string][]SoftwareEntry)
	for _, file := range files {
		packages := parseDpkgOwners(printed, file)
		if alias, ok := aliases[file]; ok {
			packages = append(packages, parseDpkgOwners(printed, alias)...)
		}
		if len(packages) > 0 {
			owners[file] = packages
		}
	}
	return owners, nil
}

// batches is args in order, in runs that each cost no more than limit; an
// argument that alone costs more is a run of its own.
func batches(args []string, limit int) [][]string {
	var runs [][]string
	start, cost := 0, 0
	for i, arg := range args {
		c := len(arg) + argOverhead
		if i > start && cost+c > limit {
			runs = append(runs, args[start:i])
			start, cost = i, 0
		}
		cost += c
	}
	if start < len(args) {
		runs = append(runs, args[start:])
	}
	return runs
}

// unmerged is file as dpkg records it when its package installed it before
// /bin, /sbin, and /lib became links into /usr: the path without the /usr it
// is now under, where that path still leads to it.
func unmerged(paths *fspath.HostPaths, file string) (string, bool) {
	alias, under := strings.CutPrefix(file, usrDir)
	if !under {
		return "", false
	}
	if to, err := paths.Follow(alias); err != nil || to.File != file {
		return "", false
	}
	return alias, true
}

// rpmOwners asks rpm which packages install each of files, in the form the
// inventory reads them. rpm's answer does not name the file it is of, so
// each is asked for alone.
func rpmOwners(ctx context.Context, files []string) (map[string][]SoftwareEntry, error) {
	return eachOwners(ctx, files, func(printed string) ([]SoftwareEntry, error) { return parseRPM(printed) },
		"rpm", "-qf", "--queryformat", rpmFormat)
}

// apkOwners asks apk which package installs each of files.
func apkOwners(ctx context.Context, files []string) (map[string][]SoftwareEntry, error) {
	return eachOwners(ctx, files, namedOwners(ManagerAPK), "apk", "info", "-q", "--who-owns")
}

// pacmanOwners asks pacman which package installs each of files.
func pacmanOwners(ctx context.Context, files []string) (map[string][]SoftwareEntry, error) {
	return eachOwners(ctx, files, namedOwners(ManagerPacman), "pacman", "-Qoq")
}

// eachOwners asks program, with args and then one of files at a time, which
// packages install it, and reads each answer with parse.
func eachOwners(ctx context.Context, files []string, parse func(string) ([]SoftwareEntry, error), program string, args ...string) (map[string][]SoftwareEntry, error) {
	owners := make(map[string][]SoftwareEntry)
	for _, file := range files {
		printed, none, err := owned(ctx, program, append(slices.Clone(args), file)...)
		if err != nil {
			return nil, err
		}
		if none {
			continue
		}
		packages, err := parse(printed)
		if err != nil {
			return nil, err
		}
		if len(packages) > 0 {
			owners[file] = packages
		}
	}
	return owners, nil
}

// namedOwners reads an answer that is the names of the packages of manager
// that install a file, apart by white space.
func namedOwners(manager string) func(string) ([]SoftwareEntry, error) {
	return func(printed string) ([]SoftwareEntry, error) {
		var owners []SoftwareEntry
		for _, name := range strings.Fields(printed) {
			owners = append(owners, SoftwareEntry{Name: name, Manager: manager})
		}
		return owners, nil
	}
}

// parseDpkgOwners reads dpkg-query -S's answer for path: a line of the
// packages that install it, apart by a comma and a space, each with its
// architecture after a colon where dpkg names one, then a colon, a space,
// and path. A line of a diversion names no package that installs path.
func parseDpkgOwners(output, path string) []SoftwareEntry {
	var owners []SoftwareEntry
	for _, line := range strings.Split(output, "\n") {
		names, found := strings.CutSuffix(line, ": "+path)
		if !found || strings.HasPrefix(names, dpkgDiversion) {
			continue
		}
		for _, name := range strings.Split(names, ", ") {
			name, arch, _ := strings.Cut(name, ":")
			owners = append(owners, SoftwareEntry{Name: name, Manager: ManagerDpkg, Architecture: arch})
		}
	}
	return owners
}

// kernelSources sets the source of each of entries that installs a kernel
// image to the one source builtUsing says it was built using, the kernel's,
// which the records name in place of the source that signed the image. An
// image that names none or several keeps the source its manager states.
func kernelSources(ctx context.Context, entries []SoftwareEntry, builtUsing func(context.Context, SoftwareEntry) (string, error)) error {
	for i, e := range entries {
		if e.Kernel == "" {
			continue
		}
		used, err := builtUsing(ctx, e)
		if err != nil {
			return err
		}
		if name, version, ok := parseBuiltUsing(used); ok {
			entries[i].Source, entries[i].SourceVersion = name, version
		}
	}
	return nil
}

// dpkgBuiltUsingOf asks dpkg-query for the sources e states it was built
// using.
func dpkgBuiltUsingOf(ctx context.Context, e SoftwareEntry) (string, error) {
	output, _, err := ask(ctx, "dpkg-query", "-W", dpkgBuiltUsing, e.Name)
	return string(output), err
}

// parseBuiltUsing reads a Built-Using field that names one source,
// name (= version).
func parseBuiltUsing(field string) (name, version string, ok bool) {
	name, rest, found := strings.Cut(strings.TrimSpace(field), " (= ")
	version, closed := strings.CutSuffix(rest, ")")
	if !found || !closed || name == "" || version == "" || strings.ContainsAny(name+version, ", ") {
		return "", "", false
	}
	return name, version, true
}

// readAPK reads apk's database of installed packages.
func readAPK(context.Context) ([]SoftwareEntry, bool, error) {
	data, err := os.ReadFile(apkInstalled)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil, false, nil
	case err != nil:
		return nil, true, fmt.Errorf("apk: %w", err)
	}
	return parseAPK(string(data)), true, nil
}

// readPacman reads the desc file of every package in pacman's database.
func readPacman(ctx context.Context) ([]SoftwareEntry, bool, error) {
	packages, err := os.ReadDir(pacmanLocal)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil, false, nil
	case err != nil:
		return nil, true, fmt.Errorf("pacman: %w", err)
	}

	var entries []SoftwareEntry
	for _, pkg := range packages {
		if err := ctx.Err(); err != nil {
			return nil, true, err
		}
		if !pkg.IsDir() {
			continue
		}
		data, err := os.ReadFile(filepath.Join(pacmanLocal, pkg.Name(), pacmanDesc)) // #nosec G304 -- a directory of pacman's own database
		if err != nil {
			return nil, true, fmt.Errorf("pacman: %w", err)
		}
		entry, err := parsePacmanDesc(string(data))
		if err != nil {
			return nil, true, fmt.Errorf("pacman: %s: %w", pkg.Name(), err)
		}
		entries = append(entries, entry)
	}
	return entries, true, nil
}

// parseDpkg reads dpkg-query's answer, keeping the packages that are
// installed. The version of a binary package can differ from its source's:
// a rebuild adds a suffix and a binary package can carry an epoch its source
// does not, so both are kept as dpkg states them.
func parseDpkg(output string) ([]SoftwareEntry, error) {
	var entries []SoftwareEntry
	for _, line := range strings.Split(output, "\n") {
		if line == "" {
			continue
		}
		fields := strings.Split(line, fieldSeparator)
		if len(fields) != dpkgFields || fields[dpkgName] == "" {
			return nil, fmt.Errorf("dpkg-query: unexpected line %q", line)
		}
		if fields[dpkgStatus] != dpkgInstalled {
			continue
		}
		entries = append(entries, SoftwareEntry{
			Name:          fields[dpkgName],
			Version:       fields[dpkgVersion],
			Manager:       ManagerDpkg,
			Architecture:  fields[dpkgArch],
			Source:        fields[dpkgSource],
			SourceVersion: fields[dpkgSourceVersion],
		})
	}
	return entries, nil
}

// rpmInventoryFormat is the format the inventory asks rpm for, given tags,
// what rpm --querytags printed: rpmModuleFormat where tags lists the module
// tag, and rpmFormat otherwise.
func rpmInventoryFormat(tags string) string {
	if slices.Contains(strings.Fields(tags), rpmModuleTag) {
		return rpmModuleFormat
	}
	return rpmFormat
}

// rpmModuleOf is the module and stream label names, as module:stream, from
// a label of module:stream:version:context, and nothing for a package built
// for no module.
func rpmModuleOf(label string) (string, error) {
	if label == rpmNone {
		return "", nil
	}
	parts := strings.Split(label, ":")
	if len(parts) != rpmLabelParts || slices.Contains(parts, "") {
		return "", fmt.Errorf("rpm: unexpected module label %q", label)
	}
	return parts[0] + ":" + parts[1], nil
}

// parseRPM reads rpm's answer, each line the fields of rpmFormat, with a
// package's module label after them where it was asked for. The version is
// written the way rpm writes a package's, the epoch and a colon ahead of the
// version when there is one and the release after a hyphen, which is the
// form a fixed version is given in.
// The source is the name in the source package's file name; its version is
// not kept, since the file name does not carry the epoch.
func parseRPM(output string) ([]SoftwareEntry, error) {
	var entries []SoftwareEntry
	for _, line := range strings.Split(output, "\n") {
		if line == "" {
			continue
		}
		fields := strings.Split(line, fieldSeparator)
		if (len(fields) != rpmFields && len(fields) != rpmModule+1) || fields[rpmName] == "" {
			return nil, fmt.Errorf("rpm: unexpected line %q", line)
		}
		if fields[rpmName] == rpmPublicKey {
			continue
		}

		version := fields[rpmVersion] + "-" + fields[rpmRelease]
		if epoch := fields[rpmEpoch]; epoch != rpmNone {
			version = epoch + ":" + version
		}
		entry := SoftwareEntry{
			Name:    fields[rpmName],
			Version: version,
			Manager: ManagerRPM,
			Source:  rpmSourceName(fields[rpmSourceRPM]),
		}
		if arch := fields[rpmArch]; arch != rpmNone {
			entry.Architecture = arch
		}
		if len(fields) > rpmModule {
			module, err := rpmModuleOf(fields[rpmModule])
			if err != nil {
				return nil, err
			}
			entry.Module = module
		}
		entries = append(entries, entry)
	}
	return entries, nil
}

// rpmSourceName returns the package name in the file name of a source
// package, name-version-release.src.rpm, or empty when rpm gave none or the
// name is not of that form.
func rpmSourceName(file string) string {
	base, found := strings.CutSuffix(file, rpmSourceSuffix)
	if !found {
		if base, found = strings.CutSuffix(file, rpmNoSourceSuffix); !found {
			return ""
		}
	}
	for range rpmSourceFields {
		cut := strings.LastIndexByte(base, '-')
		if cut <= 0 {
			return ""
		}
		base = base[:cut]
	}
	return base
}

// parseAPK reads apk's database. A record with no name is not a package and
// is passed over, as the lines of a record that list its files are, but for
// those that show it installs a kernel: an image in apkBoot named imagePrefix
// and its flavor, and its release's directory directly under apkModules.
func parseAPK(data string) []SoftwareEntry {
	var entries []SoftwareEntry
	entry := SoftwareEntry{Manager: ManagerAPK}
	var dir, release string
	var image bool
	keep := func() {
		if entry.Name != "" {
			if image {
				entry.Kernel = release
			}
			entries = append(entries, entry)
		}
		entry, dir, release, image = SoftwareEntry{Manager: ManagerAPK}, "", "", false
	}

	for _, line := range strings.Split(data, "\n") {
		line = strings.TrimSuffix(line, "\r")
		if line == "" {
			keep()
			continue
		}
		letter, value, found := strings.Cut(line, ":")
		if !found {
			continue
		}
		switch letter {
		case "P":
			entry.Name = value
		case "V":
			entry.Version = value
		case "A":
			entry.Architecture = value
		case "o":
			entry.Source = value
		case "F":
			dir = value
			if r, found := strings.CutPrefix(value, apkModules); found && r != "" && !strings.Contains(r, "/") {
				release = r
			}
		case "R":
			image = image || (dir == apkBoot && strings.HasPrefix(value, imagePrefix))
		}
	}
	keep()
	return entries
}

// parsePacmanDesc reads one package's desc file. BASE is what PKGBUILD(5)
// calls pkgbase, "the name used to refer to the group of packages" built
// together, and VERSION is the full version string, the epoch and a colon
// ahead of pkgver-pkgrel when the epoch is not zero.
func parsePacmanDesc(data string) (SoftwareEntry, error) {
	entry := SoftwareEntry{Manager: ManagerPacman}
	sections := map[string]*string{
		"%NAME%":    &entry.Name,
		"%VERSION%": &entry.Version,
		"%BASE%":    &entry.Source,
		"%ARCH%":    &entry.Architecture,
	}

	lines := strings.Split(data, "\n")
	for i := 0; i+1 < len(lines); i++ {
		if field, wanted := sections[strings.TrimSpace(lines[i])]; wanted {
			*field = strings.TrimSpace(lines[i+1])
			i++
		}
	}
	if entry.Name == "" || entry.Version == "" {
		return SoftwareEntry{}, errors.New("desc names no package or no version")
	}
	return entry, nil
}
