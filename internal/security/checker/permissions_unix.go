//go:build linux || darwin || freebsd || openbsd || netbsd

// internal/security/checker/permissions_unix.go

package checker

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/papa0four/orkowatch/internal/account"
	"github.com/papa0four/orkowatch/internal/fspath"
	"github.com/papa0four/orkowatch/internal/security/finding"
	"github.com/papa0four/orkowatch/internal/security/registry"
	"github.com/papa0four/orkowatch/internal/treewalk"
)

type (
	// UnixPermissionChecker implements PermissionChecker for Unix-like
	// systems. The platform supplies its own critical paths and name service
	// under its build constraint.
	UnixPermissionChecker struct {
		checkIdentity
		paths    []criticalPath
		scanRoot string
		progress ScanProgress
		apart    apartReader
		served   func(ctx context.Context, path string) (named string, served bool)
	}

	// criticalPath is a path whose mode must not exceed expected and which
	// every supported distribution ships owned by root. expected is the most
	// access that is accepted, and not the mode any one distribution ships:
	// anything stricter passes. What it gives the group is accepted only of a
	// group that holds no regular account, since a mode says nothing of who
	// its group is. ships is what each family installs the path with, where
	// that was read on a system of the family. A report states it beside what
	// is expected, and nothing is judged by it: a distribution can ship more
	// access than is accepted.
	criticalPath struct {
		path        string
		description string
		expected    os.FileMode
		ships       map[registry.Distro][]shipped
	}

	// shipped is the mode and group a distribution installs a path with, owned
	// by root.
	shipped struct {
		mode  os.FileMode
		group string
	}

	// pathJudge is what judging a host's critical paths takes beside the
	// paths: its groups, which accounts are regular, and its families, by
	// which what it ships is looked up.
	pathJudge struct {
		groups   hostGroups
		regular  func(uid uint32) bool
		families []registry.Distro
	}

	// identityCache reports whether numeric owners and groups resolve to a real
	// principal, memoizing by identifier. A filesystem holds orders of magnitude
	// more entries than distinct identifiers, so resolution collapses from one
	// lookup per file to one per identifier. mu guards both maps, because the
	// scan's workers consult the cache at once.
	identityCache struct {
		mu     sync.RWMutex
		users  map[uint32]lookup
		groups map[uint32]lookup
		ask    func(ctx context.Context, kind identityKind, id uint32) (bool, error)
	}

	// lookup is what is known of one identifier: whether a principal holds
	// it, or, where the name service could not be asked, why.
	lookup struct {
		known bool
		err   error
	}

	// fsScan is the outcome of one filesystem traversal. unasked counts the
	// entries whose owner or group the name service could not be asked of,
	// and lookupErr says why for the first. held is the process that read the
	// served filesystems, where a read that will not return kept it from
	// ending.
	fsScan struct {
		suid       []scanEntry
		worldWrite []scanEntry
		unowned    []scanEntry
		left       []leftMount
		tableErr   error
		reachErr   error
		lookupErr  error
		unasked    int
		unreadable int
		scanned    int
		held       int
	}

	// scanEntry is one entry the traversal recorded, kept as the facts that
	// were observed rather than as report text so that rendering happens in
	// one place.
	scanEntry struct {
		path       string
		mode       fs.FileMode
		uid        uint32
		gid        uint32
		userKnown  bool
		groupKnown bool
		reach      reachability
	}

	// fsWalk is what every worker of one filesystem traversal shares, all of
	// it either read-only or guarding itself. plan says which mount points
	// the descent stops at, and denied is the platform's judgment of a
	// directory whose mode bits deny traversal. list reads a directory, bound
	// is how long one read may go unanswered, and quit holds the filesystems
	// that let one. What a
	// worker finds is returned from its visit rather than written here.
	fsWalk struct {
		ids    *identityCache
		plan   scanPlan
		denied *deniedJudge
		quit   *givenUp
		list   func(dir string, alive func()) ([]os.DirEntry, error)
		bound  time.Duration
	}

	// walkState is what a directory hands to its contents: how far the
	// chain above them can be reached, the device of the filesystem being
	// walked, which an entry on another filesystem does not share, and the
	// mount point that filesystem is walked from.
	walkState struct {
		from  string
		reach reachability
		dev   uint64
	}

	// entered is a point a walk starts from, the scan root or a mount point:
	// the entry itself classified, and the directory to read where it is one.
	entered struct {
		start treewalk.Dir[walkState]
		found fsScan
		walk  bool
	}

	// givenUp is the filesystems a walk stopped reading because one did not
	// answer, each by the point it is walked from.
	givenUp struct {
		mu   sync.Mutex
		from map[string]struct{}
	}

	// pathLocation names the kind of place everything beneath prefix is.
	pathLocation struct {
		prefix   string
		location string
	}

	// reachability is whether a principal other than root can traverse to an
	// entry. The zero value is reachNonRoot so an entry the walk failed to
	// judge is over-reported rather than quietly excused. Values are ordered
	// from widest to narrowest, so the narrower of two is the greater.
	reachability uint8

	// identityKind selects which account database a lookup consults.
	identityKind string
)

// Expected file and directory permission modes: the shared vocabulary every
// platform's critical paths draw from, declared together so a platform picks an
// expectation rather than inventing one inline. Not every value is referenced on
// every platform, and a constant no build references compiles away.
const (
	permStandardFile        os.FileMode = 0644
	permOwnerWriteGroupRead os.FileMode = 0640
	permSudoers             os.FileMode = 0440
	permOwnerReadWrite      os.FileMode = 0600
	permStandardDir         os.FileMode = 0755
	permGroupWritableDir    os.FileMode = 0775
	permPrivateDir          os.FileMode = 0700
	permGroupReadDir        os.FileMode = 0750
	permReadOnlyDir         os.FileMode = 0555
	permReadOnlyFile        os.FileMode = 0444
	permGroupEnterDir       os.FileMode = 0550
	permNoAccess            os.FileMode = 0

	// Permission bit masks. A group's bits are those of others, groupShift
	// bits higher.
	bitWorldWritable os.FileMode = 0002
	bitsOther        os.FileMode = 0007
	bitsGroup        os.FileMode = 0070
	groupShift                   = 3
	bitGroupExecute  os.FileMode = 0010
	bitOtherExecute  os.FileMode = 0001

	// Account databases consulted before the name service.
	unixGroupFile = "/etc/group"

	identityKindUser  identityKind = "user"
	identityKindGroup identityKind = "group"
)

const (
	// reachNonRoot means some principal other than root can traverse every
	// directory leading to the entry. It is the zero value deliberately: a
	// path the walk did not judge is reported as reachable, because naming a
	// reachable entry unreachable would hide an exposure while the reverse
	// only adds noise.
	reachNonRoot reachability = iota

	// reachUnsupported means mode bits deny traversal on a platform where
	// what else could grant it is not read yet, so nothing narrower than
	// reachable is asserted there.
	reachUnsupported

	// reachUndetermined means mode bits deny traversal and what could grant
	// it anyway, an access control list or membership of root's group, could
	// not be read or enumerated.
	reachUndetermined

	// reachRootOnly means no principal other than root can traverse the
	// chain: mode bits deny it, no access control list grants it, and root's
	// group has no other member.
	reachRootOnly
)

// pathLocations are the places a scanned entry is recorded as lying in. A
// writable file means something different in a temporary directory every user
// writes to than in a directory that belongs to the system. The common
// entries are the locations the Filesystem Hierarchy Standard gives to
// temporary files and to user home directories; a platform adds its own in
// platformLocations, and where a platform's own have not been verified it
// adds none, so an entry there is left unclassified rather than misclassified.
var pathLocations = append([]pathLocation{
	{"/tmp", finding.LocationTemporary},
	{"/var/tmp", finding.LocationTemporary},
	{"/home", finding.LocationHome},
	{"/root", finding.LocationHome},
}, platformLocations()...)

// locationOf returns the kind of place path lies in, or empty when it lies in
// none of pathLocations.
func locationOf(path string) string {
	for _, place := range pathLocations {
		if fspath.Within(path, place.prefix) {
			return place.location
		}
	}
	return ""
}

// errNoIdentity is an entry the platform gave no owner, group, and device for.
var errNoIdentity = errors.New("no filesystem identity")

// The rules this check concludes: four judged on the critical paths, three on
// every entry the traversal visits.
const (
	ruleExcessMode     registry.FindingKey = "permissions.path_exceeds_expected_mode"
	ruleNotRootOwned   registry.FindingKey = "permissions.critical_path_not_root_owned"
	rulePathControlled registry.FindingKey = "permissions.path_controlled"
	rulePathNetwork    registry.FindingKey = "permissions.path_on_network"
	ruleSetID          registry.FindingKey = "permissions.suid_sgid_binary"
	ruleWorldWritable  registry.FindingKey = "permissions.world_writable_file"
	ruleUnowned        registry.FindingKey = "permissions.unowned_file"
)

// newIdentityCache seeds the cache from the local account databases. Anything
// they declare is known without consulting the name service.
func newIdentityCache() *identityCache {
	return &identityCache{
		users:  localIDs(account.PasswdFile),
		groups: localIDs(unixGroupFile),
		ask:    nameServiceKnows,
	}
}

// localIDs returns the numeric identifiers declared by a colon-delimited
// account database. An unreadable file yields an empty set, which is safe:
// every identifier then falls through to the name service
func localIDs(path string) map[uint32]lookup {
	ids := make(map[uint32]lookup)
	data, err := os.ReadFile(path) // #nosec G304 -- path is a package constant
	if err != nil {
		return ids
	}
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Split(line, ":")
		if len(fields) <= account.IDField {
			continue
		}
		if id, ok := account.ParseID(fields[account.IDField]); ok {
			ids[id] = lookup{known: true}
		}
	}
	return ids
}

// resolution reports separately whether the owner and the group map to a known
// principal. Both are always looked up rather than short-circuiting on the
// first failure, because an entry owned by root whose group is a container's
// is not an entry with no owner, and saying so requires knowing which one
// failed. The extra lookups are bounded by distinct identifiers rather than by
// entries because the cache memoizes per identifier. An identifier the name
// service could not be asked of is not called unknown, since nothing says it
// is: err says why it was not asked.
func (c *identityCache) resolution(ctx context.Context, uid, gid uint32) (userKnown, groupKnown bool, err error) {
	userKnown, userErr := c.known(ctx, c.users, identityKindUser, uid)
	groupKnown, groupErr := c.known(ctx, c.groups, identityKindGroup, gid)
	return userKnown || userErr != nil, groupKnown || groupErr != nil, cmp.Or(userErr, groupErr)
}

// known consults the cache, falling back to the name service for identifiers
// the local database does not declare. Directory-provided accounts exist only
// in the name service, so a local miss alone is not evidence of an orphan.
//
// Nearly every lookup is a hit and takes only the read lock. A miss takes the
// write lock for the whole name service query and checks again once it holds
// it, so two workers that miss on the same identifier produce one query, and
// the map is never written while another worker reads it. A query that
// fails is kept as well, so an identifier is asked of once however many
// entries carry it.
func (c *identityCache) known(ctx context.Context, cache map[uint32]lookup, kind identityKind, id uint32) (bool, error) {
	c.mu.RLock()
	got, seen := cache[id]
	c.mu.RUnlock()
	if seen {
		return got.known, got.err
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	if got, seen := cache[id]; seen {
		return got.known, got.err
	}
	known, err := c.ask(ctx, kind, id)
	cache[id] = lookup{known: known, err: err}
	return known, err
}

// NewPermissionChecker returns the file permission checker for Unix-like
// hosts. scanRoot narrows the filesystem scan to one tree; empty means the
// whole filesystem, plus the critical paths. progress, when not nil, is told
// how many entries the scan has read as it goes.
func NewPermissionChecker(osCtx registry.OSContext, scanRoot string, progress ScanProgress) *UnixPermissionChecker {
	return &UnixPermissionChecker{
		checkIdentity: checkIdentity{
			domain:   "File Permissions Security",
			analyzes: "file and directory permissions",
			osCtx:    osCtx,
		},
		paths:    criticalPaths(osCtx),
		scanRoot: scanRoot,
		progress: progress,
		apart:    readApart,
		served:   servedRoot,
	}
}

// Check implements PermissionChecker interface for Unix systems
func (p *UnixPermissionChecker) Check(ctx context.Context) finding.AuditResult {
	r := newReport(p.checkIdentity)

	root, err := p.effectiveRoot(ctx)
	if err != nil {
		r.inconclusive(finding.ResultError, fmt.Sprintf("scan root could not be resolved: %v", err),
			append([]registry.FindingKey{ruleExcessMode, ruleNotRootOwned, rulePathControlled, rulePathNetwork, ruleSetID, ruleWorldWritable, ruleUnowned}, platformPermissionRules(p.osCtx)...)...)
		return r.finish(ctx)
	}

	r.note(finding.SymbolInfo, "Scanning %s", root)
	p.checkCriticalPaths(ctx, root, r)
	checkPlatformPermissions(ctx, p.osCtx, root, r)

	scan, err := p.scanFilesystem(ctx, root)
	reportScan(r, scan, err)

	return r.finish(ctx)
}

// effectiveRoot resolves the scan root to a real path: the operator's when one
// was supplied, the filesystem root otherwise. Symlinks are evaluated because
// the traversal and the critical-path scope both compare against this value,
// and the walk does not follow a symlinked root, so an unresolved one would
// scan a single entry instead of the tree it names. A root on a served
// filesystem is returned as it was named: this process reads nothing there,
// and the one that walks it resolves it.
func (p *UnixPermissionChecker) effectiveRoot(ctx context.Context) (string, error) {
	root := p.scanRoot
	if root == "" {
		root = "/"
	}
	if named, served := p.served(ctx, root); served {
		return named, nil
	}
	return resolveRoot(ctx, root)
}

// resolveRoot returns root with every link in it resolved. Resolving reads
// the filesystems the path crosses, so it is held to the bound like the scan.
func resolveRoot(ctx context.Context, root string) (string, error) {
	type resolved struct {
		path string
		err  error
	}
	got, answered := treewalk.Within(ctx, treewalk.ReadBound, func(func()) resolved {
		path, err := fspath.Real(root)
		return resolved{path, err}
	})
	if !answered {
		got.err = cmp.Or(ctx.Err(), treewalk.ErrNoAnswer)
	}
	if got.err != nil {
		return "", fmt.Errorf("resolve scan root %s: %w", root, got.err)
	}
	return got.path, nil
}

// servedRoot reports whether path, read as it is written and not as its
// links lead, lies on a served filesystem, and returns it absolute. The mount
// table is all that is read to say so.
func servedRoot(ctx context.Context, path string) (string, bool) {
	named, err := filepath.Abs(path)
	if err != nil {
		return path, false
	}
	plan, err := planFor(ctx, named)
	return named, err == nil && plan.rootApart
}

// ScanRootAccessible reports why a scan root an operator named cannot be
// scanned: it is not there, its filesystem does not answer, or the run ended
// first. A root on a served filesystem is not asked about here, since the
// asking could hold this process for good: the process that walks it finds
// out, and the scan says.
func ScanRootAccessible(ctx context.Context, path string) error {
	if _, served := servedRoot(ctx, path); served {
		return nil
	}
	err, answered := treewalk.Within(ctx, treewalk.ReadBound, func(func()) error {
		_, err := os.Stat(path)
		return err
	})
	switch {
	case ctx.Err() != nil:
		return fmt.Errorf("path was not examined: %s: %w", path, ctx.Err())
	case !answered:
		return fmt.Errorf("path did not answer within %s: %s", treewalk.ReadBound, path)
	case err != nil:
		return fmt.Errorf("path is not accessible: %w", err)
	}
	return nil
}

// checkCriticalPaths evaluates every critical path lying at or beneath root.
// A supplied scan root narrows which paths are in scope; it never removes the
// expectation from a path that is in scope, because a mode and ownership
// expectation is a property of the path rather than of how the run was
// invoked. With no critical path in scope the rules have nothing to
// apply to. A path is judged by the file it leads to, and by each component
// met from the root on, since whoever controls one decides what the path
// leads to.
func (p *UnixPermissionChecker) checkCriticalPaths(ctx context.Context, root string, r *report) {
	judge := pathJudge{groups: readHostGroups(ctx), regular: regularAccount(), families: p.osCtx.Families}
	controlled := newControlledPaths(pathControl{groups: judge.groups, regular: judge.regular, owner: hostOwner}, hostMounts(ctx))
	paths := fspath.OnHost(ctx)
	var checked int
	for _, cpath := range p.paths {
		if !fspath.Within(cpath.path, root) {
			continue
		}
		checked++
		judge.check(paths, cpath, controlled, r)
	}

	if checked == 0 {
		r.inconclusive(finding.ResultNotApplicable, "no critical system paths lie within "+root,
			ruleExcessMode, ruleNotRootOwned, rulePathControlled, rulePathNetwork)
		return
	}
	r.pass(ruleExcessMode, ruleNotRootOwned)
	for _, judged := range controlled.judgments(pathRules{controlled: rulePathControlled, network: rulePathNetwork}) {
		judged.conclude(r, judged.rule)
	}
}

// check records every way cp departs from what a critical system
// path must be. Both conditions are evaluated: a path can be both too
// permissive and wrongly owned, and recording only the first would hide the
// second.
//
// The mode test is a bitmask rather than a numeric comparison: a mode is too
// permissive when it sets any bit the expectation does not, which a
// greater-than test misses whenever the extra access is numerically smaller,
// as 0044 is against an expected 0600. A stricter mode is never a finding.
// Ownership and the group are what make a permissive-looking mode safe or
// unsafe: /etc/shadow at 0640 is the Debian design when root owns it and its
// group is shadow, which holds no one, and an exposure when an unprivileged
// account owns it or its group holds the host's users. So what a mode gives a
// group that holds a regular account is judged as if it were given to
// everyone. The expected mode is rendered with the path's own type so it reads
// against the observed mode: a directory expected at 0750 is drwxr-x---, not
// the regular file -rwxr-x---.
//
// The path is walked one component at a time and each above the file it
// leads to is given to controlled: the file itself is judged here, by what
// is expected of it, and there by the mount it lies on alone. A path that is a link to nothing, or to itself, is not
// an absent path: what was meant to be there is not known, so the two rules
// have no judgment and say which link it is.
func (j pathJudge) check(paths *fspath.HostPaths, cp criticalPath, controlled *controlledPaths, r *report) {
	trail, err := paths.Follow(cp.path)
	info, reached := trail.Reached()
	above := trail
	if err == nil && reached {
		above.Steps = trail.Steps[:len(trail.Steps)-1]
		controlled.place(trail.File, cp.path)
	}
	controlled.add(cp.path, above, err)
	switch {
	case errors.Is(err, fspath.ErrNowhere), errors.Is(err, fspath.ErrLoop):
		r.inconclusive(finding.ResultError, fmt.Sprintf("%s could not be checked: %s is %v", cp.path, trail.Dead, fspath.Cause(err)),
			ruleExcessMode, ruleNotRootOwned)
		return
	case errors.Is(err, fs.ErrNotExist):
		r.note(finding.SymbolInfo, "Path does not exist: %s", cp.path)
		return
	case err == nil && !reached:
		err = errors.New("it does not name a file")
		fallthrough
	case err != nil:
		r.inconclusive(finding.ResultError, fmt.Sprintf("%s could not be checked: %v", cp.path, fspath.Cause(err)),
			ruleExcessMode, ruleNotRootOwned)
		return
	}

	mode := info.Mode()
	uid, gid, _, ok := fileIdentity(info)
	group := j.groups.held(gid, j.regular)
	ships := cp.shippedTo(j.families, mode.Type())
	modeOK := mode.Perm()&^accepted(cp.expected, ok && group.trusted()) == 0
	if !modeOK {
		// The group is named where it is why: the mode is within what is
		// expected, of a group that could be trusted.
		var held string
		if ok && mode.Perm()&^cp.expected == 0 {
			held = group.String()
		}
		r.observed(ruleExcessMode, evidence(finding.KindFile, cp.path,
			fact(finding.FactDescription, cp.description),
			fact(finding.FactMode, formatMode(mode)),
			fact(finding.FactExpected, formatMode(mode.Type()|cp.expected)),
			fact(finding.FactShipped, ships.text),
			fact(finding.FactGroup, held)))
	}

	switch {
	case !ok:
		r.inconclusive(finding.ResultError, cp.path+" ownership could not be determined", ruleNotRootOwned)
	case uid != rootUID:
		r.observed(ruleNotRootOwned, evidence(finding.KindFile, cp.path,
			fact(finding.FactDescription, cp.description),
			fact(finding.FactUID, account.FormatID(uid)),
			fact(finding.FactExpected, "root")))
	case modeOK:
		r.note(finding.SymbolOK, "%s has correct permissions and ownership: %s root", cp.path, formatMode(mode))
	}
	if modeOK && ships.text != "" && !ships.holds(mode.Perm(), group.name) {
		r.note(finding.SymbolInfo, "%s is %s with the group %s, which is within what is expected and is not as %s installs it: %s",
			cp.path, formatMode(mode), group, ships.family, ships.text)
	}
}

// accepted is the most access a path may give. What expected gives the group is
// accepted of one that is trusted, and any other group is given no more than
// everyone is.
func accepted(expected os.FileMode, trusted bool) os.FileMode {
	if trusted {
		return expected
	}
	return expected&^bitsGroup | expected&bitsOther<<groupShift
}

// shippedStates is what one family installs a path with, as a report states
// it, and empty where no family of the host was read.
type shippedStates struct {
	family registry.Distro
	states []shipped
	text   string
}

// shippedTo is what the first of a host's families that was read installs the
// path with. kind is the type of the path, which the modes are stated with.
func (cp criticalPath) shippedTo(families []registry.Distro, kind os.FileMode) shippedStates {
	for _, family := range families {
		states, read := cp.ships[family]
		if !read {
			continue
		}
		var stated []string
		for _, s := range states {
			stated = append(stated, formatMode(kind|s.mode)+" root:"+s.group)
		}
		return shippedStates{family: family, states: states, text: strings.Join(stated, " or ")}
	}
	return shippedStates{}
}

// holds reports whether a mode and group are a state the family installs.
func (s shippedStates) holds(perm os.FileMode, group string) bool {
	return slices.Contains(s.states, shipped{mode: perm, group: group})
}

// scanFilesystem reads the tree under the effective root once, collecting
// setuid and setgid, world-writable, and unowned entries together. Identity
// lookups are cached per identifier rather than performed per entry, which is
// what makes a single pass cheaper than the three it replaces. The walk
// covers the root's filesystem and every local filesystem mounted beneath
// it, each entered once from its own mount point: pseudo-filesystems and
// network mounts are out of scope and can be pathologically slow to
// traverse, and what was left out is kept for the report to name. The
// filesystems a program serves are walked by another process, which this one
// can leave behind.
//
// Directories are read by scanWorkers workers at once. Each directory carries
// the reachability its parent conferred, each visit returns what it found,
// and the results are merged by one goroutine and sorted by path, so the
// report is the same from run to run whatever order the workers finished in.
func (p *UnixPermissionChecker) scanFilesystem(ctx context.Context, root string) (fsScan, error) {
	w := newFSWalk()
	var tableErr error
	w.plan, tableErr = planFor(ctx, root)

	scan, err := p.scanPlanned(ctx, root, w)
	scan.tableErr = tableErr
	return scan, err
}

// scanPlanned makes the scan a walk's plan describes: the points this
// process walks, then those another does.
func (p *UnixPermissionChecker) scanPlanned(ctx context.Context, root string, w *fsWalk) (fsScan, error) {
	scan := fsScan{left: slices.Clone(w.plan.left)}
	counter := scanCounter{report: p.progress}
	collect := func(found fsScan) {
		scan.merge(found)
		counter.add(found.scanned)
	}
	var err error
	if here := w.plan.herePoints(root); len(here) > 0 {
		err = w.walk(ctx, root, here, collect)
	}
	scan.reachErr = w.denied.failure()
	if err == nil && len(w.plan.apartPoints(root)) > 0 {
		var end apartEnd
		end, err = p.apart(ctx, root, collect)
		scan.reachErr = cmp.Or(scan.reachErr, end.reachErr)
		scan.held = end.held
	}
	counter.finish()
	scan.sort()
	return scan, err
}

// newFSWalk returns a walk that reads the host's directories, each read held
// to treewalk.ReadBound.
func newFSWalk() *fsWalk {
	return &fsWalk{ids: newIdentityCache(), denied: &deniedJudge{}, quit: &givenUp{}, list: listDir, bound: treewalk.ReadBound}
}

// planFor reads the host's mount table and plans the scan of root from it. A
// directory on a filesystem the plan does not name is left out and reported
// for the reason the plan could not name it: the platform is not judged, the
// table could not be read, or the mount came after the table was read.
func planFor(ctx context.Context, root string) (scanPlan, error) {
	mounts, judged, err := hostMounts(ctx)()
	switch {
	case err != nil:
		return scanPlan{stray: leftNoTable}, err
	case !judged:
		return scanPlan{stray: leftUnjudgedPlatform}, nil
	}
	plan := planScan(root, mounts)
	plan.stray = leftUnlisted
	return plan, nil
}

// hostMounts reads the host's mount table. A platform may ask a mount about
// itself to read it, so the reading is held to treewalk.ReadBound like any
// other.
func hostMounts(ctx context.Context) mountTable {
	return func() ([]mount, bool, error) {
		type table struct {
			mounts []mount
			judged bool
			err    error
		}
		read, answered := treewalk.Within(ctx, treewalk.ReadBound, func(func()) table {
			mounts, judged, err := readMounts()
			return table{mounts, judged, err}
		})
		if !answered {
			return nil, true, cmp.Or(ctx.Err(), treewalk.ErrNoAnswer)
		}
		return read.mounts, read.judged, read.err
	}
}

// walk enters each point and reads the trees beneath them, handing collect
// what each entry and each directory gave. collect is called by one goroutine
// at a time. The scan root is the one point that must be read: a walk that
// cannot enter it has nothing to report and fails. A directory that does not
// answer within the bound ends the walk of its filesystem, and the rest of
// the scan goes on.
func (w *fsWalk) walk(ctx context.Context, root string, points []string, collect func(fsScan)) error {
	var starts []treewalk.Dir[walkState]
	for _, point := range points {
		in, err := w.enter(ctx, root, point)
		switch {
		case err == nil:
		case point == root:
			return fmt.Errorf("stat scan root %s: %w", root, err)
		default:
			in.found.unreadable++
		}
		collect(in.found)
		if in.walk {
			starts = append(starts, in.start)
		}
	}
	bound := treewalk.Bound[walkState, fsScan]{
		Quiet:  w.bound,
		GaveUp: func(dir treewalk.Dir[walkState]) fsScan { return w.giveUp(dir.State.from, dir.Path) },
	}
	return treewalk.RunBounded(ctx, scanWorkers, starts, bound, w.readDir, collect)
}

// enter classifies a point the walk starts from and returns it as a
// directory to read. No visit arrives at a mount point, since the descent
// stops at each, so what its parents confer is read from the chain between
// the scan root and it, and the root starts reachable, since nothing above it
// is examined. A point that is a file is the whole of its mount. One that
// does not answer is given up on before anything beneath it is read.
func (w *fsWalk) enter(ctx context.Context, root, point string) (entered, error) {
	type result struct {
		in  entered
		err error
	}
	got, answered := treewalk.Within(ctx, w.bound, func(func()) result {
		info, err := os.Lstat(point)
		if err != nil {
			return result{err: err}
		}
		uid, gid, dev, ok := fileIdentity(info)
		if !ok {
			return result{err: errNoIdentity}
		}

		reach := reachNonRoot
		if point != root {
			reach = w.reachAbove(ctx, root, point)
		}
		in := entered{walk: info.IsDir()}
		w.classify(ctx, &in.found, point, info, uid, gid, reach)
		in.start = treewalk.Dir[walkState]{
			Path:  point,
			State: walkState{from: point, reach: w.conferred(ctx, point, reach, info.Mode(), uid, gid), dev: dev},
		}
		return result{in: in}
	})
	switch {
	case answered:
		return got.in, got.err
	case ctx.Err() != nil:
		return entered{}, ctx.Err()
	case point == root:
		return entered{}, treewalk.ErrNoAnswer
	}
	return entered{found: w.giveUp(point, point)}, nil
}

// reachAbove returns what the directories from root down to path's parent
// confer on path. A directory on the way that cannot be read ends the chain
// with what was conferred so far, which errs toward reachable.
func (w *fsWalk) reachAbove(ctx context.Context, root, path string) reachability {
	reach := reachNonRoot
	for dir := root; ; {
		info, err := os.Lstat(dir)
		if err != nil {
			return reach
		}
		uid, gid, _, ok := fileIdentity(info)
		if !ok {
			return reach
		}
		reach = w.conferred(ctx, dir, reach, info.Mode(), uid, gid)

		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return reach
		}
		next, _, deeper := strings.Cut(rel, string(filepath.Separator))
		if !deeper {
			return reach
		}
		dir = filepath.Join(dir, next)
	}
}

// giveUp ends the walk of the filesystem walked from point, and returns it
// as a mount the report names, once however many of its directories did not
// answer.
func (w *fsWalk) giveUp(point, at string) fsScan {
	if !w.quit.add(point) {
		return fsScan{}
	}
	return fsScan{left: []leftMount{{
		point:  point,
		detail: fmt.Sprintf("no answer within %s at %s", w.bound, at),
		reason: leftStalled,
	}}}
}

// has reports whether the filesystem walked from point was given up on.
func (g *givenUp) has(point string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	_, quit := g.from[point]
	return quit
}

// add gives up on the filesystem walked from point, and reports whether this
// is the first time.
func (g *givenUp) add(point string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if _, quit := g.from[point]; quit {
		return false
	}
	if g.from == nil {
		g.from = make(map[string]struct{})
	}
	g.from[point] = struct{}{}
	return true
}

// listBatch is how many entries of a directory are asked for at once: enough
// that a directory of ordinary size is one call, and few enough that no call
// can run long for the size of the directory alone.
const listBatch = 4096

// listDir returns the entries of a directory, read a batch at a time with
// alive told of each, so that a directory of any size is held to the bound for
// each batch and not for all of it. One that cannot be read through gives
// none: a part of a directory is not a listing of it.
func listDir(dir string, alive func()) (entries []os.DirEntry, err error) {
	f, err := os.Open(dir) // #nosec G304 -- a directory the walk arrived at, read and never written
	alive()
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, f.Close()) }()

	for {
		batch, err := f.ReadDir(listBatch)
		alive()
		entries = append(entries, batch...)
		switch {
		case errors.Is(err, io.EOF):
			return entries, nil
		case err != nil:
			return nil, err
		}
	}
}

// readDir handles one directory: a mount point is passed over because the
// plan has decided it, an entry that cannot be read or identified is counted,
// a directory on a filesystem the plan does not name is recorded as left
// out, and everything else is classified. It runs on several workers at once and
// keeps what it finds in its own result. alive is told of each answer the
// filesystem gives. A directory of a filesystem already given up on is passed
// over unread, since each would cost the bound again.
func (w *fsWalk) readDir(ctx context.Context, dir treewalk.Dir[walkState], alive func()) ([]treewalk.Dir[walkState], fsScan) {
	var found fsScan
	if w.quit.has(dir.State.from) {
		return nil, found
	}
	entries, err := w.list(dir.Path, alive)
	if err != nil {
		found.unreadable++
		return nil, found
	}

	var subdirs []treewalk.Dir[walkState]
	for _, entry := range entries {
		if ctx.Err() != nil {
			break
		}

		path := filepath.Join(dir.Path, entry.Name())
		if _, planned := w.plan.stops[path]; planned {
			continue
		}

		info, err := entry.Info()
		alive()
		if err != nil {
			found.unreadable++
			continue
		}
		uid, gid, dev, ok := fileIdentity(info)
		if !ok {
			found.unreadable++
			continue
		}
		// Only a directory is asked which filesystem it is on. An overlay
		// reports its own device for a directory and the device of the
		// layer beneath for a file, so a file's device says nothing of
		// where a filesystem begins.
		if entry.IsDir() && dev != dir.State.dev {
			found.left = append(found.left, leftMount{point: path, reason: w.plan.stray})
			continue
		}

		w.classify(ctx, &found, path, info, uid, gid, dir.State.reach)
		if entry.IsDir() {
			subdirs = append(subdirs, treewalk.Dir[walkState]{
				Path:  path,
				State: walkState{from: dir.State.from, reach: w.conferred(ctx, path, dir.State.reach, info.Mode(), uid, gid), dev: dev},
			})
		}
	}
	return subdirs, found
}

// classify records the entry in found under each category it belongs to.
// Setuid applies to regular files only, world-writable to those and to
// directories, and ownership to every entry.
func (w *fsWalk) classify(ctx context.Context, found *fsScan, path string, info fs.FileInfo, uid, gid uint32, reach reachability) {
	found.scanned++
	mode := info.Mode()
	userKnown, groupKnown, lookupErr := w.ids.resolution(ctx, uid, gid)
	if lookupErr != nil {
		found.unasked++
		found.lookupErr = cmp.Or(found.lookupErr, lookupErr)
	}
	entry := scanEntry{
		path:       path,
		mode:       mode,
		uid:        uid,
		gid:        gid,
		userKnown:  userKnown,
		groupKnown: groupKnown,
		reach:      reach,
	}

	if mode.IsRegular() && mode&(os.ModeSetuid|os.ModeSetgid) != 0 {
		found.suid = append(found.suid, entry)
	}
	if changeableByAll(mode) {
		found.worldWrite = append(found.worldWrite, entry)
	}

	if !userKnown || !groupKnown {
		found.unowned = append(found.unowned, entry)
	}
}

// changeableByAll reports whether every account can change a regular file, or
// remove and replace what a directory holds. The sticky bit keeps what is in a
// directory to its owners, as in /tmp. The mode of a socket, a device, or a
// link says nothing of the kind.
func changeableByAll(mode os.FileMode) bool {
	switch {
	case mode.Perm()&bitWorldWritable == 0:
		return false
	case mode.IsDir():
		return mode&os.ModeSticky == 0
	}
	return mode.IsRegular()
}

// conferred returns what dir confers on its contents, given what its own
// parent conferred on it. An entry is only as reachable as the directories
// that must be traversed to arrive at it, whatever its own mode says, so a
// directory only root can traverse makes everything beneath it root-only and
// reachability only ever narrows on the way down. The platform is asked only
// about a directory mode bits deny and whose chain is not already root-only,
// which keeps that cost off every other directory.
func (w *fsWalk) conferred(ctx context.Context, dir string, parent reachability, mode fs.FileMode, uid, gid uint32) reachability {
	if parent != reachRootOnly && !traversableByNonRoot(mode, uid, gid) {
		return max(parent, w.denied.reach(ctx, dir, mode, uid, gid))
	}
	return parent
}

// merge folds one visit's findings into s. The traversal calls it from one
// goroutine at a time.
func (s *fsScan) merge(found fsScan) {
	s.suid = append(s.suid, found.suid...)
	s.worldWrite = append(s.worldWrite, found.worldWrite...)
	s.unowned = append(s.unowned, found.unowned...)
	s.left = append(s.left, found.left...)
	s.lookupErr = cmp.Or(s.lookupErr, found.lookupErr)
	s.unasked += found.unasked
	s.unreadable += found.unreadable
	s.scanned += found.scanned
}

// sort orders every category by path, which is what makes the report
// independent of the order the workers finished in.
func (s *fsScan) sort() {
	byPath := func(a, b scanEntry) int { return strings.Compare(a.path, b.path) }
	slices.SortFunc(s.suid, byPath)
	slices.SortFunc(s.worldWrite, byPath)
	slices.SortFunc(s.unowned, byPath)
}

// traversableByNonRoot reports whether mode bits and ownership alone let a
// principal other than root traverse a directory. An owner other than root
// does whatever the bits say, since it can set the one it lacks. It
// over-approximates deliberately: group-execute counts whenever the group is
// not root's, without asking whether that group has members, because calling
// a root-only path reachable only adds noise while the reverse hides an
// exposure. A false answer is not yet a verdict: deniedJudge decides what the
// bits cannot, including the case left open here, group-execute held by root's
// own group.
func traversableByNonRoot(mode fs.FileMode, uid, gid uint32) bool {
	perm := mode.Perm()
	switch {
	case uid != rootUID:
		return true
	case perm&bitOtherExecute != 0:
		return true
	case perm&bitGroupExecute != 0 && gid != rootGID:
		return true
	default:
		return false
	}
}

// label names how far an entry whose chain mode bits deny can be reached, so
// an operator can tell an exposure from an entry only root could ever have
// touched, and either from one the checker could not decide. A reachable
// entry carries no label, because the common case should not add a fact to
// every entry.
func (r reachability) label() string {
	switch r {
	case reachRootOnly:
		return finding.ReachRootOnly
	case reachUndetermined:
		return finding.ReachUndetermined
	case reachUnsupported:
		return finding.ReachUnsupported
	default:
		return ""
	}
}

// fileIdentity returns the numeric owner, group, and device of info, and
// reports whether the platform supplied them. The device is only compared
// with another's, to tell where a filesystem ends, so on a platform that
// holds it signed, as macOS and OpenBSD do, widening it keeps two devices
// that differ apart.
func fileIdentity(info fs.FileInfo) (uid, gid uint32, dev uint64, ok bool) {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, 0, 0, false
	}
	return st.Uid, st.Gid, uint64(st.Dev), true // #nosec G115 -- compared for equality alone, which sign extension preserves
}

// evidence returns the entry as the facts observed about it. The identifiers
// stay numeric deliberately: when one of them failed to resolve it is the
// value that failed, and a name would be misleading.
func (e scanEntry) evidence() finding.Evidence {
	return evidence(finding.KindFile, e.path,
		fact(finding.FactMode, formatMode(e.mode)),
		fact(finding.FactUID, account.FormatID(e.uid)),
		fact(finding.FactGID, account.FormatID(e.gid)),
		fact(finding.FactUnresolved, e.unresolved()),
		fact(finding.FactReach, e.reach.label()),
		fact(finding.FactLocation, locationOf(e.path)))
}

// unresolved names which identifiers the name service could not account for,
// so a root-owned entry carrying a group that only exists inside a container
// is not reported as an entry with no owner at all. An entry whose owner and
// group both resolved is named by neither, rather than by whichever branch
// happens to fall through: the fact states what was checked and found, and
// never asserts a failure it did not observe.
func (e scanEntry) unresolved() string {
	switch {
	case !e.userKnown && !e.groupKnown:
		return "user and group"
	case !e.userKnown:
		return "user"
	case !e.groupKnown:
		return "group"
	default:
		return ""
	}
}

// reportScan concludes the three traversal rules and names the mounts the
// scan left out. A category with entries fails and carries them as evidence.
// One with none passes only when the traversal saw everything it was meant
// to: after an incomplete scan, finding nothing is not the same as there
// being nothing to find. The setuid rule rests on each file it found.
func reportScan(r *report, scan fsScan, scanErr error) {
	for _, entry := range scan.suid {
		r.restsOnProgram(ruleSetID, entry.path)
	}

	var gaps []string
	switch {
	case scanErr != nil:
		gaps = append(gaps, fmt.Sprintf("filesystem scan did not complete: %v", scanErr))
	case scan.unreadable > 0:
		gaps = append(gaps, fmt.Sprintf("%d paths were unreadable and went unscanned; rerun with elevated privileges for complete coverage",
			scan.unreadable))
	}
	if scan.tableErr != nil {
		gaps = append(gaps, fmt.Sprintf("the mount table could not be read, so the filesystems beneath the scan root went unjudged: %v",
			scan.tableErr))
	}
	if unjudged := reportLeft(r, scan.left); unjudged != "" {
		gaps = append(gaps, unjudged)
	}
	incomplete := strings.Join(gaps, "; ")

	var unasked string
	if scan.unasked > 0 {
		unasked = fmt.Sprintf("the owner or group of %d entries could not be looked up, so whether they have one is not known: %v",
			scan.unasked, scan.lookupErr)
	}

	categories := []struct {
		entries []scanEntry
		key     registry.FindingKey
		gap     string
	}{
		{scan.suid, ruleSetID, incomplete},
		{scan.worldWrite, ruleWorldWritable, incomplete},
		{scan.unowned, ruleUnowned, strings.Join(slices.DeleteFunc([]string{incomplete, unasked}, func(gap string) bool { return gap == "" }), "; ")},
	}

	for _, category := range categories {
		switch {
		case len(category.entries) > 0:
			found := make([]finding.Evidence, 0, len(category.entries))
			for _, entry := range category.entries {
				found = append(found, entry.evidence())
			}
			r.observed(category.key, found...)
		case category.gap != "":
			r.inconclusive(finding.ResultError, category.gap, category.key)
		default:
			r.pass(category.key)
		}
	}

	r.note(finding.SymbolInfo, "Scanned %d entries", scan.scanned)
	if incomplete != "" {
		r.note(finding.SymbolWarning, "%s", incomplete)
	}
	if unasked != "" {
		r.note(finding.SymbolWarning, "%s", unasked)
	}
	if scan.held != 0 {
		r.note(finding.SymbolWarning,
			"The owatch process that read a filesystem which stopped answering is held by it and could not be ended (process %d); it ends when that filesystem is unmounted",
			scan.held)
	}
	if scan.reachErr != nil {
		r.note(finding.SymbolWarning,
			"who holds root's group could not be read, so an entry beneath a directory only root's group can traverse is marked %s: %v",
			finding.ReachUndetermined, scan.reachErr)
	}
}
