//go:build windows

// internal/security/checker/permissions_windows.go

package checker

import (
	"cmp"
	"context"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"golang.org/x/sys/windows"

	"github.com/papa0four/orkowatch/internal/fspath"
	"github.com/papa0four/orkowatch/internal/security/finding"
	"github.com/papa0four/orkowatch/internal/security/registry"
	"github.com/papa0four/orkowatch/internal/treewalk"
	"github.com/papa0four/orkowatch/internal/winfolder"
)

// The rules this check concludes: four judged on access control entries, one
// on the share listing.
const (
	ruleEveryoneFull  registry.FindingKey = "permissions.everyone_full_control"
	ruleUsersFull     registry.FindingKey = "permissions.users_full_control"
	ruleBroadWrite    registry.FindingKey = "permissions.broad_group_write_access"
	ruleUnresolvedSID registry.FindingKey = "permissions.unresolved_sid_grant"
	ruleAdminShare    registry.FindingKey = "permissions.admin_share_present"
)

type (
	// WindowsPermissionChecker implements PermissionChecker for Windows
	// systems. folders are the system locations judged in full wherever they
	// fall inside the traversal. mounted reports whether a folder is where a
	// volume is mounted.
	WindowsPermissionChecker struct {
		checkIdentity
		folders  []winfolder.Folder
		scanRoot string
		progress ScanProgress
		mounted  func(path string) bool
	}

	// aclWalk is what every worker of one traversal shares. readers holds one
	// access list reader per worker: a visit takes one for its duration and
	// puts it back, so no reader, and no buffer or name cache inside one, is
	// ever used by two workers at once. named holds the paths, folded to
	// lower case, whose inherited grants are reported too, and plan what the
	// descent stops at; both are only read. mounted reports whether a folder
	// is where a volume is mounted.
	aclWalk struct {
		readers chan *aclReader
		named   map[string]bool
		plan    scanPlan
		mounted func(path string) bool
	}

	// aclFound is what one visit found, returned to the traversal rather
	// than written anywhere shared. left are the mount points it met that the
	// plan does not name.
	aclFound struct {
		grants     []ruleGrant
		left       []leftMount
		unreadable int
		scanned    int
	}

	// ruleGrant is one grant and the rule it trips.
	ruleGrant struct {
		key     registry.FindingKey
		subject finding.Evidence
	}
)

// componentSMBServer is the registry's name for the server that exports the
// host's shares.
const componentSMBServer = "windows-smb-server"

// aclRules are the rules the traversal concludes.
var aclRules = []registry.FindingKey{ruleEveryoneFull, ruleUsersFull, ruleBroadWrite, ruleUnresolvedSID}

// NewPermissionChecker returns the file permission checker for Windows
// hosts. scanRoot narrows the traversal to one tree; empty means every local
// volume. progress, when not nil, is told how many entries the scan
// has read as it goes.
func NewPermissionChecker(osCtx registry.OSContext, scanRoot string, progress ScanProgress) *WindowsPermissionChecker {
	return &WindowsPermissionChecker{
		checkIdentity: checkIdentity{
			domain:   "File Permissions Security",
			analyzes: "file and directory permissions",
			osCtx:    osCtx,
		},
		folders: []winfolder.Folder{
			winfolder.System,
			winfolder.ProgramFiles,
			winfolder.ProgramFilesX86,
			winfolder.ProgramData,
			winfolder.UserProfiles,
		},
		scanRoot: scanRoot,
		progress: progress,
		mounted:  isVolumeMountPoint,
	}
}

// Check implements PermissionChecker interface for Windows systems
func (p *WindowsPermissionChecker) Check(ctx context.Context) finding.AuditResult {
	r := newReport(p.checkIdentity)

	if scan, err := p.plan(); err != nil {
		r.inconclusive(finding.ResultError, "the scan root could not be determined: "+err.Error(), aclRules...)
	} else {
		p.scanACLs(ctx, scan, r)
	}

	// Shares are a host-wide condition rather than a property of the scanned
	// tree, so they are enumerated whether or not a path narrowed the run.
	p.checkNetworkShares(r)

	return r.finish(ctx)
}

// plan decides what the scan walks: the operator's root and the volumes mounted
// beneath it, or with no root every local volume, which is the Windows
// counterpart of scanning from / on Unix. Where the volumes cannot be listed
// the one root is walked without a plan, and the scan says what it could not
// then decide.
func (p *WindowsPermissionChecker) plan() (volumeScan, error) {
	root, err := p.effectiveRoot()
	if err != nil {
		return volumeScan{}, err
	}
	volumes, err := readVolumes()
	if err != nil {
		return volumeScan{scanPlan: scanPlan{stray: leftNoTable}, roots: []string{root}, err: err}, nil
	}
	scanRoot := ""
	if p.scanRoot != "" {
		scanRoot = root
	}
	mounts, labels := volumeMounts(volumes, networkDrives())
	return planVolumes(mounts, labels, scanRoot, root), nil
}

// ScanRootAccessible reports why a scan root an operator named cannot be
// scanned.
func ScanRootAccessible(_ context.Context, path string) error {
	if _, err := os.Stat(path); err != nil {
		return fmt.Errorf("path is not accessible: %w", err)
	}
	return nil
}

// effectiveRoot returns the operator's scan root when one was supplied and
// otherwise the root of the volume Windows is installed on, which the scan of
// every volume walks first. A supplied root is resolved
// to the path Windows records for it: the system folders are recognized by
// their paths, so a root reached through a link, a short name or another
// spelling would otherwise be judged as an ordinary folder.
func (p *WindowsPermissionChecker) effectiveRoot() (string, error) {
	if p.scanRoot != "" {
		root, err := fspath.Real(p.scanRoot)
		if err != nil {
			return "", fmt.Errorf("resolve scan root %s: %w", p.scanRoot, err)
		}
		return root, nil
	}
	windowsDir, err := winfolder.Windows.Path()
	if err != nil {
		return "", err
	}
	return filepath.VolumeName(windowsDir) + `\`, nil
}

// scanACLs reads the tree under each root once and concludes the access control
// rules. Each root and the named system folders are judged on every grant they
// carry; every other entry only on grants set on it directly, because an
// inherited grant is the parent's finding and repeating it on each descendant
// is what buried the report in duplicates. A rule nothing failed passes only
// when the traversal read everything: after an incomplete one, finding
// nothing is not the same as there being nothing to find.
//
// Directories are read by scanWorkers workers at once. Each visit returns
// what it found, the results are merged by one goroutine and sorted by path,
// and only then recorded, so the report is touched by this goroutine alone
// and reads the same from run to run.
func (p *WindowsPermissionChecker) scanACLs(ctx context.Context, scan volumeScan, r *report) {
	// A root on a volume without access control lists leaves nothing to walk.
	if len(scan.roots) > 0 {
		r.note(finding.SymbolInfo, "Scanning %s", scan.named())
	}
	w := &aclWalk{
		readers: make(chan *aclReader, scanWorkers),
		named:   make(map[string]bool),
		plan:    scan.scanPlan,
		mounted: p.mounted,
	}
	for _, root := range scan.roots {
		w.named[strings.ToLower(root)] = true
	}
	for range scanWorkers {
		reader, err := newACLReader()
		if err != nil {
			r.inconclusive(finding.ResultError, fmt.Sprintf("access control lists could not be read: %v", err), aclRules...)
			return
		}
		w.readers <- reader
	}
	for _, folder := range p.folders {
		path, err := folder.Path()
		if err != nil {
			r.note(finding.SymbolWarning, "%v; grants it inherits are not reported", err)
			continue
		}
		w.named[strings.ToLower(path)] = true
	}

	// A root is an entry too, and the walk only visits what lies under it. A
	// file as a root is the whole of it: nothing lies under it, and listing it
	// as a directory would count it unreadable. A root that cannot be examined
	// is counted unreadable and named, and the others are walked.
	var total aclFound
	var dirs []treewalk.Dir[struct{}]
	reader := <-w.readers
	for _, root := range scan.roots {
		info, err := os.Stat(root)
		if err != nil {
			total.scanned++
			total.unreadable++
			r.note(finding.SymbolWarning, "%s could not be examined: %v", root, fspath.Cause(err))
			continue
		}
		w.inspect(reader, root, &total)
		if info.IsDir() {
			dirs = append(dirs, treewalk.Dir[struct{}]{Path: root})
		}
	}
	w.readers <- reader

	counter := scanCounter{report: p.progress}
	counter.add(total.scanned)
	err := treewalk.Run(ctx, scanWorkers, dirs, w.readDir, func(found aclFound) {
		total.merge(found)
		counter.add(found.scanned)
	})
	counter.finish()

	// A volume with no access control lists gives every account everything on
	// it, which is said once of the volume and not of each file.
	for _, open := range scan.open {
		total.add(ruleEveryoneFull, evidence(finding.KindACL, open.point,
			fact(finding.FactPrincipal, "everyone"), fact(finding.FactAccess, accessFull),
			fact(finding.FactScope, "the "+cmp.Or(open.fstype, "volume's")+" filesystem keeps no access control lists")))
	}

	slices.SortStableFunc(total.grants, func(a, b ruleGrant) int {
		if byPath := strings.Compare(a.subject.Subject, b.subject.Subject); byPath != 0 {
			return byPath
		}
		return strings.Compare(string(a.key), string(b.key))
	})
	for _, grant := range total.grants {
		r.observed(grant.key, grant.subject)
	}

	r.note(finding.SymbolInfo, "Scanned %d entries", total.scanned)

	unjudged := reportLeft(r, append(slices.Clone(scan.left), total.left...))
	under := strings.Join(scan.roots, ", ")
	var incomplete string
	switch {
	case err != nil:
		incomplete = fmt.Sprintf("traversal of %s did not complete: %v", under, err)
	case total.unreadable > 0:
		incomplete = fmt.Sprintf("%d paths under %s were unreadable and went unscanned; rerun with elevated privileges for complete coverage",
			total.unreadable, under)
	case scan.err != nil:
		incomplete = fmt.Sprintf("the volumes could not be listed, so those mounted beneath %s went unjudged: %v", under, scan.err)
	case unjudged != "":
		incomplete = unjudged
	}
	if incomplete != "" {
		r.inconclusive(finding.ResultError, incomplete, aclRules...)
		r.note(finding.SymbolWarning, "%s", incomplete)
	}
	r.pass(aclRules...)
}

// readDir handles one directory. A directory that cannot be listed is
// counted. A reparse point is not inspected or followed: junctions and
// symbolic links lead off the tree being scanned, and a folder a volume is
// mounted in is entered from the plan or not at all, the way the Unix scan
// treats a mount point. One the plan does not name is recorded as left out.
// It runs on several workers at once and keeps what it finds in its own
// result.
func (w *aclWalk) readDir(ctx context.Context, dir treewalk.Dir[struct{}]) ([]treewalk.Dir[struct{}], aclFound) {
	reader := <-w.readers
	defer func() { w.readers <- reader }()

	var found aclFound
	entries, err := os.ReadDir(dir.Path)
	if err != nil {
		found.unreadable++
		return nil, found
	}

	var subdirs []treewalk.Dir[struct{}]
	for _, entry := range entries {
		if ctx.Err() != nil {
			break
		}
		path := filepath.Join(dir.Path, entry.Name())
		if isReparsePoint(entry) {
			if _, planned := w.plan.stops[strings.ToLower(path)]; !planned && w.mounted(path) {
				found.left = append(found.left, leftMount{point: path, reason: w.plan.stray})
			}
			continue
		}

		w.inspect(reader, path, &found)
		if entry.IsDir() {
			subdirs = append(subdirs, treewalk.Dir[struct{}]{Path: path})
		}
	}
	return subdirs, found
}

// inspect reads one entry's access control list and records in found what
// its grants trip. An entry whose list cannot be read is counted.
func (w *aclWalk) inspect(reader *aclReader, path string, found *aclFound) {
	found.scanned++
	grants, open, err := reader.grants(path)
	switch {
	case err != nil:
		found.unreadable++
	case open:
		found.add(ruleEveryoneFull, evidence(finding.KindACL, path,
			fact(finding.FactPrincipal, "everyone"), fact(finding.FactAccess, accessFull), fact(finding.FactScope, "no access control list")))
	default:
		judgeGrants(reader, path, grants, w.named[strings.ToLower(path)], found)
	}
}

// judgeGrants records the rules path's grants trip. inherited selects whether
// grants the entry inherited are judged along with the ones set on it.
func judgeGrants(reader *aclReader, path string, grants []aclGrant, inherited bool, found *aclFound) {
	for _, grant := range grants {
		if !inherited && grant.flags&aceInherited != 0 {
			continue
		}
		level := accessLevel(grant.mask)
		if level == "" {
			continue
		}

		group, broad := reader.broadGroup(grant.sid)
		if broad {
			who := reader.resolve(grant.sid)
			subject := evidence(finding.KindACL, path,
				fact(finding.FactPrincipal, who.name), fact(finding.FactSID, grant.sid.String()),
				fact(finding.FactAccess, level), fact(finding.FactScope, grantScope(grant.flags)))
			switch {
			case level == accessFull && group == windows.WinWorldSid:
				found.add(ruleEveryoneFull, subject)
			case level == accessFull && group == windows.WinBuiltinUsersSid:
				found.add(ruleUsersFull, subject)
			default:
				found.add(ruleBroadWrite, subject)
			}
			continue
		}

		// Only account SIDs can be orphaned, so no other SID is resolved
		// to find out; a reader resolves each distinct SID once.
		sid := grant.sid.String()
		if !strings.HasPrefix(sid, accountSIDPrefix) {
			continue
		}
		if who := reader.resolve(grant.sid); !who.resolved {
			found.add(ruleUnresolvedSID, evidence(finding.KindACL, path,
				fact(finding.FactSID, sid), fact(finding.FactAccess, level), fact(finding.FactScope, grantScope(grant.flags))))
		}
	}
}

// add records one grant against the rule it trips.
func (f *aclFound) add(key registry.FindingKey, subject finding.Evidence) {
	f.grants = append(f.grants, ruleGrant{key: key, subject: subject})
}

// merge folds one visit's findings into f. The traversal calls it from one
// goroutine at a time.
func (f *aclFound) merge(found aclFound) {
	f.grants = append(f.grants, found.grants...)
	f.left = append(f.left, found.left...)
	f.unreadable += found.unreadable
	f.scanned += found.scanned
}

// isReparsePoint reports whether a directory entry is a reparse point, read
// from the attributes the directory listing already returned.
func isReparsePoint(d fs.DirEntry) bool {
	info, err := d.Info()
	if err != nil {
		return false
	}
	attrs, ok := info.Sys().(*syscall.Win32FileAttributeData)
	return ok && attrs.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0
}

// checkNetworkShares concludes the administrative share rule and narrates
// the other shares the host exports. The rule rests on the server where it
// answered: one that is not running exports nothing.
func (p *WindowsPermissionChecker) checkNetworkShares(r *report) {
	shares, err := localShares()
	if err != nil {
		r.inconclusive(finding.ResultError,
			fmt.Sprintf("network shares could not be listed: %v", err), ruleAdminShare)
		return
	}

	r.restsOnComponent(ruleAdminShare, componentSMBServer)
	judgeShares(shares, r)
}

// judgeShares records each share the system keeps for administration under
// the administrative share rule and narrates every other, under a heading
// where there is one to narrate.
func judgeShares(shares []windowsShare, r *report) {
	var narrated bool
	for _, share := range shares {
		listing := strings.Join(slices.DeleteFunc([]string{share.name, share.path, share.remark},
			func(part string) bool { return part == "" }), "  ")
		if share.special {
			r.observed(ruleAdminShare, evidence(finding.KindShare, share.name, fact(finding.FactListing, listing)))
			continue
		}
		if !narrated {
			r.section("Network Shares:")
			narrated = true
		}
		r.note(finding.SymbolInfo, "%s", listing)
	}
	r.pass(ruleAdminShare)
}
