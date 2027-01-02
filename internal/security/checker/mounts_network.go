// internal/security/checker/mounts_network.go

package checker

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/papa0four/orkowatch/internal/fspath"
	"github.com/papa0four/orkowatch/internal/security/finding"
)

const (
	// protectionUnstated is the protection of a mount whose table says
	// nothing of it, which is not that there is none.
	protectionUnstated = "not stated by the mount table"

	// serverEnds are the characters that end a server's name in what was
	// mounted, and accountEnd the one that ends the account it was mounted
	// as, which sshfs and Ceph write before the name.
	serverEnds = "/:"
	accountEnd = "@"
)

// errMountsUnread is why no mount is judged on a platform that reads no mount
// table.
var errMountsUnread = errors.New("this platform's is not read")

type (
	// mountTable reads the host's mounts as its platform judges them. judged
	// is false on a platform whose mounts are not read.
	mountTable func() (mounts []mount, judged bool, err error)

	// mountReach gathers the mounts the files of a check lie on: those
	// another machine serves, and those that could not be told not to be.
	// Each is listed once, in the order met.
	mountReach struct {
		mounts  []mount
		served  reachedMounts
		unknown reachedMounts
	}

	reachedMounts []*reachedMount

	// reachedMount is the mount at an index of the table, or noMount, with
	// the paths read through it and the mount points they were read at where
	// it lies beneath another mount. why is what left it unknown.
	reachedMount struct {
		at    int
		reads []string
		above []string
		why   string
	}
)

// judge implements networkJudge: which of the components lie on a filesystem
// another machine serves. The mount table is all that is read, so no server
// is asked anything the walk did not ask it.
func (t mountTable) judge(c *controlledPaths) controlJudgment {
	mounts, judged, err := t()
	if err == nil && !judged {
		err = errMountsUnread
	}
	if err != nil {
		return controlJudgment{unread: c.unjudged("the mount table could not be read: ", []string{fmt.Sprint(fspath.Cause(err))})}
	}

	reads := make(map[int][]string)
	var order []int
	lies := func(path string, through ...string) {
		at := mountAt(mounts, path)
		if _, met := reads[at]; !met {
			order = append(order, at)
		}
		reads[at] = append(reads[at], through...)
	}
	for _, path := range c.order {
		lies(path, c.met[path].reads...)
	}
	for _, placed := range c.placed {
		lies(placed.path, placed.reading)
	}

	passed := make(map[int]bool)
	for _, path := range c.passed {
		passed[mountAt(mounts, path)] = true
	}
	reach := mountReach{mounts: mounts}
	for _, at := range order {
		if passed[at] {
			continue
		}
		reach.follow(at, at, distinct(reads[at]), make(map[int]bool))
	}
	var result controlJudgment
	for _, m := range reach.served {
		result.held = append(result.held, m.evidence(mounts[m.at]))
	}
	var unknown []string
	for _, m := range reach.unknown {
		unknown = append(unknown, fmt.Sprintf("%s (%s)", strings.Join(distinct(m.reads), ", "), m.why))
	}
	result.unread = c.unjudged("whether another machine serves it could not be determined: ", unknown)
	return result
}

// follow judges the mount at, which reads were read through at the mount
// top, and then each mount its layers lie on. A layer was named when the
// mount was made, so it lies on one the table lists earlier, which is what
// ends the following. The layers of an overlay that is the root were named
// before it was, or on the host of a container, so one that is on no mount
// here is passed over there.
func (r *mountReach) follow(at, top int, reads []string, seen map[int]bool) {
	if seen[at] {
		return
	}
	seen[at] = true
	if at == noMount {
		r.unknown.gather(at, "", reads, "on no mount the table lists")
		return
	}
	var above string
	if at != top {
		above = r.mounts[top].point
	}
	m := r.mounts[at]
	switch {
	case m.kind == mountNetwork && m.serves == serverElsewhere:
		r.served.gather(at, above, reads, "")
	case m.kind == mountNetwork && m.serves == serverUnknown, slices.Contains(mountsUntold, m.kind):
		r.unknown.gather(at, above, reads, fmt.Sprintf("the filesystem at %s is %s", m.point, m.fstype))
	case m.layersUnread != "":
		r.unknown.gather(at, above, reads, fmt.Sprintf("the filesystem at %s: %s", m.point, m.layersUnread))
	}
	for _, layer := range m.layers {
		beneath := mountBefore(r.mounts[:at], layer)
		if beneath == noMount && m.point == "/" {
			continue
		}
		r.follow(beneath, top, reads, seen)
	}
}

// mountsUntold are the kinds of mount whose files may be another machine's
// and that nothing says are.
var mountsUntold = []mountKind{mountUnjudged, mountFUSE, mountPrivate}

// mountBefore is the index of the mount path lay on once all of mounts were
// made: the last of them that holds it, since one made later covers what was
// there.
func mountBefore(mounts []mount, path string) int {
	for i, m := range slices.Backward(mounts) {
		if fspath.Within(path, m.point) {
			return i
		}
	}
	return noMount
}

// gather adds what was read through the mount at to its entry, which it makes
// where there is none.
func (l *reachedMounts) gather(at int, above string, reads []string, why string) {
	i := slices.IndexFunc(*l, func(m *reachedMount) bool { return m.at == at })
	if i < 0 {
		i = len(*l)
		*l = append(*l, &reachedMount{at: at, why: why})
	}
	entry := (*l)[i]
	entry.reads = append(entry.reads, reads...)
	if above != "" {
		entry.above = append(entry.above, above)
	}
}

// evidence states m, which a server elsewhere answers for, as the table
// gives it.
func (r *reachedMount) evidence(m mount) finding.Evidence {
	what := servedMount
	if len(r.above) > 0 {
		what += " beneath the mount at " + strings.Join(r.above, ", ")
	}
	protection := m.protection
	if protection == "" {
		protection = protectionUnstated
	}
	return evidence(finding.KindMount, m.point,
		fact(finding.FactDescription, what),
		fact(finding.FactFilesystem, m.fstype),
		fact(finding.FactServer, withoutAccount(m.source)),
		fact(finding.FactProtection, protection),
		fact(finding.FactSource, strings.Join(distinct(r.reads), ", ")))
}

// withoutAccount is what was mounted without the account it was mounted as,
// which is not for a report to repeat.
func withoutAccount(source string) string {
	server := source
	if end := strings.IndexAny(source, serverEnds); end >= 0 {
		server = source[:end]
	}
	return source[strings.LastIndex(server, accountEnd)+1:]
}
