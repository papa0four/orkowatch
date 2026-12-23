// internal/dataset/oracle/lines.go

package oracle

import (
	"slices"
	"strconv"
)

type (
	// held is one fix of a package among the advisories kept: the advisory
	// and the fix it is, and the epoch of its version.
	held struct {
		advisory, fix int
		epoch         uint64
	}

	// repoLine is a package's fixes from repositories that publish it together,
	// joined where advisories share a repository. named says its advisories
	// name a repository.
	repoLine struct {
		fixes []held
		named bool
	}
)

// confine begins the range of each fix at the lowest epoch of its line where
// the line's epochs are its own. Oracle publishes some packages in
// repositories beside the release's own, as the KVM utilities, at epochs the
// release's own builds never take, and a fix there states only that the
// package is below it, which every build of a lower epoch is; a build of the
// release's own is not of that line and is not judged by it. A line whose
// epochs another line of the package also takes is left as it is, as is a
// line of epoch 0, which begins where every range does.
func confine(advisories []advisory) {
	byPackage := map[string][]held{}
	for i, a := range advisories {
		for j, f := range a.Fixes {
			byPackage[f.Package] = append(byPackage[f.Package], held{advisory: i, fix: j, epoch: f.epochNumber()})
		}
	}
	for _, fixes := range byPackage {
		lines := linesOf(advisories, fixes)
		for i, l := range lines {
			lowest, apart := l.apart(lines, i)
			if !apart {
				continue
			}
			for _, h := range l.fixes {
				advisories[h.advisory].Fixes[h.fix].FromEpoch = strconv.FormatUint(lowest, 10)
			}
		}
	}
}

// linesOf are the lines of one package's fixes: fixes whose advisories share
// a repository are of one line, and a fix whose advisory names none is a
// line alone, in the order of their first fix.
func linesOf(advisories []advisory, fixes []held) []repoLine {
	parent := make([]int, len(fixes))
	for i := range parent {
		parent[i] = i
	}
	root := func(i int) int {
		for parent[i] != i {
			parent[i] = parent[parent[i]]
			i = parent[i]
		}
		return i
	}
	first := map[string]int{}
	for i, h := range fixes {
		for _, r := range advisories[h.advisory].repositories {
			if j, seen := first[r]; seen {
				parent[root(i)] = root(j)
			} else {
				first[r] = i
			}
		}
	}
	at := map[int]int{}
	var lines []repoLine
	for i, h := range fixes {
		r := root(i)
		n, seen := at[r]
		if !seen {
			n = len(lines)
			at[r] = n
			lines = append(lines, repoLine{named: len(advisories[h.advisory].repositories) > 0})
		}
		lines[n].fixes = append(lines[n].fixes, h)
	}
	return lines
}

// apart is the lowest epoch of lines[i], which is l, where l names a
// repository, the package has another line, no other line takes an epoch l
// takes, and that epoch is above 0.
func (l repoLine) apart(lines []repoLine, i int) (uint64, bool) {
	if !l.named || len(lines) < 2 {
		return 0, false
	}
	lowest := l.fixes[0].epoch
	for _, h := range l.fixes {
		lowest = min(lowest, h.epoch)
	}
	for j, other := range lines {
		if j != i && slices.ContainsFunc(other.fixes, func(o held) bool {
			return slices.ContainsFunc(l.fixes, func(h held) bool { return h.epoch == o.epoch })
		}) {
			return 0, false
		}
	}
	return lowest, lowest > 0
}
