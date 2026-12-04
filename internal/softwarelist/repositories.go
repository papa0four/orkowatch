// internal/softwarelist/repositories.go

package softwarelist

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"
)

// aptTargets asks apt-get for the index targets of the sources APT holds the
// release data of, one a line: whether a target is of binary (deb) or source
// (deb-src) packages, the repository's address, its suite, and the
// component, as apt-get(8)'s indextargets names them. APT resolves its own
// configuration, both its one-line and its deb822 files, which entries are
// enabled, and which files it reads. A source configured whose data APT does
// not hold, never fetched or no longer fetched, as one a lapsed subscription
// gives, is not listed, so what is stated is what APT can install from.
var aptTargets = []string{"indextargets", "--format", "$(TARGET_OF)\t$(REPO_URI)\t$(RELEASE)\t$(COMPONENT)"}

// targetFields is how many fields aptTargets asks for a line, and
// noComponent the component's placeholder, which apt-get leaves as it is for
// a target that has no component.
const (
	targetFields = 4
	noComponent  = "$(COMPONENT)"
)

// Repository is a repository APT installs binary packages from: its address,
// its suite, and its components, as the host's APT configuration names them.
// A flat repository, which sources.list(5) names by an exact path with no
// components, has neither suite nor component.
type Repository struct {
	URI        string   `json:"uri" yaml:"uri"`
	Suite      string   `json:"suite,omitempty" yaml:"suite,omitempty"`
	Components []string `json:"components,omitempty" yaml:"components,omitempty"`
}

// String is the repository as a report of the system states it: its address,
// then its suite and its components where it has them.
func (r Repository) String() string {
	parts := []string{r.URI}
	if r.Suite != "" {
		parts = append(parts, r.Suite)
	}
	return strings.Join(append(parts, r.Components...), " ")
}

// Repositories asks APT which repositories it can install binary packages
// from: those whose data it holds, as apt-get update fetched it. It reports
// APT absent when apt-get is not on the host, as a host of another package
// manager.
func Repositories(ctx context.Context) ([]Repository, bool, error) {
	output, present, err := ask(ctx, "apt-get", aptTargets...)
	if err != nil || !present {
		return nil, present, err
	}
	repos, err := parseTargets(string(output))
	return repos, true, err
}

// parseTargets reads apt-get's index targets as aptTargets asks for them:
// each binary target's repository once, with each of its components once,
// in order of address and suite, components in order. A source target
// names no package that is installed and is passed over. A target with no
// suite and no component is a flat repository's. A line of any other form,
// as a component with no suite, is refused.
func parseTargets(output string) ([]Repository, error) {
	var repos []Repository
	for line := range strings.Lines(output) {
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			continue
		}
		fields := strings.Split(line, "\t")
		if len(fields) == targetFields && fields[3] == noComponent {
			fields[3] = ""
		}
		if len(fields) != targetFields || fields[1] == "" || (fields[2] == "" && fields[3] != "") {
			return nil, fmt.Errorf("apt-get indextargets gave %q, not a target's kind, address, suite, and component", line)
		}
		if fields[0] != "deb" {
			continue
		}
		at := slices.IndexFunc(repos, func(r Repository) bool { return r.URI == fields[1] && r.Suite == fields[2] })
		if at < 0 {
			repos = append(repos, Repository{URI: fields[1], Suite: fields[2]})
			at = len(repos) - 1
		}
		if component := fields[3]; component != "" && !slices.Contains(repos[at].Components, component) {
			repos[at].Components = append(repos[at].Components, component)
		}
	}
	for i := range repos {
		slices.Sort(repos[i].Components)
	}
	slices.SortFunc(repos, func(a, b Repository) int {
		return cmp.Or(strings.Compare(a.URI, b.URI), strings.Compare(a.Suite, b.Suite))
	})
	return repos, nil
}
