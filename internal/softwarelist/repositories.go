// internal/softwarelist/repositories.go

package softwarelist

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
)

// aptTargets asks apt-get for the index targets of the sources APT holds the
// release data of, one a line: whether a target is of binary (deb) or source
// (deb-src) packages, the repository's address, its suite, the component,
// and the file and line of the entry that configures it, as apt-get(8)'s
// indextargets names them. APT resolves its own
// configuration, both its one-line and its deb822 files, which entries are
// enabled, and which files it reads. A source configured whose data APT does
// not hold, never fetched or no longer fetched, as one a lapsed subscription
// gives, is not listed, so what is stated is what APT can install from.
var aptTargets = []string{"indextargets", "--format", "$(TARGET_OF)\t$(REPO_URI)\t$(RELEASE)\t$(COMPONENT)\t$(SOURCESENTRY)"}

// targetFields is how many fields aptTargets asks for a line, noComponent
// the component's placeholder, which apt-get leaves as it is for a target
// that has no component, and noEntry the entry's, which an apt-get that does
// not name a target's entry leaves as it is.
const (
	targetFields = 5
	noComponent  = "$(COMPONENT)"
	noEntry      = "$(SOURCESENTRY)"
)

// The logins a repository's address may hold, as a report names what it does
// not show.
const (
	LoginPassword = "a password"
	LoginUser     = "a user name"
)

// Repository is a repository APT installs binary packages from: its address,
// its suite, and its components, as the host's APT configuration names them.
// A flat repository, which sources.list(5) names by an exact path with no
// components, has neither suite nor component. URI never holds a login: one
// the configuration writes in the address is left out of it, Login says
// which it held, a password or a user name alone, and ConfiguredAt the file
// and line of each entry that writes one, where apt-get names them, so a
// report says a login is stored there and where without showing it.
type Repository struct {
	URI          string   `json:"uri" yaml:"uri"`
	Suite        string   `json:"suite,omitempty" yaml:"suite,omitempty"`
	Components   []string `json:"components,omitempty" yaml:"components,omitempty"`
	Login        string   `json:"login,omitempty" yaml:"login,omitempty"`
	ConfiguredAt []string `json:"configured_at,omitempty" yaml:"configured_at,omitempty"`
}

// String is the repository as a report of the system states it: its address,
// then its suite and its components where it has them, then, where its
// address held a login, that it holds one, which is not shown, and where it
// is configured.
func (r Repository) String() string {
	parts := []string{r.URI}
	if r.Suite != "" {
		parts = append(parts, r.Suite)
	}
	stated := strings.Join(append(parts, r.Components...), " ")
	if r.Login == "" {
		return stated
	}
	stated += "; its address holds " + r.Login + ", not shown"
	if len(r.ConfiguredAt) > 0 {
		stated += ", configured at " + strings.Join(r.ConfiguredAt, ", ")
	}
	return stated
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
// suite and no component is a flat repository's. An address is kept without
// the login it holds, which the repository says it held, with the entry that
// configures it. A line of any other form, as a component with no suite, is
// refused, and no refusal states what the line held, which may be a login.
func parseTargets(output string) ([]Repository, error) {
	var repos []Repository
	for line := range strings.Lines(output) {
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			continue
		}
		t, err := targetOf(line)
		if err != nil {
			return nil, err
		}
		if t.kind != "deb" {
			continue
		}
		at := slices.IndexFunc(repos, func(r Repository) bool { return r.URI == t.address && r.Suite == t.suite })
		if at < 0 {
			repos = append(repos, Repository{URI: t.address, Suite: t.suite})
			at = len(repos) - 1
		}
		repos[at].take(t)
	}
	for i := range repos {
		slices.Sort(repos[i].Components)
		slices.Sort(repos[i].ConfiguredAt)
	}
	slices.SortFunc(repos, func(a, b Repository) int {
		return cmp.Or(strings.Compare(a.URI, b.URI), strings.Compare(a.Suite, b.Suite))
	})
	return repos, nil
}

// target is one line of apt-get's index targets: the kind of packages it is
// of, the repository's address without the login it held, its suite and
// component, empty where it has none, which login the address held, and the
// entry that configures it, empty where apt-get names none.
type target struct {
	kind, address, suite, component, login, entry string
}

// targetOf reads line as aptTargets asks for a target.
func targetOf(line string) (target, error) {
	fields := strings.SplitN(line, "\t", targetFields)
	if len(fields) != targetFields {
		return target{}, fmt.Errorf("apt-get indextargets gave a line of %d fields, where a target's kind, address, suite, component, and entry are %d", len(fields), targetFields)
	}
	t := target{kind: fields[0], suite: fields[2], component: fields[3], entry: fields[4]}
	if t.component == noComponent {
		t.component = ""
	}
	if t.entry == noEntry {
		t.entry = ""
	}
	if t.suite == "" && t.component != "" {
		return target{}, errors.New("apt-get indextargets gave a target with a component and no suite")
	}
	var err error
	t.address, t.login, err = withoutLogin(fields[1])
	return t, err
}

// take adds to r what t, a target of it, states: its component, and, where
// its address held a login, which, a password before a user name alone, and
// the entry that configures it.
func (r *Repository) take(t target) {
	if t.component != "" && !slices.Contains(r.Components, t.component) {
		r.Components = append(r.Components, t.component)
	}
	if t.login == "" {
		return
	}
	if r.Login != LoginPassword {
		r.Login = t.login
	}
	if t.entry != "" && !slices.Contains(r.ConfiguredAt, t.entry) {
		r.ConfiguredAt = append(r.ConfiguredAt, t.entry)
	}
}

// withoutLogin is address, a repository's as apt-get gives it, without the
// user and password its configuration may write in it, and which of them it
// held, or none. An address with no login is given as it is. One that is
// empty or cannot be read as an address is refused without being stated,
// since what cannot be read cannot be shown to hold no login.
func withoutLogin(address string) (string, string, error) {
	if address == "" {
		return "", "", errors.New("apt-get indextargets gave a target with no address")
	}
	u, err := url.Parse(address)
	if err != nil {
		return "", "", errors.New("apt-get indextargets gave a target whose address cannot be read as one")
	}
	if u.User == nil {
		return address, "", nil
	}
	login := LoginUser
	if _, has := u.User.Password(); has {
		login = LoginPassword
	}
	u.User = nil
	return u.String(), login, nil
}
