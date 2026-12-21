// cmd/commands/refresh_browser.go

package cmd

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"time"

	"github.com/papa0four/orkowatch/cmd/commands/delivery"
	"github.com/papa0four/orkowatch/cmd/commands/held"
	"github.com/papa0four/orkowatch/cmd/commands/matching"
	"github.com/papa0four/orkowatch/cmd/commands/refresh"
	"github.com/papa0four/orkowatch/internal/osfingerprint"
	"github.com/papa0four/orkowatch/internal/render"
	"github.com/papa0four/orkowatch/internal/tui"
)

// liveRun is what the refresh of a live run's browser matches again: the
// run's result, and how its report is titled, filtered, and encoded.
type liveRun struct {
	matching matching.Matching
	result   *ScanResult
	title    string
	severity string
	out      *delivery.Flags
}

// liveRefreshFor is the refresh the browser of result offers, or nil when
// what result's modules collected was matched against no dataset, as on a
// host no dataset covers whose snaps none judges, or a run that collected
// neither a system nor an inventory. run is the run's own data, which says
// what an elevated run is to do instead.
func liveRefreshFor(data *dataCmd, m matching.Matching, run *held.Run, result *ScanResult, title, minSeverity string, out *delivery.Flags) tui.Refresher {
	if offered, _ := newLiveRefresh(data, m, run, result, title, minSeverity, out); offered != nil {
		return offered
	}
	return nil
}

// newLiveRefresh is liveRefreshFor's refresh with the run it matches again.
func newLiveRefresh(data *dataCmd, m matching.Matching, run *held.Run, result *ScanResult, title, minSeverity string, out *delivery.Flags) (*refresh.Browser, *liveRun) {
	live := &liveRun{matching: m, result: result, title: title, severity: minSeverity, out: out}
	host := func() (*osfingerprint.OSInfo, error) {
		if live.result.OSInfo != nil {
			return live.result.OSInfo, nil
		}
		return data.host()
	}
	if !m.Refreshed(result.Vulns, host) {
		return nil, nil
	}
	offered := data.browser(run)
	offered.Host, offered.Rematch = host, live.rematch
	return offered, live
}

// rematch is the report of the run matched again against what data reads,
// with the support of the release stated again when the run fingerprinted
// the host, and the audit recounted from the catalog when the audit ran. The
// run's result is copied, not changed; the copy is what a later r matches
// again.
func (l *liveRun) rematch(ctx context.Context, data *held.Run, host *osfingerprint.OSInfo) (tui.Report, error) {
	result := *l.result
	result.Modules = slices.Clone(l.result.Modules)
	if l.result.OSInfo != nil {
		system := *l.result.OSInfo
		system.Support = data.Support(ctx, &system)
		result.OSInfo = &system
	}
	matchWith(ctx, l.matching, data, &result)
	if l.result.SecurityAudit != nil {
		recounted := *l.result.SecurityAudit
		recounted.MarkExploited(data.Exploited(ctx, host))
		result.SecurityAudit = &recounted
	}
	r := allReport{title: l.title, minSeverity: l.severity, result: &result}
	payload, err := l.out.Payload(r)
	if err != nil {
		return tui.Report{}, err
	}
	l.result = &result
	return r.Browse(string(payload)), nil
}

// savedRun is what the refresh of a saved report's browser matches again: the
// report as its file holds it, the file's path, and the format its full
// report is shown in. The file is never written.
type savedRun struct {
	matching matching.Matching
	all      allResult
	path     string
	view     delivery.Format
	now      func() time.Time
}

// savedMatchedTime is how the banner of a saved report matched again says
// when it was.
const savedMatchedTime = "2006-01-02 15:04 UTC"

// savedRefreshFor is the refresh the browser of the saved report all offers,
// or nil when its match was made against no dataset a refresh fetches. Which
// host the report came from is judged by the dataset and release it was
// matched against, which a report of owatch software alone, with no system
// section, names too.
func savedRefreshFor(data *dataCmd, m matching.Matching, run *held.Run, path string, all allResult, view delivery.Format) tui.Refresher {
	if !m.Refreshed(all.Vulns, data.host) {
		return nil
	}
	saved := &savedRun{matching: m, all: all, path: path, view: view, now: data.now}
	offered := data.browser(run)
	offered.Host, offered.Check, offered.Rematch = data.host, saved.check, saved.rematch
	return offered
}

// check refuses a report this host cannot match again: one taken on a host
// of another architecture, whose snaps' files this host's file lists do not
// name; one whose own packages were matched against no dataset, where this
// host's are matched against one, which would judge them; and one matched
// against another dataset or release than this host's packages are, since
// this host's store holds its own release's records, which importing
// another's would replace.
func (s *savedRun) check(host *osfingerprint.OSInfo) error {
	if taken := s.architecture(); taken != "" && taken != host.Architecture {
		return refused("This report was taken on a host of %s and this host is of %s, so the report can be matched again only on a host of %s: open it there with owatch browse",
			taken, host.Architecture, taken)
	}
	of := matching.Collects{System: s.all.System != nil, Packages: s.all.Software != nil}
	id, release, err := s.matching.Release(host, of, s.all.Vulns.ID)
	if s.all.Vulns.ID == "" {
		if id != "" {
			return refused("This report's own packages were matched against no dataset; this host's are matched against %s, so the report can be matched again only on a host no dataset covers: open it there with owatch browse", id)
		}
		return nil
	}
	version, verr := s.release(of)
	if verr != nil {
		return verr
	}
	saved := s.all.Vulns.ID + " " + version
	if err != nil {
		return refused("This report was matched against %s, and %s, so the report can be matched again only on a host of %s: open it there with owatch browse",
			saved, err, version)
	}
	if id != s.all.Vulns.ID || release != version {
		return refused("This report was matched against %s; this host's packages are matched against %s %s, so the report can be matched again only on a host of %s: open it there with owatch browse",
			saved, id, release, version)
	}
	return nil
}

// refused is a refusal of check, made printable, since it holds what the
// report's file says.
func refused(format string, a ...any) error {
	return errors.New(render.HostText(fmt.Sprintf(format, a...)))
}

// architecture is the architecture of the host the report was taken on, as
// its system section names it or, where it has none, its audit's, and none
// where neither does.
func (s *savedRun) architecture() string {
	switch {
	case s.all.System != nil:
		return s.all.System.Architecture
	case s.all.Security != nil && s.all.Security.SystemInfo != nil:
		return s.all.Security.SystemInfo.Architecture
	}
	return ""
}

// release is the release of the dataset the report's match names: the one
// the match states, or, where the dataset was not read and the match states
// none, the one the system the report names is matched against. A report
// that names no system then says nothing of its release.
func (s *savedRun) release(of matching.Collects) (string, error) {
	if s.all.Vulns.Version != "" {
		return s.all.Vulns.Version, nil
	}
	system := s.system()
	if system == nil {
		return "", refused("This report's match names %s, which was not read, and the report names no system to tell its release by, so it cannot be matched again: run the command that wrote it again", s.all.Vulns.ID)
	}
	_, release, err := s.matching.Release(system, of, s.all.Vulns.ID)
	if err != nil {
		return "", refused("This report's match names %s, which was not read, and the release of the system it names is not known: %s", s.all.Vulns.ID, err)
	}
	return release, nil
}

// system is the system the report names, whose units a match of it again
// judges, so the report is judged as it was taken and not as this host runs
// now, or nil when it holds no system section, as a report of owatch
// software alone does not, whose packages alone are then matched.
func (s *savedRun) system() *osfingerprint.OSInfo {
	if s.all.System == nil {
		return nil
	}
	return s.all.System.Host()
}

// rematch is what the report holds, the system it names and its saved
// inventory, each where it holds one, matched again against what data reads,
// with the support of the system's release stated again and the audit
// recounted from the catalog, the packages inside snaps that install what
// its conditions rest on named again, and the audit associated with the
// match when the report holds one, titled to say the screen was matched again
// and the file is unchanged. The report as read is copied, not changed; the
// copy is what a later r matches again.
func (s *savedRun) rematch(ctx context.Context, data *held.Run, host *osfingerprint.OSInfo) (tui.Report, error) {
	all := s.all
	what := matching.Judged{System: s.system()}
	if s.all.Software != nil {
		what.Packages, what.Inventoried = s.all.Software.Packages, true
	}
	if what.System != nil {
		system := *s.all.System
		system.Support = data.Support(ctx, what.System)
		all.System = &system
		what.System = system.Host()
	}
	all.Vulns = s.matching.Match(ctx, data, host, what)
	all.Modules = withMatchRow(slices.Clone(s.all.Modules), all.Vulns)
	if s.all.Security != nil {
		recounted := s.all.Security.Recounted(data.Exploited(ctx, host))
		all.Security = &recounted
		s.matching.SnapFiles(ctx, data, host, what, recounted.SnapFiles(), all.Vulns)
	}
	all = all.associated()
	title := fmt.Sprintf("owatch browse  %s, matched again %s; the file is unchanged",
		filepath.Base(s.path), s.now().UTC().Format(savedMatchedTime))
	report, err := allBrowserReport(title, s.view, all)
	if err != nil {
		return tui.Report{}, err
	}
	s.all = all
	return report, nil
}
