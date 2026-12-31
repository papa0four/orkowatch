// cmd/commands/refresh_browser.go

package cmd

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"

	"github.com/papa0four/orkowatch/cmd/commands/delivery"
	"github.com/papa0four/orkowatch/cmd/commands/held"
	"github.com/papa0four/orkowatch/cmd/commands/matching"
	"github.com/papa0four/orkowatch/cmd/commands/refresh"
	"github.com/papa0four/orkowatch/cmd/commands/security"
	"github.com/papa0four/orkowatch/internal/osfingerprint"
	"github.com/papa0four/orkowatch/internal/render"
	"github.com/papa0four/orkowatch/internal/selection"
	"github.com/papa0four/orkowatch/internal/tui"
)

// allRun is what the browser's r matches again of a report of owatch all,
// or of a command that runs one of its modules: the report's projection, as
// a live run projects it and a saved report holds it, the host it is matched
// on, how it is titled, the format its full report is shown in, and the
// refresh it is matched again through, with nothing yet to match. A saved
// report's file is never written.
type allRun struct {
	matching matching.Matching
	all      allResult
	host     func(context.Context) (*osfingerprint.OSInfo, error)
	title    func() string
	format   delivery.Format
	on       refresh.Browser
}

// liveRefreshFor is the refresh the browser of result offers, through on,
// or nil when its match was made against no dataset a refresh fetches. run
// is the run's own data, which says what an elevated run is to do instead.
func liveRefreshFor(ctx context.Context, on refresh.Browser, m matching.Matching, run *held.Run, result *ScanResult, title, minSeverity string, out *delivery.Flags) tui.Refresher {
	live := liveRun(on, m, result, title, minSeverity, out.Format())
	if !live.offered(ctx) {
		return nil
	}
	return live.browser(run)
}

// liveRun is what r matches again of a run's result: its projection, on the
// host the run fingerprinted, or this host as m identifies it where the run
// fingerprinted none, titled as the run's report is.
func liveRun(on refresh.Browser, m matching.Matching, result *ScanResult, title, minSeverity string, format delivery.Format) *allRun {
	host := func(ctx context.Context) (*osfingerprint.OSInfo, error) {
		if result.OSInfo != nil {
			return result.OSInfo, nil
		}
		return m.Host(ctx)
	}
	return &allRun{matching: m, all: toAllResult(result, minSeverity), host: host, title: func() string { return title }, format: format, on: on}
}

// savedMatchedTime is how the banner of a saved report matched again says
// when it was.
const savedMatchedTime = "2006-01-02 15:04 UTC"

// savedRefreshFor is the refresh the browser of the saved report all offers,
// through on, or nil when its match was made against no dataset a refresh
// fetches. Which host the report came from is judged by the dataset and
// release it was matched against, which a report of owatch software alone,
// with no system section, names too.
func savedRefreshFor(ctx context.Context, on refresh.Browser, m matching.Matching, run *held.Run, path string, all allResult, view delivery.Format) tui.Refresher {
	saved := savedRun(on, m, path, all, view)
	if !saved.offered(ctx) {
		return nil
	}
	offered := saved.browser(run)
	offered.Check = saved.check
	return offered
}

// savedRun is what r matches again of the saved report all, read from path:
// on this host as m identifies it, titled to say the screen was matched again
// and the file is unchanged.
func savedRun(on refresh.Browser, m matching.Matching, path string, all allResult, view delivery.Format) *allRun {
	title := func() string {
		return fmt.Sprintf("owatch browse  %s, matched again %s; the file is unchanged",
			filepath.Base(path), on.Planner.Now().UTC().Format(savedMatchedTime))
	}
	return &allRun{matching: m, all: all, host: m.Host, title: title, format: view, on: on}
}

// offered reports whether r's match was made against a dataset a refresh
// fetches.
func (r *allRun) offered(ctx context.Context) bool {
	return r.matching.Refreshed(r.all.Vulns, func() (*osfingerprint.OSInfo, error) { return r.host(ctx) })
}

// browser is the refresh that matches r again, of a report whose run read
// its datasets through run.
func (r *allRun) browser(run *held.Run) *refresh.Browser {
	offered := r.on
	offered.Run, offered.Host, offered.Rematch = run, r.host, r.rematch
	return &offered
}

// rematch is the report matched again as security.Matched.Again states, with
// the match's row saying what it found. The report is copied, not changed;
// the copy is what a later r matches again.
func (r *allRun) rematch(ctx context.Context, data *held.Run, host *osfingerprint.OSInfo) (tui.Report, error) {
	again := r.matched().Again(ctx, r.matching, data, host)
	all := r.all
	all.System, all.Security, all.Vulns = again.System, again.Audit, again.Vulns
	all.Modules = withMatchRow(slices.Clone(r.all.Modules), all.Vulns)
	report, err := allBrowserReport(r.title(), r.format, all)
	if err != nil {
		return tui.Report{}, err
	}
	r.all = all
	return report, nil
}

// matched is what of r's report a match judges and what it is shown with:
// its system section, the packages of an inventory its run read to the end,
// its audit, and its match.
func (r *allRun) matched() security.Matched {
	m := security.Matched{System: r.all.System, Inventoried: r.inventoried(), Audit: r.all.Security, Vulns: r.all.Vulns}
	if r.all.Software != nil {
		m.Packages = r.all.Software.Packages
	}
	return m
}

// inventoried reports whether r's run read the inventory to its end, which
// its module row records for an inventory of no packages as of some.
func (r *allRun) inventoried() bool {
	return ranToEnd(r.all.Modules, selection.NameSoftware)
}

// check refuses a report this host cannot match again: one that names another
// architecture as its host's, whose snaps' files this host's file lists do
// not name, where one that names none has no such files to name; one whose own packages were matched against no dataset, where this
// host's are matched against one, which would judge them; and one matched
// against another dataset or release than this host's packages are, since
// this host's store holds its own release's records, which importing
// another's would replace.
func (r *allRun) check(host *osfingerprint.OSInfo) error {
	if taken := r.architecture(); taken != "" && taken != host.Architecture {
		return refused("This report was taken on a host of %s and this host is of %s, so the report can be matched again only on a host of %s: open it there with owatch browse",
			taken, host.Architecture, taken)
	}
	of := matching.Collects{System: r.all.System != nil, Packages: r.inventoried()}
	id, release, err := r.matching.Release(host, of, r.all.Vulns.ID)
	if r.all.Vulns.ID == "" {
		if id != "" {
			return refused("This report's own packages were matched against no dataset; this host's are matched against %s, so the report can be matched again only on a host no dataset covers: open it there with owatch browse", id)
		}
		return nil
	}
	version, verr := r.release(of)
	if verr != nil {
		return verr
	}
	saved := r.all.Vulns.ID + " " + version
	if err != nil {
		return refused("This report was matched against %s, and %s, so the report can be matched again only on a host of %s: open it there with owatch browse",
			saved, err, version)
	}
	if id != r.all.Vulns.ID || release != version {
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
func (r *allRun) architecture() string {
	switch {
	case r.all.System != nil:
		return r.all.System.Architecture
	case r.all.Security != nil && r.all.Security.SystemInfo != nil:
		return r.all.Security.SystemInfo.Architecture
	}
	return ""
}

// release is the release of the dataset the report's match names: the one
// the match states, or, where the dataset was not read and the match states
// none, the one the system the report names is matched against. A report
// that names no system then says nothing of its release.
func (r *allRun) release(of matching.Collects) (string, error) {
	if r.all.Vulns.Version != "" {
		return r.all.Vulns.Version, nil
	}
	if r.all.System == nil {
		return "", refused("This report's match names %s, which was not read, and the report names no system to tell its release by, so it cannot be matched again: run the command that wrote it again", r.all.Vulns.ID)
	}
	_, release, err := r.matching.Release(r.all.System.Host(), of, r.all.Vulns.ID)
	if err != nil {
		return "", refused("This report's match names %s, which was not read, and the release of the system it names is not known: %s", r.all.Vulns.ID, err)
	}
	return release, nil
}
