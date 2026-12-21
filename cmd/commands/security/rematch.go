// cmd/commands/security/rematch.go

package security

import (
	"context"
	"io"

	"github.com/papa0four/orkowatch/cmd/commands/delivery"
	"github.com/papa0four/orkowatch/cmd/commands/held"
	"github.com/papa0four/orkowatch/cmd/commands/matching"
	"github.com/papa0four/orkowatch/internal/association"
	"github.com/papa0four/orkowatch/internal/osfingerprint"
	"github.com/papa0four/orkowatch/internal/security/audit"
	"github.com/papa0four/orkowatch/internal/softwarelist"
	"github.com/papa0four/orkowatch/internal/tui"
	"github.com/papa0four/orkowatch/internal/vulnmatch"
)

// Matched is what a report holds that the browser's r matches again, as its
// projection holds it, which is all a saved report has: the system the match
// judges, nil where the run collected none; the packages it judges, with
// whether the run inventoried them; the audit, nil where none ran; the
// match; and why the run could not read the packages, which the audit
// states. Every command's r matches its report again through Again, so none
// does it differently.
type Matched struct {
	System          *osfingerprint.SystemView
	Packages        []softwarelist.SoftwareEntry
	Inventoried     bool
	Audit           *audit.View
	Vulns           *vulnmatch.View
	PackagesNotRead string
}

// Again is m matched again on host against what data reads: the support of
// the release of each system m holds, its own and its audit's, stated again,
// its system and packages matched, the audit's counts of known-exploited
// vulnerabilities recounted from the catalog, the packages inside snaps that
// install what its conditions rest on named, and the audit associated with
// the new match. m is copied, not changed; no check runs again.
func (m Matched) Again(ctx context.Context, with matching.Matching, data *held.Run, host *osfingerprint.OSInfo) Matched {
	m.System = supported(ctx, data, m.System)
	judged := matching.Judged{Packages: m.Packages, Inventoried: m.Inventoried}
	if m.System != nil {
		judged.System = m.System.Host()
	}
	m.Vulns = with.Match(ctx, data, host, judged)
	if m.Audit == nil {
		return m
	}
	recounted := m.Audit.Recounted(data.Exploited(ctx, host))
	recounted.SystemInfo = supported(ctx, data, recounted.SystemInfo)
	with.SnapFiles(ctx, data, host, judged, recounted.SnapFiles(), m.Vulns)
	audited, matched := association.Associate(recounted, *m.Vulns)
	audited.Associated.PackagesNotRead = m.PackagesNotRead
	m.Audit, m.Vulns = &audited, &matched
	return m
}

// supported is a copy of system with the support of its release stated as
// data's datasets state it, or nil for none.
func supported(ctx context.Context, data *held.Run, system *osfingerprint.SystemView) *osfingerprint.SystemView {
	if system == nil {
		return nil
	}
	stated := *system
	stated.Support = data.Support(ctx, system.Host())
	return &stated
}

// auditRun is what owatch audit's r matches again: the report's audit and
// match, the format its full report is shown in, and how it is titled.
type auditRun struct {
	matching matching.Matching
	matched  Matched
	title    string
	format   delivery.Format
}

// rematch is the report matched again as Again states, which a later r
// matches again in turn.
func (a *auditRun) rematch(ctx context.Context, data *held.Run, host *osfingerprint.OSInfo) (tui.Report, error) {
	again := a.matched.Again(ctx, a.matching, data, host)
	report, err := AuditBrowserReport(a.title, a.format, *again.Audit)
	if err != nil {
		return tui.Report{}, err
	}
	a.matched = again
	return report, nil
}

// AuditBrowserReport is what the browser shows of the audit report v, titled
// title, with its full report in format: a run's matched again, and a saved
// one's as the file was read.
func AuditBrowserReport(title string, format delivery.Format, v audit.View) (tui.Report, error) {
	text, err := delivery.Render(auditProjection(v), format)
	if err != nil {
		return tui.Report{}, err
	}
	return BrowserReport(AuditSource(title, v, string(text))), nil
}

// auditProjection is an audit report as its projection holds it, rendered as
// a run's is.
type auditProjection audit.View

// View is the projection.
func (a auditProjection) View() any { return audit.View(a) }

// WriteText renders the projection as the audit's text.
func (a auditProjection) WriteText(w io.Writer) error { return WriteAuditText(w, audit.View(a)) }
