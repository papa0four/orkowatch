// cmd/commands/security/security.go

// Package security implements the owatch audit command, which runs the
// configuration security checks, matches the host's software against the
// vulnerability data held for it, and delivers the result: in the results
// browser, which can refresh that data and match again, as text, JSON, or
// YAML, or in a generated report file. It also builds the browser's report
// for the commands that show an audit beside what else they collected.
package security

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/papa0four/orkowatch/cmd/commands/cliargs"
	"github.com/papa0four/orkowatch/cmd/commands/delivery"
	"github.com/papa0four/orkowatch/cmd/commands/held"
	"github.com/papa0four/orkowatch/cmd/commands/matching"
	"github.com/papa0four/orkowatch/cmd/commands/refresh"
	"github.com/papa0four/orkowatch/internal/association"
	"github.com/papa0four/orkowatch/internal/dataset"
	"github.com/papa0four/orkowatch/internal/elevation"
	"github.com/papa0four/orkowatch/internal/osfingerprint"
	"github.com/papa0four/orkowatch/internal/render"
	"github.com/papa0four/orkowatch/internal/security/audit"
	"github.com/papa0four/orkowatch/internal/security/finding"
	"github.com/papa0four/orkowatch/internal/selection"
	"github.com/papa0four/orkowatch/internal/treewalk"
	"github.com/papa0four/orkowatch/internal/tui"
	"github.com/papa0four/orkowatch/internal/vulnmatch"
)

type (
	// AuditFlags holds the audit configuration one invocation parsed. The audit
	// command binds to it, and all attaches the same surface rather than retyping
	// it, so the two cannot drift.
	AuditFlags struct {
		skipChecks  []string
		minSeverity string
		yes         bool

		// skipMask is the resolved exclusion set, computed once in Resolve
		// from skipChecks.
		skipMask selection.CheckMask
	}

	// auditCmd holds one invocation's flag state. Cobra binds flags directly into
	// these fields, so the values a run needs are the values that run parsed.
	auditCmd struct {
		// Command flags
		verbose bool
		timeout time.Duration

		// Individual check flags
		checkSSH      bool
		checkFirewall bool
		checkUsers    bool

		// checkFilePerms is set by --fperms, given with a path or without.
		// scanRoot is the path it named, and empty for the whole system.
		checkFilePerms bool
		scanRoot       string

		// audit owns the configuration flags shared with the all command.
		audit *AuditFlags

		// out owns the output destination flags and the emission of the
		// finished report.
		out *delivery.Flags

		// installed is the run's one read of the host's inventory, and
		// matching what it is matched with, held here so a test gives its
		// own.
		installed matching.Inventory
		matching  matching.Matching

		// refresh is the results browser's refresh for this host, held
		// here so a test gives its own.
		refresh func() refresh.Browser
	}

	// auditReport adapts a finished audit result to delivery.Report. It pairs the
	// result with the command whose min-severity governs its projection, with
	// what the run installed from the operator's store, with the match of
	// the host its conditions are associated with, and with the run's data,
	// which the refresh its browser offers is built from when the browser
	// opens, since a report printed or written has no r.
	auditReport struct {
		c        *auditCmd
		result   *audit.Result
		operator *dataset.Operator

		// unelevated is the notice of a run that was not elevated.
		unelevated *elevation.Notice
		matched    hostMatch
		data       *held.Run
	}

	// hostMatch is the match of the host an audit command's run made: the
	// view of it, nil when none was made, what it judged, and why the run
	// read no inventory for it to judge, when it read none.
	hostMatch struct {
		view            *vulnmatch.View
		what            matching.Judged
		packagesNotRead string
	}
)

// BindAudit registers the audit configuration flags on cmd and returns the
// state they write into. Resolve must run before any accessor.
func BindAudit(cmd *cobra.Command) *AuditFlags {
	a := &AuditFlags{}

	cliargs.NameList(cmd, &a.skipChecks, "skip-checks",
		fmt.Sprintf("Audit checks to skip (comma-separated: %s)", selection.ValidNamesFor(selection.CategoryCheck)),
		selection.AcceptedNames(selection.CategoryCheck))
	cmd.Flags().StringVar(&a.minSeverity, "min-severity", finding.SeverityNone,
		fmt.Sprintf("Minimum severity level to report, judged on the severity on this host (%s)", finding.SeverityNames()))
	cmd.Flags().BoolVarP(&a.yes, "yes", "y", false,
		"Do not ask before a permissions check that scans the entire filesystem; a run whose datasets are not held still asks")
	return a
}

// Resolve validates the parsed values, resolves the skip set, and normalizes
// severity to its canonical form so every downstream consumer sees one shape.
// Skip-check names are validated before severity, which is the order both
// commands already report in.
func (a *AuditFlags) Resolve() error {
	if a == nil {
		return errors.New("audit flags were not bound to the command")
	}

	skipMask, err := selection.MaskFromNames(a.skipChecks, selection.CategoryCheck)
	if err != nil {
		return err
	}
	a.skipMask = skipMask

	normalized, ok := finding.NormalizeSeverity(a.minSeverity)
	if !ok {
		return fmt.Errorf("invalid min-severity: %s (valid: %s)", a.minSeverity, finding.SeverityNames())
	}
	a.minSeverity = normalized

	return nil
}

// MinSeverity returns the canonical severity floor Resolve settled on.
func (a *AuditFlags) MinSeverity() string {
	return a.minSeverity
}

// SkipMask returns the checks excluded by --skip-checks. Callers clear these
// bits from the set they would otherwise run.
func (a *AuditFlags) SkipMask() selection.CheckMask {
	return a.skipMask
}

// Unselected returns why each check outside mask is not run: named in
// --skip-checks, or left out by the flags that selected the others.
func (a *AuditFlags) Unselected(mask selection.CheckMask) map[string]string {
	reasons := make(map[string]string)
	for _, name := range selection.EnabledChecks(EveryCheck &^ mask) {
		reasons[name] = reasonNotSelected
	}
	for _, name := range selection.EnabledChecks(a.skipMask &^ mask) {
		reasons[name] = reasonSkipped
	}
	return reasons
}

// SkipChecks returns the raw --skip-checks values, for operator-facing output
// that echoes what was passed rather than what it resolved to.
func (a *AuditFlags) SkipChecks() []string {
	return a.skipChecks
}

// bareFlag is the value pflag passes a flag that was given none.
const bareFlag = "true"

// EveryCheck is the set of audit checks, which a run that selects none runs.
const EveryCheck = selection.CheckSSH | selection.CheckFirewall | selection.CheckUsers | selection.CheckPerms

// Why a check is not run, as the report gives it.
const (
	reasonSkipped     = "excluded by --skip-checks"
	reasonNotSelected = "not among the checks this run selected"
)

// defaultTimeout is how long an audit runs before it is canceled, when
// --timeout does not say.
const defaultTimeout = 10 * time.Minute

// NewCmd returns the security audit command.
func NewCmd() *cobra.Command {
	_, cmd := newAuditCmd()
	return cmd
}

// newAuditCmd returns the audit command with the state its flags write into.
func newAuditCmd() (*auditCmd, *cobra.Command) {
	c := &auditCmd{matching: matching.ForHost(), refresh: refresh.OnHost}

	cmd := &cobra.Command{
		Use:     "audit",
		Args:    c.validateArgs,
		Aliases: []string{"security_audit"},
		Short:   "Perform a security audit of the system",
		RunE:    c.runE,
		Long: `Perform a comprehensive security audit of the system.
This command checks various security aspects including:
- SSH configuration
- Firewall rules
- User accounts
- File permissions

You can run all checks or specify individual checks to run.

The audit reads CISA's Known Exploited Vulnerabilities catalog for its count of
known-exploited vulnerabilities in each finding's weakness class, and the
records of the host's release (lifecycle, and lifecycle-vendor where the
distribution publishes its own) for the support of the release, which closes
the system's lines of its report as owatch osinfo states it.

Ahead of its checks the audit reads the host's software inventory and matches
the system and the packages against the datasets owatch osinfo and owatch
software match them against. Under what each condition rests on, the report
lists the vulnerabilities found there, and no other: owatch all lists every
one. The report names the data matched against with what the match left out,
or why no match was made.

A condition that rests on a file inside a snap states the package inside the
snap that installs the file, with its version and the Ubuntu release it is of,
or why it is not known. The package is named from the file lists of that
release (ubuntu-contents), as the one package the lists say installs a file at
that path which the snap itself lists. The condition lists that package's
vulnerabilities, from the match of the packages inside the host's snaps, and
no other's; where the snap's packages were not judged, the report says so and
why beside the data matched against.

` + refresh.Help + `
No check is run again: each condition stands as the run found it, names again
the package inside a snap from the file lists then held, and lists again the
vulnerabilities in what it rests on. A saved report of owatch audit
holds no inventory to match again, so owatch browse offers no r on it; a saved
report of owatch all holds one.

` + tui.FoldHelp + `

` + held.AskHelp + `

` + held.ElevatedHelp,
		Example: `  # Run all security checks
  owatch audit

  # Show progress while checks run
  owatch audit -v

  # Run specific checks
  owatch audit --ssh
  owatch audit --fwall
  owatch audit --users

  # Run the permissions check alone: over the whole system, which is every
  # local filesystem, or on Windows every local volume; over a directory and
  # everything beneath it; or on one file
  owatch audit --fperms
  owatch audit --fperms /path/to/directory
  owatch audit --fperms /path/to/file

  # Skip checks; skipped checks are still reported, as notselected
  owatch audit --skip-checks ssh,firewall

  # Report findings whose severity on this host is HIGH or above
  owatch audit --min-severity HIGH

  # Scan the whole filesystem without being asked first
  owatch audit --yes

  # Print the report as text instead of opening the results browser
  owatch audit --plain

  # Run checks and save report to file
  owatch audit -o json --report-file /path/to/reports`,
	}

	cmd.Flags().BoolVarP(&c.verbose, "verbose", "v", false,
		"Add the live findings feed to the progress display, and write the audit's configuration, and a line for each task where the display is not drawn, to standard error")
	cliargs.Timeout(cmd, &c.timeout, defaultTimeout, "Maximum time to run the audit")
	cmd.Flags().BoolVar(&c.checkSSH, "ssh", false,
		"Run SSH configuration check")
	cmd.Flags().BoolVar(&c.checkFirewall, "fwall", false,
		"Run firewall configuration check")
	cmd.Flags().BoolVar(&c.checkUsers, "users", false,
		"Run user accounts check")
	cmd.Flags().BoolFunc("fperms",
		"Run file permissions check over the whole system (every local filesystem, on Windows every local volume), or over the directory or file that follows",
		c.selectFilePerms)

	c.audit = BindAudit(cmd)
	c.out = delivery.Bind(cmd)

	return c, cmd
}

// selectFilePerms receives --fperms. An optional value cannot also be taken
// from the next argument, so a bare flag selects the check and leaves its
// path, if one follows, to validateArgs; --fperms=path names it here.
func (c *auditCmd) selectFilePerms(value string) error {
	c.checkFilePerms = true
	switch value {
	case bareFlag:
	case "":
		return errors.New("requires a path after =")
	default:
		c.scanRoot = value
	}
	return nil
}

// validateArgs admits the one argument the command takes, the path that
// follows a bare --fperms, and keeps it as the scan root. Any other argument
// is refused with where a path goes, since a path is the one the command can
// take.
func (c *auditCmd) validateArgs(cmd *cobra.Command, args []string) error {
	switch {
	case len(args) == 0:
		return nil
	case !c.checkFilePerms:
		return fmt.Errorf("%w; a path to scan is given after --fperms", cliargs.None(cmd, args))
	case c.scanRoot != "":
		return fmt.Errorf("--fperms: one path is taken, and %q follows %q", args[0], c.scanRoot)
	case len(args) > 1:
		return fmt.Errorf("--fperms: one path is taken, and %q follows %q", args[1], args[0])
	case args[0] == "":
		return errors.New("--fperms: requires a path")
	}
	c.scanRoot = args[0]
	return nil
}

// buildMask composes a CheckMask from the active flag values. A check named in
// --skip-checks that the selection flags left out is refused, since skipping
// it cannot change the run and the operator meant something else.
func (c *auditCmd) buildMask() (selection.CheckMask, error) {
	mask := EveryCheck

	if c.checkSSH || c.checkFirewall || c.checkUsers || c.checkFilePerms {
		mask = 0
		if c.checkSSH {
			mask |= selection.CheckSSH
		}
		if c.checkFirewall {
			mask |= selection.CheckFirewall
		}
		if c.checkUsers {
			mask |= selection.CheckUsers
		}
		if c.checkFilePerms {
			mask |= selection.CheckPerms
		}
	}

	// With no selection flag every check is selected, so only a selection
	// can leave a skipped check outside it.
	if outside := c.audit.SkipMask() &^ mask; outside != 0 {
		flags := selection.CheckFlags(mask)
		for i, flag := range flags {
			flags[i] = "--" + flag
		}
		return 0, fmt.Errorf("--skip-checks names %s, not among the checks selected by %s",
			render.List(selection.EnabledChecks(outside)), render.List(flags))
	}

	mask &^= c.audit.SkipMask()

	if mask == 0 {
		return 0, errors.New("all available checks were skipped; at least one must run")
	}

	return mask, nil
}

func (c *auditCmd) validateFlags(cmd *cobra.Command) error {
	if err := c.out.Resolve(cmd); err != nil {
		return err
	}

	if err := c.audit.Resolve(); err != nil {
		return err
	}

	return c.validateScanRoot()
}

// runE is the audit command's entry point. Nothing in it differs by platform:
// the checkers behind RunAudit carry the build constraints.
func (c *auditCmd) runE(cmd *cobra.Command, _ []string) error {
	if err := c.validateFlags(cmd); err != nil {
		return err
	}

	mask, err := c.buildMask()
	if err != nil {
		return err
	}

	interactive := render.AtTerminal()
	data := held.ForHost()
	if err := data.Ask(cmd.Context(), c.reads, interactive, os.Stdin, os.Stderr); err != nil {
		return err
	}
	switch err := c.audit.ConfirmFullScan(mask, c.scanRoot, interactive, os.Stdin, os.Stderr); {
	case errors.Is(err, ErrScanDeclined):
		fmt.Fprintln(os.Stderr, "Scan canceled.")
		return nil
	case err != nil:
		return err
	}

	c.logVerboseConfig(mask)

	return c.runAuditWithTimeout(cmd, mask, data, interactive)
}

// validateScanRoot rejects a scan root that cannot be read, before any check
// starts. No scan root is the whole system, which the checker resolves. A
// path on a filesystem that has stopped answering is refused like one that is
// not there, since asking about it would otherwise wait without end.
func (c *auditCmd) validateScanRoot() error {
	if c.scanRoot == "" {
		return nil
	}
	err, answered := treewalk.Within(context.Background(), treewalk.ReadBound, func(func()) error {
		_, err := os.Stat(c.scanRoot)
		return err
	})
	switch {
	case !answered:
		return fmt.Errorf("--fperms: path did not answer within %s: %s", treewalk.ReadBound, c.scanRoot)
	case err != nil:
		return fmt.Errorf("--fperms: path is not accessible: %w", err)
	}
	return nil
}

// logVerboseConfig writes what a verbose run is about to do to standard error,
// so standard output holds the report alone.
func (c *auditCmd) logVerboseConfig(mask selection.CheckMask) {
	if !c.verbose || c.out.ToFile() {
		return
	}
	fmt.Fprintf(os.Stderr, "[*] Running security audit for OS: %s\n", runtime.GOOS)
	fmt.Fprintf(os.Stderr, "[*] Running checks: %s\n", strings.Join(selection.EnabledChecks(mask), ", "))
	fmt.Fprintf(os.Stderr, "[*] Output format: %s\n", c.out.Format())
	if skipped := c.audit.SkipChecks(); len(skipped) > 0 {
		fmt.Fprintf(os.Stderr, "[*] Skipped checks: %s\n", strings.Join(skipped, ", "))
	}
	fmt.Fprintf(os.Stderr, "[*] Minimum severity: %s\n", c.audit.minSeverity)
	fmt.Fprintf(os.Stderr, "[*] Timeout: %s\n", c.timeout)
	fmt.Fprintln(os.Stderr)
}

// runAuditWithTimeout executes the audit under a deadline, showing its
// progress while it runs. Cancellation propagates through RunAudit into
// checker exec and filesystem work, so on timeout or interrupt nothing owatch
// started is left running. Whatever finished is reported before the error
// that says the run was cut short, and whether it was is settled when the
// audit returns: the time the results browser then stays open is not the
// audit's. The host is matched first, and the checks run on the host that
// was matched; the match then names the packages inside snaps that install
// what the checks' conditions rest on. The audit reads its datasets through
// data, and the report states what opening the store installed. interactive
// is whether a person is at the terminal, which chooses the live display.
func (c *auditCmd) runAuditWithTimeout(cmd *cobra.Command, mask selection.CheckMask, data *held.Run, interactive bool) error {
	ctx, cancel := context.WithTimeout(cmd.Context(), c.timeout)
	defer cancel()

	var result *audit.Result
	var matched hostMatch
	ending, runErr := tui.Run(ctx, c.progressOptions(mask, interactive), func(ctx context.Context, reporter tui.Reporter) error {
		var host *osfingerprint.OSInfo
		host, matched = c.matchHost(ctx, data, reporter)
		auditor := audit.NewSecurityAuditor(audit.Options{
			Observer:       Observe(reporter),
			FilePermsPath:  c.scanRoot,
			Checks:         selection.EnabledChecks(mask),
			Unselected:     c.audit.Unselected(mask),
			HostInfo:       host,
			KnownExploited: ExploitedClasses(data),
		})
		var err error
		result, err = auditor.RunAudit(ctx)
		StateSupport(ctx, data, result)
		c.nameSnapFiles(ctx, data, result, matched)
		return err
	})
	if runErr != nil {
		return fmt.Errorf("audit failed: %w", runErr)
	}

	if err := c.outputResults(result, data, matched, mask); err != nil {
		return err
	}

	var cause string
	switch ending {
	case tui.Interrupted:
		cause = "audit interrupted"
	case tui.TimedOut:
		cause = fmt.Sprintf("audit timeout after %v", c.timeout)
	default:
		return nil
	}
	if hint := selection.SkipHint(selection.CategoryCheck, result.IncompleteChecks); hint != "" {
		return fmt.Errorf("%s; results shown are incomplete; rerun with a longer --timeout or %s", cause, hint)
	}
	return fmt.Errorf("%s; results shown are incomplete", cause)
}

// reads is what the audit command reads: what the audit does, what the
// host's system and packages are matched against, and what the files inside
// its snaps are named from.
func (c *auditCmd) reads(host *osfingerprint.OSInfo) []dataset.Dataset {
	return slices.Concat(AuditReads(host), c.matching.SystemReads(host), c.matching.PackageReads(host), c.matching.FileReads(host))
}

// matchHost reads the host's inventory, once, and matches its system and its
// packages against what data holds, ahead of the checks, whose conditions are
// then associated with what it found, and tells the display how it ended. The
// host it gives is the one the audit is of, nil when it could not be
// identified, which the audit then says itself.
func (c *auditCmd) matchHost(ctx context.Context, data *held.Run, reporter tui.Reporter) (*osfingerprint.OSInfo, hostMatch) {
	reporter.Start(matching.Name)
	host, err := c.installed.System(ctx)
	if err != nil {
		reason := "the host could not be identified: " + err.Error()
		reporter.Finish(matching.Name, tui.Outcome{Result: finding.ResultError, Reason: reason})
		return nil, hostMatch{view: matching.NotDone("", reason)}
	}
	matched := c.match(ctx, data, host)
	reporter.Finish(matching.Name, tui.Outcome{Result: finding.ResultInformational, Reason: matched.view.Summary()})
	return host, matched
}

// match is the match of host's system and the packages of the run's
// inventory, which is read once however often it is matched, against what
// data holds. An inventory that could not be read leaves the system matched
// alone, with why.
func (c *auditCmd) match(ctx context.Context, data *held.Run, host *osfingerprint.OSInfo) hostMatch {
	matched := hostMatch{what: matching.Judged{System: host}}
	if packages, err := c.installed.Software(ctx); err != nil {
		matched.packagesNotRead = err.Error()
	} else {
		matched.what.Packages, matched.what.Inventoried = packages, true
	}
	matched.view = c.matching.Run(ctx, data, matched.what)
	return matched
}

// nameSnapFiles states on matched's view, for each file inside a snap that
// a condition of result rests on, the package inside the snap that installs
// it or why it is not known, as data's file lists name it for the host the
// audit is of. The checks run after the match, so it follows them.
func (c *auditCmd) nameSnapFiles(ctx context.Context, data *held.Run, result *audit.Result, matched hostMatch) {
	if result == nil || matched.view == nil {
		return
	}
	c.matching.SnapFiles(ctx, data, result.HostInfo, matched.what, result.SnapFiles(), matched.view)
}

// AuditReads is what the audit reads: the catalog, whose counts of
// known-exploited vulnerabilities by weakness class it gives each finding,
// and what states the support of the release of the host its report names.
func AuditReads(host *osfingerprint.OSInfo) []dataset.Dataset {
	return append([]dataset.Dataset{held.Catalog()}, held.SupportReads(host)...)
}

// StateSupport states, in the system an audit's result names, what data's
// datasets state of the support of its release, where the audit identified
// the host itself and nothing has stated it; a host a module before the
// audit identified carries its own. A result with no system states nothing.
func StateSupport(ctx context.Context, data *held.Run, result *audit.Result) {
	if result == nil || result.HostInfo == nil || result.HostInfo.Support != nil {
		return
	}
	result.HostInfo.Support = data.Support(ctx, result.HostInfo)
}

// ExploitedClasses is how the audit reads, through a run's data, how many
// vulnerabilities known to be exploited are of each weakness class.
func ExploitedClasses(data *held.Run) func(context.Context, *osfingerprint.OSInfo) (audit.ClassCounts, dataset.Use) {
	return func(ctx context.Context, host *osfingerprint.OSInfo) (audit.ClassCounts, dataset.Use) {
		return data.Exploited(ctx, host)
	}
}

// auditTitle is how the progress display and the results browser of owatch
// audit title it.
const auditTitle = "owatch audit"

// progressOptions describes this run to the progress display. The live
// display is used when a person is at the terminal, interactive as
// render.AtTerminal says, the run's one answer to whether its questions are
// asked. Otherwise a verbose run writes a plain line for each task to standard
// error, which leaves standard output to the report, and withholds them when
// the report is going to a file, where one line confirms where it was saved.
func (c *auditCmd) progressOptions(mask selection.CheckMask, interactive bool) tui.Options {
	opts := tui.Options{
		Title:       auditTitle,
		Tasks:       append([]tui.Task{{ID: matching.Name, Label: matching.Label}}, CheckTasks(mask)...),
		Interactive: interactive,
		Verbose:     c.verbose,
	}
	if c.verbose && !c.out.ToFile() {
		opts.Lines = os.Stderr
	}
	return opts
}

// outputResults delivers the report of a run that read its datasets through
// data, with the refresh its browser offers.
func (c *auditCmd) outputResults(result *audit.Result, data *held.Run, matched hostMatch, mask selection.CheckMask) error {
	if result == nil || len(result.Results) == 0 {
		return errors.New("audit produced no results")
	}

	return c.out.Deliver(c.report(result, data, matched), mask)
}

// report is the report of a run that read its datasets through data and
// matched the host as matched, with the refresh its browser offers.
func (c *auditCmd) report(result *audit.Result, data *held.Run, matched hostMatch) auditReport {
	return auditReport{c: c, result: result, operator: data.Operator(), unelevated: elevation.Unelevated(), matched: matched, data: data}
}

// refreshFor is the refresh the browser of the report offers, for the host
// the audit is of, or nil when the audit could not identify the host, or its
// run's match was made against no dataset a refresh fetches. The run's own
// data says what an elevated run is to do instead.
func (r auditReport) refreshFor() tui.Refresher {
	host := func() (*osfingerprint.OSInfo, error) { return r.result.HostInfo, nil }
	if r.result.HostInfo == nil || !r.c.matching.Refreshed(r.matched.view, host) {
		return nil
	}
	offered := r.c.refresh()
	offered.Run, offered.Rematch, offered.Host = r.data, r.again().rematch, host
	return &offered
}

// again is what r matches the report again from: its projection, the system
// the audit is of, and the inventory the run read, which is not read again.
func (r auditReport) again() *auditRun {
	v := r.view()
	return &auditRun{matching: r.c.matching, title: auditTitle, format: r.c.out.Format(), matched: Matched{
		System: v.SystemInfo, Packages: r.matched.what.Packages, Inventoried: r.matched.what.Inventoried,
		Audit: &v, Vulns: r.matched.view, PackagesNotRead: r.matched.packagesNotRead,
	}}
}

// view is the severity-filtered audit projection with what the run installed
// from the operator's store, associated with the run's match of the host,
// which View, Browse, and WriteText all render. The match itself is no part
// of the audit's report: each condition lists what of it bears on it.
func (r auditReport) view() audit.View {
	v := r.result.View(r.c.audit.MinSeverity())
	v.Operator, v.Unelevated = r.operator, r.unelevated
	if r.matched.view != nil {
		v, _ = association.Associate(v, *r.matched.view)
		v.Associated.PackagesNotRead = r.matched.packagesNotRead
	}
	return v
}

// View returns the report's projection.
func (r auditReport) View() any { return r.view() }

// Browse returns what the results browser shows for the audit, from the same
// projection View returns.
func (r auditReport) Browse(text string) tui.Report {
	report := BrowserReport(AuditSource(auditTitle, r.view(), text))
	report.Refresh = r.refreshFor()
	return report
}

// WriteText renders the audit as human-readable text from the same
// projection View returns.
func (r auditReport) WriteText(w io.Writer) error { return WriteAuditText(w, r.view()) }

// WriteAuditText renders an audit report as human-readable text: the notice
// of a run that was not elevated, then the system block via osfingerprint.WriteViewText, then the security section via
// audit.WriteViewText. It renders from the projection a saved report carries,
// so a live run, and a report reopened by owatch browse, show the same text.
func WriteAuditText(w io.Writer, v audit.View) error {
	if err := v.Unelevated.WriteText(w); err != nil {
		return err
	}
	ew := render.NewErrWriter(w)
	ew.Printf("\nSecurity Audit Report\n")
	ew.Printf("====================\n\n")
	if err := ew.Err(); err != nil {
		return err
	}

	if v.SystemInfo != nil {
		if err := osfingerprint.WriteViewText(w, *v.SystemInfo); err != nil {
			return err
		}
		ew.Printf("\n")
		if err := ew.Err(); err != nil {
			return err
		}
	}

	return audit.WriteViewText(w, v)
}
