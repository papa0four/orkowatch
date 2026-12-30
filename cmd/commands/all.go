// cmd/commands/all.go

package cmd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/papa0four/orkowatch/cmd/commands/cliargs"
	"github.com/papa0four/orkowatch/cmd/commands/delivery"
	"github.com/papa0four/orkowatch/cmd/commands/held"
	"github.com/papa0four/orkowatch/cmd/commands/matching"
	"github.com/papa0four/orkowatch/cmd/commands/refresh"
	"github.com/papa0four/orkowatch/cmd/commands/security"
	"github.com/papa0four/orkowatch/internal/association"
	"github.com/papa0four/orkowatch/internal/dataset"
	"github.com/papa0four/orkowatch/internal/elevation"
	"github.com/papa0four/orkowatch/internal/osfingerprint"
	"github.com/papa0four/orkowatch/internal/render"
	"github.com/papa0four/orkowatch/internal/security/audit"
	"github.com/papa0four/orkowatch/internal/security/finding"
	"github.com/papa0four/orkowatch/internal/selection"
	"github.com/papa0four/orkowatch/internal/sockets"
	"github.com/papa0four/orkowatch/internal/softwarelist"
	"github.com/papa0four/orkowatch/internal/tui"
	"github.com/papa0four/orkowatch/internal/vulnmatch"
)

type (
	// allCmd holds one invocation's flag state. Cobra binds flags directly
	// into these fields, so the values a run reads are the values that run
	// parsed.
	allCmd struct {
		verbose     bool
		skipModules []string
		timeout     time.Duration

		// skipped is the modules --skip-modules names, resolved once in
		// resolveSkipModules, so a name is read one way to refuse it and to
		// skip its module.
		skipped selection.CheckMask

		// audit owns the configuration flags the audit command defines; all
		// attaches them rather than retyping them.
		audit *security.AuditFlags

		// out owns the output destination flags and the emission of the
		// finished report.
		out *delivery.Flags
	}

	// ScanResult represents the combined results of all scans. It is the
	// authoritative result type for the all command and is not shared with
	// the audit subsystem.
	ScanResult struct {
		Timestamp time.Time
		Duration  time.Duration
		Modules   []moduleRun

		// Operator is what the run, elevated, did with the operator's
		// datasets when it opened its store: a fact of the run, not of any
		// one module.
		Operator *dataset.Operator

		// Unelevated is the notice of a run that was not elevated and read
		// what an elevated one sees more of, as stateElevation sets it.
		Unelevated *elevation.Notice

		OSInfo        *osfingerprint.OSInfo
		Software      []softwarelist.SoftwareEntry
		Vulns         *vulnmatch.View
		Sockets       *sockets.View
		Datasets      *dataset.View
		SecurityAudit *audit.Result
		Errors        []string

		// installed is the host's inventory as the run read it, once, for
		// every module that needs it.
		installed matching.Inventory
	}

	// moduleRun records one module's outcome in the result vocabulary the
	// audit uses, with the reason whenever the result is neither pass nor
	// fail. A skipped or errored module keeps its row rather than vanishing
	// from the run record.
	moduleRun struct {
		Name   string         `json:"name" yaml:"name"`
		Result finding.Result `json:"result" yaml:"result"`
		Reason string         `json:"reason,omitempty" yaml:"reason,omitempty"`
	}

	// allResult is the typed serialization structure for all command JSON and
	// YAML output. It defines clean section boundaries between system, software,
	// and security data.
	allResult struct {
		Timestamp string            `json:"timestamp" yaml:"timestamp"`
		Duration  string            `json:"duration" yaml:"duration"`
		Modules   []moduleRun       `json:"modules" yaml:"modules"`
		Operator  *dataset.Operator `json:"operator,omitempty" yaml:"operator,omitempty"`

		// Unelevated is stated here for the whole run, and never by the
		// audit within it.
		Unelevated *elevation.Notice `json:"unelevated,omitempty" yaml:"unelevated,omitempty"`

		System   *osfingerprint.SystemView  `json:"system,omitempty" yaml:"system,omitempty"`
		Software *softwarelist.SoftwareView `json:"software,omitempty" yaml:"software,omitempty"`
		Vulns    *vulnmatch.View            `json:"vulnerabilities,omitempty" yaml:"vulnerabilities,omitempty"`
		Sockets  *sockets.View              `json:"sockets,omitempty" yaml:"sockets,omitempty"`
		Datasets *dataset.View              `json:"datasets,omitempty" yaml:"datasets,omitempty"`
		Security *audit.View                `json:"security,omitempty" yaml:"security,omitempty"`
		Errors   []string                   `json:"errors,omitempty" yaml:"errors,omitempty"`
	}

	// allReport adapts a finished ScanResult to delivery.Report. all and every
	// command that runs one module alone share it: they differ in the title the
	// browser shows and in the severity floor that governs the audit's
	// projection, which only all has. refresh gives what the browser's r
	// does, nil for a report that offers none; it is asked only when the
	// browser opens, since a report printed or written has no r.
	allReport struct {
		title       string
		minSeverity string
		result      *ScanResult
		refresh     func() tui.Refresher
	}
)

// allTimeout is how long all runs, every module and the audit together,
// before it is canceled, when --timeout does not say.
const allTimeout = 30 * time.Minute

// newAllCmd returns the command that combines all scanning modules
func newAllCmd() *cobra.Command {
	c := &allCmd{}

	cmd := &cobra.Command{
		Use:   "all",
		Args:  cliargs.None,
		Short: "Run all available scans",
		RunE:  c.runAllScans,
		Long: `The all command performs a comprehensive system scan including:
- OS fingerprinting
- Software inventory
- The host's sockets and the processes holding them
- Matching of the system and its packages against the datasets held
- Security audit

Results can be output in various formats and saved to a file.

` + refresh.Help + `

` + tui.FoldHelp + `

` + held.AskHelp + `

` + held.ElevatedHelp,
		Example: `  # Run all scans with default settings
  owatch all

  # Add the live findings feed to the progress display
  owatch all -v

  # Scan the whole filesystem without being asked first
  owatch all --yes

  # Skip modules; skipped modules are still reported
  owatch all --skip-modules audit,software

  # Skip individual audit checks within the audit module
  owatch all --skip-checks firewall,permissions

  # Print the report as text instead of opening the results browser
  owatch all --plain

  # Save report to directory in JSON format
  owatch all -o json --report-file /path/to/reports`,
	}

	cmd.Flags().BoolVarP(&c.verbose, "verbose", "v", false,
		"Add the live findings feed to the progress display, which is drawn at a terminal alone")
	cliargs.NameList(cmd, &c.skipModules, "skip-modules",
		fmt.Sprintf("Modules to skip (comma-separated: %s)", selection.ValidNamesFor(selection.CategoryModule)),
		selection.AcceptedNames(selection.CategoryModule))
	cliargs.Timeout(cmd, &c.timeout, allTimeout, "Maximum time to run all scans")

	c.audit = security.BindAudit(cmd)
	c.out = delivery.Bind(cmd)

	return cmd
}

// buildAllMask composes a CheckMask from the active module and security check flags
func (c *allCmd) buildAllMask() (selection.CheckMask, error) {
	var mask selection.CheckMask
	for _, module := range inventoryModules() {
		if !c.isModuleSkipped(module.mask) {
			mask |= module.mask
		}
	}
	if !c.isModuleSkipped(selection.ModuleAudit) {
		checks := security.EveryCheck &^ c.audit.SkipMask()
		if checks == 0 {
			return 0, errors.New("all audit checks were skipped; use --skip-modules audit to skip the audit module")
		}
		mask |= checks
	}
	return mask, nil
}

// toAllResult converts a ScanResult into the typed serialization structure
// for all command output, with the audit filtered to minSeverity.
func toAllResult(result *ScanResult, minSeverity string) allResult {
	out := allResult{
		Timestamp:  result.Timestamp.UTC().Format(time.RFC3339),
		Duration:   result.Duration.String(),
		Modules:    result.Modules,
		Operator:   result.Operator,
		Unelevated: result.Unelevated,
		Errors:     result.Errors,
	}

	// system info
	if result.OSInfo != nil {
		view := result.OSInfo.View()
		out.System = &view
	}

	// software inventory, of no packages as of some
	if ranToEnd(result.Modules, selection.NameSoftware) {
		view := softwarelist.View(result.Software)
		out.Software = &view
	}

	// what the software was matched against, the sockets, and the datasets
	out.Vulns = result.Vulns
	out.Sockets = result.Sockets
	out.Datasets = result.Datasets

	// security audit
	if result.SecurityAudit != nil {
		view := result.SecurityAudit.View(minSeverity)
		if out.System != nil {
			// avoid duplicating host identity already in out.System
			view.SystemInfo = nil
		}
		out.Security = &view
	}

	return out.associated()
}

// associated is v with each condition of its audit listing the
// vulnerabilities of its match in what the condition rests on, and each of
// those listing the condition, when v holds both. A run's projection and a
// saved report matched again are associated here alike.
func (v allResult) associated() allResult {
	if v.Security == nil || v.Vulns == nil {
		return v
	}
	audited, matched := association.Associate(*v.Security, *v.Vulns)
	v.Security, v.Vulns = &audited, &matched
	return v
}

// View is v itself, the projection a saved report holds, so a saved report
// and one matched again render as a run's does.
func (v allResult) View() any { return v }

// WriteText renders v as the all report's text.
func (v allResult) WriteText(w io.Writer) error { return writeAllText(w, v) }

// resolveSkipModules resolves --skip-modules into the modules it names, and
// refuses a name that is not a module's.
func (c *allCmd) resolveSkipModules() error {
	skipped, err := selection.MaskFromNames(c.skipModules, selection.CategoryModule)
	if err != nil {
		return err
	}
	c.skipped = skipped
	return nil
}

// validateAllFlags rejects invalid flag combinations for the all command.
func (c *allCmd) validateAllFlags(cmd *cobra.Command) error {
	if err := c.out.Resolve(cmd); err != nil {
		return err
	}

	if err := c.resolveSkipModules(); err != nil {
		return err
	}

	return c.audit.Resolve()
}

func (c *allCmd) runAllScans(cmd *cobra.Command, args []string) error {
	startTime := time.Now()

	if err := c.validateAllFlags(cmd); err != nil {
		return err
	}

	// The audit module's own bit is never set into the mask of what runs,
	// so a mask with no bit is a run with every module skipped.
	mask, err := c.buildAllMask()
	if err != nil {
		return err
	}
	if mask == 0 {
		return errors.New("all modules have been skipped, at least one module must be run")
	}

	interactive := render.AtTerminal()
	data := held.ForHost()
	if err := data.Ask(cmd.Context(), c.reads(), interactive, os.Stdin, os.Stderr); err != nil {
		return err
	}
	switch err := c.audit.ConfirmFullScan(c.auditMask(mask), "", interactive, os.Stdin, os.Stderr); {
	case errors.Is(err, security.ErrScanDeclined):
		fmt.Fprintln(os.Stderr, "Scan canceled.")
		return nil
	case err != nil:
		return err
	}

	// The whole scan runs under one deadline. Cancellation reaches the
	// audit's checkers and the software module's package-manager
	// invocations, so a timed-out or interrupted scan leaves nothing running.
	ctx, cancel := context.WithTimeout(cmd.Context(), c.timeout)
	defer cancel()

	result := &ScanResult{
		Timestamp: startTime,
		Errors:    make([]string, 0),
	}

	ending, err := tui.Run(ctx, tui.Options{
		Title:       "owatch all",
		Tasks:       c.tasks(mask),
		Interactive: interactive,
		Verbose:     c.verbose,
	}, func(ctx context.Context, reporter tui.Reporter) error {
		c.runModules(ctx, data, mask, result, reporter)
		return nil
	})
	if err != nil {
		return err
	}

	// How the scan ended was settled when it returned. Delivering can keep
	// the results browser open for as long as the operator reads, and that
	// time is not the scan's.
	result.Duration = time.Since(startTime)
	offered := func() tui.Refresher {
		return liveRefreshFor(cmd.Context(), refresh.OnHost(), matching.ForHost(), data, result, "owatch all", c.audit.MinSeverity(), c.out)
	}
	if err := c.out.Deliver(allReport{title: "owatch all", minSeverity: c.audit.MinSeverity(), result: result, refresh: offered}, mask); err != nil {
		return err
	}

	switch ending {
	case tui.Interrupted:
		return fmt.Errorf("scan interrupted; %s", incompleteDetail(result))
	case tui.TimedOut:
		return fmt.Errorf("scan timed out after %v; %s", c.timeout, incompleteDetail(result))
	default:
		return nil
	}
}

// inventory is a module that enumerates facts about the host: its name, as
// --skip-modules, the progress display and its row in the report spell it,
// the bit that selects it, its label in the progress display, the function
// that runs it, reading any dataset through the run's data, and records how
// it ended, and the datasets it reads, nil for a module that reads none.
type inventory struct {
	name    string
	mask    selection.CheckMask
	label   string
	collect func(ctx context.Context, data *held.Run, result *ScanResult)
	reads   held.Reads
}

// inventoryModules lists the inventory modules in the order all runs them,
// ahead of the audit, which reads what they collected. all selects, skips,
// shows and runs a module from its entry here, and the command that runs one
// alone takes it from here too, so a module is added in this one place.
func inventoryModules() []inventory {
	return []inventory{
		{selection.NameOS, selection.ModuleOS, "OS fingerprint", collectOSInfo, systemReads},
		{selection.NameSoftware, selection.ModuleSoftware, "software inventory", collectSoftware, matching.ForHost().PackageReads},
		{selection.NameListeners, selection.ModuleListeners, "sockets", collectListeners, nil},
	}
}

// systemReads is what the OS fingerprint module reads for host: the records
// that state the support of its release, and what judges its system.
func systemReads(host *osfingerprint.OSInfo) []dataset.Dataset {
	return append(held.SupportReads(host), matching.ForHost().SystemReads(host)...)
}

// auditMask returns the checks the audit module will run, which is none of
// them when the module itself is skipped.
func (c *allCmd) auditMask(mask selection.CheckMask) selection.CheckMask {
	if c.isModuleSkipped(selection.ModuleAudit) {
		return 0
	}
	return mask
}

// reads is what the run reads: what each module not skipped reads, the
// catalog the audit consults unless it is skipped, and, with neither the
// audit nor the software inventory skipped, what the files inside the
// host's snaps are named from. It is nil when no part of
// the run reads a dataset, so such a run is asked nothing.
func (c *allCmd) reads() held.Reads {
	var parts []held.Reads
	for _, module := range inventoryModules() {
		if module.reads != nil && !c.isModuleSkipped(module.mask) {
			parts = append(parts, module.reads)
		}
	}
	if !c.isModuleSkipped(selection.ModuleAudit) {
		parts = append(parts, security.AuditReads)
		if !c.isModuleSkipped(selection.ModuleSoftware) {
			parts = append(parts, matching.ForHost().FileReads)
		}
	}
	if len(parts) == 0 {
		return nil
	}
	return func(host *osfingerprint.OSInfo) []dataset.Dataset {
		var all []dataset.Dataset
		for _, part := range parts {
			all = append(all, part(host)...)
		}
		return all
	}
}

// tasks lists what the progress display shows a row for: the inventory
// modules, each under its name, the match of what they collected, then every
// audit check.
func (c *allCmd) tasks(mask selection.CheckMask) []tui.Task {
	var tasks []tui.Task
	for _, module := range inventoryModules() {
		tasks = append(tasks, tui.Task{ID: module.name, Label: module.label, Skipped: c.isModuleSkipped(module.mask)})
	}
	tasks = append(tasks, tui.Task{ID: matching.Name, Label: matching.Label, Skipped: c.nothingToMatch()})
	return append(tasks, security.CheckTasks(c.auditMask(mask))...)
}

// runModules runs each module that was not skipped, recording its outcome in
// result and reporting it to the display as it happens. The modules read
// datasets through data, so the run opens the store once, and result then
// holds what opening it did with the operator's datasets, however the
// modules ended.
func (c *allCmd) runModules(ctx context.Context, data *held.Run, mask selection.CheckMask, result *ScanResult, reporter tui.Reporter) {
	defer func() {
		result.Operator = data.Operator()
		result.stateElevation(elevation.Unelevated())
	}()
	for _, module := range inventoryModules() {
		if c.isModuleSkipped(module.mask) {
			result.Modules = append(result.Modules, skippedModule(module.name))
			continue
		}
		reporter.Start(module.name)
		module.collect(ctx, data, result)
		reporter.Finish(module.name, moduleOutcome(result.Modules))
	}
	c.match(ctx, data, result, reporter)

	if c.isModuleSkipped(selection.ModuleAudit) {
		result.Modules = append(result.Modules, skippedModule(selection.NameAudit))
		return
	}
	securityResult, err := c.runSecurityAuditModule(ctx, data, mask, result.OSInfo, result.Sockets, reporter)
	if err != nil {
		result.Errors = append(result.Errors, fmt.Sprintf("Security audit error: %v", err))
		result.Modules = append(result.Modules, erroredModule(selection.NameAudit, err))
		return
	}
	result.SecurityAudit = securityResult
	result.Modules = append(result.Modules, auditModule(securityResult))
	nameSnapFiles(ctx, matching.ForHost(), data, result)
}

// stateElevation states notice, what the run says of its own elevation, on a
// finished run that holds the host's sockets or an audit: an unelevated run
// reads the system and the software as an elevated one does.
func (r *ScanResult) stateElevation(notice *elevation.Notice) {
	if r.Sockets != nil || r.SecurityAudit != nil {
		r.Unelevated = notice
	}
}

// collectOSInfo runs the OS fingerprint module and records how it ended in
// result, whether the module returned or failed. On Linux it also reads the
// run's inventory for the packages that install a kernel, and on FreeBSD for
// the packages its base system is installed as. It reads through
// data what the run's datasets state of the support of the release.
func collectOSInfo(ctx context.Context, data *held.Run, result *ScanResult) {
	osInfo, err := result.installed.System(ctx)
	if err != nil {
		result.Errors = append(result.Errors, fmt.Sprintf("OS fingerprint error: %v", err))
		result.Modules = append(result.Modules, erroredModule(selection.NameOS, err))
		return
	}
	osInfo.Support = data.Support(ctx, osInfo)
	result.OSInfo = osInfo
	result.Modules = append(result.Modules, inventoryModule(selection.NameOS))
}

// collectSoftware runs the software inventory module and records how it ended
// in result, as collectOSInfo does. A package that installs a kernel, and one
// of FreeBSD's base system, is the system's, which the OS fingerprint module
// states, and is no package of the inventory. It reads no dataset: a run
// matches what its modules collected once they have all run.
func collectSoftware(ctx context.Context, _ *held.Run, result *ScanResult) {
	software, err := result.installed.Software(ctx)
	if err != nil {
		result.Errors = append(result.Errors, fmt.Sprintf("Software inventory error: %v", err))
		result.Modules = append(result.Modules, erroredModule(selection.NameSoftware, err))
		return
	}
	result.Software = software
	result.Modules = append(result.Modules, inventoryModule(selection.NameSoftware))
}

// ranToEnd reports whether modules holds the row of the module name as one
// that ran to its end.
func ranToEnd(modules []moduleRun, name string) bool {
	return slices.ContainsFunc(modules, func(r moduleRun) bool {
		return r.Name == name && r.Result == finding.ResultInformational
	})
}

// matchCollected matches what result's modules collected against what data
// holds, once for a run and after its modules, and reports whether there was
// anything to match: the system of an OS fingerprint module, or the inventory
// of a software module, that ran to its end.
func matchCollected(ctx context.Context, data *held.Run, result *ScanResult) bool {
	if !ranToEnd(result.Modules, selection.NameOS) && !ranToEnd(result.Modules, selection.NameSoftware) {
		return false
	}
	matchWith(ctx, matching.ForHost(), data, result)
	return true
}

// matchWith matches what result holds with m against what data holds, the
// system when the run fingerprinted it and the packages when it inventoried
// them, and records the match's row, replacing the row an earlier match
// recorded, so a run matched again after its datasets are refreshed says what
// the later match found, and names again the packages inside snaps that
// install what the conditions of an audit it holds rest on.
func matchWith(ctx context.Context, m matching.Matching, data *held.Run, result *ScanResult) {
	result.Vulns = m.Run(ctx, data, judged(result))
	result.Modules = withMatchRow(result.Modules, result.Vulns)
	nameSnapFiles(ctx, m, data, result)
}

// judged is what a match judges of result: the system when the run
// fingerprinted it and the packages when it inventoried them.
func judged(result *ScanResult) matching.Judged {
	return matching.Judged{
		System:      result.OSInfo,
		Packages:    result.Software,
		Inventoried: ranToEnd(result.Modules, selection.NameSoftware),
	}
}

// nameSnapFiles states on result's match, for each file inside a snap that
// a condition of its audit rests on, the package inside the snap that
// installs it or why it is not known, as data's file lists name it for the
// host the audit is of. A run matches before it audits, so the audit calls
// it once it ends, and a match made again after an audit calls it itself.
// A result without both states nothing.
func nameSnapFiles(ctx context.Context, m matching.Matching, data *held.Run, result *ScanResult) {
	if result.Vulns == nil || result.SecurityAudit == nil {
		return
	}
	m.SnapFiles(ctx, data, result.SecurityAudit.HostInfo, judged(result), result.SecurityAudit.SnapFiles(), result.Vulns)
}

// withMatchRow is modules with the match's row saying what v found: in place
// of the row an earlier match recorded, or after the others when there is
// none. A live run and a saved report matched again both record the row by it.
func withMatchRow(modules []moduleRun, v *vulnmatch.View) []moduleRun {
	row := matchRow(v)
	if at := slices.IndexFunc(modules, func(r moduleRun) bool { return r.Name == matching.Name }); at >= 0 {
		modules[at] = row
		return modules
	}
	return append(modules, row)
}

// nothingToMatch reports whether the run skips both modules whose collection
// a match judges, the OS fingerprint and the software inventory.
func (c *allCmd) nothingToMatch() bool {
	return c.isModuleSkipped(selection.ModuleOS) && c.isModuleSkipped(selection.ModuleSoftware)
}

// match runs the match after the modules and tells the display how it ended.
// A run with the OS fingerprint and the software modules both skipped has
// nothing to match.
func (c *allCmd) match(ctx context.Context, data *held.Run, result *ScanResult, reporter tui.Reporter) {
	if c.nothingToMatch() {
		return
	}
	reporter.Start(matching.Name)
	outcome := tui.Outcome{Result: finding.ResultNotApplicable, Reason: "neither the system nor the software inventory was read"}
	if matchCollected(ctx, data, result) {
		outcome = tui.Outcome{Result: finding.ResultInformational, Reason: result.Vulns.Summary()}
	}
	reporter.Finish(matching.Name, outcome)
}

// collectListeners runs the sockets module and records how it ended in
// result, as collectOSInfo does. A platform whose sockets are not read is not
// an error: the module does not apply there, and its row says so. It reads
// no dataset.
func collectListeners(ctx context.Context, _ *held.Run, result *ScanResult) {
	view, err := sockets.Read(ctx)
	switch {
	case errors.Is(err, sockets.ErrUnsupported):
		result.Modules = append(result.Modules, moduleRun{Name: selection.NameListeners, Result: finding.ResultNotApplicable, Reason: err.Error()})
	case err != nil:
		result.Errors = append(result.Errors, fmt.Sprintf("Sockets error: %v", err))
		result.Modules = append(result.Modules, erroredModule(selection.NameListeners, err))
	default:
		result.Sockets = &view
		result.Modules = append(result.Modules, inventoryModule(selection.NameListeners))
	}
}

// moduleOutcome is the display outcome of the module most recently recorded.
func moduleOutcome(modules []moduleRun) tui.Outcome {
	last := modules[len(modules)-1]
	return tui.Outcome{Result: last.Result, Reason: last.Reason}
}

// skippedModule is the row for a module the operator excluded.
func skippedModule(name string) moduleRun {
	return moduleRun{Name: name, Result: finding.ResultNotSelected, Reason: "excluded by --skip-modules"}
}

// erroredModule is the row for a module that could not complete.
func erroredModule(name string, err error) moduleRun {
	return moduleRun{Name: name, Result: finding.ResultError, Reason: err.Error()}
}

// inventoryModule is the row for a module that enumerates facts about the
// host. It produces no compliance judgment, so it can neither pass nor fail.
func inventoryModule(name string) moduleRun {
	return moduleRun{Name: name, Result: finding.ResultInformational, Reason: "inventory, not a compliance judgment"}
}

// matchRow is the row for the match, as the match states itself, so one that
// was not made says why. It judges nothing, so it neither passes nor fails.
func matchRow(v *vulnmatch.View) moduleRun {
	return moduleRun{Name: matching.Name, Result: finding.ResultInformational, Reason: v.Summary()}
}

// auditModule is the row for the audit, whose result is the aggregate of the
// checks it ran: the audit asserts no outcome of its own.
func auditModule(result *audit.Result) moduleRun {
	aggregate := finding.AuditResult{}
	for _, check := range result.Results {
		aggregate.Conditions = append(aggregate.Conditions,
			finding.Condition{Result: check.Result, Reason: check.Reason})
	}
	aggregate.Conclude()
	return moduleRun{Name: selection.NameAudit, Result: aggregate.Result, Reason: aggregate.Reason}
}

// incompleteDetail names the modules and checks that did not finish, so a
// timed-out run tells the operator what to exclude or allow more time for.
func incompleteDetail(result *ScanResult) string {
	var parts []string

	var modules []string
	for _, m := range result.Modules {
		if m.Result == finding.ResultError {
			modules = append(modules, m.Name)
		}
	}
	if hint := selection.SkipHint(selection.CategoryModule, modules); hint != "" {
		parts = append(parts, hint)
	}

	if result.SecurityAudit != nil {
		if hint := selection.SkipHint(selection.CategoryCheck, result.SecurityAudit.IncompleteChecks); hint != "" {
			parts = append(parts, hint)
		}
	}

	if len(parts) == 0 {
		return "results shown are incomplete"
	}
	return "results shown are incomplete; rerun with a longer --timeout or " + strings.Join(parts, " ")
}

// runSecurityAuditModule runs the audit with what the modules before it read,
// so the host is fingerprinted, its sockets read, and the dataset store opened
// once for the whole run. A host the audit identified itself, the OS
// fingerprint module skipped, has the support of its release stated as that
// module states it.
func (c *allCmd) runSecurityAuditModule(ctx context.Context, data *held.Run, mask selection.CheckMask, hostInfo *osfingerprint.OSInfo, hostSockets *sockets.View, reporter tui.Reporter) (*audit.Result, error) {
	auditor := audit.NewSecurityAuditor(ctx, audit.Options{
		Observer:       security.Observe(reporter),
		Checks:         selection.EnabledChecks(mask),
		Unselected:     c.audit.Unselected(mask),
		HostInfo:       hostInfo,
		Sockets:        hostSockets,
		KnownExploited: security.ExploitedClasses(data),
	})
	result, err := auditor.RunAudit(ctx)
	security.StateSupport(ctx, data, result)
	return result, err
}

// View returns the typed serialization structure for the all command.
func (r allReport) View() any {
	return toAllResult(r.result, r.minSeverity)
}

// Browse returns what the results browser shows for the scan, from the same
// projection View returns, so a saved report opens to the same tabs.
func (r allReport) Browse(text string) tui.Report {
	report := security.BrowserReport(allSource(r.title, toAllResult(r.result, r.minSeverity), text))
	if r.refresh != nil {
		report.Refresh = r.refresh()
	}
	return report
}

// allSource is what the browser shows for an all report: the projection a
// saved report carries and its full-report text. A live run and a saved
// report both build their source here, so the two cannot differ in what they
// take from the projection.
func allSource(title string, v allResult, text string) security.BrowserSource {
	return security.BrowserSource{
		Title:    title,
		When:     v.Timestamp,
		Audit:    v.Security,
		System:   v.System,
		Software: v.Software,
		Sockets:  v.Sockets,
		Vulns:    v.Vulns,
		Datasets: v.Datasets,
		Operator: v.Operator,
		Notice:   v.Unelevated.Text(),
		Modules:  moduleNotes(v.Modules),
		Text:     text,
	}
}

// moduleNotes converts how each module ended to what the browser explains an
// empty tab with.
func moduleNotes(modules []moduleRun) []security.ModuleNote {
	notes := make([]security.ModuleNote, 0, len(modules))
	for _, m := range modules {
		notes = append(notes, security.ModuleNote{Name: m.Name, Result: m.Result, Reason: m.Reason})
	}
	return notes
}

// WriteText renders the human-readable summary of the scan from the same
// projection View returns.
func (r allReport) WriteText(w io.Writer) error {
	return writeAllText(w, toAllResult(r.result, r.minSeverity))
}

// writeAllText writes a concise human-readable summary of an all report to w,
// returning the first write error. It renders from the projection a saved
// report carries, so what plain output prints, what the results browser pages
// through as the full report, and what owatch browse shows for a saved file
// are one text.
func writeAllText(w io.Writer, v allResult) error {
	if err := v.Unelevated.WriteText(w); err != nil {
		return err
	}
	if name, ok := ranAlone(v.Modules); ok {
		return writeSingleModuleText(w, v, name)
	}
	ew := render.NewErrWriter(w)
	ew.Printf("owatch all  --  %s\n\n", v.Timestamp)

	// module accounting
	if len(v.Modules) > 0 {
		width := 0
		for _, m := range v.Modules {
			width = max(width, len(m.Name))
		}
		ew.Printf("Modules:\n")
		for _, m := range v.Modules {
			ew.Printf("  %-*s %s\n", width, m.Name, m.outcome())
		}
		ew.Printf("\n")
	}
	if err := ew.Err(); err != nil {
		return err
	}
	if err := dataset.WriteOperatorText(w, v.Operator); err != nil {
		return err
	}

	// Each module that ran writes its own section under a heading; the
	// inventory modules come first and the audit after a blank line.
	inventory := []textSection{
		{v.System != nil, false, func() string { return "System" },
			func(w io.Writer) error { return writeSystem(w, v) }},
		{v.Software != nil, false, func() string {
			return fmt.Sprintf("Software: %s installed", render.Count(v.Software.Count, "package", "packages"))
		},
			func(w io.Writer) error { return softwarelist.WriteText(w, *v.Software) }},
		{v.Vulns != nil, true, func() string { return vulnerabilitiesHeading },
			func(w io.Writer) error { return vulnmatch.WriteText(w, *v.Vulns) }},
		{v.Sockets != nil, true, func() string { return "Sockets" },
			func(w io.Writer) error { return sockets.WriteText(w, *v.Sockets) }},
	}
	if err := writeSections(ew, w, inventory); err != nil {
		return err
	}
	ew.Printf("\n")
	if err := writeSections(ew, w, []textSection{
		{v.Security != nil, false, func() string { return "Security Audit" },
			func(w io.Writer) error { return audit.WriteViewText(w, *v.Security) }},
	}); err != nil {
		return err
	}
	return ew.Err()
}

// outcome is how the module ended as the text states it: its result, and why
// where the module has no data to show, since nothing else in the text says
// so. An inventory's reason is that it judges nothing, which its own section
// makes plain.
func (m moduleRun) outcome() string {
	outcome := strings.ToUpper(string(m.Result))
	if m.Reason == "" || m.Result == finding.ResultInformational {
		return outcome
	}
	return outcome + ": " + m.Reason
}

// textSection is one module's part of the all report: whether the module
// produced anything, whether a blank line sets it apart from the section
// before, its heading, and the module's own renderer. The heading and
// renderer are called only when the section is present, since they read the
// module's projection.
type textSection struct {
	present bool
	apart   bool
	heading func() string
	write   func(io.Writer) error
}

// writeSections writes each present section's heading and then its body,
// stopping at the first write error.
func writeSections(ew *render.ErrWriter, w io.Writer, sections []textSection) error {
	for _, s := range sections {
		if !s.present {
			continue
		}
		if s.apart {
			ew.Printf("\n")
		}
		ew.Printf("%s\n", s.heading())
		if err := ew.Err(); err != nil {
			return err
		}
		if err := s.write(w); err != nil {
			return err
		}
	}
	return nil
}

// writeSingleModuleText writes the report of a command that ran one inventory
// module, such as osinfo or owatch data status, as that module's own text with no all-report
// heading around it, after what the run installed from the operator's store.
// The projection names one module only for such a command, so a saved
// report is rendered as the run that wrote it was. A module with no data, as
// the sockets where they are not read, has its row, which says why.
func writeSingleModuleText(w io.Writer, v allResult, name string) error {
	if err := dataset.WriteOperatorText(w, v.Operator); err != nil {
		return err
	}
	switch name {
	case selection.NameOS:
		if v.System == nil {
			break
		}
		if err := writeSystem(w, v); err != nil {
			return err
		}
		return writeMatch(w, v.Vulns)
	case selection.NameSoftware:
		view := softwarelist.SoftwareView{}
		if v.Software != nil {
			view = *v.Software
		}
		if err := softwarelist.WriteText(w, view); err != nil {
			return err
		}
		return writeMatch(w, v.Vulns)
	case selection.NameListeners:
		if v.Sockets != nil {
			return sockets.WriteText(w, *v.Sockets)
		}
	case selection.NameDatasets:
		if v.Datasets != nil {
			return dataset.WriteText(w, *v.Datasets)
		}
	}
	return writeNoData(w, v.Modules, name)
}

// writeNoData writes the row of the module name, which ran alone and has no
// data: how it ended and why.
func writeNoData(w io.Writer, modules []moduleRun, name string) error {
	ew := render.NewErrWriter(w)
	for _, m := range modules {
		if m.Name == name {
			ew.Printf("%s  %s\n", m.Name, m.outcome())
		}
	}
	return ew.Err()
}

// vulnerabilitiesHeading heads the match's section of a text report.
const vulnerabilitiesHeading = "Vulnerabilities"

// writeSystem writes v's system as its module writes it, then, where the
// match found a vulnerability in the system, the line that sends the reader
// to the match's section: the system's own text states no finding.
func writeSystem(w io.Writer, v allResult) error {
	if err := osfingerprint.WriteViewText(w, *v.System); err != nil || v.Vulns == nil {
		return err
	}
	pointer := v.Vulns.SystemPointer()
	if pointer == "" {
		return nil
	}
	ew := render.NewErrWriter(w)
	ew.Printf("%s: %s\n", vulnerabilitiesHeading, pointer)
	return ew.Err()
}

// writeMatch writes the match of what one module collected under its heading,
// after that module's own text, or nothing for a report that holds no match.
func writeMatch(w io.Writer, v *vulnmatch.View) error {
	if v == nil {
		return nil
	}
	ew := render.NewErrWriter(w)
	ew.Printf("\n%s\n", vulnerabilitiesHeading)
	if err := ew.Err(); err != nil {
		return err
	}
	return vulnmatch.WriteText(w, *v)
}

// ranAlone is the module of a report whose rows name one module, with or
// without the match of what it collected, as a command that runs one module
// writes.
func ranAlone(modules []moduleRun) (string, bool) {
	name, n := "", 0
	for _, m := range modules {
		if m.Name != matching.Name {
			name = m.Name
			n++
		}
	}
	return name, n == 1
}

// isModuleSkipped reports whether --skip-modules names module.
func (c *allCmd) isModuleSkipped(module selection.CheckMask) bool {
	return c.skipped&module != 0
}
