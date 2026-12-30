// internal/security/audit/audit.go

// Package audit orchestrates the security checks: it selects the enabled set,
// runs them concurrently under a caller-supplied deadline, aggregates their
// findings and CWE references. It owns the serializable projection of a
// completed run and its text rendering.
package audit

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/papa0four/orkowatch/internal/dataset"
	"github.com/papa0four/orkowatch/internal/osfingerprint"
	"github.com/papa0four/orkowatch/internal/security/checker"
	"github.com/papa0four/orkowatch/internal/security/finding"
	"github.com/papa0four/orkowatch/internal/security/registry"
	"github.com/papa0four/orkowatch/internal/selection"
	"github.com/papa0four/orkowatch/internal/sockets"
)

type (
	// SecurityAuditor handles the orchestration of security checks. defines
	// reports whether the platform has definitions for a check, which decides
	// whether it runs; it is the registry's, and a field so the gate can be
	// tested whatever the data files define.
	SecurityAuditor struct {
		sshChecker        checker.SSHChecker
		firewallChecker   checker.FirewallChecker
		userChecker       checker.UserChecker
		permissionChecker checker.PermissionChecker
		observer          Observer
		options           Options
		osContext         registry.OSContext
		defines           func(registry.OSContext, string) bool
	}

	// Options configures the audit process. The run's deadline is not part of
	// Options: it arrives as the context passed to RunAudit, owned by the
	// command layer, and bounds the whole run.
	Options struct {
		// Observer is told when each check starts and finishes. Nil means
		// nobody is watching.
		Observer Observer
		Checks   []string

		// Unselected is why each check outside Checks is not run, in the
		// caller's words: the caller knows which of its flags left a check
		// out, and the audit does not. A check with no entry is reported as
		// not selected.
		Unselected map[string]string

		FilePermsPath string
		HostInfo      *osfingerprint.OSInfo

		// Sockets are the host's sockets, from which the SSH and firewall
		// checks record how far a service can be reached. Nil means the
		// audit reads them itself, once, when a check first needs them.
		Sockets *sockets.View

		// KnownExploited reads, for the host the audit ran on, how many
		// vulnerabilities known to be exploited are of each weakness class,
		// with the data that says so or why it was not read. Each finding
		// is given the count of its own class. Nil means the audit does not
		// consult it.
		KnownExploited func(ctx context.Context, host *osfingerprint.OSInfo) (ClassCounts, dataset.Use)
	}

	// ClassCounts is how many vulnerabilities known to be exploited are of
	// each weakness class, by its CWE identifier.
	ClassCounts interface {
		ClassCount(cwe string) int
	}

	// listenerSource reads the host's sockets for the checks once, unless the
	// caller supplied them.
	listenerSource struct {
		once     sync.Once
		supplied *sockets.View
		read     checker.Listeners
	}

	// Result represents the complete audit results. IncompleteChecks names,
	// in canonical order, the checks interrupted before they finished, so a
	// caller can report which ones to exclude or allow more time for.
	//
	// FingerprintError is set when no host identity was supplied and reading
	// one failed. The audit does not depend on it and runs regardless; the
	// report then carries no system block and says why in its place.
	//
	// Rules are the families whose rules the audit applied, and why only the
	// generic Linux rules were, where that is so.
	//
	// KnownExploited is the data the counts of known-exploited
	// vulnerabilities by weakness class were read from, or why they were
	// not, when the audit was given them to consult; classCounts are the
	// counts.
	Result struct {
		FingerprintError error
		StartTime        time.Time
		EndTime          time.Time
		Duration         time.Duration
		Results          []finding.AuditResult
		IncompleteChecks []string
		HostInfo         *osfingerprint.OSInfo
		Rules            *Rules
		Summary          Summary
		CWEs             []string
		KnownExploited   *dataset.Use

		classCounts ClassCounts
	}

	// Summary counts a completed audit at three levels: checks by their
	// aggregate result, the conditions those checks evaluated by result, and
	// the findings, which are the conditions that failed, by severity. The
	// result counts are what tell a check that determined something adverse
	// from one that could not determine anything. Only results and
	// severities that occurred are present in the maps.
	Summary struct {
		TotalChecks     int                    `json:"total_checks" yaml:"total_checks"`
		Checks          map[finding.Result]int `json:"checks" yaml:"checks"`
		TotalConditions int                    `json:"total_conditions" yaml:"total_conditions"`
		Conditions      map[finding.Result]int `json:"conditions" yaml:"conditions"`
		TotalFindings   int                    `json:"total_findings" yaml:"total_findings"`
		Findings        map[string]int         `json:"findings" yaml:"findings"`
	}

	// Observer is told what the audit is doing while it does it, which is how
	// a caller shows progress without the audit knowing anything about
	// terminals. CheckStarted is called in canonical check order as each
	// check is launched. CheckFinished is called from the goroutine that ran the
	// check, so several may arrive at once and an implementation must be safe
	// for concurrent use. A check excluded from the run produces neither call.
	// CheckProgress is called by a check that can count its own work, with
	// how many entries it has read so far.
	Observer interface {
		CheckStarted(name string)
		CheckProgress(name string, scanned int)
		CheckFinished(name string, result finding.AuditResult)
	}

	// noObserver is the Observer used when the caller supplied none.
	noObserver struct{}

	// checkRunner pairs a check's canonical name with its execution function
	checkRunner struct {
		name        string
		display     string
		description string
		run         func(ctx context.Context) finding.AuditResult
	}

	// indexedResult pairs a check result with its canonical index so
	// concurrent completions can be written back into a fixed-order slice.
	// incomplete marks a check interrupted before it finished.
	indexedResult struct {
		index      int
		result     finding.AuditResult
		incomplete bool
	}
)

// NewSecurityAuditor creates a new security auditor based on the OS
func NewSecurityAuditor(ctx context.Context, opts Options) *SecurityAuditor {
	osCtx := registry.DetectOS(ctx)

	auditor := &SecurityAuditor{
		observer:  opts.Observer,
		options:   opts,
		osContext: osCtx,
		defines:   registry.Defines,
	}
	if auditor.observer == nil {
		auditor.observer = noObserver{}
	}

	listeners := &listenerSource{supplied: opts.Sockets}
	auditor.sshChecker = checker.NewSSHChecker(osCtx, listeners.get)
	auditor.firewallChecker = checker.NewFirewallChecker(osCtx, listeners.get)
	auditor.userChecker = checker.NewUserChecker(osCtx)
	auditor.permissionChecker = checker.NewPermissionChecker(osCtx, opts.FilePermsPath, func(scanned int) {
		auditor.observer.CheckProgress(selection.NamePermissions, scanned)
	})

	return auditor
}

// get returns the sockets the caller supplied, or reads them on the first call
// and returns what that read on every later one. A read that fails, including
// on a platform whose sockets are not read, is returned as the reason.
func (l *listenerSource) get(ctx context.Context) checker.Listeners {
	l.once.Do(func() {
		redirected := sync.OnceValues(func() (bool, error) { return checker.LoopbackRedirect(ctx) })
		if l.supplied != nil {
			l.read = checker.Listeners{View: l.supplied, Redirected: redirected}
			return
		}
		view, err := sockets.Read(ctx)
		if err != nil {
			l.read = checker.Listeners{Unread: err.Error()}
			return
		}
		l.read = checker.Listeners{View: &view, Redirected: redirected}
	})
	return l.read
}

func (noObserver) CheckStarted(string) {}

func (noObserver) CheckProgress(string, int) {}

func (noObserver) CheckFinished(string, finding.AuditResult) {}

// maxConcurrentChecks returns the bound on simultaneously executing checks.
// The bound scales with the host rather than the check set, so adding checks
// queues work instead of multiplying simultaneous subprocess and filesystem
// load. Operators can lower it through the GOMAXPROCS environment variable.
func maxConcurrentChecks() int {
	return runtime.GOMAXPROCS(0)
}

// RunAudit executes the enabled checks concurrently, writing each result to
// its check's canonical index so output order is independent of completion
// order. A skipped check occupies its index with a notselected result, and
// one the platform defines no finding for with notchecked.
// ctx bounds the entire run, and cancellation propagates into checker exec
// and filesystem work.
func (sa *SecurityAuditor) RunAudit(ctx context.Context) (*Result, error) {
	if !registry.HasDefinitions(sa.osContext) {
		return nil, fmt.Errorf("no finding definitions for %s; the audit cannot report findings on this platform",
			sa.osContext.DisplayLabel())
	}
	runners := sa.checkRunners()
	enabled, err := enabledSet(runners, sa.options.Checks)
	if err != nil {
		return nil, err
	}

	fingerprint := sa.options.HostInfo
	var fingerprintErr error
	if fingerprint == nil {
		fingerprint, fingerprintErr = osfingerprint.GetOSFingerprint(ctx)
	}

	result := &Result{
		FingerprintError: fingerprintErr,
		StartTime:        time.Now(),
		HostInfo:         fingerprint,
		Rules:            rulesOf(sa.osContext),
		Results:          make([]finding.AuditResult, len(runners)),
	}

	sem := make(chan struct{}, maxConcurrentChecks())
	resultsChan := make(chan indexedResult)
	incompleteByIndex := make([]bool, len(runners))
	var wg sync.WaitGroup

	for i, r := range runners {
		if !enabled[r.name] {
			result.Results[i] = unrunResult(r, finding.ResultNotSelected, sa.unselectedReason(r.name))
			continue
		}
		if !sa.defines(sa.osContext, r.name) {
			result.Results[i] = unrunResult(r, finding.ResultNotChecked,
				fmt.Sprintf("no finding definitions for the %s check on %s", r.name, sa.osContext.DisplayLabel()))
			continue
		}
		sa.observer.CheckStarted(r.name)
		wg.Add(1)
		go func(idx int, c checkRunner) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			res, incomplete := timeCheck(ctx, c.run)
			res.Key = c.name
			sa.observer.CheckFinished(c.name, res)
			resultsChan <- indexedResult{index: idx, result: res, incomplete: incomplete}
		}(i, r)
	}

	go func() {
		wg.Wait()
		close(resultsChan)
	}()

	for ir := range resultsChan {
		result.Results[ir.index] = ir.result
		incompleteByIndex[ir.index] = ir.incomplete
	}

	for i, r := range runners {
		if incompleteByIndex[i] {
			result.IncompleteChecks = append(result.IncompleteChecks, r.name)
		}
	}

	finalize(result)
	if read := sa.options.KnownExploited; read != nil {
		result.MarkExploited(read(ctx, fingerprint))
	}
	return result, nil
}

// MarkExploited gives the result the counts of known-exploited
// vulnerabilities by weakness class and the data they were read from, or why
// none was. A report matched again after the catalog is refreshed is
// recounted from its view, by View.Recounted.
func (r *Result) MarkExploited(counts ClassCounts, use dataset.Use) {
	r.KnownExploited, r.classCounts = &use, counts
}

// checkRunners returns the canonical ordered check set. Slice position is
// the check's fixed output index.
func (sa *SecurityAuditor) checkRunners() []checkRunner {
	return []checkRunner{
		{
			name:        selection.NameFirewall,
			display:     sa.firewallChecker.Name(),
			description: sa.firewallChecker.Description(),
			run:         sa.firewallChecker.Check,
		},
		{
			name:        selection.NamePermissions,
			display:     sa.permissionChecker.Name(),
			description: sa.permissionChecker.Description(),
			run:         sa.permissionChecker.Check,
		},
		{
			name:        selection.NameSSH,
			display:     sa.sshChecker.Name(),
			description: sa.sshChecker.Description(),
			run:         sa.sshChecker.Check,
		},
		{
			name:        selection.NameUsers,
			display:     sa.userChecker.Name(),
			description: sa.userChecker.Description(),
			run:         sa.userChecker.Check,
		},
	}
}

// enabledSet  validates checks against the canonical runner set, rejecting
// unknown names and an empty set
func enabledSet(runners []checkRunner, checks []string) (map[string]bool, error) {
	known := make(map[string]bool, len(runners))
	for _, r := range runners {
		known[r.name] = true
	}
	enabled := make(map[string]bool, len(checks))
	for _, name := range checks {
		if !known[name] {
			return nil, fmt.Errorf("unknown check name %q", name)
		}
		enabled[name] = true
	}
	if len(enabled) == 0 {
		return nil, errors.New("all available checks were skipped; at least one must run")
	}
	return enabled, nil
}

// unselectedReason is why a check outside the run was left out of it.
func (sa *SecurityAuditor) unselectedReason(check string) string {
	if reason := sa.options.Unselected[check]; reason != "" {
		return reason
	}
	return "not selected"
}

// unrunResult returns the result row for a check that is not run, so it
// occupies its canonical index rather than vanishing from the set: one the
// operator excluded, and one the platform has no finding definitions for,
// which could report nothing it observed and whose row must not read as a
// clean one.
func unrunResult(r checkRunner, result finding.Result, reason string) finding.AuditResult {
	return finding.AuditResult{
		Key:         r.name,
		Name:        r.display,
		Description: r.description,
		Result:      result,
		Reason:      reason,
	}
}

// finalize computes duration, summary, and reference aggregation.
func finalize(result *Result) {
	result.EndTime = time.Now()
	result.Duration = result.EndTime.Sub(result.StartTime)
	result.Summary = summarize(result.Results)
	result.CWEs = failedCWEs(result.Results)
}

// failedCWEs returns the weaknesses the failed conditions map to,
// deduplicated in order of first occurrence. Each comes from the typed field
// its registry definition was validated to carry, so there is nothing to
// parse and nothing that can fail.
func failedCWEs(results []finding.AuditResult) []string {
	var cwes []string
	seen := make(map[finding.CWE]struct{})
	for _, result := range results {
		for _, condition := range result.Conditions {
			if condition.Result != finding.ResultFail || condition.Finding == nil || condition.Finding.CWE == "" {
				continue
			}
			if _, dup := seen[condition.Finding.CWE]; dup {
				continue
			}
			seen[condition.Finding.CWE] = struct{}{}
			cwes = append(cwes, string(condition.Finding.CWE))
		}
	}
	return cwes
}

// summarize counts checks and conditions by result and findings by severity.
// Everything derives from the conditions the checks recorded, so a check is
// never counted as passed for the mere absence of findings.
func summarize(results []finding.AuditResult) Summary {
	summary := Summary{
		TotalChecks: len(results),
		Checks:      make(map[finding.Result]int),
		Conditions:  make(map[finding.Result]int),
		Findings:    make(map[string]int),
	}

	for _, result := range results {
		summary.Checks[result.Result]++
		for _, condition := range result.Conditions {
			summary.TotalConditions++
			summary.Conditions[condition.Result]++
			if condition.Result == finding.ResultFail && condition.Finding != nil {
				summary.TotalFindings++
				summary.Findings[strings.ToUpper(finding.EffectiveSeverity(*condition.Finding))]++
			}
		}
	}
	return summary
}

// timeCheck runs fn and records its wall-clock span. A check whose context
// expired before fn returned is reported as an error whatever its conditions
// concluded: its output reflects an interrupted run and cannot stand as a
// completed evaluation. The second return value reports whether the check
// was interrupted.
func timeCheck(ctx context.Context, fn func(context.Context) finding.AuditResult) (finding.AuditResult, bool) {
	start := time.Now()
	result := fn(ctx)
	end := time.Now()
	result.StartTime = start
	result.EndTime = end
	result.Duration = end.Sub(start)

	if ctx.Err() != nil {
		result.Result = finding.ResultError
		result.Reason = fmt.Sprintf("check did not complete: %v", ctx.Err())
		return result, true
	}
	return result, false
}
