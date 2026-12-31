// internal/security/audit/run_test.go

package audit

import (
	"context"
	"maps"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/papa0four/orkowatch/internal/osfingerprint"
	"github.com/papa0four/orkowatch/internal/security/finding"
	"github.com/papa0four/orkowatch/internal/security/registry"
	"github.com/papa0four/orkowatch/internal/selection"
)

type (
	// standIn is a check a test supplies in place of a checker.
	standIn func(ctx context.Context) finding.AuditResult

	// watcher records what the audit tells its observer, and closes a
	// check's channel in finished once the audit has said it finished.
	watcher struct {
		mu            sync.Mutex
		started, done []string
		finished      map[string]chan struct{}
	}
)

// canonical is the checks in the order of a report.
var canonical = []string{selection.NameFirewall, selection.NamePermissions, selection.NameSSH, selection.NameUsers}

func (standIn) Name() string { return "Stand-in" }

func (standIn) Description() string { return "A check a test supplies" }

func (s standIn) Check(ctx context.Context) finding.AuditResult { return s(ctx) }

// passed is the result of a check whose one rule held.
func passed() finding.AuditResult {
	r := finding.AuditResult{Name: "Stand-in", Conditions: []finding.Condition{{Key: "stand.in", Result: finding.ResultPass}}}
	r.Conclude()
	return r
}

func newWatcher() *watcher {
	w := &watcher{finished: make(map[string]chan struct{})}
	for _, name := range canonical {
		w.finished[name] = make(chan struct{})
	}
	return w
}

func (w *watcher) CheckStarted(name string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.started = append(w.started, name)
}

func (*watcher) CheckProgress(string, int) {}

func (w *watcher) CheckFinished(name string, _ finding.AuditResult) {
	w.mu.Lock()
	w.done = append(w.done, name)
	w.mu.Unlock()
	close(w.finished[name])
}

// standInAuditor is an auditor that runs the checks given, each as its
// stand-in, on a platform that defines them all, with room for all of them
// to run at once whatever the machine: one stand-in waits on another.
func standInAuditor(t *testing.T, observer Observer, checks map[string]standIn) *SecurityAuditor {
	t.Helper()
	before := runtime.GOMAXPROCS(len(canonical))
	t.Cleanup(func() { runtime.GOMAXPROCS(before) })

	sa := NewSecurityAuditor(t.Context(), Options{
		Checks:   slices.Sorted(maps.Keys(checks)),
		Observer: observer,
		HostInfo: &osfingerprint.OSInfo{},
	})
	sa.osContext = registry.OSContext{Platform: registry.PlatformLinux, Families: []registry.Distro{registry.DistroGeneric}}
	sa.defines = func(registry.OSContext, string) bool { return true }
	sa.firewallChecker = checks[selection.NameFirewall]
	sa.permissionChecker = checks[selection.NamePermissions]
	sa.sshChecker = checks[selection.NameSSH]
	sa.userChecker = checks[selection.NameUsers]
	return sa
}

// keysOf is the key of each result, in order.
func keysOf(results []finding.AuditResult) []string {
	keys := make([]string, len(results))
	for i, result := range results {
		keys[i] = result.Key
	}
	return keys
}

// Checks that finish last to first are reported first to last, each at its
// place with its key, the check left out at its own; the observer hears of
// each check run as it starts, in that order, and of none left out.
func TestRunAuditKeepsCanonicalOrder(t *testing.T) {
	w := newWatcher()
	after := func(name string) standIn {
		return func(context.Context) finding.AuditResult {
			<-w.finished[name]
			return passed()
		}
	}
	sa := standInAuditor(t, w, map[string]standIn{
		selection.NameFirewall: after(selection.NameSSH),
		selection.NameSSH:      after(selection.NameUsers),
		selection.NameUsers:    func(context.Context) finding.AuditResult { return passed() },
	})

	result, err := sa.RunAudit(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got := keysOf(result.Results); !slices.Equal(got, canonical) {
		t.Errorf("the checks are reported as %v, want %v", got, canonical)
	}
	for _, check := range result.Results {
		want := finding.ResultPass
		if check.Key == selection.NamePermissions {
			want = finding.ResultNotSelected
		}
		if check.Result != want || check.StartTime.IsZero() == (want == finding.ResultPass) {
			t.Errorf("%s: %s, started %v; want %s", check.Key, check.Result, check.StartTime, want)
		}
	}
	if len(result.IncompleteChecks) != 0 || result.Summary.Checks[finding.ResultPass] != len(w.done) {
		t.Errorf("interrupted %v, summary %v", result.IncompleteChecks, result.Summary.Checks)
	}
	ran := []string{selection.NameFirewall, selection.NameSSH, selection.NameUsers}
	if !slices.Equal(w.started, ran) {
		t.Errorf("the observer heard the starts %v, want %v", w.started, ran)
	}
	slices.Reverse(ran)
	if !slices.Equal(w.done, ran) {
		t.Errorf("the checks finished as %v, want %v", w.done, ran)
	}
}

// A check that returns after the run's context ended is an error that did
// not complete, whatever it concluded, keeps what it recorded, and is named
// among the interrupted in the order of a report; one that returned before
// keeps its result.
func TestRunAuditNamesTheChecksInterrupted(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	w := newWatcher()
	ended := func(ctx context.Context) finding.AuditResult {
		<-ctx.Done()
		return passed()
	}
	sa := standInAuditor(t, w, map[string]standIn{
		selection.NameFirewall:    ended,
		selection.NamePermissions: ended,
		selection.NameSSH: func(ctx context.Context) finding.AuditResult {
			<-w.finished[selection.NameUsers]
			cancel()
			return passed()
		},
		selection.NameUsers: func(context.Context) finding.AuditResult { return passed() },
	})

	result, err := sa.RunAudit(ctx)
	if err != nil {
		t.Fatal(err)
	}
	interrupted := []string{selection.NameFirewall, selection.NamePermissions, selection.NameSSH}
	if !slices.Equal(result.IncompleteChecks, interrupted) {
		t.Errorf("the interrupted checks are %v, want %v", result.IncompleteChecks, interrupted)
	}
	for _, check := range result.Results {
		want, reason := finding.ResultError, "check did not complete: "+context.Canceled.Error()
		if check.Key == selection.NameUsers {
			want, reason = finding.ResultPass, ""
		}
		if check.Result != want || check.Reason != reason || len(check.Conditions) != len(passed().Conditions) {
			t.Errorf("%s: %s %q with %d conditions; want %s %q and what it recorded",
				check.Key, check.Result, check.Reason, len(check.Conditions), want, reason)
		}
	}
	if result.Summary.Checks[finding.ResultError] != len(interrupted) {
		t.Errorf("the summary counts %v", result.Summary.Checks)
	}
}

// A run that names a check the audit does not have, or names none, fails
// before any check starts.
func TestRunAuditRefusesAnUnknownOrEmptySet(t *testing.T) {
	for want, checks := range map[string][]string{
		`unknown check name "nope"`: {selection.NameUsers, "nope"},
		"at least one must run":     nil,
	} {
		w := newWatcher()
		sa := standInAuditor(t, w, map[string]standIn{selection.NameUsers: func(context.Context) finding.AuditResult { return passed() }})
		sa.options.Checks = checks
		result, err := sa.RunAudit(context.Background())
		if result != nil || err == nil || !strings.Contains(err.Error(), want) || len(w.started) != 0 {
			t.Errorf("%v: a result %t, error %v, started %v; want an error holding %q and nothing run", checks, result != nil, err, w.started, want)
		}
	}

	enabled, err := enabledSet(NewSecurityAuditor(t.Context(), Options{}).checkRunners(), []string{selection.NameSSH, selection.NameSSH})
	if err != nil || len(enabled) != 1 || !enabled[selection.NameSSH] {
		t.Errorf("a check named twice enables %v, %v", enabled, err)
	}
}

// A check is timed whatever became of it, and is interrupted only where the
// context had ended when it returned.
func TestTimeCheck(t *testing.T) {
	run := func(context.Context) finding.AuditResult { return passed() }

	result, interrupted := timeCheck(context.Background(), run)
	if interrupted || result.Result != finding.ResultPass || result.Reason != "" {
		t.Errorf("a check that finished: %s %q, interrupted %t", result.Result, result.Reason, interrupted)
	}
	if result.StartTime.IsZero() || result.EndTime.Before(result.StartTime) || result.Duration != result.EndTime.Sub(result.StartTime) {
		t.Errorf("timed from %v to %v as %v", result.StartTime, result.EndTime, result.Duration)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	result, interrupted = timeCheck(ctx, run)
	if !interrupted || result.Result != finding.ResultError || result.Reason != "check did not complete: "+context.Canceled.Error() {
		t.Errorf("a check whose context ended: %s %q, interrupted %t", result.Result, result.Reason, interrupted)
	}
	if result.StartTime.IsZero() || len(result.Conditions) != len(passed().Conditions) {
		t.Errorf("an interrupted check started %v with %d conditions", result.StartTime, len(result.Conditions))
	}
}
