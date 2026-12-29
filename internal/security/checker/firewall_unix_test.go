//go:build linux || darwin || freebsd || openbsd || netbsd

// internal/security/checker/firewall_unix_test.go

package checker

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/papa0four/orkowatch/internal/bsdfilter"
	"github.com/papa0four/orkowatch/internal/security/finding"
	"github.com/papa0four/orkowatch/internal/security/registry"
)

// Every manager a platform lists has what reportTool uses without asking: a
// name, a backend, a state command and both parsers. No two share a name.
func TestFirewallToolsAreComplete(t *testing.T) {
	seen := make(map[string]bool)
	for _, tool := range firewallTools() {
		if tool.name == "" || tool.backend == "" || len(tool.stateArgs) == 0 || tool.parseState == nil || tool.parseRules == nil {
			t.Errorf("%q: backend %q, state command %q, or a parser is missing", tool.name, tool.backend, tool.stateArgs)
		}
		if seen[tool.name] {
			t.Errorf("%q is listed twice", tool.name)
		}
		seen[tool.name] = true
	}
}

// A filter not loaded is absent, and an enabled filter is enforcing only when
// it holds rules: with none it is not enforcing, and with rules that cannot be
// listed it is undetermined. A state command that exits with the tool's
// stopped status says the tool is not enforcing, and with any other status
// was not read. A manager that says it enforces and whose rules could not be
// listed is undetermined where its rules are judged, since it enforces only
// by what they do, and is enforcing where they are not. A tool with no rule
// of its own narrates each.
func TestReportToolEnabledAndNotLoaded(t *testing.T) {
	enabled := func([]byte) firewallState { return firewallEnabled }
	enforcing := func([]byte) firewallState { return firewallEnforcing }
	judged := func(context.Context, string) (bsdfilter.Rules, error) { return nil, nil }
	lines := func(out []byte) []string { return strings.Fields(string(out)) }

	for _, tc := range []struct {
		name      string
		tool      firewallTool
		wantState firewallState
		wantLine  string
	}{
		{
			name:      "not loaded",
			tool:      firewallTool{name: "x", loaded: func() bool { return false }, stateArgs: []string{"printf", "on"}, parseState: enabled},
			wantState: firewallAbsent,
			wantLine:  finding.SymbolInfo + " x is not loaded",
		},
		{
			name:      "enabled, no rules",
			tool:      firewallTool{name: "x", stateArgs: []string{"printf", "on"}, parseState: enabled, rulesArgs: []string{"printf", ""}, parseRules: lines},
			wantState: firewallDisabled,
			wantLine:  finding.SymbolWarning + " x: enabled, no rules",
		},
		{
			name:      "enabled with a rule",
			tool:      firewallTool{name: "x", stateArgs: []string{"printf", "on"}, parseState: enabled, rulesArgs: []string{"printf", "block"}, parseRules: lines},
			wantState: firewallEnforcing,
			wantLine:  "block",
		},
		{
			name:      "not installed",
			tool:      firewallTool{name: "x", stateArgs: []string{"owatch-no-such-program"}, parseState: enabled},
			wantState: firewallAbsent,
			wantLine:  finding.SymbolInfo + " x is not installed",
		},
		{
			name:      "stopped by status",
			tool:      firewallTool{name: "x", stateArgs: []string{"sh", "-c", "echo not running >&2; exit 3"}, stoppedStatus: 3, parseState: enabled},
			wantState: firewallDisabled,
			wantLine:  finding.SymbolWarning + " x: installed, not enforcing",
		},
		{
			name:      "another status than stopped",
			tool:      firewallTool{name: "x", stateArgs: []string{"sh", "-c", "echo failed >&2; exit 4"}, stoppedStatus: 3, parseState: enabled},
			wantState: firewallUnknown,
			wantLine:  finding.SymbolInfo + " x is installed but its state could not be determined: exit status 4: failed",
		},
		{
			name:      "state not read",
			tool:      firewallTool{name: "x", stateArgs: []string{"sh", "-c", "echo the reason >&2; exit 3"}, parseState: enabled},
			wantState: firewallUnknown,
			wantLine:  finding.SymbolInfo + " x is installed but its state could not be determined: exit status 3: the reason",
		},
		{
			name:      "enabled, rules not listed",
			tool:      firewallTool{name: "x", stateArgs: []string{"printf", "on"}, parseState: enabled, rulesArgs: []string{"false"}, parseRules: lines},
			wantState: firewallUnknown,
			wantLine:  finding.SymbolInfo + " x is enabled but its rules could not be listed: exit status 1",
		},
		{
			name:      "enforcing, judged rules not listed",
			tool:      firewallTool{name: "x", stateArgs: []string{"printf", "on"}, parseState: enforcing, rulesArgs: []string{"false"}, parseRules: lines, judge: judged},
			wantState: firewallUnknown,
			wantLine:  finding.SymbolInfo + " x is enabled but its rules could not be listed: exit status 1",
		},
		{
			name:      "enforcing, rules that are not judged not listed",
			tool:      firewallTool{name: "x", stateArgs: []string{"printf", "on"}, parseState: enforcing, rulesArgs: []string{"false"}, parseRules: lines},
			wantState: firewallEnforcing,
			wantLine:  finding.SymbolOK + " x is enforcing",
		},
	} {
		r := newReport(checkIdentity{})
		got := (&UnixFirewallChecker{}).reportTool(context.Background(), tc.tool, kernelFilter{}, r)
		if got.state != tc.wantState {
			t.Errorf("%s: state %d, want %d", tc.name, got.state, tc.wantState)
		}
		if !slices.Contains(r.result.Details, tc.wantLine) {
			t.Errorf("%s: details %q lack %q", tc.name, r.result.Details, tc.wantLine)
		}
	}
}

// A host no manager settles is advised to run elevated only when a command
// of the manager failed and the run is not elevated: output the check does
// not know reads the same to an elevated run, and so does a command that
// failed for one.
func TestHostFirewallAdvisesElevationWhereItCouldHelp(t *testing.T) {
	const advice = "rerun with elevated privileges"
	unknown := func([]byte) firewallState { return firewallUnknown }
	enabled := func([]byte) firewallState { return firewallEnabled }
	lines := func(out []byte) []string { return strings.Fields(string(out)) }
	linux := checkIdentity{osCtx: registry.OSContext{Platform: registry.PlatformLinux, Families: []registry.Distro{registry.DistroGeneric}}}

	for _, tc := range []struct {
		name     string
		tool     firewallTool
		elevated bool
		result   finding.Result
		advised  bool
	}{
		{"state not read", firewallTool{name: "x", stateArgs: []string{"false"}, parseState: unknown}, false, finding.ResultError, true},
		{"state not read, elevated", firewallTool{name: "x", stateArgs: []string{"false"}, parseState: unknown}, true, finding.ResultError, false},
		{"rules not listed", firewallTool{name: "x", stateArgs: []string{"printf", "on"}, parseState: enabled, rulesArgs: []string{"false"}, parseRules: lines}, false, finding.ResultError, true},
		{"output not known", firewallTool{name: "x", stateArgs: []string{"printf", "on"}, parseState: unknown}, false, finding.ResultUnknown, false},
	} {
		r := newReport(linux)
		(&UnixFirewallChecker{elevated: tc.elevated}).judge(context.Background(), []firewallTool{tc.tool}, kernelFilter{}, finding.Evidence{}, r)
		if len(r.result.Conditions) != 1 {
			t.Fatalf("%s: conditions %+v, want the host's alone", tc.name, r.result.Conditions)
		}
		host := r.result.Conditions[0]
		if host.Result != tc.result || strings.Contains(host.Reason, advice) != tc.advised {
			t.Errorf("%s: %s %q, want %s and the advice %t", tc.name, host.Result, host.Reason, tc.result, tc.advised)
		}
	}
}

// A manager that says it enforces, whose rules are judged and could not be
// listed, passes no rule: with a rule ahead of its default that admits
// everything it filters nothing, which only the listing shows.
func TestUnlistedJudgedRulesPassNoRule(t *testing.T) {
	const defaultRule registry.FindingKey = "firewall.accepts_by_default"
	tool := firewallTool{
		name: "x", backend: "netfilter", stateArgs: []string{"printf", "on"}, rulesArgs: []string{"false"},
		parseState: func([]byte) firewallState { return firewallEnforcing },
		parseRules: func([]byte) []string { return nil },
		judge:      func(context.Context, string) (bsdfilter.Rules, error) { return nil, nil },
	}
	r := newReport(checkIdentity{osCtx: registry.OSContext{Platform: registry.PlatformLinux, Families: []registry.Distro{registry.DistroGeneric}}})
	(&UnixFirewallChecker{}).judge(context.Background(), []firewallTool{tool}, kernelFilter{defaultKey: defaultRule}, finding.Evidence{}, r)

	for _, rule := range []registry.FindingKey{hostRule, defaultRule} {
		index, ok := r.index[rule]
		if !ok {
			t.Fatalf("%s was not concluded: %+v", rule, r.result.Conditions)
		}
		if got := r.result.Conditions[index]; got.Result != finding.ResultError || !strings.Contains(got.Reason, "could not be listed") {
			t.Errorf("%s is %s (%s), want an error that says the rules could not be listed", rule, got.Result, got.Reason)
		}
	}
}
