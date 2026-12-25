//go:build linux || darwin || freebsd || openbsd || netbsd

// internal/security/checker/firewall_unix.go

package checker

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"strings"

	"github.com/papa0four/orkowatch/internal/arrival"
	"github.com/papa0four/orkowatch/internal/bsdfilter"
	"github.com/papa0four/orkowatch/internal/elevation"
	"github.com/papa0four/orkowatch/internal/hostcmd"
	"github.com/papa0four/orkowatch/internal/security/finding"
	"github.com/papa0four/orkowatch/internal/security/registry"
)

type (
	// UnixFirewallChecker implements FirewallChecker for Unix-like systems.
	// listeners returns the host's sockets, from which where the host
	// listens is recorded. elevated is whether the run is, which decides
	// whether a manager's command that failed is one to run again elevated.
	UnixFirewallChecker struct {
		checkIdentity
		listeners ListenersFunc
		elevated  bool
	}

	// firewallState is what a manager reported about its own enforcement.
	// The zero value is firewallUnknown, so a state parser that does not
	// recognize its input reports that it could not tell rather than
	// producing a clean result the host does not support.
	firewallState uint8

	// firewallBackend is the packet filter a manager programs. Two managers
	// that program the same backend are two views of one enforcement point
	// rather than two firewalls, which is why the host is judged by distinct
	// backends rather than by how many commands answered.
	firewallBackend string

	// kernelFilter is what the kernel itself says of a packet filter, asked
	// of no manager: the chains of it that can block what arrives at the
	// host, described, and what becomes of each kind of packet at each port,
	// or why the rules could not be read. name is what a report calls the
	// filter. The zero value is a platform whose managers are the only ones to
	// ask. defaultKey is the rule on a filter that lets most ports be reached,
	// empty on a platform that defines none.
	kernelFilter struct {
		name       string
		backend    firewallBackend
		chains     []string
		arrivals   []arrival.Arrival
		err        error
		defaultKey registry.FindingKey
	}

	// firewallTool is one firewall manager: the backend it programs, the
	// command that reports whether it is enforcing, the parser for that
	// report, the finding emitted when it is installed but not enforcing, and
	// how to list the rules it holds. rulesArgs is empty for a manager whose
	// state query already lists them, in which case the same output is parsed
	// twice. disabledKey is empty on platforms with no definition for the
	// condition, in which case each conclusion is narrated and no finding
	// fires. loaded is set for a filter that is a kernel module: one not
	// loaded is not filtering, and its commands then fail as they do when
	// they cannot read it, so it is told apart before they run. program is
	// the manager's own, whose package a rule of it rests on with the backend.
	// stoppedStatus is the status the state command exits with to say the
	// manager is not running, for one that answers so rather than in what it
	// prints; zero is a manager with no such answer. runsOthers is set for a
	// manager whose state command runs programs by their names, and fails
	// where it finds none. judge reads the rules it lists for what they do with
	// a packet, on a platform whose kernel does not state them itself.
	firewallTool struct {
		name          string
		program       string
		backend       firewallBackend
		loaded        func() bool
		stateArgs     []string
		stoppedStatus int
		runsOthers    bool
		parseState    func([]byte) firewallState
		rulesArgs     []string
		parseRules    func([]byte) []string
		judge         func(ctx context.Context, listing string) (bsdfilter.Rules, error)
		disabledKey   registry.FindingKey
	}

	// toolOutcome is what querying one manager established. state is
	// firewallUnknown when the query failed or its output was not
	// recognized, in which case result and reason say which, and failed is
	// set when a command of the manager failed. stopped is how a manager
	// that is not enforcing stands. program is where the manager's program
	// is, when it is installed, and rules what it filters by, where the
	// manager's are judged.
	toolOutcome struct {
		state   firewallState
		stopped string
		program string
		rules   bsdfilter.Rules
		result  finding.Result
		reason  string
		failed  bool
	}
)

// firewallEnabled is a filter turned on that filters only by the rules it
// holds: pf, ipfilter, and an ipfw whose default rule accepts admit every
// connection with none.
// firewallAbsent is a filter not in the kernel.
const (
	firewallUnknown firewallState = iota
	firewallEnforcing
	firewallDisabled
	firewallEnabled
	firewallAbsent
)

// NewFirewallChecker returns the firewall checker for Unix-like hosts.
func NewFirewallChecker(osCtx registry.OSContext, listeners ListenersFunc) *UnixFirewallChecker {
	return &UnixFirewallChecker{
		checkIdentity: checkIdentity{
			domain:   "Firewall Configuration",
			analyzes: "firewall configuration and rules",
			osCtx:    osCtx,
		},
		listeners: listeners,
		elevated:  elevation.Elevated(),
	}
}

// Check implements FirewallChecker interface for Unix systems. A manager is
// counted as protecting the host only when it reports that it is enforcing,
// and the host is judged by the distinct backends those managers program
// rather than by how many of them answered, so ufw reporting active over the
// same netfilter rule set iptables reports on is one enforcing firewall.
// Where the kernel states its rules it is taken over the managers, which can
// run with rules that block nothing.
// The host's rule rests on the managers found enforcing and the backends
// they program, and on nothing when none is.
// A query that fails, or output no parser recognizes, is concluded as such:
// it is not evidence of protection and not evidence of its absence.
func (f *UnixFirewallChecker) Check(ctx context.Context) finding.AuditResult {
	r := newReport(f.checkIdentity)
	f.judge(ctx, firewallTools(), readKernelFilter(), hostListening(r, f.listeners(ctx)), r)
	return r.finish(ctx)
}

// hostRule is the rule that something filters the host.
const hostRule registry.FindingKey = "firewall.no_active_manager"

// filtering is what the kernel and the managers together say of the host: the
// backends that filter it and what a report calls them, the rules that were
// judged, the managers that filter nothing by their place in the list, and the
// first that did not say.
type filtering struct {
	backends     map[firewallBackend]struct{}
	by           []string
	judged       []bsdfilter.Rules
	stopped      map[int]toolOutcome
	undetermined toolOutcome
}

// judge concludes each of tools' rules and the host's from them and from what
// the kernel says. A host left undetermined by a manager's command that
// failed is advised to run elevated when the run is not: what was read and
// not known reads the same elevated.
func (f *UnixFirewallChecker) judge(ctx context.Context, tools []firewallTool, kernel kernelFilter, reach finding.Evidence, r *report) {
	host := f.ask(ctx, tools, kernel, r)
	for i, tool := range tools {
		if outcome, ok := host.stopped[i]; ok {
			f.concludeStopped(tool, outcome.stopped, host.by, kernel, reach, r)
		}
	}

	switch {
	case len(host.backends) > 0:
		r.pass(hostRule)
		if len(host.backends) > 1 {
			r.note(finding.SymbolInfo, "NOTE: %d independent packet filters are enforcing - verify their rule sets do not conflict",
				len(host.backends))
		}
	case host.undetermined.reason != "":
		r.inconclusive(host.undetermined.result, host.undetermined.reason, hostRule)
	default:
		r.observed(hostRule, reach)
	}

	if len(host.judged) > 0 {
		devices, err := hostDevices(ctx)
		if err != nil {
			host.undetermined = toolOutcome{result: finding.ResultError, reason: noDevices(err)}
		}
		kernel.arrivals = arrival.Fates(devices, func(p arrival.Packet) (arrival.Fate, bool) { return bsdfilter.Through(host.judged, p) })
	}
	if kernel.defaultKey != "" {
		f.concludeDefault(kernel, host.by, host.undetermined, reach, r)
	}
}

// ask takes what the kernel says and asks each manager. Where the kernel gave
// its rules its word is the whole of it, so a manager that did not answer
// leaves nothing unknown.
func (f *UnixFirewallChecker) ask(ctx context.Context, tools []firewallTool, kernel kernelFilter, r *report) filtering {
	host := filtering{backends: make(map[firewallBackend]struct{}), stopped: make(map[int]toolOutcome)}
	filters := func(name string, backend firewallBackend, program string) {
		host.backends[backend] = struct{}{}
		host.by = append(host.by, name)
		for _, rule := range []registry.FindingKey{hostRule, kernel.defaultKey} {
			r.restsOnProgram(rule, program)
			r.restsOnComponent(rule, string(backend))
		}
	}
	if len(kernel.chains) > 0 {
		filters(kernel.name, kernel.backend, "")
		r.note(finding.SymbolOK, "%s filters what arrives at the host:", kernel.name)
		r.lines(kernel.chains...)
	}

	for i, tool := range tools {
		outcome := f.reportTool(ctx, tool, kernel, r)
		switch {
		case outcome.state == firewallDisabled:
			host.stopped[i] = outcome
		case outcome.state == firewallEnforcing:
			filters(tool.name, tool.backend, outcome.program)
			if outcome.rules != nil {
				host.judged = append(host.judged, outcome.rules)
			}
		case outcome.state == firewallUnknown && host.undetermined.reason == "" && !kernel.stated():
			host.undetermined = outcome
		}
	}
	host.undetermined = f.unread(host.undetermined, kernel)
	return host
}

// noDevices says that the host's interfaces could not be read, and why.
func noDevices(err error) string {
	return fmt.Sprintf("the host's interfaces and routes could not be read: %v", err)
}

// openings records what each interface is reached at: the ports the host's
// firewall lets new connections in at, for each protocol and version of IP,
// those it sends elsewhere, and those its rules do not show. It is recorded
// whatever the rule concludes, since what is open is a fact of the host.
func openings(arrivals []arrival.Arrival) []finding.Evidence {
	names := map[arrival.Protocol]map[arrival.Family]finding.FactName{
		arrival.TCP: {arrival.IPv4: finding.FactTCP4, arrival.IPv6: finding.FactTCP6},
		arrival.UDP: {arrival.IPv4: finding.FactUDP4, arrival.IPv6: finding.FactUDP6},
	}
	var listed []finding.Evidence
	for i := 0; i < len(arrivals); {
		var facts []finding.Fact
		other := make(map[arrival.Fate][]string)
		on := arrivals[i]
		for ; i < len(arrivals) && arrivals[i].Interface == on.Interface; i++ {
			a := arrivals[i]
			facts = append(facts, fact(names[a.Protocol][a.Family], cmp.Or(a.At(arrival.Accepted), "none")))
			for _, fate := range []arrival.Fate{arrival.Redirected, arrival.Unclear} {
				if ports := a.At(fate); ports != "" {
					other[fate] = append(other[fate], fmt.Sprintf("%s over %s: %s", a.Protocol, a.Family, ports))
				}
			}
		}
		if !on.Outside {
			facts = append(facts, fact(finding.FactScope, "not judged, since no default route leaves by it"))
		}
		listed = append(listed, evidence(finding.KindInterface, on.Interface, append(facts,
			fact(finding.FactRedirected, strings.Join(other[arrival.Redirected], "; ")), fact(finding.FactUnclear, strings.Join(other[arrival.Unclear], "; ")))...))
	}
	return listed
}

// concludeDefault concludes the rule on a filter that lets most ports be
// reached, which a host that nothing filters has none of. One kind of packet
// let in is enough for it to be observed, with each kind that is. It is judged
// on the interfaces that lead to other networks: what is let in on another is
// recorded, and is often meant.
func (f *UnixFirewallChecker) concludeDefault(kernel kernelFilter, filteredBy []string, undetermined toolOutcome, reach finding.Evidence, r *report) {
	kinds := make(map[arrival.Fate][]string)
	for _, a := range kernel.arrivals {
		if a.Outside {
			kinds[a.Fate] = append(kinds[a.Fate], a.String())
		}
	}
	open := openings(kernel.arrivals)
	accepted, unclear := strings.Join(kinds[arrival.Accepted], ", "), strings.Join(kinds[arrival.Unclear], ", ")

	switch {
	case len(filteredBy) == 0 && undetermined.reason != "":
		r.inconclusive(undetermined.result, undetermined.reason, kernel.defaultKey)
	case len(filteredBy) == 0:
		r.inconclusive(finding.ResultNotApplicable, "no firewall filters the host", kernel.defaultKey)
	case kernel.err != nil:
		r.inconclusive(finding.ResultError, f.advised(kernel.unread()), kernel.defaultKey)
	case (accepted+unclear != "" || len(kernel.arrivals) == 0) && undetermined.reason != "":
		// Another filter may block what those that answered let in.
		r.inconclusive(undetermined.result, undetermined.reason, kernel.defaultKey)
	case accepted != "":
		r.observed(kernel.defaultKey, append([]finding.Evidence{reach,
			evidence(finding.KindManager, cmp.Or(kernel.name, strings.Join(filteredBy, ", ")), fact(finding.FactState, "lets most ports be reached: "+accepted))}, open...)...)
	case unclear != "":
		r.inconclusiveOn(finding.ResultUnknown, "the rules do not show whether they let most ports be reached: "+unclear, open, kernel.defaultKey)
	default:
		r.passOn(open, kernel.defaultKey)
	}
}

// unread is why the host's firewall is not known: the first manager that did
// not say, or the kernel, where its rules could not be read.
func (f *UnixFirewallChecker) unread(manager toolOutcome, kernel kernelFilter) toolOutcome {
	if manager.reason == "" && kernel.err != nil {
		manager = toolOutcome{result: finding.ResultError, reason: kernel.unread(), failed: true}
	}
	if manager.failed {
		manager.reason = f.advised(manager.reason)
	}
	return manager
}

// stated reports that the kernel gave its rules.
func (k kernelFilter) stated() bool { return k.name != "" && k.err == nil }

// open reports that it did, and that none of them can block.
func (k kernelFilter) open() bool { return k.stated() && len(k.chains) == 0 }

// unread says that the kernel's rules could not be read, and why.
func (k kernelFilter) unread() string {
	return fmt.Sprintf("the rules %s holds could not be read: %v", k.name, k.err)
}

// advised is the reason something could not be read, with the advice to run
// elevated where the run is not.
func (f *UnixFirewallChecker) advised(reason string) string {
	if f.elevated {
		return reason
	}
	return reason + "; rerun with elevated privileges for a definitive result"
}

// concludeStopped concludes the rule of a manager that filters nothing. The
// rule says that nothing filters the host, so it holds where another filter
// does, and is not known where the kernel's rules could not be read. A
// manager with no rule of its own has said how it stands already.
func (f *UnixFirewallChecker) concludeStopped(tool firewallTool, state string, filteredBy []string, kernel kernelFilter, reach finding.Evidence, r *report) {
	switch {
	case tool.disabledKey == "":
	case len(filteredBy) > 0:
		r.pass(tool.disabledKey)
		r.note(finding.SymbolInfo, "%s: %s; the host is filtered by %s", tool.name, state, strings.Join(filteredBy, ", "))
	case kernel.err != nil:
		r.inconclusive(finding.ResultError, f.advised(fmt.Sprintf("%s is %s, and %s", tool.name, state, kernel.unread())), tool.disabledKey)
	default:
		r.observed(tool.disabledKey, evidence(finding.KindManager, tool.name, fact(finding.FactState, state)), reach)
	}
}

// reportTool queries one manager and concludes its rule, returning what it
// learned so the caller can judge the host as a whole. A failed query is an
// error and unrecognized output is unknown: the first could not look, the
// second looked and could not tell. A query that exits with the manager's
// stopped status has not failed: it is the manager's answer that it is not
// enforcing. The rule of a manager not enforcing is left for judge, since
// what it concludes depends on the other filters. An enabled filter is
// enforcing only when it holds rules, and one whose rules cannot be listed is
// an error. The rule of
// a manager that is installed and loaded rests on its program and backend,
// whatever it concludes.
func (f *UnixFirewallChecker) reportTool(ctx context.Context, tool firewallTool, kernel kernelFilter, r *report) toolOutcome {
	outcome := f.queryTool(ctx, tool, kernel, r)
	if outcome.state == firewallAbsent {
		return outcome
	}
	if program, err := hostcmd.Find(tool.program); err == nil {
		outcome.program = program
		r.restsOnProgram(tool.disabledKey, program)
		r.restsOnComponent(tool.disabledKey, string(tool.backend))
	}
	return outcome
}

// queryTool asks one manager for its state and concludes its rule, but for a
// manager not enforcing. One that says it is, where the kernel holds nothing
// that blocks, is not.
func (f *UnixFirewallChecker) queryTool(ctx context.Context, tool firewallTool, kernel kernelFilter, r *report) toolOutcome {
	path, err := hostcmd.Find(tool.stateArgs[0])
	switch {
	case errors.Is(err, fs.ErrNotExist):
		concludeTool(r, tool, finding.ResultNotApplicable, tool.name+" is not installed")
		return toolOutcome{state: firewallAbsent}
	case err != nil:
		return inconclusiveTool(r, tool, finding.ResultError, fmt.Sprintf("%s could not be looked for: %v", tool.name, err))
	}
	if tool.loaded != nil && !tool.loaded() {
		concludeTool(r, tool, finding.ResultNotApplicable, tool.name+" is not loaded")
		return toolOutcome{state: firewallAbsent}
	}

	run := hostcmd.Run
	if tool.runsOthers {
		run = hostcmd.RunWithPath
	}
	printed, err := run(ctx, path, tool.stateArgs[1:]...)
	if code, exited := hostcmd.ExitCode(err); exited && tool.stoppedStatus != 0 && code == tool.stoppedStatus {
		return notEnforcing(r, tool, "installed, not enforcing")
	}
	if err != nil {
		return failedTool(r, tool, fmt.Sprintf("%s is installed but its state could not be determined: %v", tool.name, err))
	}

	output := []byte(printed)
	switch state := tool.parseState(output); state {
	case firewallEnforcing:
		if kernel.open() {
			return notEnforcing(r, tool, "on, with rules that protect nothing of the host")
		}
		rules, err := f.listRules(ctx, tool, output)
		if err == nil {
			return f.enforcing(ctx, tool, rules, r)
		}
		reportEnforcing(r, tool, rules, err)
		return toolOutcome{state: state}
	case firewallEnabled:
		rules, err := f.listRules(ctx, tool, output)
		switch {
		case err != nil:
			return failedTool(r, tool, fmt.Sprintf("%s is enabled but its rules could not be listed: %v", tool.name, err))
		case len(rules) == 0 && tool.judge == nil:
			return notEnforcing(r, tool, "enabled, no rules")
		}
		return f.enforcing(ctx, tool, rules, r)
	case firewallDisabled:
		return notEnforcing(r, tool, "installed, not enforcing")
	default:
		return inconclusiveTool(r, tool, finding.ResultUnknown, tool.name+" state could not be determined from its output")
	}
}

// enforcing concludes a manager that is on and holds rules, by what they do
// where they are judged: one whose rules block nothing is not enforcing.
func (f *UnixFirewallChecker) enforcing(ctx context.Context, tool firewallTool, rules []string, r *report) toolOutcome {
	outcome := toolOutcome{state: firewallEnforcing}
	if tool.judge != nil {
		judged, err := tool.judge(ctx, strings.Join(rules, "\n"))
		if err != nil {
			return failedTool(r, tool, fmt.Sprintf("%s is enabled but what it filters could not be read: %v", tool.name, err))
		}
		devices, err := hostDevices(ctx)
		switch {
		case err != nil:
			return failedTool(r, tool, fmt.Sprintf("%s is enabled, and %s", tool.name, noDevices(err)))
		case !arrival.Any(devices, judged.Blocks) && len(rules) == 0:
			return notEnforcing(r, tool, "enabled, no rules")
		case !arrival.Any(devices, judged.Blocks):
			return notEnforcing(r, tool, "on, with rules that protect nothing of the host")
		}
		outcome.rules = judged
	}
	reportEnforcing(r, tool, rules, nil)
	return outcome
}

// listRules returns the rules a manager holds. A manager whose state query
// already produced the listing is not queried twice.
func (f *UnixFirewallChecker) listRules(ctx context.Context, tool firewallTool, stateOutput []byte) ([]string, error) {
	output := stateOutput
	if len(tool.rulesArgs) > 0 {
		listed, err := hostcmd.RunProgram(ctx, tool.rulesArgs[0], tool.rulesArgs[1:]...)
		if err != nil {
			return nil, err
		}
		output = []byte(listed)
	}
	return tool.parseRules(output), nil
}

// reportEnforcing concludes a manager's rule as held and lists what it
// enforces.
func reportEnforcing(r *report, tool firewallTool, rules []string, err error) {
	r.pass(tool.disabledKey)
	r.note(finding.SymbolOK, "%s is enforcing", tool.name)
	switch {
	case err != nil:
		r.note(finding.SymbolInfo, "%s rules could not be listed: %v", tool.name, err)
	case len(rules) == 0:
		r.note(finding.SymbolInfo, "%s reported no rules", tool.name)
	default:
		r.lines(rules...)
	}
}

// notEnforcing is a manager that is present and filtering nothing, in the
// state given, which is narrated for one with no rule to conclude.
func notEnforcing(r *report, tool firewallTool, state string) toolOutcome {
	if tool.disabledKey == "" {
		r.note(finding.SymbolWarning, "%s: %s", tool.name, state)
	}
	return toolOutcome{state: firewallDisabled, stopped: state}
}

// inconclusiveTool concludes a manager whose state could not be established.
func inconclusiveTool(r *report, tool firewallTool, result finding.Result, reason string) toolOutcome {
	concludeTool(r, tool, result, reason)
	return toolOutcome{result: result, reason: reason}
}

// failedTool concludes a manager whose command failed, so could not be read.
func failedTool(r *report, tool firewallTool, reason string) toolOutcome {
	outcome := inconclusiveTool(r, tool, finding.ResultError, reason)
	outcome.failed = true
	return outcome
}

// concludeTool records an inconclusive result against the manager's rule,
// or narrates it where the platform defines no rule, so a manager without
// one still says what was found.
func concludeTool(r *report, tool firewallTool, result finding.Result, reason string) {
	if tool.disabledKey == "" {
		r.note(finding.SymbolInfo, "%s", reason)
		return
	}
	r.inconclusive(result, reason, tool.disabledKey)
}
