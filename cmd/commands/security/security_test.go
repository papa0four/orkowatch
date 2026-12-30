// cmd/commands/security/security_test.go

package security

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"

	"github.com/papa0four/orkowatch/cmd/commands/cliargs"
	"github.com/papa0four/orkowatch/cmd/commands/delivery/deliverytest"
	"github.com/papa0four/orkowatch/cmd/commands/held"
	"github.com/papa0four/orkowatch/cmd/commands/matching"
	"github.com/papa0four/orkowatch/cmd/commands/matching/matchingtest"
	"github.com/papa0four/orkowatch/cmd/commands/refresh"
	"github.com/papa0four/orkowatch/internal/dataset"
	"github.com/papa0four/orkowatch/internal/dataset/store"
	"github.com/papa0four/orkowatch/internal/elevation"
	"github.com/papa0four/orkowatch/internal/osfingerprint"
	"github.com/papa0four/orkowatch/internal/security/audit"
	"github.com/papa0four/orkowatch/internal/security/finding"
	"github.com/papa0four/orkowatch/internal/selection"
	"github.com/papa0four/orkowatch/internal/softwarelist"
	"github.com/papa0four/orkowatch/internal/tui"
	"github.com/papa0four/orkowatch/internal/vulnmatch"
)

// The audit command's report states what its run installed from the
// operator's store and that it was not elevated, in its projection, its text,
// and the browser; the audit's own projection never does, so under all the run
// states each once.
func TestAuditReportStatesWhatItsRunDid(t *testing.T) {
	operator := &dataset.Operator{Store: "/home/a/store", Installed: []string{"kev"}}
	notice := &elevation.Notice{Statement: "Not elevated.", Advice: "Elevate."}
	result := &audit.Result{}
	if v := result.View(""); v.Operator != nil || v.Unelevated != nil {
		t.Fatal("the audit's own projection states what its run did")
	}
	r := auditReport{c: &auditCmd{audit: &AuditFlags{}}, result: result, operator: operator, unelevated: notice}
	if v, ok := r.View().(audit.View); !ok || v.Unelevated != notice || r.Browse("").Notice != notice.Text() {
		t.Errorf("the report's projection states %+v and its browser %q", v.Unelevated, r.Browse("").Notice)
	}
	if made := r.c.report(result, held.New(nil, nil, time.Time{}), hostMatch{}); !reflect.DeepEqual(made.unelevated, elevation.Unelevated()) {
		t.Errorf("a run's report states %+v", made.unelevated)
	}
	var head strings.Builder
	if err := r.WriteText(&head); err != nil || !strings.HasPrefix(head.String(), "! Not elevated.\n  Elevate.\n\n") {
		t.Errorf("the report's text begins %.60q, %v", head.String(), err)
	}
	if v, ok := r.View().(audit.View); !ok || v.Operator != operator {
		t.Errorf("the report's projection states %+v", v.Operator)
	}
	var b strings.Builder
	if err := r.WriteText(&b); err != nil || !strings.Contains(b.String(), "Installed from /home/a/store: kev\n") {
		t.Errorf("the report's text is %q, %v", b.String(), err)
	}
	if !slices.ContainsFunc(r.Browse("").Tabs, func(tab tui.Tab) bool { return tab.ID == tui.TabDatasets }) {
		t.Error("the browser offers no Datasets tab")
	}
}

// The audit command hands what its run installed on opening the store to the
// report it delivers, and states in the report's system what the run's
// datasets state of the support of the host's release, here why nothing is
// stated, since the store holds no record.
func TestAuditCommandReportsWhatItsRunInstalled(t *testing.T) {
	s := store.At(filepath.Join(t.TempDir(), "store"))
	data := held.New(func(context.Context, []dataset.Dataset, *osfingerprint.OSInfo, time.Time) (store.Store, store.Adoption, error) {
		return s, store.Adoption{From: "/home/a/store", Outcomes: []store.Outcome{{ID: "kev", Result: store.Installed}}}, nil
	}, nil, time.Now())
	dir, saving := deliverytest.ReportFile(t)

	c, cmd := newAuditCmd()
	var runErr error
	cmd.RunE = func(cmd *cobra.Command, _ []string) error {
		if err := c.validateFlags(cmd); err != nil {
			return err
		}
		mask, err := c.buildMask()
		if err != nil {
			return err
		}
		runErr = c.runAuditWithTimeout(cmd, mask, data, false)
		return nil
	}
	cmd.SilenceUsage, cmd.SilenceErrors = true, true
	cmd.SetArgs(append([]string{"--ssh", "-o", "json"}, saving...))
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	if runErr != nil {
		t.Skipf("the audit does not run on this host: %v", runErr)
	}

	files, err := filepath.Glob(filepath.Join(dir, "*.json"))
	if err != nil || len(files) != 1 {
		t.Fatalf("the report files are %v, %v", files, err)
	}
	raw, err := os.ReadFile(files[0])
	if err != nil {
		t.Fatal(err)
	}
	var report struct {
		Operator *dataset.Operator         `json:"operator"`
		System   *osfingerprint.SystemView `json:"system_info"`
	}
	if err := json.Unmarshal(raw, &report); err != nil {
		t.Fatal(err)
	}
	if report.System == nil || report.System.Support == nil || report.System.Support.NotStated == "" {
		t.Errorf("the report's system states %+v of the support of its release", report.System)
	}
	if report.Operator == nil || !slices.Equal(report.Operator.Installed, []string{"kev"}) {
		t.Errorf("the report states %+v, want kev installed", report.Operator)
	}
}

// selected runs the audit command's own parsing and validation on args,
// through cobra, and returns the checks and the scan root they settle on in
// place of running the audit. The arguments are read as the binary reads
// them, with a name a shell split off a list put back.
func selected(t *testing.T, args ...string) (selection.CheckMask, string, error) {
	t.Helper()

	c, cmd := newAuditCmd()
	var mask selection.CheckMask
	cmd.RunE = func(cmd *cobra.Command, _ []string) error {
		if err := c.validateFlags(cmd); err != nil {
			return err
		}
		var err error
		mask, err = c.buildMask()
		return err
	}
	cmd.SilenceUsage, cmd.SilenceErrors = true, true
	cmd.SetOut(io.Discard)
	cmd.SetErr(io.Discard)
	cmd.SetArgs(cliargs.Rejoin(cmd, args))

	err := cmd.Execute()
	return mask, c.scanRoot, err
}

func TestFilePermsSelection(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "file")
	if err := os.WriteFile(file, []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(dir, "missing")

	tests := []struct {
		name     string
		args     []string
		wantMask selection.CheckMask
		wantRoot string
		wantErr  string
	}{
		{"no flag selects every check", nil, EveryCheck, "", ""},
		{"a bare flag selects the check over the whole system", []string{"--fperms"}, selection.CheckPerms, "", ""},
		{"a flag after a bare flag is a flag", []string{"--fperms", "--plain"}, selection.CheckPerms, "", ""},
		{"a bare flag beside another check", []string{"--fperms", "--ssh"}, selection.CheckPerms | selection.CheckSSH, "", ""},
		{"a directory after the flag", []string{"--fperms", dir}, selection.CheckPerms, dir, ""},
		{"a directory after an equals sign", []string{"--fperms=" + dir}, selection.CheckPerms, dir, ""},
		{"a file after the flag", []string{"--plain", "--fperms", file}, selection.CheckPerms, file, ""},
		{"a path and then another check", []string{"--fperms", dir, "--users"}, selection.CheckPerms | selection.CheckUsers, dir, ""},

		{"a path that does not exist", []string{"--fperms", missing}, 0, "", "path is not accessible"},
		{"an empty path after the flag", []string{"--fperms", ""}, 0, "", "requires a path"},
		{"an empty path after an equals sign", []string{"--fperms="}, 0, "", "requires a path"},
		{"two paths after the flag", []string{"--fperms", dir, file}, 0, "", "one path is taken"},
		{"a path after an equals sign and another", []string{"--fperms=" + dir, file}, 0, "", "one path is taken"},
		{"a path with no flag", []string{dir}, 0, "", "unexpected argument " + strconv.Quote(dir) + " to audit; a path to scan is given after --fperms"},
		{"a path after another check's flag", []string{"--ssh", dir}, 0, "", "a path to scan is given after --fperms"},
		{"the check selected and skipped", []string{"--fperms", "--skip-checks", "permissions"}, 0, "", "all available checks were skipped"},
		{"a list a shell split on its comma", []string{"--ssh", "--fwall", "--users", "--skip-checks", "ssh", "fwall"}, selection.CheckUsers, "", ""},
		{"a list a shell split after its comma", []string{"--ssh", "--users", "--skip-checks", "ssh,", "users", "--fwall"}, selection.CheckFirewall, "", ""},
		{"a path after a list", []string{"--fperms", "--ssh", "--skip-checks", "ssh", dir}, selection.CheckPerms, dir, ""},
		{"a check skipped that was not selected", []string{"--ssh", "--skip-checks", "ssh,users"}, 0, "",
			"--skip-checks names users, not among the checks selected by --ssh"},
		{"two checks skipped that were not selected", []string{"--fperms", "--ssh", "--skip-checks", "users", "fwall"}, 0, "",
			"--skip-checks names firewall and users, not among the checks selected by --fperms and --ssh"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mask, root, err := selected(t, tt.args...)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("error = %v, want one containing %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if mask != tt.wantMask || root != tt.wantRoot {
				t.Errorf("selected checks %v over %q, want %v over %q",
					selection.EnabledChecks(mask), root, selection.EnabledChecks(tt.wantMask), tt.wantRoot)
			}
		})
	}
}

// The question is asked before a scan of the whole system and before no
// other, which is what a bare --fperms now selects.
func TestConfirmFullScan(t *testing.T) {
	tests := []struct {
		name        string
		yes         bool
		mask        selection.CheckMask
		scanRoot    string
		interactive bool
		answer      string
		asked       bool
		wantErr     error
	}{
		{"the whole system, declined", false, selection.CheckPerms, "", true, "n\n", true, ErrScanDeclined},
		{"the whole system, no answer", false, selection.CheckPerms, "", true, "", true, ErrScanDeclined},
		{"the whole system, accepted", false, selection.CheckPerms, "", true, "y\n", true, nil},
		{"the whole system with --yes", true, selection.CheckPerms, "", true, "", false, nil},
		{"the whole system with no terminal", false, selection.CheckPerms, "", false, "", false, nil},
		{"a path", false, selection.CheckPerms, "/etc", true, "", false, nil},
		{"the check not selected", false, selection.CheckSSH, "", true, "", false, nil},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var out bytes.Buffer
			flags := &AuditFlags{yes: tt.yes}
			err := flags.ConfirmFullScan(tt.mask, tt.scanRoot, tt.interactive, strings.NewReader(tt.answer), &out)
			if !errors.Is(err, tt.wantErr) || (tt.wantErr == nil && err != nil) {
				t.Errorf("ConfirmFullScan() = %v, want %v", err, tt.wantErr)
			}
			if asked := out.Len() > 0; asked != tt.asked {
				t.Errorf("asked = %v, want %v", asked, tt.asked)
			}
		})
	}
}

// A check left out of a run says which way it was left out: named in
// --skip-checks, or not among the checks the selection flags named.
func TestUnselectedSaysWhy(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want map[string]string
	}{
		{"every check runs", nil, map[string]string{}},
		{"one check selected", []string{"--fperms"},
			map[string]string{"firewall": reasonNotSelected, "ssh": reasonNotSelected, "users": reasonNotSelected}},
		{"two checks skipped", []string{"--skip-checks", "ssh,users"},
			map[string]string{"ssh": reasonSkipped, "users": reasonSkipped}},
		{"two selected and one of them skipped", []string{"--fperms", "--ssh", "--skip-checks", "ssh"},
			map[string]string{"firewall": reasonNotSelected, "ssh": reasonSkipped, "users": reasonNotSelected}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, cmd := newAuditCmd()
			var got map[string]string
			cmd.RunE = func(cmd *cobra.Command, _ []string) error {
				if err := c.validateFlags(cmd); err != nil {
					return err
				}
				mask, err := c.buildMask()
				got = c.audit.Unselected(mask)
				return err
			}
			cmd.SilenceUsage, cmd.SilenceErrors = true, true
			cmd.SetArgs(tt.args)
			if err := cmd.Execute(); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("Unselected() = %v, want %v", got, tt.want)
			}
		})
	}
}

// The audit takes no flag asking for CVE data: matching runs whenever
// datasets are held, so there is nothing to ask for.
func TestAuditHasNoEnrichFlag(t *testing.T) {
	for _, flag := range []string{"--enrich", "-e"} {
		if _, _, err := selected(t, flag); err == nil || !strings.Contains(err.Error(), "unknown") {
			t.Errorf("%s: %v, want it refused as unknown", flag, err)
		}
	}
}

// The audit reads the catalog and what states the support of the release of
// the host its report names; and a result whose host the audit identified
// itself has that support stated from the run's datasets, while one that
// carries a statement keeps it and one with no host states nothing.
func TestAuditStatesTheSupportOfTheRelease(t *testing.T) {
	var ids []string
	for _, d := range AuditReads(nil) {
		ids = append(ids, d.ID())
	}
	if !slices.Equal(ids, []string{"kev", "lifecycle", "lifecycle-vendor"}) {
		t.Errorf("the audit reads %v", ids)
	}

	s := store.At(filepath.Join(t.TempDir(), "store"))
	data := held.New(func(context.Context, []dataset.Dataset, *osfingerprint.OSInfo, time.Time) (store.Store, store.Adoption, error) {
		return s, store.Adoption{}, nil
	}, nil, time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC))
	result := &audit.Result{HostInfo: &osfingerprint.OSInfo{OS: osfingerprint.OSLinux, Platform: "debian", PlatformVersion: "12"}}
	StateSupport(context.Background(), data, result)
	if got := result.HostInfo.Support; got == nil || !strings.HasPrefix(got.NotStated, "lifecycle is not held") {
		t.Errorf("the audit's host states %+v", got)
	}
	if view := result.View(""); view.SystemInfo == nil || view.SystemInfo.Support == nil {
		t.Errorf("the audit's report does not carry the statement: %+v", view.SystemInfo)
	}
	kept := &osfingerprint.Support{Release: "Debian 12 (Bookworm)"}
	result.HostInfo.Support = kept
	StateSupport(context.Background(), data, result)
	if result.HostInfo.Support != kept {
		t.Error("a statement a module before the audit made was replaced")
	}
	StateSupport(context.Background(), data, &audit.Result{})
	StateSupport(context.Background(), data, nil)
}

// told records what a run tells its display.
type told struct{ calls []string }

func (r *told) Start(id string)         { r.calls = append(r.calls, "start "+id) }
func (r *told) Progress(string, string) {}
func (r *told) Finish(id string, o tui.Outcome) {
	r.calls = append(r.calls, "finish "+id+" "+string(o.Result))
}

// The audit command's report associates its audit with the match its run
// made of the host: a condition lists the vulnerability in the package it
// rests on, and the report names what the match was made against with why
// the run read no inventory; the match itself is no part of the report, and
// a report with no match states nothing of one.
func TestAuditReportAssociatesItsMatch(t *testing.T) {
	result := &audit.Result{Results: []finding.AuditResult{{Key: "ssh", Conditions: []finding.Condition{{
		Key: "ssh.root_login_permitted", Result: finding.ResultPass,
		RestsOn: []finding.RestsOn{{Kind: finding.RestPackage, Name: "libssl3", Manager: "dpkg", File: "/usr/lib/libssl.so.3"}},
	}}}}}
	matched := &vulnmatch.View{Order: "dpkg", Packages: []vulnmatch.PackageMatches{{
		Package: "openssl", Installed: "3.0.11-1", Binaries: []string{"libssl3"},
		Vulnerabilities: []vulnmatch.Vulnerability{{ID: "CVE-2026-0001", Status: vulnmatch.StatusUnfixed}},
	}}}
	matched.ID = "records"
	c := &auditCmd{audit: &AuditFlags{}}

	r := auditReport{c: c, result: result, matched: hostMatch{view: matched, packagesNotRead: "no package manager"}}
	v := r.view()
	listed := v.Results[0].Conditions[0].Vulnerabilities
	if len(listed) != 1 || listed[0].ID != "CVE-2026-0001" || v.Associated == nil || v.Associated.ID != "records" || v.Associated.PackagesNotRead != "no package manager" {
		t.Errorf("the condition lists %+v, associated with %+v", listed, v.Associated)
	}
	if matched.Packages[0].Vulnerabilities[0].Conditions != nil {
		t.Error("the run's match was changed")
	}
	var text strings.Builder
	if err := r.WriteText(&text); err != nil {
		t.Fatal(err)
	}
	if want := "Vulnerabilities in what conditions rest on: " + matched.About() + "\n  The installed software was not judged: its inventory was not read: no package manager\n"; !strings.Contains(text.String(), want) {
		t.Errorf("the text lacks %q:\n%s", want, text.String())
	}
	if strings.Contains(text.String(), "Matched against") {
		t.Errorf("the report holds the match's own section:\n%s", text.String())
	}
	if alone := (auditReport{c: c, result: result}).view(); alone.Associated != nil || alone.Results[0].Conditions[0].Vulnerabilities != nil {
		t.Errorf("a report with no match states %+v", alone.Associated)
	}
}

// The audit command matches the host ahead of its checks, from one read of
// the inventory, on a row of its own that leads the progress; it asks about
// what the audit reads and what the host is matched against; and an
// inventory that cannot be read leaves a match with why no packages were
// judged, and the host still given to the audit.
func TestAuditCommandMatchesTheHost(t *testing.T) {
	records, data, _ := matchingtest.Held(t)
	reads := 0
	c, _ := newAuditCmd()
	c.matching = matching.Matching{
		Host:     func(context.Context) (*osfingerprint.OSInfo, error) { return matchingtest.Debian, nil },
		Matched:  []held.Source{records},
		Coverage: "Debian",
	}
	c.installed = matching.Inventory{Read: func(context.Context) ([]softwarelist.SoftwareEntry, error) {
		reads++
		return matchingtest.Installed("3.0.11-1"), nil
	}}

	var ids []string
	for _, d := range c.reads(matchingtest.Debian) {
		ids = append(ids, d.ID())
	}
	if !slices.Contains(ids, "kev") || !slices.Contains(ids, "records") {
		t.Errorf("the command asks about %q, want the catalog and the records among them", ids)
	}
	if tasks := c.progressOptions(selection.CheckSSH, false).Tasks; len(tasks) < 2 || tasks[0].ID != matching.Name || tasks[0].Label != matching.Label {
		t.Errorf("the progress shows %+v", tasks)
	}

	said := &told{}
	host, matched := c.matchHost(context.Background(), data, said)
	if host == nil || matched.view == nil || matched.packagesNotRead != "" || reads != 1 {
		t.Fatalf("matched %+v on %+v after %d reads", matched, host, reads)
	}
	if want := []string{"start " + matching.Name, "finish " + matching.Name + " " + string(finding.ResultInformational)}; !slices.Equal(said.calls, want) {
		t.Errorf("the display was told %q, want %q", said.calls, want)
	}

	c.installed = matching.Inventory{Read: func(context.Context) ([]softwarelist.SoftwareEntry, error) {
		return nil, errors.New("no package manager")
	}}
	host, matched = c.matchHost(context.Background(), data, &told{})
	if host == nil || matched.view == nil || matched.packagesNotRead != "no package manager" {
		t.Errorf("with the inventory not read: %+v on %+v", matched, host)
	}
}

// The help of owatch audit says the audit matches the host, what of the
// match its report lists, and what r of its results browser does, in the
// words the other commands say it, and that a saved audit offers none.
func TestAuditHelpSaysItMatchesTheHost(t *testing.T) {
	for _, want := range []string{
		"Ahead of its checks the audit reads the host's software inventory and matches",
		"lists the vulnerabilities found there, and no other: owatch all lists every",
		refresh.Help,
		tui.FoldHelp,
		"under owatch audit and owatch all it also recounts the audit's",
		"No check is run again: each condition stands as the run found it",
		"holds no inventory to match again, so owatch browse offers no r on it",
	} {
		if long := NewCmd().Long; !strings.Contains(long, want) {
			t.Errorf("the help lacks %q", want)
		}
	}
}

// A verbose run writes what it is about to do and a line for each task to
// standard error, so its standard output is the report alone.
func TestVerboseLeavesStandardOutputToTheReport(t *testing.T) {
	c, _ := newAuditCmd()
	c.verbose = true
	if lines := c.progressOptions(selection.CheckSSH, false).Lines; lines != io.Writer(os.Stderr) {
		t.Errorf("the lines of the tasks are written to %v, not standard error", lines)
	}

	written := func(stream **os.File) string {
		t.Helper()
		file, err := os.Create(filepath.Join(t.TempDir(), "stream"))
		if err != nil {
			t.Fatal(err)
		}
		was := *stream
		*stream = file
		c.logVerboseConfig(selection.CheckSSH)
		*stream = was
		if err := file.Close(); err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(file.Name())
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	if out := written(&os.Stdout); out != "" {
		t.Errorf("standard output holds %q", out)
	}
	if out := written(&os.Stderr); !strings.Contains(out, "Running security audit for OS") || !strings.Contains(out, "Running checks: ssh") {
		t.Errorf("standard error holds %q", out)
	}
}
