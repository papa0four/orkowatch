// cmd/commands/ask_test.go

package cmd

import (
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"

	"github.com/papa0four/orkowatch/cmd/commands/held"
	"github.com/papa0four/orkowatch/cmd/commands/matching/matchingtest"
	"github.com/papa0four/orkowatch/cmd/commands/security"
	"github.com/papa0four/orkowatch/internal/dataset"
	"github.com/papa0four/orkowatch/internal/dataset/datasettest"
	"github.com/papa0four/orkowatch/internal/dataset/store"
	"github.com/papa0four/orkowatch/internal/osfingerprint"
	"github.com/papa0four/orkowatch/internal/selection"
	"github.com/papa0four/orkowatch/internal/softwarelist"
)

// A module that reads a dataset its store does not hold is asked about
// before it runs: at a terminal, no ends the command with ErrDeclined and
// nothing collected, and yes runs it; with no one at the terminal it runs and
// says in one line what it goes without.
func TestModuleAsksBeforeCollecting(t *testing.T) {
	missing := datasettest.Dataset{Name: "missing", Applies: true}
	for name, c := range map[string]struct {
		interactive bool
		answer      string
		collected   bool
		said        string
	}{
		"answered no":  {true, "n\n", false, "Continue without them? [y/N] "},
		"answered yes": {true, "y\n", true, "Continue without them? [y/N] "},
		"no terminal":  {false, "", true, "This run goes without missing (what missing gives): not held; its report says what was not read.\n"},
	} {
		collected := false
		module := inventory{
			name: selection.NameOS, mask: selection.ModuleOS, label: "probe",
			collect: func(_ context.Context, _ *held.Run, result *ScanResult) {
				collected = true
				result.Modules = append(result.Modules, inventoryModule(selection.NameOS))
			},
			reads: func(*osfingerprint.OSInfo) []dataset.Dataset { return []dataset.Dataset{missing} },
		}
		s := store.At(filepath.Join(t.TempDir(), "store"))
		data := func() *held.Run {
			return held.New(func(context.Context, []dataset.Dataset, *osfingerprint.OSInfo, time.Time) (store.Store, store.Adoption, error) {
				return s, store.Adoption{}, nil
			}, []dataset.Dataset{missing}, dataNow)
		}
		cmd := newModuleCmd(standaloneModule{use: "probe"}, module, "probe", data, func() bool { return c.interactive })
		var said bytes.Buffer
		cmd.SetIn(strings.NewReader(c.answer))
		cmd.SetErr(&said)
		cmd.SetOut(&bytes.Buffer{})
		cmd.SetArgs([]string{"--plain"})
		cmd.SilenceErrors, cmd.SilenceUsage = true, true
		err := cmd.Execute()

		if declined := name == "answered no"; declined != errors.Is(err, held.ErrDeclined) || !declined && err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if collected != c.collected {
			t.Errorf("%s: collected %v, want %v", name, collected, c.collected)
		}
		if !strings.HasSuffix(said.String(), c.said) {
			t.Errorf("%s: said %q, want it to end %q", name, said.String(), c.said)
		}
	}
}

// No command that runs one module has --yes: the question about datasets not
// held is the only one such a command asks, and no flag answers it.
func TestNoModuleCommandHasYes(t *testing.T) {
	status, _, err := dataCommand(&dataCmd{}).Find([]string{"status"})
	if err != nil {
		t.Fatal(err)
	}
	for name, cmd := range map[string]*cobra.Command{
		"software":    newSoftwareCmd(),
		"osinfo":      newOsinfoCmd(),
		"listeners":   newListenersCmd(),
		"data status": status,
	} {
		if cmd.Flags().Lookup("yes") != nil || cmd.Flags().ShorthandLookup("y") != nil {
			t.Errorf("%s has --yes or -y", name)
		}
	}
}

// all reads what its modules not skipped read and the catalog the audit
// consults: for the OS fingerprint module the records that state the support
// of the host's release, of which a host reads those that apply to it; on a
// host a dataset of records covers, that dataset, the catalog,
// and the scores, for the OS fingerprint module to judge the system and for
// the software module to judge the packages, each naming them, which the
// question before a run names once; on Windows and macOS the system's
// dataset for the OS fingerprint module and that of applications for the
// software module, which alone is read for a Windows no dataset covers the
// build of; on a host whose snaps list packages of an Ubuntu release, the
// file lists the packages inside them are named from, unless the audit or
// the software module is skipped; and nothing, so it asks nothing, when the
// OS fingerprint, software, and the audit are all skipped.
func TestAllReads(t *testing.T) {
	ids := func(skip []string, host *osfingerprint.OSInfo) []string {
		c := &allCmd{audit: &security.AuditFlags{}, skipModules: skip}
		if err := c.resolveSkipModules(); err != nil {
			t.Fatal(err)
		}
		reads := c.reads()
		if reads == nil {
			return nil
		}
		var got []string
		for _, d := range reads(host) {
			got = append(got, d.ID())
		}
		return got
	}
	ubuntu := &osfingerprint.OSInfo{OS: "linux", Platform: "ubuntu", PlatformVersion: "22.04"}
	snaps := &osfingerprint.OSInfo{OS: "linux", Platform: "ubuntu", PlatformVersion: "22.04", Architecture: "amd64",
		Snaps: &osfingerprint.SnapReleases{Listed: []softwarelist.Release{{Distribution: "ubuntu", Release: "22.04"}}}}
	windows := &osfingerprint.OSInfo{OS: "windows"}
	mac := &osfingerprint.OSInfo{OS: "darwin", Platform: "darwin", PlatformVersion: "26.1"}
	for name, c := range map[string]struct {
		skip []string
		host *osfingerprint.OSInfo
		want []string
	}{
		"everything on ubuntu":           {nil, ubuntu, []string{"lifecycle", "lifecycle-vendor", "osv-ubuntu", "kev", "epss", "cve-list", "osv-ubuntu", "kev", "epss", "cve-list", "kev", "lifecycle", "lifecycle-vendor"}},
		"everything on windows":          {nil, matchingtest.Windows11, []string{"lifecycle", "lifecycle-vendor", "msrc-windows", "kev", "epss", "cve-list", "nvd-applications", "kev", "epss", "cve-list", "kev", "lifecycle", "lifecycle-vendor"}},
		"everything on macOS":            {nil, mac, []string{"lifecycle", "lifecycle-vendor", "apple-macos", "kev", "epss", "cve-list", "nvd-applications", "kev", "epss", "cve-list", "kev", "lifecycle", "lifecycle-vendor"}},
		"windows, osinfo skipped":        {[]string{selection.NameOS}, matchingtest.Windows11, []string{"nvd-applications", "kev", "epss", "cve-list", "kev", "lifecycle", "lifecycle-vendor"}},
		"windows, software skipped":      {[]string{selection.NameSoftware}, matchingtest.Windows11, []string{"lifecycle", "lifecycle-vendor", "msrc-windows", "kev", "epss", "cve-list", "kev", "lifecycle", "lifecycle-vendor"}},
		"a build no dataset covers":      {nil, windows, []string{"lifecycle", "lifecycle-vendor", "nvd-applications", "kev", "epss", "cve-list", "kev", "lifecycle", "lifecycle-vendor"}},
		"osinfo skipped":                 {[]string{selection.NameOS}, ubuntu, []string{"osv-ubuntu", "kev", "epss", "cve-list", "kev", "lifecycle", "lifecycle-vendor"}},
		"software skipped":               {[]string{selection.NameSoftware}, ubuntu, []string{"lifecycle", "lifecycle-vendor", "osv-ubuntu", "kev", "epss", "cve-list", "kev", "lifecycle", "lifecycle-vendor"}},
		"osinfo and software skipped":    {[]string{selection.NameOS, selection.NameSoftware}, ubuntu, []string{"kev", "lifecycle", "lifecycle-vendor"}},
		"software and the audit skipped": {[]string{selection.NameSoftware, selection.NameAudit}, ubuntu, []string{"lifecycle", "lifecycle-vendor", "osv-ubuntu", "kev", "epss", "cve-list"}},
		"all three skipped":              {[]string{selection.NameOS, selection.NameSoftware, selection.NameAudit}, ubuntu, nil},
		"everything, with snaps":         {nil, snaps, []string{"lifecycle", "lifecycle-vendor", "osv-ubuntu", "kev", "epss", "cve-list", "osv-ubuntu", "osv-ubuntu-snaps", "kev", "epss", "cve-list", "kev", "lifecycle", "lifecycle-vendor", "ubuntu-contents"}},
		"snaps, software skipped":        {[]string{selection.NameSoftware}, snaps, []string{"lifecycle", "lifecycle-vendor", "osv-ubuntu", "kev", "epss", "cve-list", "kev", "lifecycle", "lifecycle-vendor"}},
		"snaps, the audit skipped":       {[]string{selection.NameAudit}, snaps, []string{"lifecycle", "lifecycle-vendor", "osv-ubuntu", "kev", "epss", "cve-list", "osv-ubuntu", "osv-ubuntu-snaps", "kev", "epss", "cve-list"}},
	} {
		if got := ids(c.skip, c.host); !slices.Equal(got, c.want) {
			t.Errorf("%s: reads %v, want %v", name, got, c.want)
		}
	}
}
