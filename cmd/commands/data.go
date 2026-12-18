// cmd/commands/data.go

package cmd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/spf13/cobra"

	"github.com/papa0four/orkowatch/cmd/commands/cliargs"
	"github.com/papa0four/orkowatch/cmd/commands/held"
	"github.com/papa0four/orkowatch/cmd/commands/refresh"
	"github.com/papa0four/orkowatch/internal/dataset"
	"github.com/papa0four/orkowatch/internal/dataset/progress"
	"github.com/papa0four/orkowatch/internal/dataset/store"
	"github.com/papa0four/orkowatch/internal/osfingerprint"
	"github.com/papa0four/orkowatch/internal/render"
	"github.com/papa0four/orkowatch/internal/selection"
)

// dataCmd is what the owatch data commands read from the host, held apart so
// a test can give each its own: the datasets owatch knows, the store to
// change, the run status reads the store through, the host's identity, the
// time, whether a person is at the terminal to ask, whether the process is
// elevated, what fetches a dataset, and the width of the terminal progress is
// rewritten on, which is nil when the output is not a terminal.
type dataCmd struct {
	known       []dataset.Dataset
	open        func(context.Context) (store.Store, error)
	run         func() *held.Run
	host        func() (*osfingerprint.OSInfo, error)
	now         func() time.Time
	interactive func() bool
	in          io.Reader
	elevated    func() bool
	fetcher     func() (refresh.Fetcher, error)
	width       func() int
}

// newDataCmd returns the owatch data command and its subcommands, reading the
// host itself.
func newDataCmd() *cobra.Command {
	return dataCommand(hostData())
}

// hostData is the data commands' state for this host, which the results
// browser's refresh shares, so both refresh through one fetcher, one store,
// and one check of elevation.
func hostData() *dataCmd {
	on := refresh.OnHost()
	return &dataCmd{
		known:       on.Planner.Known,
		open:        on.Open,
		run:         on.NewRun,
		host:        osfingerprint.GetOSFingerprint,
		now:         on.Planner.Now,
		interactive: atTerminal,
		in:          os.Stdin,
		elevated:    on.Planner.Elevated,
		fetcher:     on.Planner.Fetcher,
		width:       progressWidth(),
	}
}

// planner is what the data commands plan a refresh with.
func (d *dataCmd) planner() refresh.Planner {
	return refresh.Planner{Known: d.known, Now: d.now, Elevated: d.elevated, Fetcher: d.fetcher}
}

// browser is the results browser's refresh over the data commands' state,
// for a report built by run, with nothing yet to match again.
func (d *dataCmd) browser(run *held.Run) *refresh.Browser {
	return &refresh.Browser{Planner: d.planner(), Open: d.open, NewRun: d.run, Run: run}
}

// progressWidth is how the data commands ask the width of the terminal their
// progress is rewritten on: nil when standard output is not a terminal, where
// nothing is rewritten.
func progressWidth() func() int {
	if !render.StdoutIsTerminal() {
		return nil
	}
	return render.StdoutWidth
}

// dataCommand builds the owatch data command over d.
func dataCommand(d *dataCmd) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "data",
		Short: "Manage the vulnerability datasets held on this host",
		Long: `Manage the vulnerability datasets owatch holds on this host, which it reads
with no network. Each account has its own store, at a fixed place under the
account's home. A run as root or from an elevated terminal uses another, the
protected store in the system's data directory, which only the system and its
administrators can change. Only owatch data refresh, and r in the results
browser of owatch osinfo, owatch software, owatch audit, and owatch all, and of
a saved report of owatch osinfo, owatch software, or owatch all in owatch
browse, which refresh through it, open a network connection, and none runs
elevated.

The datasets are CISA's Known Exploited Vulnerabilities catalog (kev), FIRST's
EPSS scores (epss), the CVE Program's list of CVE Records (cve-list), 700 MB,
which one asks about first, of which owatch keeps the files, components, and
routines each record names, its CWE and CAPEC identifiers, and its workarounds
and solutions, and which it then keeps current from the zip of what changed
since midnight UTC, while the copy held is of a release made the same day,
on Red Hat Enterprise Linux, AlmaLinux, Rocky Linux, Oracle Linux, and CentOS
Stream what Red Hat's VEX files state of a mitigation for each CVE
(redhat-vex), an archive of 473 MB,
which one asks about first and which is fetched only when Red Hat has
published a newer one than the copy held is of, of which owatch keeps each
statement for the releases of Red Hat Enterprise Linux it names,
endoflife.date's record of the releases of the host's
product, with the dates each release's support ends (lifecycle), which status
shows the host's release named in, the distribution's own record of its
releases on Alpine, Debian, Fedora, Red Hat Enterprise Linux, and Ubuntu
(lifecycle-vendor), OSV's data for AlmaLinux, Alpine, Debian, Red Hat
Enterprise Linux, Rocky Linux, and Ubuntu, Red Hat's for CentOS Stream
(osv-centos-stream), of the release of Red Hat Enterprise Linux the stream is
built ahead of, and SUSE's own for openSUSE Leap and Tumbleweed and SUSE Linux
Enterprise Server, its update advisories as OSV records
(osv-almalinux and the others), of which a host holds its own distribution's,
and, where it runs Microsoft's WSL 2 kernel, the Linux
kernel's own CVE records (osv-linux), 61 MiB, of which owatch keeps those that
state versions, and, under the Windows Subsystem for Linux, the rows of
Microsoft's Security Update Guide that name it (msrc-wsl), with the version of
the WSL package or of Microsoft's WSL 2 kernel that fixes each and what
Microsoft states of each, or, when the
guide's address is gone, the CVEs the National Vulnerability Database lists
of it, which name no fix of the kernel, and, in a container whose host's
kernel Ubuntu built, Ubuntu's records of that kernel's one source package
(osv-ubuntu-kernel), kept from the file Ubuntu's own are, and, where its
snaps list packages of an Ubuntu release, Ubuntu's records of each such
release (osv-ubuntu-snaps), kept from that file too, and the Contents index of
each such release for the host's architecture, from Ubuntu's archive
(ubuntu-contents), 33 to 57 MB a release, of which owatch keeps each file
outside usr/include, usr/share, and usr/src with the packages that install
it, which names the package inside a snap that installs a file; on
Debian 9, 10, and 11, past Debian's LTS,
Freexian's Extended LTS security tracker (freexian-elts), 147 MB, which one
asks about first, read with Debian's last source indexes of the release and
its security suite, of which owatch keeps the release's issues alone; on Fedora the updateinfo of the host's release
(fedora-updates), the file dnf reads, and the release's open security tracking
bugs in Red Hat Bugzilla (fedora-tracking-bugs), about 320 requests a refresh,
which one asks about first; on Oracle Linux, on x86_64 and aarch64, Oracle's
OVAL definitions of the host's release (oracle-oval), 1.6 to 6.3 MB, of which
owatch keeps the advisories of the host's release and architecture alone,
without their changelogs; on FreeBSD the FreeBSD project's VuXML
(vuxml), the document pkg audit reads, kept as it is fetched; on Windows
Microsoft's Security Update Guide (msrc-windows), or its monthly CVRF documents
when the guide's address is gone, of which owatch keeps the vulnerabilities of
each product the host's build, architecture, and installation type name, with
the updates that fix each and what Microsoft states of each; on macOS Apple's security releases of it
(apple-macos), each advisory Apple's security releases page links to read as
CSAF, or as its page where Apple publishes no CSAF of it, or, when that page
answers that it is gone, the CVEs Apple assigned as the National
Vulnerability Database lists them, of which owatch keeps each CVE with the
releases of macOS that fix it; and on Windows and macOS the National
Vulnerability Database's yearly feeds of every CVE (nvd-applications), 250 MB,
which one asks about first, of which owatch keeps each CVE that names an
application, with the application's vendor, product, and versions as NVD or
the CVE's own source states them, and which it then keeps current from NVD's
feed of modified CVEs, about 5 MB, while the copy held is of a feed written
within 7 days. OSV publishes
every release of a distribution in one file, and owatch keeps the records of
the host's release alone; of the updateinfo, owatch keeps the release's
security updates alone; and status shows which release that is. A Fedora
release Fedora has archived is fetched from its archive, and status and every
report that reads it say so; when its updates ended is stated with the support
of the release, by owatch osinfo, owatch all, and owatch audit.`,
		Args: cliargs.None,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := cmd.Help(); err != nil {
				return fmt.Errorf("displaying help: %w", err)
			}
			return errors.New("owatch data requires a subcommand (import, refresh, remove, status)")
		},
	}
	cmd.AddCommand(d.importCmd(), d.refreshCmd(), d.removeCmd(), d.statusCmd())
	return cmd
}

// statusCmd returns owatch data status, which is delivered as the report of
// one module is.
func (d *dataCmd) statusCmd() *cobra.Command {
	return newModuleCmd(standaloneModule{
		use:   "status",
		short: "Show the datasets held, how old they are, and what needs attention",
		long: `List each dataset that applies to this host, held or not, with the date of
its data, when it was fetched, its size, and its state: current, out of sync
more than 7 days after it was fetched, or stale more than 14 days after. A held
dataset is read and checked as any read checks it, so a damaged one is listed as
unusable with the reason. A dataset whose last import failed, or whose install
did not finish, says what needs attention. Datasets held that no longer apply to
this host, or that this version does not know, are listed with their size;
owatch data remove deletes one.

Run as root or from an elevated terminal, status shows the protected store.
It first installs there what the account behind the run holds newer: the user
who ran sudo or doas, or on Windows the account the terminal is elevated for.
Each file is read as untrusted and must be a regular file that account owns,
not a link, and within its size limit; one that is not is left alone and
named with the reason. A root login with no account behind it is told how
datasets reach the host.

The report opens in the results browser on a terminal, with the same layout as an
audit.`,
		example: `  # Open the datasets in the results browser
  owatch data status

  # Print them as text instead of opening the results browser
  owatch data status --plain

  # Save them to a directory in JSON format
  owatch data status -o json --report-file /path/to/reports`,
	}, inventory{
		name:    selection.NameDatasets,
		mask:    selection.ModuleDatasets,
		label:   "datasets",
		collect: d.collectStatus,
	}, "data status", d.run, d.interactive)
}

// collectStatus reads the store's state through the run's store and records
// how it ended in result, as each of all's modules does.
func (d *dataCmd) collectStatus(ctx context.Context, data *held.Run, result *ScanResult) {
	view, err := d.status(ctx, data)
	if err != nil {
		result.Errors = append(result.Errors, fmt.Sprintf("Datasets error: %v", err))
		result.Modules = append(result.Modules, erroredModule(selection.NameDatasets, err))
		return
	}
	result.Datasets = &view
	result.Modules = append(result.Modules, inventoryModule(selection.NameDatasets))
}

// status reads what the run's store holds of the known datasets. What an
// elevated run installed on opening it is the run's to report.
func (d *dataCmd) status(ctx context.Context, data *held.Run) (dataset.View, error) {
	host, err := d.host()
	if err != nil {
		return dataset.View{}, fmt.Errorf("identify the host: %w", err)
	}
	s, err := data.Open(ctx, host)
	if err != nil {
		return dataset.View{}, err
	}
	return s.Status(d.known, host, d.now())
}

// importCmd returns owatch data import.
func (d *dataCmd) importCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "import <directory>",
		Args:  cobra.ExactArgs(1),
		Short: "Install datasets from a directory, with no network",
		Long: `Install the datasets in a directory written in the store's own layout, as one
fetched on another host is. Each dataset is checked before anything is written:
one this version does not know, one that is damaged or not what its manifest
says, is refused with the reason. One that does not apply to this host is
skipped, and one older than the copy held is left, and neither is an error.

An install that fails because a file is in use is tried again; one that fails
for another reason is recorded, and owatch data status shows it until the
dataset is installed. The command exits with an error when any dataset was
refused or failed. The check and the install of each dataset are named as they
run, on a line rewritten in place on a terminal.

Run as root or from an elevated terminal, import installs into the protected
store.`,
		Example: `  # Install the datasets in a directory
  owatch data import /media/usb/owatch-datasets`,
		RunE: func(cmd *cobra.Command, args []string) error {
			return d.runImport(cmd.Context(), cmd.OutOrStdout(), args[0])
		},
	}
}

// runImport imports from into the process's store and writes one line per
// dataset.
func (d *dataCmd) runImport(ctx context.Context, out io.Writer, from string) error {
	s, err := d.open(ctx)
	if err != nil {
		return err
	}
	host, err := d.host()
	if err != nil {
		return fmt.Errorf("identify the host: %w", err)
	}
	report := progress.New(out, d.width, d.now)
	report.Start()
	outcomes, err := s.Reporting(report).Import(ctx, from, d.known, host, d.now())
	if err := errors.Join(err, report.Stop()); err != nil {
		return err
	}
	if len(outcomes) == 0 {
		return fmt.Errorf("no dataset found in %s", from)
	}
	refused, err := refresh.PrintOutcomes(out, outcomes)
	if err != nil {
		return err
	}
	if refused > 0 {
		return fmt.Errorf("%d of %s in %s not imported", refused, render.Count(len(outcomes), "dataset", "datasets"), from)
	}
	return nil
}

// removeCmd returns owatch data remove.
func (d *dataCmd) removeCmd() *cobra.Command {
	var yes bool
	cmd := &cobra.Command{
		Use:   "remove <dataset>",
		Args:  cobra.ExactArgs(1),
		Short: "Delete a dataset from the store",
		Long: `Delete the dataset named from the store, with the record of any failed import
of it, and nothing else. This is the only way a dataset leaves the store: none is
removed for being old, for no longer applying to the host, or for being unknown
to this version, since a host with no network cannot fetch it again. owatch data
status lists the names.

The command asks before deleting. --yes skips the question, and is needed when
no one is at the terminal to answer.`,
		Example: `  # Delete a dataset, after a question
  owatch data remove kev

  # Delete it with no question, as a script does
  owatch data remove --yes kev`,
		RunE: func(cmd *cobra.Command, args []string) error {
			return d.runRemove(cmd.Context(), cmd.OutOrStdout(), cmd.ErrOrStderr(), args[0], yes)
		},
	}
	cmd.Flags().BoolVar(&yes, "yes", false, "Delete without asking first")
	return cmd
}

// runRemove deletes the dataset id from the process's store, asking first
// unless yes was given.
func (d *dataCmd) runRemove(ctx context.Context, out, prompt io.Writer, id string, yes bool) error {
	s, err := d.open(ctx)
	if err != nil {
		return err
	}
	if !yes {
		if !d.interactive() {
			return errors.New("owatch data remove asks before deleting; run it at a terminal, or pass --yes")
		}
		ok, err := render.Confirm(d.in, prompt,
			render.HostText(fmt.Sprintf("Delete the dataset %s from %s?", id, s.Root()))+" A host with no network cannot fetch it again.")
		if err != nil {
			return err
		}
		if !ok {
			_, err := fmt.Fprintln(out, "Nothing was deleted.")
			return err
		}
	}
	if err := s.Remove(ctx, id); err != nil {
		return err
	}
	_, err = fmt.Fprintln(out, render.HostText(fmt.Sprintf("Deleted %s from %s", id, s.Root())))
	return err
}
