// cmd/commands/data_refresh.go

// owatch data refresh, whose steps are the refresh package's, which r in the
// results browser runs too.

package cmd

import (
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/spf13/cobra"

	"github.com/papa0four/orkowatch/cmd/commands/cliargs"
	"github.com/papa0four/orkowatch/cmd/commands/refresh"
	"github.com/papa0four/orkowatch/internal/dataset/progress"
	"github.com/papa0four/orkowatch/internal/dataset/store"
	"github.com/papa0four/orkowatch/internal/osfingerprint"
	"github.com/papa0four/orkowatch/internal/render"
	"github.com/papa0four/orkowatch/internal/tui"
)

// refreshCmd returns owatch data refresh.
func (d *dataCmd) refreshCmd() *cobra.Command {
	var (
		to      string
		forHost string
		yes     bool
	)
	cmd := &cobra.Command{
		Use:   "refresh",
		Args:  cliargs.None,
		Short: "Fetch the datasets this host needs, over HTTPS",
		Long: `Fetch the datasets that apply to this host into the account's store, each
from the address its source publishes it at. It, and r in the results browser
of owatch osinfo, owatch software, owatch audit, and owatch all, and of a saved
report of owatch osinfo, owatch software, or owatch all in owatch browse, which
runs its steps, are the only ways owatch opens a network connection. It connects over HTTPS to the hosts the
datasets themselves name and to no other, sends nothing about this host, reads
no more than a dataset's origin may serve, and gives up on a download that runs
past the time its size allows or that receives nothing for a minute. A proxy
named by HTTPS_PROXY is used; no other environment variable changes where it
connects.

It says it is sizing the datasets while it asks their servers their sizes, and
each dataset's size, and the time its download is allowed, is printed before it
is fetched: its size at 256 KiB a second, and never less than ten minutes. A
dataset whose source answers in pages, a set number of entries a request, is
fetched up to four pages at a time and states how many requests it takes, and
how many more it may take for pages asked for at a second address when their
first holds nothing. A server that states the most requests it takes in a
window, as the National Vulnerability Database does, is asked no faster: its
requests start evenly spaced across the window, six seconds apart for NVD.
A dataset kept current from less than its source serves whole, as
nvd-applications is from NVD's feed of modified CVEs, is planned over the copy
held: its line states what this refresh will fetch, or that nothing is fetched
where the copy held is current.
One larger than 100 MiB, or that may take more than 100 requests, is asked
about first;
--yes skips the question, and is needed for such a dataset when no one is at
the terminal. Two datasets kept from the same file fetch it once, and the
second is not asked about again. What is fetched is
checked as any dataset is before it replaces the copy held. A download that
fails because a server is briefly unable to answer, or that stalls, is tried
up to seven times, its waits growing to 32 seconds; one that reaches no server
three times; and one that fails for another reason once. A dataset that could not
be refreshed keeps the copy held, and owatch data status shows the failure
until it is refreshed. A refresh that can make no connection at all, as on a
host with no network, stops there, fetches nothing after it, and names the way
to bring datasets to such a host: --to and --for on a host with a network, then
owatch data import here.

While it runs, each download shows what has been received of its size, for how
long, and how fast, and how long nothing has come once that is five seconds;
keeping the records this host needs, the check, and the install are each named
as they run. On a terminal the line is rewritten in place; anywhere else each
step gets a line as it begins and as it ends.

--to writes the datasets to a directory to carry to another host, where owatch
data import installs them. --for names that host by the Target line owatch
osinfo prints there, os/platform/version/architecture and on Windows the
installation type, on Linux under WSL the kernel's release, or in a container
the build its kernel states, and then on Linux the releases its snaps list
packages of, copied as it is printed. Quote it when it holds a space, as
Windows and a container's do.

refresh never runs as root or from an elevated terminal, and no flag changes
that. An elevated owatch data status installs what an ordinary account
refreshed.`,
		Example: `  # Fetch the datasets this host needs
  owatch data refresh

  # Fetch them into a directory to carry to a host with no network
  owatch data refresh --to /media/usb/owatch-datasets

  # Fetch the datasets another host needs
  owatch data refresh --to /media/usb/owatch-datasets --for linux/ubuntu/22.04/amd64

  # Fetch them for a Windows host, quoting its target since it holds spaces
  owatch data refresh --to D:\owatch-datasets --for "windows/Microsoft Windows 11 Home/10.0.26300.10075/amd64/Client"

  # Fetch through a proxy, and without questions
  HTTPS_PROXY=http://proxy.example:3128 owatch data refresh --yes`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return d.runRefresh(cmd.Context(), cmd.OutOrStdout(), cmd.ErrOrStderr(), to, forHost, yes)
		},
	}
	cmd.Flags().StringVar(&to, "to", "", "Write the datasets to this directory instead of the store, to carry to another host")
	cmd.Flags().StringVar(&forHost, "for", "", "Fetch for another host, named by the Target line owatch osinfo prints there (requires --to)")
	cmd.Flags().BoolVar(&yes, "yes", false, "Fetch a dataset larger than 100 MiB, or that may take more than 100 requests, without asking first")
	return cmd
}

// runRefresh fetches the datasets that apply to the host into the store, or
// into the directory to.
func (d *dataCmd) runRefresh(ctx context.Context, out, prompt io.Writer, to, forHost string, yes bool) error {
	host, err := d.refreshHost(ctx, to, forHost)
	if err != nil {
		return err
	}
	planner := d.planner()
	var said error
	planner.Sizing = func() { _, said = fmt.Fprintln(out, tui.SizingDatasets) }
	plan, err := planner.Plan(ctx, host, func(ctx context.Context) (store.Store, error) { return d.refreshDest(ctx, to) })
	if err = errors.Join(err, said); err != nil {
		return err
	}
	if plan.Len() == 0 {
		whose := "this host"
		if forHost != "" {
			whose = "the host " + forHost
		}
		_, err := fmt.Fprintln(out, render.HostText("This version of owatch knows no dataset for "+whose+"; nothing was fetched."))
		return err
	}

	report := progress.New(out, d.terminal, d.now)
	chosen, declined, err := plan.Choose(out, prompt, refresh.Asking{Interactive: d.interactive, In: d.in}, yes, report)
	if err != nil {
		return err
	}
	report.Start()
	outcomes, err := chosen.Fetch(ctx, d.now(), report)
	err = errors.Join(err, report.Stop())
	unreached := errors.Is(err, store.ErrUnreachable)
	if err != nil && !unreached {
		return err
	}
	failed, perr := refresh.PrintOutcomes(out, outcomes)
	if perr != nil {
		return perr
	}
	if unreached {
		return refresh.NoNetwork(err, host)
	}
	if failed+declined > 0 {
		return fmt.Errorf("%d of %s not refreshed", failed+declined, render.Count(plan.Len(), "dataset", "datasets"))
	}
	return nil
}

// refreshHost settles which host is fetched for: the host --for names, which
// needs --to, since its datasets have no use in this host's store, or this
// host.
func (d *dataCmd) refreshHost(ctx context.Context, to, forHost string) (*osfingerprint.OSInfo, error) {
	switch {
	case forHost != "" && to == "":
		return nil, errors.New("--for names another host, whose datasets have no use in this host's store; name a directory to carry them in with --to")
	case forHost == "":
		return d.host(ctx)
	}
	host, err := osfingerprint.ParseTarget(forHost)
	if err != nil {
		return nil, fmt.Errorf("--for: %w", err)
	}
	return host, nil
}

// refreshDest is where a refresh puts the datasets: the directory to, or the
// account's store.
func (d *dataCmd) refreshDest(ctx context.Context, to string) (store.Store, error) {
	if to != "" {
		return store.At(to), nil
	}
	return d.open(ctx)
}
