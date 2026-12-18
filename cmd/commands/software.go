// cmd/commands/software.go

package cmd

import (
	"github.com/spf13/cobra"

	"github.com/papa0four/orkowatch/cmd/commands/held"
	"github.com/papa0four/orkowatch/cmd/commands/matching"
	"github.com/papa0four/orkowatch/cmd/commands/refresh"
	"github.com/papa0four/orkowatch/internal/render"
	"github.com/papa0four/orkowatch/internal/selection"
	"github.com/papa0four/orkowatch/internal/tui"
)

// newSoftwareCmd returns the command that lists installed software.
func newSoftwareCmd() *cobra.Command {
	return newInventoryCmd(standaloneModule{
		use:   selection.NameSoftware,
		short: "List installed software on the host",
		long: `The software command gathers and lists the installed software packages from the host operating system, including version details where available.

On ` + render.List(matching.CoveredSoftware) + `,
the packages are then matched against the host's dataset, which owatch data
refresh fetches: OSV's data of the host's distribution, with Freexian's
Extended LTS security tracker beside it on Debian 9, 10, and 11, past Debian's
LTS, a fix only Freexian's archive gives needing a subscription unless the
host's package repositories name that archive, on Fedora the
updateinfo of the host's release, the file dnf reads, with the release's open
security tracking bugs, on Oracle Linux Oracle's advisories of the host's
release and architecture, each package judged as their criteria state, a
module build by its own stream, or on FreeBSD the FreeBSD project's VuXML, the document
pkg audit reads. The packages alone are judged. A package that installs a
kernel is the system's: owatch osinfo and owatch all list and judge it, as they
do the Windows build, and it is no package of this list. On FreeBSD, a package
of the base system, installed as packages, is the system's as well, which owatch
osinfo and owatch all list, and is no package of this list. A snap is judged
through the distribution packages it records inside it, those of an Ubuntu
release on any Linux host, as a match of their own listed after the host's. A
fix of one is stated as fixed upstream, since the snap's publisher ships it
and the host's updates do not. On Windows and macOS
the entries are applications, matched against the National Vulnerability
Database's CVEs of applications (nvd-applications): each is tied to a vendor and
product of the records by its name and by what on the host states its vendor,
and judged by the version its vendor releases, an upstream version match. An
application tied to no product is counted as not mapped, and one that is the
system's own is judged as the system. A tracking bug says a vulnerability is tracked against a
package, not that the package is affected, and is shown as that. The report
gains a
Vulnerabilities section: each CVE that CISA's Known Exploited Vulnerabilities
catalog lists, first and whether fixed or not, then each other CVE with a fix
available, the unfixed counted by package, and what could not be matched. On
Debian, a package Debian's security tracker marks unimportant or end-of-life
is shown with that word and counted, and the data's note says what each word
means; each word is named with the tracker that marked it, and Freexian's
states no meaning for its words, of which undetermined marks an issue it has
not decided. With
no dataset held, the section says matching was not done and what to run, and
with no catalog held, that known exploitation was not read.

` + held.AskHelp + `

` + held.ElevatedHelp + `

The report opens in the results browser on a terminal, with the same layout as an audit.

` + refresh.Help + `

` + tui.FoldHelp,
		example: `  # Open the installed software in the results browser
  owatch software

  # Print it as text instead of opening the results browser
  owatch software --plain

  # Save it to a directory in YAML format
  owatch software -o yaml --report-file /path/to/reports`,
	})
}
