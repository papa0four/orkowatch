// cmd/commands/software.go

package cmd

import (
	"github.com/spf13/cobra"

	"github.com/papa0four/orkowatch/cmd/commands/held"
	"github.com/papa0four/orkowatch/internal/selection"
)

// newSoftwareCmd returns the command that lists installed software.
func newSoftwareCmd() *cobra.Command {
	return newInventoryCmd(standaloneModule{
		use:   selection.NameSoftware,
		short: "List installed software on the host",
		long: `The software command gathers and lists the installed software packages from the host operating system, including version details where available.

On ` + coverage + `,
the packages are then matched against the host's dataset, which owatch data
refresh fetches: OSV's data of the host's distribution, on Fedora the
updateinfo of the host's release, the file dnf reads, with the release's open
security tracking bugs, or on FreeBSD the FreeBSD project's VuXML, the document
pkg audit reads. On Windows it is the system's build that is matched, against
Microsoft's Security Update Guide for the host's product, or its monthly CVRF
documents, and not the applications installed. On Linux the running kernel
is matched as well, as a unit of the system: the installed package that holds
its image, named as the distribution's records name the kernel, which on
Debian and Ubuntu is the kernel's source the image states it was built using.
A kernel installed beside it and not running is matched as a package and
marked not running, and a running kernel older than one installed says which
of its vulnerabilities the newer kernel fixes. A running kernel no installed
package holds, as on WSL or in a container, and one no record names, are
stated as not judged, with why. A tracking bug says a vulnerability is tracked against a
package, not that the package is affected, and is shown as that. The report
gains a
Vulnerabilities section: each CVE that CISA's Known Exploited Vulnerabilities
catalog lists, first and whether fixed or not, then each other CVE with a fix
available, the unfixed counted by package, and what could not be matched. On
Debian, a package Debian's security tracker marks unimportant or end-of-life
is shown with that word and counted, and the data's note says what each word
means. With
no dataset held, the section says matching was not done and what to run, and
with no catalog held, that known exploitation was not read.

` + held.AskHelp + `

` + held.ElevatedHelp + `

The report opens in the results browser on a terminal, with the same layout as an audit.

` + refreshHelp,
		example: `  # Open the installed software in the results browser
  owatch software

  # Print it as text instead of opening the results browser
  owatch software --plain

  # Save it to a directory in YAML format
  owatch software -o yaml --report-file /path/to/reports`,
	})
}
