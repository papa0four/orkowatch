// cmd/commands/osinfo.go

package cmd

import (
	"github.com/spf13/cobra"

	"github.com/papa0four/orkowatch/cmd/commands/held"
	"github.com/papa0four/orkowatch/internal/render"
	"github.com/papa0four/orkowatch/internal/selection"
)

// newOsinfoCmd returns the command that gathers the OS fingerprint.
func newOsinfoCmd() *cobra.Command {
	return newInventoryCmd(standaloneModule{
		use:   selection.NameOS,
		short: "Gather OS Fingerprint information",
		long: `osinfo will scan the host machine and retrieve basic OS fingerprint information such as platform, version, kernel, and the host's own architecture, and on Windows the release, edition, and installation type.

The Target line names this host as owatch data refresh --for takes it, to fetch
on another host the datasets this one needs.

The system is then matched against the host's dataset, which owatch data
refresh fetches. On ` + render.List(coveredKernels) + `
it is every kernel an installed package holds, the running one and those
installed beside it, named as the distribution's records name the kernel, and
on ` + render.List(coveredBuilds) + ` the build, against Microsoft's Security Update Guide or its monthly
CVRF documents. The report gains a Vulnerabilities section, and the system's
own lines say only where to find it when something was found there. A kernel
installed and not running is counted on one line of the text and listed in
full in the results browser and the JSON and YAML reports. A running kernel no
installed package holds, as on WSL or in a container, and one no record names,
are stated as not judged, with why. FreeBSD's base system and kernel, and
macOS, are not matched, and the section says so.

` + held.AskHelp + `

` + held.ElevatedHelp + `

The report opens in the results browser on a terminal, with the same layout as an audit.

` + refreshHelp,
		example: `  # Open the OS fingerprint in the results browser
  owatch osinfo

  # Print it as text instead of opening the results browser
  owatch osinfo --plain

  # Save it to a directory in JSON format
  owatch osinfo -o json --report-file /path/to/reports`,
	})
}
