// cmd/commands/osinfo.go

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

// newOsinfoCmd returns the command that gathers the OS fingerprint.
func newOsinfoCmd() *cobra.Command {
	return newInventoryCmd(standaloneModule{
		use:   selection.NameOS,
		short: "Gather OS Fingerprint information",
		long: `osinfo will scan the host machine and retrieve basic OS fingerprint information such as platform, version, kernel, and the host's own architecture, and on Windows the release, edition, and installation type.

The Target line names this host as owatch data refresh --for takes it, to fetch
on another host the datasets this one needs.

On a Linux host with snaps, a Snap packages of line names each release the
snaps list packages of, every revision counted, or says why the snaps could
not be read. The Target line ends with those releases, since they decide
which records are fetched for the packages inside the snaps.

On a host APT manages, a Package repository line names each repository APT
can install binary packages from, as apt-get indextargets states it: its
address, its suite, and its components. A repository is listed once apt-get
update has fetched its data; one configured that APT holds no data of, as one
a lapsed subscription gives, is not. Where APT holds the data of none, or
could not be asked, one line says so. An address whose configuration writes a
login in it is stated without the login: its line says the address holds a
password, or a user name alone, which is not shown, and names the file and
line that configure it, as apt-get gives them.

On Windows 10 version 22H2, an Extended Security Updates line states which
years of the Windows 10 ESU program the host's licenses are licensed for, as
Windows' licensing states them, the same slmgr.vbs /dlv shows, read without
elevation; or that none is, or why it could not be read. Microsoft gives no
way to read a consumer's enrollment but the Settings page, so one may not show
here.

On a Linux host that is a container Docker started, told by the /.dockerenv
file Docker puts at its root, a Container line says so. A container runs its
host's kernel, which no package of its own installs, so its running kernel is
stated as not judged, as the kernel of the container's host. Where that kernel
is Ubuntu's, a Kernel build line states what it says of itself in
/proc/version_signature: the version of its package, its flavour, and the
upstream version it is built on. That kernel is then matched, as the unit
Ubuntu kernel, against Ubuntu's own records of the one source package, in the
one Ubuntu release, that its version and flavour name (osv-ubuntu-kernel),
whatever the container's own distribution; the data's note names the release
and the source package. A version and flavour Ubuntu's records name in no
release, or as more than one source package, and a kernel newer than the data
held, are stated as not judged, with why. A container whose host's kernel
another distribution built is stated as not judged. A container of another
runtime is not told from a host that is none.

On a Linux host that runs under the Windows Subsystem for Linux, a WSL line
states its version and the kernel the host runs there: under version 2,
Microsoft's own kernel, with the upstream Linux version its name says it is
built on, or a custom kernel, one of any other name; under version 1, none,
since WSL 1 runs no Linux kernel. A WSL package line states the version of the
WSL package, as /usr/bin/wslinfo --wsl-version gives it, or why it was not
read, as on a WSL older than 2.2.3, which states none, and in a container,
which does not see its host's wslinfo.

On FreeBSD, the Userland, Kernel running, and Kernel installed lines state the
release and patch level of each, as freebsd-version gives them. The installed
kernel differs from the running one until a host whose kernel was updated
reboots. A jail sees no kernel of its own, so there the installed kernel is
stated as not seen. Where they cannot be read, one line says why. On a host
whose base system is installed as packages, a Base system packages line counts
them, and the results browser and the JSON and YAML reports list each; owatch
software does not list them.

On macOS, the Version and BuildVersion lines state the release and its build
as /usr/bin/sw_vers gives them, run by that path with no environment, so
neither PATH nor a variable set where owatch runs changes what is read. Where
either cannot be read, the fingerprint fails and says why.

The system's lines close with the support of its release, from endoflife.date's
record of the product's releases (lifecycle) and, on Alpine, Debian, Fedora,
Red Hat Enterprise Linux, and Ubuntu, the distribution's own record
(lifecycle-vendor), both of which owatch data refresh fetches: the release,
then each phase of its support under the product's own name for it, with the
date it ended or ends as of the run. A date the distribution's own record gives
is marked with the vendor, as (from Ubuntu), with the estimate beside it where
the two differ. Otherwise the date is marked (estimate): it is endoflife.date's,
a record kept by its community and not by the vendor, and the vendor's
lifecycle page follows the phases to confirm it. A SUSE Linux Enterprise
Server or openSUSE Leap host states the end of its own product's life
(ProductEndOfLife), read from /etc/products.d/baseproduct, which is marked
(from this host's product file). JSON and YAML name each date's record in
full. No line calls a release supported or not, since what each phase gives
is the product's own. A release the record does not name, a
record not held, and a system no record names are each said, with why.

The system is then matched against the host's dataset, which owatch data
refresh fetches. On ` + render.List(matching.CoveredKernels) + `
it is every kernel an installed package holds, the running one and those
installed beside it, named as the distribution's records name the kernel, and
on ` + render.List(matching.CoveredBuilds) + ` the build, against Microsoft's Security Update Guide or its monthly
CVRF documents. A Windows fix is judged by the end of the release's security
support, as its support states it: a CVE first released after that end is
fixed by Extended Security Updates where an extended phase follows, which the
host's own updates carry when its license is for the year the CVE was
released in and which need a license otherwise; after that phase, or where
none follows, as on Windows 11 Home and Pro, its fix is not released for this
edition. Where the support is not stated, fixes are not judged so, and the
dataset's note says why. On ` + render.List(matching.CoveredBases) + ` it is the base system, against
VuXML's FreeBSD and FreeBSD-kernel entries as pkg's base audit reads them: the
userland, the running kernel, and the installed kernel where it differs, each
at the release and patch level freebsd-version gives it, so a kernel updated
and still running unpatched until a reboot is judged as it runs. A version
that names no release and patch level, as -STABLE or -CURRENT, and the kernel
of a jail, which sees none of its own, are stated as not judged, with why.
The report gains a Vulnerabilities section, and the system's
own lines say only where to find it when something was found there. A kernel
installed and not running is counted on one line of the text and listed in
full in the results browser and the JSON and YAML reports. Under WSL 2,
Microsoft's kernel, which no package installs, is matched by the upstream
version it is built on against the Linux kernel's own CVE records (osv-linux):
the records state versions and not build options, so a CVE in a driver that
kernel does not build is listed with the rest, and each fix is stated as fixed
upstream, at the kernel version that holds it, which wsl --update installs
once Microsoft ships a WSL kernel built on that version or later. Under WSL,
the WSL package, at the version the WSL package line states, and Microsoft's
WSL 2 kernel, at Microsoft's own release of it, are matched against the rows
of Microsoft's Security Update Guide that name the Windows Subsystem for Linux
(msrc-wsl), each fix a version wsl --update installs. The guide states one
fixed version for each, so a pre-release of a later series published before
the fix may read as fixed and not hold it. A WSL package whose version was
not read is stated as not judged, with why. A running
kernel no installed package holds, as in a container, a custom kernel under
WSL, WSL 1, which runs no Linux kernel, and one no record names, are stated as
not judged, with why. On ` + render.List(matching.CoveredReleases) + ` it is the release, at its
version, as 26.1, against Apple's security releases of macOS (apple-macos),
each CVE fixed at the first release of the host's major release that fixes
it. A CVE Apple fixed only in a later major release is counted in the
dataset's note and not listed, since Apple does not say whether an earlier
major release is affected. The note also states a release older than the
oldest of its major the data names, a major release the data names none of,
and that a Background Security Improvement installed on the host is not read.

` + held.AskHelp + `

` + held.ElevatedHelp + `

The report opens in the results browser on a terminal, with the same layout as an audit.

` + refresh.Help + `

` + tui.FoldHelp,
		example: `  # Open the OS fingerprint in the results browser
  owatch osinfo

  # Print it as text instead of opening the results browser
  owatch osinfo --plain

  # Save it to a directory in JSON format
  owatch osinfo -o json --report-file /path/to/reports`,
	})
}
