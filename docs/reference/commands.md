# Command reference

[README](../../README.md) · [User guide](../user_guide.md) · Reference: Commands · [Terminal display](results_browser.md) · [Reports](reports.md) · [Datasets](datasets.md) · [Citations](citations.md)

Every command and flag of owatch, what each reports, and tab completion.

- [Commands](#commands)
- [Quick Start](#quick-start)
- [Audit Flags (`owatch audit`, alias `owatch security_audit`)](#audit-flags-owatch-audit-alias-owatch-security_audit)
- [`osinfo`, `software`, and `listeners`](#osinfo-software-and-listeners)
- [`all` Flags (`owatch all`)](#all-flags-owatch-all)
- [Shell Completion](#shell-completion)

## Commands

| Command | Description |
|---|---|
| `owatch osinfo` | Gather OS fingerprint information, the release's support, and the vulnerabilities of the system, its kernels, or its build |
| `owatch software` | List installed software packages and the vulnerabilities each is affected by |
| `owatch listeners` | List the host's sockets and the processes holding them |
| `owatch audit` | Run security audit checks |
| `owatch all` | Run all available scans |
| `owatch browse [report-file]` | Open a saved report in the results browser; reads any format that holds the whole report (JSON, YAML) |
| `owatch data refresh` | Fetch the vulnerability datasets this host needs, over HTTPS (see [Vulnerability Datasets](datasets.md#vulnerability-datasets)) |
| `owatch data import <directory>` | Install vulnerability datasets from a directory, with no network |
| `owatch data remove <dataset>` | Delete a dataset from the store, after asking |
| `owatch data status` | Show the datasets held, how old they are, and what needs attention |
| `owatch completion` | Generate shell completion scripts (see [Shell Completion](#shell-completion)) |
| `owatch help` | Show the full command menu (equivalent to `-h`/`--help`) |
| `owatch notices` | Print the third-party notices for the data and code owatch carries and the datasets it reads |
| `owatch version` | Display current version |

> `owatch -V` and `owatch --version` are equivalent to `owatch version`; the flag
> belongs to `owatch` alone, and a command given it refuses it as unknown.
> `owatch help` alone is equivalent to `owatch --help`/`-h`. `owatch help
> <command>` (e.g. `owatch help audit`) is equivalent to `owatch <command>
> --help`.

## Quick Start

```bash
# See all available commands and flags
owatch --help

# Display current version
owatch version

# Gather OS information
owatch osinfo

# List installed software
owatch software

# Fetch the vulnerability datasets this host needs; osinfo, software, and all
# match the system and its packages against them
owatch data refresh

# List the host's sockets; elevate to attribute every one to its process
sudo owatch listeners --plain

# Run a full security audit with verbose output
owatch audit -v

# Run specific security checks
owatch audit --ssh
owatch audit --fwall
owatch audit --users

# Run the permissions check alone: over the whole system, which is every
# local filesystem, or on Windows every local volume; over a directory
# and everything beneath it, or on one file
owatch audit --fperms
owatch audit --fperms /path/to/directory
owatch audit --fperms /path/to/file

# Run all scans and save report as JSON to a directory (filename is generated automatically)
owatch all -o json --report-file /path/to/reports

# Skip specific modules when running all scans
owatch all --skip-modules software,audit

# Skip specific audit checks (composes with --skip-modules)
owatch all --skip-checks permissions

# Report findings whose severity on this host is HIGH or above
owatch all --min-severity HIGH

# Open the newest owatch report in the current directory in the results browser
owatch browse
```

## Audit Flags (`owatch audit`, alias `owatch security_audit`)

`audit` runs one or more checks directly, selected explicitly via boolean flags.
With no check flags given, all checks run by default.

| Flag | Description | Default |
|---|---|---|
| `--ssh` | Run SSH configuration check | false |
| `--fwall` | Run firewall configuration check | false |
| `--users` | Run user accounts check | false |
| `--fperms [path]` | Run file permissions check: over the whole system with no path (every local filesystem, on Windows every local volume), over a directory and everything beneath it, or on one file. `--fperms=path` is the same | false |
| `--skip-checks` | Comma-separated checks to skip (firewall, permissions, ssh, users) | none |
| `-o, --output` | Format of the full report, wherever it goes (`--plain`, `--report-file`, or `t` in the browser): text, json, yaml. Unspecified, a report file is JSON and anything else is text | text |
| `--report-file` | Save report to directory; filename is generated automatically | none |
| `--min-severity` | Minimum severity to report, judged on the severity on this host: NONE, LOW, MEDIUM, HIGH, CRITICAL | NONE |
| `--timeout` | Maximum audit duration, greater than zero | 10m |
| `--allow-elevated-write` | Permit an elevated write outside the allowlisted directories or into a directory other users control | false |
| `-v, --verbose` | On a terminal, add the live findings feed to the progress display; also write the audit's configuration first and, when output is not a terminal, a line as each task starts, to standard error, so standard output holds the report alone; neither is written when the report goes to a file; does not change report content | false |
| `-y, --yes` | Do not ask before a permissions check that scans the entire filesystem; a run whose datasets are not held still asks | false |
| `--plain` | Print the report to the terminal instead of opening the results browser; the format is text unless `-o` names another | false |

## `osinfo`, `software`, and `listeners`

`owatch osinfo`, `owatch software` and `owatch listeners` each run one module and
deliver it as `all` does: the results browser on a terminal, with the System,
Software or Sockets source filled and the others saying they were not collected.
`owatch osinfo` and `owatch software` each add the match of what they collected, in
the Vulnerabilities tab and a Vulnerabilities section of the text.

`owatch software` lists each installed package as its package manager states it: the
name, the whole version with its epoch and release, the architecture, the package
manager, and the source package it was built from. A dpkg, rpm, or apk package that
installs a Linux kernel's image is the system's and is not listed here, while one of
pacman is listed as any other package: `owatch osinfo` and `owatch all`
state it in System, with the kernel's release as `uname -r` names it
(`system.kernels.installed[].kernel` in JSON and YAML), the package of the running
kernel, how many packages install another (`system.kernels_not_running`) with each of
them, and the newest above the running one as awaiting a restart. On a host APT
manages they state each repository APT can install binary packages from, those
whose data `apt-get update` has fetched, as `apt-get indextargets` states it
(`system.package_repositories.listed[]`: `uri`, `suite`, `components`), that APT
holds the data of none, or why APT could not be asked (`not_read`). An address whose
configuration writes a login in it is stated without the login, with that it holds a
password or a user name alone (`login`) and the file and line that configure it
(`configured_at`). On a Linux host with snaps they state each release the snaps list
packages of (`system.snap_package_releases.listed[]`: `distribution`, `release`), every
revision counted whether or not it is in use, or why the snaps could not be read
(`not_read`); the `Target` line names those releases. On Windows 10
version 22H2 they state which years of the Windows 10 ESU program the host's licenses are
licensed for, as Windows' licensing states them (`system.esu_license.licensed`), that none
is, or why it could not be read (`not_read`). On a Linux host that is a container Docker
started, told by the `/.dockerenv` file at its root, they state the container
(`system.container.runtime`: `docker`), whose running kernel is its host's: where that
kernel is Ubuntu's, the build it states of itself in
`/proc/version_signature` (`system.kernel_build`: `distribution`, the package's
`version`, its `flavour`, and the `upstream` version it is built on), by which it is
matched, as the unit `Ubuntu kernel`, against Ubuntu's own records of that kernel
(`osv-ubuntu-kernel`), and otherwise it is stated as not judged. On a Linux host that runs under the
Windows Subsystem for Linux they state its version and the kernel the host runs there
(`system.wsl.kernel`: `microsoft`, Microsoft's own WSL 2 kernel, with the upstream Linux
version it is built on as `upstream` and Microsoft's own release of it as `release`;
`custom`, any other kernel under WSL 2; or `none`, under WSL 1, which runs no Linux
kernel), and the version of the WSL package, as `/usr/bin/wslinfo --wsl-version` states
it (`system.wsl.package`), or why it was not read (`package_not_read`), as on a WSL
older than 2.2.3, which states none. On FreeBSD they state the release and
patch level of the installed userland, the running kernel, and the installed kernel, as
`freebsd-version` gives them (`system.freebsd_base`: `userland`, `kernel_running`,
`kernel_installed`, and `jailed` in a jail, where the installed kernel is not seen), or
why they could not be read (`not_read`); on a host whose base system is installed as
packages, how many (`packages`, each listed in the browser and in JSON and YAML), or
why the inventory could not be read (`packages_not_read`). `owatch software` does not
list those packages. On macOS they state the release and its build as `/usr/bin/sw_vers`
gives them (`system.platform_version` and `additional_info.BuildVersion`), run by that
path with no environment, so neither `PATH` nor a variable set where owatch runs changes
what is read; where either cannot be read, the fingerprint fails and says why. They close System
with the support of the host's release (`system.support`): the release, then each phase
of its support under the product's own name for it (`phases[].name`), which end it is
where it is one of the three every release is dated by (`of`: `active`, `security`, the end
of the updates every host gets, or `extended`), the date it ends
(`ends`), whether it had ended when the run read it (`ended`), and the record the date is
from (`source`). A date is the vendor's own where its record gives one, shown as
`(from Ubuntu)` (`by`), with the estimate beside it where the two differ
(`endoflife_date`); on SUSE Linux Enterprise Server and openSUSE Leap the end of life the
host's own product file states (`additional_info.ProductEndOfLife`, from
`/etc/products.d/baseproduct`); and otherwise an estimate (`estimate`), shown as
`(estimate)`: endoflife.date's date, a record its community keeps, not the vendor. The
vendor's lifecycle page (`vendor_page`) follows the phases when any date is an estimate. When nothing is stated, as with the
`lifecycle` dataset not held or a release it does not name, `not_stated` says why.
`owatch audit` states the same of the host its report names
(`system_info.support`). On Debian and Ubuntu
a kernel image's source is the kernel's source the image
states it was built using, its `Built-Using` field, which is the name the records use,
not the signing package dpkg names as its source. It reads dpkg, rpm, apk, pacman, and snap
on Linux, every one the host has, and pkg on FreeBSD. An rpm package built for a module
stream states it (`module`, as `nodejs:20`), where the host's rpm records one. A snap is an entry for each revision
snapd has installed, its manager `snap`, with its `revision`, the account that published
it, and the `path` it is mounted at, and with `disabled` on a revision that is not the one
in use: every revision stays mounted, its files there to be run. A snap also states what it
records of the distribution packages it was built from (`carries`): the `distribution` and
`release` they are of, as the snap's `snap/manifest.yaml` names them, and each of the
`packages`, by name, version, and the architecture where the snap states one, or why none
is listed (`not_listed`). The packages are those of `usr/share/snappy/dpkg.yaml`, where a
base lists every package of its file system, and otherwise those the manifest says are in
the snap (`primed-stage-packages`). A snap that holds neither file records no packages, and
one whose record is not in that form, is larger than 4 MiB, or is reached by a link out of
its mount lists none and says so; nothing outside the snap's mount is read. The text list
keeps a snap to its one line, and the results browser shows the packages in the snap's
record. The snap program is asked
on a host where snapd's socket, `/run/snapd.socket`, exists. A package dpkg has removed but
still remembers, and the signing keys rpm keeps in its package database, are not
software and are left out. On Windows and macOS an entry is an application's name and
version, with what the host states of it beside them: on Windows the publisher and the
web addresses its registry entry gives, and whether the entry is marked a system
component; on macOS its path, where it was obtained from, the developer who signed it
with that developer's team identifier, and whether its bundle lies inside another
application. Each such entry names its manager as `application`, since no package
manager installed it.

`owatch software`, and `owatch all` when its software module runs, then match the
packages against the vulnerability dataset of the host's distribution (see
[Vulnerability Datasets](datasets.md#vulnerability-datasets)) and add a Vulnerabilities section to the report. A
package is found by the name the distribution's records use: the source package and
its version on Debian, Ubuntu, and Alpine, the binary package and its version, with its epoch,
on AlmaLinux, Rocky Linux, Red Hat, CentOS Stream, Fedora, Oracle Linux, SUSE Linux
Enterprise, and openSUSE, and on FreeBSD the package's name and
version, not its port's origin. Each record's ranges are evaluated as the OSV schema
states, in the distribution's own version order; a Fedora update affects each binary
package it ships before the build it ships, in RPM's order, as dnf judges its
advisories; an Oracle advisory affects each binary package it fixes before its fix, in
RPM's order, where the package is what its criteria state: of the module stream it
names, as `nodejs:20`, a build whose release holds `ksplice` or `fips` where it names
one, of the series of versions it names, as a kernel of one release of Oracle's
own, and of the epochs of its repository where that repository's builds take epochs
no other repository's builds of the package take, as the KVM utilities'; and VuXML's ranges are evaluated as `pkg audit` evaluates them, in pkg's
version order. `owatch software` judges the packages alone, not the kernel or the
build.

`owatch osinfo`, and `owatch all` when its osinfo module runs, match the system. On
Windows the unit matched is the system at its build, as
`10.0.26100.9974`, not a package: a build at or above the build of any ordinary
update that fixes a CVE has the fix, in the order of the build's four numbers. On
macOS the unit is the system at its release, as `26.1`, judged by the first release
of its major release that fixes each CVE.

On Windows and macOS the inventory is applications, which `owatch software`, and
`owatch all` when its software module runs, match against the National Vulnerability
Database's CVEs of applications (`nvd-applications`). An application is tied to a
vendor and product of the records by its name and by what on the host states its
vendor: its publisher, its signer, or an address it gives (`packages[].tied`). It is
then judged by the version its vendor releases, an upstream version match, in an
order that reads a version piece by piece: numbers as numbers, words by their
letters, a pre-release such as `rc1` or `3.13.0b1` before its release. Where an
application's name states a version and its entry another that does not extend it, the
name's is compared and both are shown (`packages[].version_stated`); an entry's version
that extends the name's, as `3.13.2` does `3.13`, is compared as it stands. The reports call these units
applications, not packages; the JSON and YAML keys are the same on every system.

- An application tied to no product of a record is counted as not mapped and named
  (`applications_not_mapped`); this does not say it has no vulnerability.
- An application that is the system's own, as Apple's are on macOS, is counted
  (`counts.applications_of_system`) and judged as the system.
- A CVE that names a product at no version is shown with the application as
  `unconfirmed` and is not counted as affected.
- A CVE that names a product only on other systems, as Linux for a Windows host, is not
  matched. One that names it only on other releases of the host's system is matched
  where the installed version is in the range it states, and its detail then lists the
  releases NVD names under `configuration`; at no version it is not matched.
- A pair whose versions cannot be ordered is listed as not matched, with the reason.

`owatch all` on these systems reads both datasets: the match is of the applications'
dataset, with the system's beside it (`also_matched_against`). `owatch software` alone
reads the applications' dataset only, and `owatch osinfo` the system's only. Where the
first dataset of a match is not held or cannot be used, the match is of the next
dataset of another kind, on every system: the report names the one not read, and
states the packages or applications it would have judged as not judged, with why
(`packages_not_judged`). Datasets of one package manager, as Debian's records and
Freexian's tracker, are read together or not at all. The packages of a manager none
of the host's datasets names are stated as not judged in the same place.

No vulnerability data names a snap, so a snap is judged through the distribution
packages it records inside it. Each installed revision is stated (`snaps[]`: `name`,
`revision`, `disabled`) with the release its packages are of (`packages_of`) and how
many of its packages were judged (`packages`), or why none was (`not_judged`): what it
records of its packages was not read, it lists none and says why, it names no release,
no dataset judges the release, the dataset was not read or cannot be used, the
release's records are not held, with what to run, or matching them failed, with the
error. The packages of each release are a match of their own
(`snap_packages[]`: `release`, then what a match holds), apart from the host's own
counts and lists, and are stated on a host whose own match was not made. Those of an
Ubuntu release, the one an Ubuntu host runs among them, are matched against
`osv-ubuntu-snaps`, on a host of any distribution. A package,
and a pair of one that could not be judged, names each revision that carries it
(`carried_by[]`: `snap`, `revision`, `disabled`).
Its fix is stated as fixed upstream, with the release or the product that publishes it,
as `Ubuntu:22.04:LTS` or `Ubuntu:Pro:22.04:LTS`: it reaches the host once the snap's
publisher ships a revision built on it, and the host's own updates do not install it.
The text report lists each snap after the host's match, then each release's match as
the host's is written, each line that counts a package's vulnerabilities ending with
the revisions that carry it. In the results browser, the Vulnerabilities tab lists the
snaps' packages' vulnerabilities beside the host's own, each record naming the revisions
that carry its package and the release it is of, and filters by what carries the
package: the host, or each snap. On a host whose own match was not made, its first
record says why. A snap's record of the Software tab states how many packages of which
release were judged and what was found in them, or why it was not judged, and lists
each affected package inside it, which leads to that package's first vulnerability.

On Linux every kernel an installed package holds is a unit of the system: the package
that holds the kernel's image, matched by the name and version the
distribution's records give the kernel, as `linux` on Debian and Ubuntu and
`kernel-core` on AlmaLinux, Rocky Linux, Red Hat, CentOS Stream, and Fedora, and `kernel-uek-core` for
Oracle Linux's Unbreakable Enterprise Kernel. Where the records name source packages,
as Debian's, Ubuntu's, and Alpine's do, a package built from the same source at the
same version, as Ubuntu's kernel modules, is part of that unit under
`owatch all` and is not matched again as a package; under `owatch software` alone,
which judges no system, it is matched as a package. The report states each kernel on
its own line, as Windows' build is, with its release (`systems[].kernel`) and whether
it runs (`systems[].running`). The text report lists the running kernel's
vulnerabilities, and counts those of a kernel installed and not running on its one
line, with those known to be exploited among them; the results browser and the JSON and
YAML reports hold every one, and a row of the Vulnerabilities tab says when it is of a
kernel not running. When a kernel installed under the same name is
newer than the running one, the report says so under the system line and lists the
running kernel's vulnerabilities the newer one does not have, which a restart into it
clears (`systems[].newer_installed`). A unit of the system is stated as not judged,
with the reason (`systems[].not_judged`), when no record names it, as Alpine's
`linux-lts`, when the kernel packages were not collected or the installed packages were
not read, when a package of another manager installs it, whose versions the match does
not order, when no installed package installs it, or in a container whose host's
kernel no record names, or, under WSL, when the kernel is a custom one, whose release
does not state the source it was built from, when WSL 1 runs none, when the dataset
that names Microsoft's kernel was not read, or when the version of the WSL package was
not read. A unit compared in another order than the
packages states it (`systems[].version_order`), as Microsoft's WSL 2 kernel is ordered as
kernel.org numbers its releases. The System section and tab state no finding: when
the match found one in the system, they say where to find it.

For each CVE and package:

| Result | Meaning |
|---|---|
| Fix available | The installed version is below the lowest version a record gives as fixing it in the release's own repositories or a product they carry |
| Fix needs a subscription | The installed version is below a version that fixes it only in a product or support stream that needs a subscription, as Ubuntu Pro, a Red Hat Enterprise Linux extended support stream, or SUSE Linux Enterprise's LTSS |
| Fix whose terms are not stated | The installed version is below a version that fixes it only in a product whose vendor does not state its terms, as SUSE Linux Enterprise Live Patching |
| Fixed upstream | The installed version is below a version of the software's own project that fixes it, which the host has once whoever builds its copy ships one built on it |
| Fix not released for this edition | The installed version is below a version that fixes it only in editions or products the host is not, so its own updates never give it |
| Unfixed | The installed version is in an affected range and no record gives a fixed version |
| Tracking bug open | A tracking bug tracks the vulnerability against the package's source, and no record gives a fix the installed version is below or has reached; the bug does not say the package is affected |
| No fixed version stated | The source names an update that fixes the vulnerability and no build the host's can be compared with, as a hotpatch or a servicing stack update; this does not say whether it is installed |
| Unconfirmed | A record names the package or application for the vulnerability and gives no version range; this does not say whether the installed version is affected, and the vendor's advisory is where to look for the versions |
| Not matched | The versions cannot be compared, or the package is a module build and its records give fixes without saying which module stream each is for: one such fix whose range holds the build where a source's records each state a range, as Oracle Linux's, Fedora's, VuXML's, and NVD's of applications do, elsewhere two or more |
| Not covered | No record names the package; this is not a statement that it is clean |

Where a source's records each state a range, as above, a package any record's range
holds is affected. Elsewhere a package at or above any record's fixed version is not
affected: a host on an earlier minor release's update is not told it lacks a later
release's build of the same fix. A vulnerability with fixes under more than one of the
first five results is given the first of them in the table's order, and only Fix
available is stated as a fix the host can install.

Each vulnerability has a severity, and says what it rests on:

| Basis | Where | Severity |
|---|---|---|
| Ubuntu priority | Ubuntu | The priority its records state: critical, high, medium, low, or negligible |
| Advisory rating | AlmaLinux, Rocky Linux, Oracle Linux, Fedora, Windows, and WSL | The rating the advisory states: on AlmaLinux and Rocky Linux the one its title opens with, Critical, Important, Moderate, or Low; on Oracle Linux and Fedora the one the advisory gives; on Windows and WSL the severity Microsoft states. It is the advisory's, so every CVE the advisory names carries it |
| CVSS base score | Where the records state neither, as on Alpine | The CVSS band (critical, high, medium, low, or none for 0.0) of the highest base score among the v3.0, v3.1, and v4.0 vectors the records give, computed from the vector and shown with its version and score |

The label shown is the source's own word. For filtering and ordering, Important is
placed with high and Moderate with medium. A CVSS v3.0 vector has the metrics of a
v3.1 one and is scored with the v3.1 base equations, and is named as v3.0. A
vulnerability whose records give nothing that can be read has none stated.

CVSS v2.0 has a scale of its own, of low, medium, and high, with no critical, and
its scores are not those of the later versions, so a v2.0 vector is never placed on
the scale above. It gives a severity on the CVSS 2.0 scale, the band NVD ranks v2.0
base scores by: low below 4.0, medium below 7.0, and high from 7.0. A vulnerability
whose records give only v2.0 vectors, as an older CVE's do, is shown by that
severity, named with its scale as `CVSS 2.0 high`. One whose records give both is
shown by the severity above, and its detail and the JSON and YAML reports state the
v2.0 severity beside it. Vulnerabilities are ordered, and the severity filter lists
them, by the levels above first, then CVSS 2.0 high, medium, and low, then none
stated.

Every report also gives each record that names a vulnerability with what that
record states of it: its advisory's address, its own rating, the fixed versions it
gives, and its scores. Records of one CVE can disagree, as two advisories of one CVE
rate it Important and Moderate; the vulnerability's severity is then the most
severe, and the text report names each record with its rating beside it, as
`named by ALSA-2022:5799 (Important), ALSA-2022:8098 (Moderate)`. A record whose
ranges the installed version is outside, as an advisory of another repository's builds
or of another kernel series, says nothing of it and is neither named nor counted in
the severity.

A matched vulnerability that CISA's Known Exploited Vulnerabilities catalog lists
is known to be exploited, and is marked with the date CISA added it, the date by
which CISA directs US federal agencies to act on it, and whether its use in
ransomware campaigns is known, each as the catalog writes it. The text report gives
the date added and the ransomware use; the results browser and the JSON and YAML
reports give the due date as well. A vulnerability
exploited now outranks its score, so those known to be exploited come first,
whether fixed or not, then the rest. Every report and the results browser list
vulnerabilities by one rule: known exploited first, then the confirmed, whose
installed version is in a range a record gives, ahead of the unconfirmed, and those ahead
of the undetermined, which have only a tracking bug open or a fix with no version stated, then the most severe, then the
highest EPSS score, one with no score after those with one, then a fix available
ahead of the unfixed, then the identifier. A vulnerability a publisher of
its own records states is exploited is shown as that publisher's statement, apart from the
catalog's: the text report lists those under a heading of their own with who states each, the
results browser shows who states it and filters by it, and neither the order nor the catalog's
count takes it into account, so one that both name is in both. With the
catalog not held, or not usable, the section says known exploitation was not read,
why, and what to run.

A matched vulnerability that FIRST's EPSS scores file scores carries its score,
FIRST's estimate of the probability that it will be exploited in the wild in the
next 30 days, and its percentile, the proportion of all scored vulnerabilities with
the same score or lower. Both are shown as percentages to three significant digits,
such as 94.3% or 0.043%. Only the scores of the CVEs matched on the host are kept.
With the scores not held, or not usable, the section says exploit prediction was not
read, why, and what to run, and no vulnerability is shown with a score.

A matched CVE whose own record in the CVE list (`cve-list`) states any carries its
detail: the files, components, and routines the record names, the weaknesses it is
classed by, each with the name MITRE's CWE catalog gives it, the attack patterns
(CAPEC) by identifier, the configurations it states the software is vulnerable in,
what it states of exploits, and its workarounds and solutions, each with the line
breaks its source wrote it with, and one that was cut to be kept, past 16,384 bytes,
saying so and where the whole text is read. Only the detail of the CVEs matched on the
host is kept. With the list not held, or not usable, the section says detail was not
read, why, and what to run.

On a host of Red Hat Enterprise Linux, AlmaLinux, Rocky Linux, Oracle Linux, or CentOS
Stream, a matched CVE also carries what Red Hat's VEX files (`redhat-vex`) state of a
mitigation for it, where Red Hat states one for the host's major release of Red Hat
Enterprise Linux, the one an AlmaLinux, Rocky Linux, or Oracle Linux host is built from,
or the one a CentOS Stream host is built ahead of. On
Oracle Linux a statement of a kernel CVE is Red Hat's of its own kernel, which the
Unbreakable Enterprise Kernel is not. It is listed as a workaround, which is
what Red Hat files each as, under a line that names it as Red Hat's statement of that
release and gives Red Hat's page of the CVE, as `stated by Red Hat, of Red Hat Enterprise
Linux 9; read at https://access.redhat.com/security/cve/CVE-2021-43267`. owatch does not
vouch for a statement: it is Red Hat's, some say in their own words that no mitigation
exists, and some carry guidance Red Hat adds with its own disclaimer. The sentence Red Hat
sets before thousands of CVEs to say it gives no mitigation is left out, here and in the
CVE list's workarounds, and a statement that says nothing more is not shown. Where the CVE
list holds the same statement in the same words, it is shown once, as Red Hat's.

The text report gives the counts, the EPSS scores file read and its attribution or
why it was not read, each dataset read for detail and its attribution or why it was
not read, each listed vulnerability's detail under it, every vulnerability known to be exploited in a block of its own
under the catalog's data and attribution, the confirmed, the unconfirmed, and the undetermined each under a heading, those a publisher states are exploited
under a heading of their own with who states each, every other vulnerability with a fix
available, each line led by its severity and, when the scores were read, its EPSS
score or a dash where the file gives none, those whose fix needs a subscription,
those whose fix's terms are not stated, those fixed upstream, in a version of the
software's own project that the host has once whoever builds its copy ships one built
on it, and those whose fix is not released for the
host's edition counted by package under `Fix needs a subscription, by package:`,
`Fix whose terms are not stated, by package:`, `Fixed upstream, by package:`, and
`Fix not released for this edition, by package:`, by application where the units
are applications, each line giving the package, its installed version, the
count, and what the fix needs where it needs anything,
in the source's own words where its records give them, as Ubuntu's do, and
otherwise the products it is published for, and the unfixed counted by package,
since a release can carry thousands, then the tracking bugs open, those with no fixed
version stated, the unconfirmed counted by package, and what was not matched; the
JSON and YAML reports hold every match under `vulnerabilities.packages`, each affected
package once with its installed version and the binaries built from it, and its
vulnerabilities under it, those known to be exploited first, with their status,
fixed version, `severity` (its label, level, and basis, and its `scale` where that
is not the general one), `other_severities` (its severity on each other scale its
records give one on), `scores` as the records
give them, `descriptions` (each text its records state of it, with `cut`, the
`records` that state it, and the `address` it is read at), the records that name
them, `advisories` (each record's `id`,
`address`, `severity`, `fixed`, and `scores`, as that record states them, and
`marked` with `marked_by`, the word a source marks the package with and the
source, where it marks it, and `references`, each advisory the record refers to
beside its own with its `id` and `address`, as a VuXML entry refers to FreeBSD's
security advisories, where it refers to any),
`known_exploited` (`date_added`,
`due_date`, `known_ransomware_use`) where the catalog lists them,
`stated_exploited_by`, each publisher of its records that states it is exploited, which is
that publisher's own statement and never the catalog's,
`exploit_prediction` (`score`, `percentile`, each from 0 to 1 as the file writes
them) where the scores file scores them, and `detail` (`files`, `components`,
`routines`, `cwe`, `capec`, and `configurations`, `exploits`, `mitigations`, `workarounds`,
and `solutions`, each with its `text`, which holds its line breaks, `cut` where the text
was cut to be kept, `by` where a dataset names who states it and of what, and the `address` it is read
whole at, each key only where something is stated) where its own records or a dataset read for
detail, as the CVE list (`cve-list`), state any, what they state held together and each thing once, a text two of them state in the same words as the first read states it, and `conditions`, the audit conditions it bears on, where the match was associated with an audit, beside `not_matched`, `version_order`, the order the packages were compared in, `counts` (with
`known_exploited`, the catalog's count, `stated_exploited`, the count of those a publisher states are
exploited, where there are any, and `fix_needs_subscription`, `fix_terms_not_stated`, `fix_upstream`,
and `fix_not_released`, each
beside the packages it is in, where the match holds any, as `unconfirmed` is), `unconfirmed_means`, what the status `unconfirmed` says, where the match holds any, `known_exploited_data`, the catalog read or why it was not,
`exploit_prediction_data`, the scores file read or why it was not, and `detail_data`, each dataset
read for detail or why it was not. The section names the dataset it was matched
against with the keys `owatch data status` uses: `id`, `version` (the release its
records are of), `source`, `data_date`, `newest_published` (when the newest of
the release's records was first published, where its data states it), `fetched`,
`state`, `standing`, where the data was fetched from somewhere other than its usual
place, as Fedora's archive, `note`, what the dataset's check notes of its data,
`license`, and `attribution`. With no dataset held, or one that cannot be used, the
section says matching was not done (`not_done`), why, and what to run. Each product a fix is published for is given in each record's `products` with
`needs`, what a fix there needs, where it needs anything. `owatch audit` matches the host too, and its
report holds no such section: it lists the vulnerabilities in what each condition rests on, under the condition.

`owatch listeners` reads every socket the host reports, in every state, from the
host's own tables, and connects to nothing. On Linux it lists TCP, UDP, raw,
unix-domain and packet sockets; on Windows, TCP and UDP, and it says the others are
not read there. On FreeBSD it lists TCP, UDP, SCTP, raw, and unix-domain sockets, from the
kernel's tables and `sockstat` together; one that only one of the two names says which.
Where a FreeBSD host hides other accounts' sockets from yours, the report says that not
every socket is listed: run it as root for the rest. On OpenBSD it lists TCP, UDP, raw,
divert, and unix-domain sockets, and any account sees all of them. A run without root can't
always tell which program holds one of several sockets that look the same, and says so.
OpenBSD doesn't say whether a unix-domain socket is listening. On macOS and NetBSD it reads
none, and says so. On Linux and Windows, naming the process that holds another user's socket needs privilege:
a run without it states, for each socket it could not attribute, that the owner was
not determined or that reading it was not permitted, with the advice to rerun with
sudo or from an administrator terminal, that the process ended before it could be
read, or that it is not readable even from an elevated run. A socket no process
holds, as one in TIME_WAIT, says it has no owning process. A saved report records the remote end of
every connection, and so who the host was talking to.

| Flag | Description | Default |
|---|---|---|
| `-o, --output` | Format of the full report, wherever it goes (`--plain`, `--report-file`, or `t` in the browser): text, json, yaml. Unspecified, a report file is JSON and anything else is text | text |
| `--report-file` | Save report to directory; filename is generated automatically | none |
| `--allow-elevated-write` | Permit an elevated write outside the allowlisted directories or into a directory other users control | false |
| `--plain` | Print the report to the terminal instead of opening the results browser; the format is text unless `-o` names another | false |

The saved report is an `all` report holding that one module, so `owatch browse`
opens it.

## `all` Flags (`owatch all`)

`all` runs the osinfo, software, listeners, and audit modules, in that order, in one
report. It selects by exclusion: `--skip-modules` leaves out whole modules,
`--skip-checks` leaves out audit checks, and the two compose. A skipped module is still
reported, as excluded by `--skip-modules`. Skipping every audit check while the audit
module runs is refused, with the advice to skip the audit module instead.

| Flag | Description | Default |
|---|---|---|
| `--skip-modules` | Comma-separated modules to skip (audit, datasets, history, logs, listeners, osinfo, remote, software); `all` runs audit, listeners, osinfo, and software, and the other names are accepted and skip nothing | none |
| `--skip-checks` | Comma-separated audit checks to skip (firewall, permissions, ssh, users); composes with `--skip-modules` | none |
| `-o, --output` | Format of the full report, wherever it goes (`--plain`, `--report-file`, or `t` in the browser): text, json, yaml. Unspecified, a report file is JSON and anything else is text | text |
| `--report-file` | Save report to directory; filename is generated automatically | none |
| `--min-severity` | Minimum severity to report, judged on the severity on this host: NONE, LOW, MEDIUM, HIGH, CRITICAL | NONE |
| `--timeout` | Maximum time to run all scans, greater than zero | 30m |
| `--allow-elevated-write` | Permit an elevated write outside the allowlisted directories or into a directory other users control | false |
| `-v, --verbose` | Add the live findings feed to the progress display; does not change report content | false |
| `-y, --yes` | Do not ask before a permissions check that scans the entire filesystem; a run whose datasets are not held still asks | false |
| `--plain` | Print the report to the terminal instead of opening the results browser; the format is text unless `-o` names another | false |

`all` has none of the audit command's check flags (`--fwall`, `--fperms`, `--ssh`,
`--users`). To run only some checks as part of a full scan, skip the others:

```bash
# Equivalent to running only the SSH check, but as part of the all pipeline
owatch all --skip-checks firewall,users,permissions
```

## Shell Completion

`owatch completion <shell>` prints a completion script for bash, zsh, fish, or
PowerShell. The script is loaded into the shell, not executed, and completes
owatch's commands and flags. It does not complete flag values such as the names
`--skip-checks` takes; there the shell offers file names. Each command below loads it
into the current session. `owatch completion <shell> --help` gives the steps that
load it in every new session.

The [install script](../../README.md#installation) for Linux, FreeBSD, and macOS sets it up for bash,
zsh, and fish. The one for Windows prints the line that sets it up for PowerShell.
PowerShell reads its profile only where its execution policy allows it, which Windows'
own default does not: `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` does.

### bash
```bash
source <(owatch completion bash)
```

The script depends on the `bash-completion` package.

### zsh
```zsh
source <(owatch completion zsh)
```

If completion is not already turned on, add `autoload -U compinit; compinit` to
`~/.zshrc` first.

### fish
```fish
owatch completion fish | source
```

### PowerShell
```powershell
owatch completion powershell | Out-String | Invoke-Expression
```

> **Note:** The script runs `owatch` to find each completion, so it needs `owatch`
> installed and on PATH. It does not work with `go run`.
