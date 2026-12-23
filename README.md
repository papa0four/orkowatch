# Orko Watch (owatch)

![Orko Watch][logo]

[logo]: /images/orkowatchv2.png "Orko Watch Logo"

A host and network vulnerability scanner developed under Project Orko
by Purple Packet Eaters. Orko Watch performs cross-platform host-level
enumeration and security auditing across Linux, Unix, macOS, and Windows.

---

## Current Status

`owatch` is pre-MVP. Every command below runs and produces real results.

- **Where it is run.** Every change runs the test suite on Windows 11, 64-bit
  and 32-bit, on Ubuntu 26.04.1, and on Ubuntu 22.04 under WSL 2, and its
  output is compared case by case with the version before it on those three
  and on FreeBSD 15.1. Matching is checked live in the official images of the
  distributions it covers. macOS, OpenBSD, and NetBSD builds are compiled and
  linted for every change and have not been run on a host, so their output is
  unproven.
- **What is matched.** Installed packages on AlmaLinux, Alpine, CentOS Stream,
  Debian, Fedora, FreeBSD, openSUSE Leap and Tumbleweed, Oracle Linux, Red Hat
  Enterprise Linux, Rocky Linux, SUSE Linux Enterprise Server, and Ubuntu; the
  kernels of those distributions, FreeBSD's base system, the Windows build, and
  the macOS release; applications on Windows and macOS; and the packages inside
  Ubuntu snaps on any Linux host. Each source is in Vulnerability Datasets
  below. Arch Linux packages are inventoried and matched against no dataset.
- **Known limits.**
  - The Windows users check reads the local account database, so accounts a
    domain supplies are not judged.
  - Windows states no hotpatch enrollment a program can read, and a hotpatch is
    not compared by build, so a hotpatched host can be shown missing a CVE its
    hotpatch fixed.
  - A running kernel no installed package holds, as a container's whose host
    kernel is not Ubuntu's, a custom kernel under WSL, and WSL 1, which runs no
    Linux kernel, is stated as not judged, as are a FreeBSD version that names
    no release and patch level, such as `-STABLE`, and a jail's kernel.
  - macOS, OpenBSD, and NetBSD have no audit rules, so `owatch audit` fails there
    and `owatch all` reports its audit module as `error`; the other commands run.

---

## Commands

| Command | Description |
|---|---|
| `owatch osinfo` | Gather OS fingerprint information, the release's support, and the vulnerabilities of the system, its kernels, or its build |
| `owatch software` | List installed software packages and the vulnerabilities each is affected by |
| `owatch listeners` | List the host's sockets and the processes holding them |
| `owatch audit` | Run security audit checks |
| `owatch all` | Run all available scans |
| `owatch browse [report-file]` | Open a saved report in the results browser; reads any format that holds the whole report (JSON, YAML) |
| `owatch data refresh` | Fetch the vulnerability datasets this host needs, over HTTPS (see Vulnerability Datasets below) |
| `owatch data import <directory>` | Install vulnerability datasets from a directory, with no network |
| `owatch data remove <dataset>` | Delete a dataset from the store, after asking |
| `owatch data status` | Show the datasets held, how old they are, and what needs attention |
| `owatch completion` | Generate shell completion scripts (see Shell Completion below) |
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

# Run the permissions check alone: over the whole system, over a directory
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
| `--fperms [path]` | Run file permissions check: over the whole system with no path, over a directory and everything beneath it, or on one file. `--fperms=path` is the same | false |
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
Vulnerability Datasets below) and add a Vulnerabilities section to the report. A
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
- A CVE that names a product at no version is shown with the application as "no
  affected version stated" and is not counted as affected.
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
| No affected version stated | A record names the package or application for the vulnerability at no version; this does not say the installed version is affected |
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
vulnerabilities by one rule: known exploited first, then the most severe, then the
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
under the catalog's data and attribution, those a publisher states are exploited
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
version stated, those with no affected version stated, and what was not matched; the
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
beside the packages it is in, where the match holds any), `known_exploited_data`, the catalog read or why it was not,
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
not read there. On macOS and the BSDs it reads none, and says so. Naming the process that holds another user's socket needs privilege:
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

## Datasets Not Held

Before `owatch osinfo`, `owatch software`, `owatch audit`, and `owatch all` collect
anything, they check the datasets they would read that apply to the host. `owatch
osinfo` reads `lifecycle` and `lifecycle-vendor` for the support of the host's
release, and the datasets that judge its system where any judges it. `owatch
software` reads the datasets that judge its packages or applications, and those that
judge the packages inside its snaps. Wherever either reads a dataset that judges, it
also reads the KEV catalog, the EPSS scores, Red Hat's statements of mitigations on a
host they are shown on, and the CVE list. `owatch audit` reads the KEV catalog and all
that `owatch osinfo` and `owatch software` read, and `ubuntu-contents` where the host's
snaps list packages of an Ubuntu release. `owatch all` reads what each module it runs
reads, and `ubuntu-contents` only when it runs both the audit and the software module.
`owatch listeners` reads none and asks nothing. Each dataset is judged from its
manifest and the size of its data, without reading the data. With its input and
output on a terminal, a run names each that is not held, or is held and cannot be
used, with what the run would lack without it, and asks `Continue without them?
[y/N]` before any other question. Answer `y` to run without them. Anything else ends
the command with an error, before any module runs, that says what to run: `owatch
data refresh` as an ordinary account; in an elevated run, `owatch data refresh` as the
account whose store it names, not elevated, then `owatch data status` elevated, which
installs what it fetched; in an elevated run with no account behind it, `owatch data
refresh --to <directory>` as an ordinary account and `owatch data import <directory>`
here; and for a host with no network, `owatch data refresh --to <directory> --for
"<target>"` on a host with one, the target being this host's Target line, and `owatch
data import <directory>` here. No flag answers it; `--yes` on `owatch audit` and
`owatch all` answers only the question about a scan of the whole filesystem. A host
that cannot be identified is checked only for the datasets that apply to every host.
With no terminal there is no question: the run writes one line to standard error
naming what it goes without, goes on, and its report says what was not read. Data
whose content is damaged is found only when the run reads it, and the report says so.

## Progress Display

When standard output is a terminal, `owatch audit` and `owatch all` show their
progress while they run: one row per module, check, and the vulnerability match with
its state, an overall bar counting completed tasks, and the time elapsed. A finished
row ends with its finding count, or with its result where it found nothing; the
permissions row also shows how many entries the scan has read. `-v` adds a feed of
the most recent findings as they arrive. When the display finishes, the results open
in the results browser (see below) where input is a terminal too and neither
`--plain` nor `--report-file` is given. `owatch osinfo`, `owatch software`, and
`owatch listeners` show no progress display.

Press ctrl+c to stop a run. Whatever is still running is asked to stop, whatever
finished is reported, and the command exits with an error naming what did not
complete. A run that reaches its `--timeout` ends the same way.

Each program a check or the inventory runs, as a firewall's own tool, `getent`,
`sudo`, or a package manager, is run from the system's own directories, by its path
there, with no environment but `LC_ALL=C` for `sudo`, which it needs to run and be
read, so neither `PATH` nor a variable set where owatch runs
chooses the program or steers what it reports: on Linux `/usr/sbin`, `/usr/bin`,
`/sbin`, and `/bin`; on FreeBSD the base system's directories and then `/usr/local`'s,
where packages install; on macOS, OpenBSD, and NetBSD the base system's alone; on
Windows the system folder. A program found only elsewhere, as one built by hand into
`/usr/local` on Linux, is stated as not installed.

A permissions check with no `--fperms` path reads the entire filesystem, whether
it runs with the other checks or alone through a bare `--fperms`, so on a
terminal `owatch` asks before starting one. Answer `y` to proceed, pass `--yes`
to skip the question, or narrow the scan with `--fperms <path>`.

On Linux and FreeBSD the scan covers the scan root's filesystem and every local
filesystem mounted beneath it, memory filesystems included, each walked once.
Pseudo-filesystems, network mounts and FUSE mounts are not walked. The report
names every mount left out, grouped under the reason it was left out. On Linux,
overlay and ZFS mounts are walked, while 9p and virtiofs are left out as network
filesystems. A mount whose filesystem type has no judgment, a mount not in the mount
table when the scan began, and a mount table that cannot be read are named as
warnings, and the scan rules that found nothing then report `error` rather than
`pass`. A mount of a filesystem already walked through another path, and one hidden
beneath another mount, are named as left out. On macOS, OpenBSD
and NetBSD the scan keeps to the scan root's filesystem and names each directory
where another filesystem begins.

When output is piped or redirected there is no display and no question, and the
run proceeds as it would from a script, except that `owatch audit -v` prints a line
as it starts each task and one for each it skips, unless the report goes to a file.

## Results Browser

When input and output are a terminal and neither `--plain` nor `--report-file` is
given, `owatch audit`, `owatch osinfo`, `owatch software`, `owatch listeners`,
`owatch all`, and `owatch data status` end in an interactive results browser instead
of printing the report, as `owatch browse` opens a saved one, because a
whole-filesystem scan produces far more lines than a terminal keeps. Every
command opens the same layout. The left pane lists the sources, each with the
key that opens it, above the active source's filters and the run's summary; it
scrolls when it is taller than the window, and a window too narrow for it shows
the sources as a bar along the top. The cursor stops on the sources and the
filter options; up and down go to the next stop when it is on the next line or in
view, and otherwise scroll the pane a line, so every line of it, the summary's last
included, can be brought into view, and the line the cursor is on stays in the row
at that edge. `more above` and `more below` mark an edge with more beyond it.
Findings, Software where its packages were matched, and Vulnerabilities have
filters, each option counting what falls under it in the whole source, whatever
else is chosen or searched, and a source with none reads n/a there; the summary
belongs to findings. The browser has a source for each part of the run: Findings
lists the rules, a finding with its severity and any other rule with its result,
opening on those that need attention, and shows the selected one in full with what
the rule found, what triggered it (the rule that failed, what its severity rests
on, the CVSS-BE severity on this host with the registry's rating beside it or else
the registry's rating, the techniques it is mapped to) and its evidence, and its
filters choose a severity, a check, and the rules that need attention or every
rule, each option with how many fall under it; when the run matched the host's
software, a rule whose control rests on something with CVEs ends its row with how
many, in the color of the worst, needs attention whatever it concluded, and lists
them by unit in its detail, each line a reference that enter opens in
Vulnerabilities under `owatch all` and a line of the detail under `owatch audit`,
whose summary names the data they were matched against; a rule that rests on a
file inside a snap states the package inside the snap after the file and lists
that package's CVEs, each opening the record of the snap's package, also on a host
whose own match was not made; System shows the host's fingerprint and, when the
system was matched, under any command but `owatch audit`, lists the CVEs found in
each unit of it, each line a reference that enter opens in Vulnerabilities;
Software lists the installed packages and can be searched, and when the software
was matched each package's row gives how many of its CVEs have a fix available, a
fix that needs a subscription, a fix whose terms are not stated, a fix published
upstream, or a fix not released for this edition, how many are unfixed, and how
many have a tracking bug open, no fixed version stated, or no affected version
stated, with the worst severity among them, its detail lists them with their
weaknesses (CWE) where the detail data states them, each line a reference that
enter opens in Vulnerabilities, and its filter chooses all, the affected packages,
or those with a fix available; a snap's row gives those counts across the packages
inside it, and its detail lists each affected one, a reference that enter opens at
that package's first vulnerability; Vulnerabilities, when the system or the
software was matched, or why no match was made, lists each CVE of each affected
package in that order, those known to be exploited first, where the catalog was
read, in crimson with each severity in its own color, under a crimson rule that
counts them and marked on their rows, then the rest under a rule of their own, each
row giving, in that order, the severity, the EPSS score when the scores were read,
and the fixed version, with `needs a subscription`, `terms not stated`, `upstream`,
or `not released for this edition` after a fix the host's repositories do not
carry, or that none is available, and `kernel` with its state for a kernel
installed and not running and `in a snap` for a package inside a snap, and opens
filtered to those with a fix available where the host has any: its filters choose
fix available, fix needs a subscription, fix whose terms are not stated, fixed
upstream, and fix not released for this edition where the match holds them,
unfixed, tracking bug open, no fixed version stated, and no affected version stated
where the match holds them, not matched, or all, a severity, and, where the catalog
was read, known exploited, not in the catalog, or all, and, where a publisher
states any is exploited, stated by its publisher, not stated, or all, and, where
the packages inside snaps were matched, what carries the package, the host or a
snap, each option with how many fall under it, and the known exploited stay listed
whichever status is chosen, and `/` searches within them; the detail gives the
package and what was built from it, the installed and fixed versions, the severity
and its basis, the scores as the records give them, the catalog's entry for a CVE
known to be exploited, the CVE's EPSS score and percentile, its detail from its own
record, the records that name the CVE, each on a line with its rating, fixed
versions, and advisory's address, the dataset, the catalog's data or why it was not
read, the scores file's data or why it was not read, and the data its detail is
from or why it was not read, and, when the run also audited the host, the rules
whose controls rest on what the CVE is in, each with what it concluded, a line that
enter opens in Findings; a finding's detail in Findings gives how many
vulnerabilities known to be exploited are of its weakness class, and the summary
names the catalog's data; Sockets lists each socket with its state, ends, scope and
the processes holding it, or why they could not be read; Datasets, under `owatch
data status` and in a run that reports what an elevated run did with the operator's
datasets, lists each dataset with its state, dates, version, size, and source, and
what the elevated run installed, its name drawn in orange when something needs
doing; MITRE ATT&CK® groups the findings by the technique each makes available,
with the technique's tactics, page, and mitigations, and the finding, rule, and
first three evidence entries behind each. Findings, System, Software, and Sockets
are always listed, and one a command did not run, or a module that was skipped or
failed, says so; Findings is left out of an audit that evaluated nothing, and MITRE
ATT&CK is listed where a failed finding maps to a technique. A run opens on
Findings when the audit ran, on Datasets under `owatch data status`, and otherwise
on the first module that did, so `owatch osinfo`, or `owatch all --skip-modules
audit`, opens on System. The complete plain report is one key away.

The browser and the progress display while a run is under way color what a
finding or a vulnerability means, each meaning in one color and no color for
two. Severity, exploitation, and execution are kept apart: a vulnerability's
severity, whether it is known to be exploited, and whether a check ran are
colored each by its own meaning.

| Meaning | Color |
|---|---|
| Known exploited: confirmed exploitation | crimson, bold |
| Critical: immediate attention | red, bold |
| High: high-priority remediation | orange |
| Medium: scheduled remediation | yellow |
| Low: limited security impact | cyan |
| Negligible: minimal security impact | gray |
| None, and a check that passed: no identified risk | green |
| Error: a check or a step that could not run | magenta, bold |

Only the word that carries a meaning is colored: the severity or result on a
finding's row, and its count of vulnerabilities in the color of the worst; the
severity and `exploited` in a vulnerability's row; the level after `worst` on a
software package's row; the options of the severity filters; the severity in a
detail, bold in a record's heading; and, in the progress display, a finished row's
count or result and the severity in the feed. A known-exploited row is crimson and
bold, under a crimson rule, but for its severity, which keeps its own color. A
severity the records do not state, a status of a match, and the rows outside the
known-exploited band keep the terminal's own color. The row the cursor is on is
shown reversed, without color. The frame, the banner, headings, labels, the
spinner, the progress bar, and notices of what to do, as a failed refresh in the
browser, is drawn in colors of its own that no meaning uses. A pane's headings are
lit while the pane has the keyboard and gray while another pane has it, as is the
line above a list while no search is under way. On a terminal, a step of `owatch
data refresh` or `import` that fails ends in magenta. Reports are never colored: a
report file, a pipe, `--plain`, and the full report under `t` are plain text, for
the tools that read them.

| Key | Action |
|---|---|
| the key in the left pane's `key` column (`f`, `o`, `s`, `v`, `l`, `d`, `m`) | Switch to that source from any pane; the left pane lists each source under the headings `key` and `source`, so a new source adds a row |
| `[`, `]`, `1` to `9` | Step to the previous or next source, or go to a source by its number |
| `tab`, `shift+tab` | Move between the left, list and detail panes |
| up/down, pgup/pgdn, home/end | Move through the focused pane |
| left/right | Pan the detail pane or the full report sideways |
| `enter`, and `space` in the left pane | In the left pane, open a source, or on the source already open move to its list, or apply a filter and move to the list it narrowed; in the list, open the selected item in the detail pane; in the detail pane, on a reference to a record, open the source that holds it on that record, with any filter or kept search there that would hide it set to show it, and the keyboard in its detail, where up/down move through it and `esc` goes to its list |
| up/down in a detail with references | Go to the next reference, shown reversed, or scroll a line where the next is not yet near; a reference scrolled out of view gives the cursor to the nearest one in view |
| `backspace` | Go back to the record a reference was followed from, on that reference; each `backspace` goes back one more |
| `esc` | In the left pane or the list, clear a kept search; with none kept, go from the list back to the left pane, to the filter last applied or to the source last switched to; in the detail pane, go back to the list |
| `/` | Search the active source, where it lists more than one record: each record's heading, title, fields, and references; the detail then shows, of each field of many lines, as a finding's evidence, only the lines that match. The keyboard moves to the list, and every key types into the search but `enter`, which keeps it, `esc`, which clears it, `backspace`, and ctrl+c. Each source keeps its own |
| `a` | On Findings, switch the `show` filter between the rules that need attention (findings, rules that could not be evaluated, and rules that list CVEs in what they rest on) and every rule, the checks that list none among them; on Software, where its packages were matched, switch between every package and the affected ones |
| `x` | Show whole every field of the selected record that is shown in part, and move the detail to the first, and the part again; the footer names each field it opens or closes: a field of many lines, as a finding's evidence, past its first 500 lines, and a text, as a vulnerability's description or workaround, of more than 6 lines, which is shown by its first 6. A text that holds what a search is kept for is already shown whole, and `x` does not act on it |
| `r` | On `owatch osinfo`, `owatch software`, `owatch audit`, or `owatch all` whose system or packages were matched against a dataset, or whose packages inside the host's snaps were, refresh every dataset this version of owatch knows that applies to the host and match again: each dataset is named with its size and you are asked first, and `y` fetches while any other key fetches nothing; the results are faded under a line of progress while the datasets are fetched, then replaced by the report matched again, with the audit's known-exploited counts recounted. Under `owatch audit` no check is run again: each condition stands as the run found it and lists again the vulnerabilities in what it rests on. `esc` cancels and keeps the results shown, and a refresh that fails shows why until the next key, then the results as they were. Elevated, it fetches nothing: the browser closes and prints what to run. In `owatch browse`, a saved report matched the same way is matched again from the system it names and its saved packages, the banner says so, and the file is never written; the system judged is the one the report names, its kernels and Windows build as they were when it was saved, and a report with no system section, as one of `owatch software`, has its packages alone matched; a report can be matched again only on a host of its release and, where its system or audit names one, its architecture, one whose dataset was not read is judged by the release of the system it names, and one whose own packages no dataset covered only on a host no dataset covers; a saved report of `owatch audit` holds no inventory to match again, so `r` is not offered on it, and a saved report of `owatch all` holds one |
| `t` | Show the complete plain report, where only scrolling, `t` or `esc` to return, and quitting act |
| `q`, ctrl+c | Quit; while a search is typed only ctrl+c quits, and at a refresh's question `q` declines it |

## Output Formats

`-o` chooses the format of the full report, wherever the report goes, under `owatch
audit`, `owatch all`, `owatch osinfo`, `owatch software`, `owatch listeners`, and
`owatch data status` alike. Where it goes is chosen separately: the results browser
by default when input and output are a terminal, the terminal with `--plain`, or a
file with `--report-file`.

| Command | Result |
|---|---|
| `owatch audit` | The results browser; `t` shows the full report as text |
| `owatch audit -o json` | The results browser; `t` shows the full report as JSON |
| `owatch audit --plain` | The report printed to the terminal as text |
| `owatch audit --plain -o yaml` | The report printed as YAML |
| `owatch audit --report-file dir` | A JSON file |
| `owatch audit -o text --report-file dir` | A text file |
| A pipe or a redirect | The report, as text or as the format `-o` names |

Every other part of the browser, its tabs, lists and detail panes, is plain text
whatever `-o` says, for readability. Omitting `-o` gives the defaults above and
naming it forces that format even when it is the default; the difference shows only
in a report file, which is JSON when `-o` is omitted and text with `-o text`.
Scripts and pipelines are not a terminal, so they always get the report in the
format asked for.

JSON and YAML are lossless: they hold everything the report holds, the system block,
and the software inventory and module results where the command collected them, and
every check, whether or not it had findings; findings below `--min-severity` are left
out of every format and counted as suppressed. Text is a rendering of a report and
holds less. `owatch browse` reads the
lossless formats, takes the format from the file's extension, and shows exactly
what the run that wrote the report showed; `-o` there picks the format of the full
report under `t`, as it does for a live run. It refuses any other input format and
says why. It needs input and output on a terminal; with no file named it opens the
newest `owatch-*.json` or `owatch-*.yaml` in the current directory, by modification
time; only `.json` and `.yaml` name a format, so another extension, `.yml` among
them, needs `--input-format`; and it refuses a file over 512 MiB.

A report saved as JSON or YAML can be reopened in the browser later:

```bash
# Open the newest owatch report in the current directory
owatch browse

# Open a specific report
owatch browse /path/to/reports/owatch-host-c.fpsu-20261114T120000Z.json

# Open a report whose extension does not name its format
owatch browse --input-format yaml /path/to/reports/last-scan.out

# Show the full report under t as JSON
owatch browse -o json /path/to/reports/owatch-host-c.fpsu-20261114T120000Z.json
```

## MITRE ATT&CK

Findings that make a known MITRE ATT&CK® technique available carry it: the technique's
identifier, name and tactics, and the mitigations the ATT&CK site lists for it,
appear under the finding in the text report, in the finding's detail in the
browser, as an `attack` list on the finding in JSON and YAML, and as the MITRE
ATT&CK tab. The mapping is static data bundled in the binary, read from the ATT&CK
site and from MITRE's STIX data of ATT&CK v20.1, against which every entry was
checked, so it needs no flag and no network. It says what an adversary can do
because of the condition, not that anyone has done it. A technique is attached to a
finding where its ATT&CK page, or the finding's own impact text, names the host
condition the finding reports. Each technique on a finding states its basis, so the
association can be checked: the NIST control the finding cites that the Center for
Threat-Informed Defense's mapping of SP 800-53 Rev 5 to ATT&CK 16.1 links to the
technique, directly, through the control an enhancement enhances, or through the
technique's parent; the CIS Controls safeguard it cites that the Center's mapping of
CIS Controls 8.1.2 to ATT&CK 19.1 links to it; or the finding's weakness through a
CAPEC attack pattern that CAPEC maps to it. The registry refuses to load a technique
that is not in the bundled data or has no basis. A finding
no technique applies to says so and gives the reason (`no_technique`) rather than
carrying one that does not fit, and the registry refuses to load a definition that
can fail and states neither.

## References

Each finding cites its sources: the weakness it maps to (CWE), the NIST SP 800-53
controls it bears on, the CIS Controls v8.1 safeguards, and, where one applies, a CIS
Benchmark recommendation or a vendor or distribution document.
A citation is shown only after it has been checked against its source. NIST
controls are checked when owatch starts against the bundled SP 800-53 Rev 5.2.0
catalog, which supplies the title shown, so a citation cannot name a control that
does not exist. Every other citation records in the data the date it was checked;
one with none is kept in the data and withheld from every report, JSON and YAML
output and the results browser. The CIS Benchmark
citations are withheld in this way until each is checked against the benchmark.

A finding also states its weakness and its CVSS score. The weakness is a CWE entry
from the bundled MITRE catalog, shown with its name and MITRE's guidance on mapping
to it, its mapping usage, and in the results browser with MITRE's description
(`weakness` in JSON and YAML). Beneath it is the entry's
lineage, the path from its Pillar down to it through the parent MITRE marks primary
in the Research Concepts view, so CWE-521 Weak Password Requirements is shown under
CWE-284 Improper Access Control, CWE-287 Improper Authentication, CWE-1390 Weak
Authentication and CWE-1391 Use of Weak Credentials (`weakness.lineage`, broadest
first). The registry refuses to load a definition that maps to an entry MITRE marks
Discouraged or Prohibited; the entries above it in its lineage may be either. Where
no entry describes a finding, the finding
says so and gives the reason (`no_weakness`) rather than naming a weakness that does
not fit.

Beside its weakness, a finding gives how many vulnerabilities in CISA's Known
Exploited Vulnerabilities catalog are of that CWE entry (`known_exploited_in_class`),
counted from the catalog the store holds, each catalog entry once and the entries
beneath it in its lineage not included. It is a count of the weakness class, how
often that class is exploited in practice, and says nothing of this host's
exposure. It is absent where the catalog holds none of that class. The audit names
the catalog it counted from once, in a line ahead of its checks in the text report,
in the browser's summary, and as `known_exploited_data` in JSON and YAML (under
`security` in a report of `owatch all`), or says it was not read and why.

On Linux and the BSDs the audit names the rules it applied, most specific first, in
a line ahead of its checks in the text report (`Rules: debian, generic`), in the
browser's summary, and as `rules` in JSON and YAML, with the families under
`families`. A Linux host's families are those its os-release names in `ID` and
`ID_LIKE`. Where none of them has rules, the host is audited by the generic Linux
rules alone, and the audit says why under `fallback`: os-release is at neither
`/etc/os-release` nor `/usr/lib/os-release`, could not be read, or names no
distribution of a family with rules. Where the audit identified the host itself and
could not, it says why in place of the system block (`System: not identified`, and
`system_info_error` in JSON and YAML).

Every finding shows two CVSS v4.0 scores, each labeled with FIRST's nomenclature.
The baseline (`cvss`) is CVSS-B, a base score for the condition in general, and its
label says it is not measured on the host. The score on this host (`host_score`) is
CVSS-BE: where the evidence a checker recorded meets one of the registry's rules,
the rule sets a Modified Base metric, for example Modified Attack Vector Local for an
SSH server that listens only on loopback, and the finding shows each metric set with
the fact behind it, how many of the subjects carried that fact, and the passage of
FIRST's Implementation Guide the rule rests on. Every metric a rule left at the
baseline is shown with the reason. Where the evidence modified nothing, or the
finding has no rule, the finding says the baseline is its score. When several
subjects support different values, owatch takes the combination that scores highest,
so the score never falls below what any one subject supports. Each score carries a
link that opens FIRST's calculator on its vector, so it can be reproduced there;
owatch computes both itself and never requests the link.

A finding's severity is the CVSS-BE severity when the host's evidence modified the
score, and otherwise the registry's rating, which is the severity band of the
baseline.

## Vulnerability Datasets

owatch holds the vulnerability data it reads on the host, so a run needs no
network. Each account has its own store, at a fixed place under the home the
system records for the account, which no environment variable moves:

| Platform | Store |
|---|---|
| Linux, FreeBSD, OpenBSD, NetBSD | `~/.local/share/owatch/datasets` |
| macOS | `~/Library/Application Support/owatch/datasets` |
| Windows | `<profile>\AppData\Local\owatch\datasets` |

A run as root or from an elevated terminal does not read an account's store,
which that account can change. It uses the protected store, which only the
system and its administrators can change:

| Platform | Protected store |
|---|---|
| Linux | `/var/lib/owatch/datasets` |
| FreeBSD, OpenBSD, NetBSD | `/var/db/owatch/datasets` |
| macOS | `/Library/Application Support/owatch/datasets` |
| Windows | `owatch\datasets` in the ProgramData folder |

`owatch data refresh`, and `r` in the results browser of `owatch osinfo`,
`owatch software`, `owatch audit`, and `owatch all`, and of a saved report of `owatch osinfo`, `owatch software`, or `owatch all` in
`owatch browse`, which refresh through it, are the only ways owatch opens a
network connection, and none runs elevated. An elevated run of a command that reads
datasets (`owatch osinfo`, `owatch software`, `owatch audit`, `owatch all`, and
`owatch data status`) first installs into the protected store what the account
behind the run holds newer: the user who ran `sudo` or `doas`, or on Windows
the account the terminal is elevated for. Each file is read as untrusted and
must be a regular file that account owns, not a link, and within its size
limit. One that is not is left alone and reported with the reason, and
`owatch data import` installs it deliberately. A root login, `su`, or any other route with no account `sudo` or `doas` names
installs with `owatch data import`.

The run does this once, and its report says once what was installed and what
was left alone and why: at the head of the text report, under the top-level
`operator` key in JSON and YAML, and as the first record of the results
browser's Datasets tab. The tab is offered only when there is something to say,
and its name is drawn in orange when something was left alone or no account is
behind the run.

The datasets this version knows, each fetched from the address its publisher
gives for it:

| Dataset | What it is | Fetched from | Applies to | License |
|---|---|---|---|---|
| `apple-macos` | Apple's security releases of macOS, each advisory read as CSAF or as its page, or, when Apple's releases page is gone, the CVEs Apple assigned as the National Vulnerability Database lists them | `support.apple.com`, `services.nvd.nist.gov` | macOS hosts | None stated; NVD's public-domain terms for data fetched from NVD in its place |
| `cve-list` | The CVE Program's list of CVE Records, of which owatch keeps what each published record states beyond what a match rests on: the files, components, and routines it names, its CWE and CAPEC identifiers, the configurations it states the software is vulnerable in, what it states of exploits, and its workarounds and solutions. Kept from the zip of every record, 700 MB, which one is asked about first, and then kept current from the zip of what changed since midnight UTC, under 11 MB, while the copy held is of a release made the same day; the list publishes no file of all that changed between two days, so a copy of an earlier day is read whole again. Where the newest release lacks a file it should hold, the list is read from the release before it, and the copy states that release and why | `github.com`, `release-assets.githubusercontent.com` | Every host | CVE Program Terms of Use |
| `epss` | FIRST's daily Exploit Prediction Scoring System scores | `epss.empiricalsecurity.com` | Every host | None stated |
| `fedora-tracking-bugs` | The open security tracking bugs of the host's Fedora release | `bugzilla.redhat.com` | Fedora hosts | None stated |
| `fedora-updates` | The updateinfo of the host's Fedora release, the file dnf reads | `dl.fedoraproject.org` | Fedora hosts | CC BY-SA 4.0 |
| `freexian-elts` | Freexian's Extended LTS security tracker, read with Debian's last source indexes of the host's release and its security suite | `deb.freexian.com`, `archive.debian.org` | Debian 9, 10, and 11 hosts | None stated |
| `kev` | CISA's Known Exploited Vulnerabilities catalog | `www.cisa.gov` | Every host | CC0 1.0 |
| `lifecycle` | endoflife.date's record of the releases of the host's product, with the dates each release's support ends; `owatch data status` shows the host's release as the record names it, or that it names none. `owatch osinfo`, `owatch audit`, and `owatch all` state the support of the host's release from it | `endoflife.date` | AlmaLinux, Alpine, CentOS Linux, CentOS Stream, Debian, Fedora, FreeBSD, openSUSE Leap, Oracle Linux, Red Hat Enterprise Linux, Rocky Linux, SUSE Linux Enterprise Server, Ubuntu, Windows, and Windows Server hosts | MIT |
| `lifecycle-vendor` | The distribution's own record of its releases, with the dates each release's support ends: Debian's and Ubuntu's lists in `distro-info-data`, Alpine's list of releases, Bodhi's record of the host's Fedora release, and Red Hat's product life cycle data; `owatch data status` shows the host's release as the record names it, or that it names none. `owatch osinfo`, `owatch audit`, and `owatch all` state its dates in place of endoflife.date's where it gives them | `salsa.debian.org`, `alpinelinux.org`, `bodhi.fedoraproject.org`, `access.redhat.com` | Alpine, Debian, Fedora, Red Hat Enterprise Linux, and Ubuntu hosts | ISC for Debian's and Ubuntu's; none stated for the others |
| `msrc-windows` | Microsoft's Security Update Guide, or its monthly CVRF documents, for the host's Windows product | `api.msrc.microsoft.com` | Windows hosts | None stated |
| `msrc-wsl` | Microsoft's Security Update Guide's rows of the Windows Subsystem for Linux, each fixed in a version of the WSL package or a release of Microsoft's WSL 2 kernel, or, when the guide's address is gone, the CVEs the National Vulnerability Database lists of it | `api.msrc.microsoft.com`, `services.nvd.nist.gov` | Linux hosts under WSL | None stated; NVD's public-domain terms for data fetched from NVD in its place |
| `nvd-applications` | The National Vulnerability Database's CVEs of applications, kept from its yearly feeds of every CVE, 250 MB, and then kept current from its feed of modified CVEs, about 5 MB a refresh, while the copy held is of a feed written within 7 days | `nvd.nist.gov` | Windows and macOS hosts | No copyright in the United States, as NIST states |
| `oracle-oval` | Oracle's OVAL definitions of the host's Oracle Linux release, of which owatch keeps the advisories of the host's release and architecture | `linux.oracle.com` | Oracle Linux hosts on x86_64 and aarch64 | None stated |
| `osv-almalinux` | OSV's data for AlmaLinux | `storage.googleapis.com` | AlmaLinux hosts | MIT |
| `osv-alpine` | OSV's data for Alpine Linux | `storage.googleapis.com` | Alpine hosts | CC-BY-SA 4.0 |
| `osv-centos-stream` | OSV's data for Red Hat Enterprise Linux, of the release CentOS Stream is built ahead of; the same file as `osv-redhat` | `storage.googleapis.com` | CentOS Stream hosts | CC-BY 4.0 |
| `osv-debian` | OSV's data for Debian | `storage.googleapis.com` | Debian hosts | CC-BY 4.0 for Debian's advisories; none stated for the records converted from Debian's security tracker |
| `osv-linux` | OSV's data for the Linux kernel, its own CVE records | `storage.googleapis.com` | Linux hosts that run Microsoft's WSL 2 kernel | CC-BY 4.0 |
| `osv-opensuse-leap` | SUSE's update advisories for openSUSE Leap, as OSV records | `ftp.suse.com` | openSUSE Leap hosts | CC-BY 4.0, as OSV's list of its data sources states; SUSE's archive states none |
| `osv-opensuse-tumbleweed` | SUSE's update advisories for openSUSE Tumbleweed, as OSV records | `ftp.suse.com` | openSUSE Tumbleweed hosts | CC-BY 4.0, as OSV's list of its data sources states; SUSE's archive states none |
| `osv-redhat` | OSV's data for Red Hat Enterprise Linux | `storage.googleapis.com` | Red Hat hosts | CC-BY 4.0 |
| `osv-rocky` | OSV's data for Rocky Linux | `storage.googleapis.com` | Rocky Linux hosts | BSD |
| `osv-suse` | SUSE's update advisories for SUSE Linux Enterprise, as OSV records | `ftp.suse.com` | SUSE Linux Enterprise Server hosts | CC-BY 4.0, as OSV's list of its data sources states; SUSE's archive states none |
| `osv-ubuntu` | OSV's data for Ubuntu | `storage.googleapis.com` | Ubuntu hosts | CC-BY-SA 4.0 |
| `osv-ubuntu-kernel` | OSV's data for Ubuntu, of the one kernel source package, in the one Ubuntu release, that the kernel of a container's host states it is built as; the same file as `osv-ubuntu`, fetched once where a host reads both | `storage.googleapis.com` | Containers whose host's kernel Ubuntu built | CC-BY-SA 4.0 |
| `osv-ubuntu-snaps` | OSV's data for Ubuntu, of each Ubuntu release the host's snaps list packages of, the one an Ubuntu host runs among them; the same file as `osv-ubuntu`, fetched once where a host reads both | `storage.googleapis.com` | Linux hosts whose snaps list packages of an Ubuntu release | CC-BY-SA 4.0 |
| `redhat-vex` | What Red Hat's VEX files state of a mitigation for each CVE, of which owatch keeps each statement, without the sentence that states none, for the major releases of Red Hat Enterprise Linux it names. Kept from Red Hat's daily archive of every file, 473 MB, which one is asked about first and which is fetched only when Red Hat has published a newer one than the copy held is of; its bytes are checked against the SHA-256 checksum Red Hat publishes before anything is read from it | `security.access.redhat.com` | Red Hat Enterprise Linux, AlmaLinux, Rocky Linux, Oracle Linux, and CentOS Stream hosts | CC BY 4.0 |
| `ubuntu-contents` | The `Contents` index of each Ubuntu release the host's snaps list packages of, for the host's architecture, 33 to 57 MB a release, of which owatch keeps each file outside `usr/include`, `usr/share`, and `usr/src` with the packages that install it. It names the package inside a snap that installs a file | `archive.ubuntu.com`, or `ports.ubuntu.com` on ARM | Linux hosts on amd64, i386, arm64, or armhf whose snaps list packages of Ubuntu 16.04, 18.04, 20.04, 22.04, 24.04, or 26.04 | None stated |
| `vuxml` | The FreeBSD project's VuXML, the document `pkg audit` reads | `vuxml.freebsd.org` | FreeBSD hosts | BSD 2-clause |

OSV publishes each distribution's data in one file holding every release, converted
from the distribution's own security data, and the Linux kernel's converted from its
own records in the CVE List; SUSE's are read from SUSE's own archive instead, as
below. The license of each is the one its row above states. `refresh`
reads the whole file and keeps the records of the host's release alone, and
`status` shows that release as the dataset's version: `Ubuntu:22.04`,
`Alpine:v3.20`, `Debian:12`, `openSUSE:Leap 15.6`, `AlmaLinux:9`, `Rocky Linux:9`, or for Red Hat
Enterprise Linux 9 every repository's stream of the
release, `Red Hat:enterprise_linux:9`, and for 10 and later the minor release and
each before it, `Red Hat:enterprise_linux:10.0-10.3`, since a package no later
minor release rebuilt keeps an earlier one's fix.
An Ubuntu release's Ubuntu Pro records, as `Ubuntu:Pro:22.04:LTS`, are kept
beside its own, each fix Ubuntu Pro alone gives needing a subscription, with
Canonical's statement of what it needs; its Livepatch notices are left out,
since they fix a running kernel and not a package's version, and its FIPS,
Realtime, and BlueField streams are not kept. A Red Hat Enterprise Linux
release's extended support streams are kept beside its own: ELS by major
release, as `Red Hat:rhel_els:7`, and EUS, EUS Long Life, AUS, E4S, TUS, and
Mission Critical by minor release, as `Red Hat:rhel_eus:9.4`, and from 10 on
EUS as `Red Hat:enterprise_linux_eus:10.2`, each fix only one of them gives
needing a subscription; the extras streams are not kept, nor is RHEL for
NVIDIA, another product whose builds of the same packages are its own.
AlmaLinux and Rocky Linux are matched against their own records alone. CentOS
Stream has no data of its own, so a CentOS Stream host is matched against Red
Hat's records of the release it is built ahead of, every repository's stream
and every minor release's and no extended support stream, as
`Red Hat:enterprise_linux:9 for CentOS Stream`. A fix Red Hat builds for a minor
release, as `570.el9_6`, is the source the stream builds as `570.el9`, so it is
kept as the stream's build; a later rebuild for that minor release alone, as
`570.el9_6.1`, is kept as Red Hat states it. A stream package can hold a fix
before or after Red Hat's release does, so one built past Red Hat's fix is
judged to hold it, which it may not where the stream took the fix later, and
one built before it is listed, which it may already hold, as `status` and every
report say. CentOS Linux, whose releases have all ended, is matched against
nothing, and states the end of its release's support. A host's
version does not show whether it has a subscription, so a fix that needs one is
counted apart from those its repositories carry, and `status` and every report
say which streams are kept. Ubuntu's file was 845 MB on
2026-11-24, so its refresh asks first and is allowed the time it needs. A file
holding a record of the release that is not in the OSV schema's form is refused
whole, naming the record, and the copy held stays, but for a record whose
identifier is not one, which is left out and counted, as `status` and every
report say, so that one record its publisher misnamed does not cost a release
every other. openSUSE Leap Micro is not
matched: its hosts have not been read. Debian's security tracker covers its supported releases alone,
and OSV converts its record of each vulnerability from the tracker: a release
the tracker no longer covers, as Debian 11 since it left Debian LTS on
2026-08-31, has the advisories alone, its DSAs, DLAs, and DTSAs, each with its fix, so
a vulnerability no advisory fixed is not listed, and `status` and every report
say so.

Debian 9, 10, and 11, past Debian LTS, are also matched against Freexian's
Extended LTS security tracker (`freexian-elts`), which covers them "albeit only
on the subset of packages used by the customers of this service", in
Freexian's words. Its data, 147 MB on 2026-12-04 and in the form of Debian's
own tracker's, is fetched with Debian's last source indexes of the release and
its security suite, and the issues of the host's release alone are kept. A fix
above every version Debian's archive holds of its package is one only
Freexian's archive gives: it is published for Debian Extended LTS by Freexian
and needs a subscription, unless the host's package repositories name
`deb.freexian.com/extended-lts` for its release, where they carry it. Each
issue is named as the tracker names it, a CVE or a `TEMP-` name for an issue
with no CVE, with the tracker's page of it, so it can be confirmed there. An
issue the tracker has not decided is unfixed and marked `undetermined`, and its
`end-of-life` and `unimportant` marks are kept, each named as the tracker's;
Freexian states no meaning for them. The tracker's data states no date, so it
is dated by when it was fetched, and the support of the release states where
its Extended LTS ends.

openSUSE's and SUSE Linux Enterprise's records are SUSE's published update
advisories, read from SUSE's own archive of them as OSV records,
`https://ftp.suse.com/pub/projects/security/osv.tar.bz2`, 27.7 MiB on 2026-12-01,
and not from OSV's copies, which lacked 2,327 of the 38,754 records SUSE's
index listed that day. The archive holds files its index does not list, and
owatch keeps the records the index lists alone. Each record
names a source package and lists the binary packages built from it, each at its
own fixed version: owatch keeps each binary of the host's release in the source package's place, as
rpm names the installed packages; a record that lists no binary is kept as its
source package at its fix, each installed package built from it affected, and a
record whose binaries are listed in any other form than one range from introduction
to fix is refused. A Leap release, `openSUSE:Leap 15.6`, takes the
records of its NonFree repository too, since a host's version does not show
whether that repository is enabled and a package not installed matches nothing;
a Leap 15 release takes the records of the SUSE Linux Enterprise service pack
its version names too, as 15 SP6 for 15.6, since its packages are drawn from
that service pack's update repository, and each fix published only for one of
the service pack's products needs a SUSE Linux Enterprise subscription, or has
its terms unstated where SUSE states none for that product; a fix Leap's own
records give is named with Leap beside a product that publishes the same
version. Every Tumbleweed snapshot is the one release `openSUSE:Tumbleweed`. Every entry
of the 2026-12-01 file fixed its vulnerability and none stated a severity, so
the data is the advisories alone and its matches state no severity, and `status`
and every report say so. SUSE states no license with its advisories.

SUSE Linux Enterprise's records are in
the same form, but each names the products its fix is published for, the
modules, extensions, and support streams such as LTSS, not a release. A host's
version does not show which products it has, so a SUSE Linux Enterprise Server
15 SP6 host, `SUSE:Linux Enterprise 15 SP6`, takes the records of every product
named for 15 SP6 and of every product named for 15 alone, such as SUSE Manager
Client Tools; 16.0 takes those named for 16.0, and a version with no service
pack those named for its major release alone. The server and its modules
carry their fixes; a fix published only for a support stream such as LTSS, an
extension, or another product, as SUSE Linux Enterprise Server for SAP
Applications, needs a subscription; and one published only for Live Patching,
the Manager Client Tools, the Multi Linux Manager Tools, Installer Updates, or a
product named in neither list has terms SUSE does not state. Each fix is shown
with the products it is published for: in the text report beside the fixed
version, in the results browser under the vulnerability and each record, and in
JSON and YAML as each record's `products`, each product with its fixed versions
and what a fix there needs. A package built for
more than one product is cleared by the lowest fix any of them gives. Every
entry of the 2026-12-01 file fixed its vulnerability and none stated a
severity, so the data is the advisories alone, and `status` and every report
say so.

Debian's security tracker marks some of a release's packages, as its
documentation, https://security-team.debian.org/security_tracker.html, states:
`unimportant` where "the problem does not affect the Debian binary package(s)",
and for "packages which are not covered by security support", and `end-of-life`
for packages "not anymore supported by the security team". owatch keeps those
two words with the records, shows each with the tracker's name beside the record
that marks it, counts them, tracker by tracker, over the matches and in each
package's unfixed count, and the data's note quotes what each word the
release's records carry means. In a Debian 12
container on 2026-11-30, 36 of the 112 matches were marked unimportant, the same
36 the tracker marks. The tracker's other urgencies are not kept: its
documentation says Debian "doesn't use severity levels" and that they "are no
longer applied to current data". Two things the tracker holds are not in OSV's
records, so owatch cannot show them: an entry the tracker gives the status
`undetermined`, which OSV writes as affected with no fix, so it reads as
unfixed, as pam's CVE-2025-8941 did on Debian 12 and 13 on 2026-11-30; and an
issue with no CVE yet, which the tracker lists under a `TEMP-` identifier.

Fedora publishes each release's updates in the updateinfo of its updates
repository, which the repository's index names by its checksum: `refresh` reads the
index, fetches the file it names, the file dnf reads, 2.5 MiB for Fedora 44 on
2026-11-27, and refuses it unless it has the checksum the index states. It keeps the
release's security updates alone, each as the file holds it, 0.5 MiB for Fedora 44,
since reading the whole file took a second on each run; the manifest records the file
fetched beside what was kept, and `status` shows the release as the dataset's version,
`Fedora 44`. An update's CVEs are those
the titles of its bug references name, and an update that names none, as many do, is
matched by its own identifier, such as `FEDORA-2026-09e76d9a09`. An update's rating,
Critical, Important, Moderate, or Low, is placed on the scale as Red Hat's ratings are,
and an update rated None states no severity. A release Fedora has archived is fetched from
Fedora's archive, and `status` and every report that reads it say it was fetched from
there; when the release's updates ended is stated with the support of the release, in
System.

Fedora tracks a vulnerability it has not fixed as a security tracking bug in Red Hat
Bugzilla, filed against the package's source and the release, or against rawhide for
every release when its summary says `[fedora-all]`. `refresh` asks Bugzilla,
anonymously, for the identifiers of the open tracking bugs of the host's release and
of rawhide, then for the bugs 20 at a time, the most Bugzilla gives an anonymous
request: 328 requests, four at a time, fetched in under a minute, for Fedora 44 on 2026-11-29, so a
refresh asks first, and `--yes` skips the question. It keeps each bug's number,
component, status, last change, its summary, and the CVEs its summary opens with; a
bug naming no CVE is left out, and a bug that is not public fails the refresh. A tracking bug is matched to each installed
package built from its component, and shown as an open tracking bug with its number:
Red Hat Product Security files these bugs on a best-effort basis, and whether a
package is affected is its maintainer's to establish. A CVE an update has fixed at or
below the installed build is not shown for its tracking bug, and one an update fixes
above it is shown with that fix. A release Bugzilla no longer names an active version, as an
archived one, keeps no tracking bug, since a `[fedora-all]` bug is filed for the releases
current when it is filed, and `status` and every report say no tracking bugs are filed
for it. No license states the terms of Bugzilla's bug data; owatch keeps facts of each
bug and its summary.

Oracle publishes the advisories of each Oracle Linux release as one OVAL file for every
architecture, 1.6 to 6.3 MB compressed with bzip2 on 2026-12-17, which expand to 36 to
116 MB with the changelog of every build. `refresh` fetches the file of the host's
release and keeps the advisories of its release and architecture alone, one a line,
without their changelogs, 0.1 to 0.5 MB, and `status` shows them as `Oracle Linux 9
x86_64`. Every condition an advisory's criteria state is read, and a file whose criteria
state one owatch does not read is refused whole. A package is affected where the
criteria say it is: below the fix, of the module stream they name, which `owatch
software` states as the package's `module`, of a build whose release holds `ksplice` or
`fips` where they name one, and of the series of versions they name, as one release of
Oracle's own kernel. Where one repository's builds of a package take epochs no other
repository's builds of it take, as the KVM utilities' qemu builds at epochs 30 and 31
beside the base builds at 17, its advisories judge only builds from the lowest of those epochs up to the fix, and
not the base builds. A fix
of a module build that names no module stream does not judge a module build its range
holds; the pair is listed as not matched, with the reason. Each CVE an advisory names carries the CVSS vectors Oracle states
of it, and the advisory's rating; an advisory that names no CVE is matched by its own
identifier, such as `ELBA-2026-12345`. Oracle publishes an advisory of each update it
ships, so a vulnerability no update fixed is not listed, and every report says so.
Oracle's signing key, which the criteria also name, is not checked. Each advisory states
Oracle's copyright; the file names no license.

VuXML is the FreeBSD project's own document of the vulnerabilities of the Ports
Collection, one file for every FreeBSD release, so `status` shows its version as
`FreeBSD ports`. `refresh` fetches `vuln.xml.bz2`, 1.4 MiB on 2026-11-26, and keeps
it as fetched, the same document `pkg audit` reads; each run reads it as a stream of
entries. A canceled entry is left out, as is a reference to an old `CAN-` name, and
an entry that names no CVE is matched by its VuXML identifier. A version of `*`
alone is the first version, as pkg reads it, and a version with a `*` component,
such as `3.5.*,1`, is ordered as pkg orders it. Its `FreeBSD` and `FreeBSD-kernel` entries judge the base system's userland and kernels, at
the release and patch level `freebsd-version` gives each. VuXML states no severity, so none is
stated for its matches. Its license, which owatch's notices reproduce, asks that any
copy keep its copyright notice and conditions.

Microsoft's Security Update Guide lists, for each Windows product, the CVEs and
advisories that affect it and the updates that fix each. `refresh` asks it which
products the host's base build, architecture, and installation type (client, server,
or Server Core) name, one request for each and one more, then how many rows those
products have, and then every row of them alone, 1,000 a request, whatever build each
row states, since Microsoft states some of a product's rows with no build, with
10.0.0, or with a release that shares its updates. It then asks for the title of
each vulnerability those rows name, 300 a request, of which it states before it begins
up to four for each page of rows: for Windows Server 2019 on 2026-12-18 it fetched 8
requests for rows and 27 for titles, 30.6 MiB, kept as 314 KiB, and for Windows 11
26H2 3 and 9, 10.5 MiB, kept as 103 KiB. A build that names more than eight products is
refused rather than kept in part. `status` shows its version as the build,
architecture, and installation type, as `10.0.26300 x64 client`, and its note names
each product as Microsoft does. Each update is a record named by its KB. A vulnerability's hotpatch and servicing stack updates are kept, and not
compared, only where it has no ordinary update with a build, since the build Windows
reports moves only with ordinary updates; a CVE or advisory Microsoft names
no update for is counted in the note and not matched. An ordinary update Microsoft
states no build for is installed on a build at or above the lowest ordinary build
published after it and above every one published by then, since each update holds
every one before it; below that build, its CVEs read no fixed version stated. Each
update is dated by the day most of the CVEs it fixes were published, since Microsoft
revises old CVEs to name newer updates and writes one day's times in zones hours
apart. Each fix is judged by the end of the release's security support, as the
support of the release states it (`phases[].of` `security`): a CVE first released
after that end is fixed by Extended Security Updates where an `extended` phase
follows, which the host's own updates carry when its license is for the year the
CVE was released in (`system.esu_license.licensed`) and which need a license
otherwise; after that phase, or where none follows, as on Windows 11 Home and Pro,
its fix is not released for this edition. Where the support is not stated, fixes
are not judged so, and the note says why. Microsoft states no license for the data;
owatch keeps facts of each vulnerability, its title, and what the guide's row of it
states: each sentence Microsoft writes of what it is, the component it is in, the
weaknesses it is classed by, its mitigations, its workarounds, and whether Microsoft
states it is exploited. A report shows the title and each sentence as the
vulnerability's description, read at its page in the guide and kept as Microsoft
writes it, so a sentence that says Microsoft states no weakness for it is Microsoft's
own; it shows each mitigation apart from each workaround, and names Microsoft as who
states the exploitation, apart from the catalog's. The monthly CVRF documents give
the title alone.

When the guide's address answers that it holds nothing there, `refresh` reads Microsoft's
monthly CVRF documents in its place: every document their listing names, asked
for as JSON, 218 requests in 36 seconds for Windows 11 26H2 on 2026-11-29, so a
refresh asks first. The host's products are those most of whose ordinary fixed builds
are on its base build, of the architecture and installation type its name states; one
whose builds are split evenly between two bases is not picked. A
vulnerability is kept from the newest document that names it, with every update
that document names for it, and an update the document rates apart from the
vulnerability keeps its own rating. The data is kept in the same form as the
guide's, and `status` and every report that reads it say it was fetched from the
documents and credit them as their own source.

EPSS scores are from FIRST, https://www.first.org/epss, and are generated by
Empirical Security. FIRST publishes them free of charge, names no license, and
asks for attribution where they are used.

CVE Records are from the CVE Program, https://www.cve.org, used under the CVE Program
Terms of Use, https://www.cve.org/Legal/TermsOfUse, which ask that MITRE's copyright
designation and license be reproduced; `status` and every report that reads the list
state them.

CISA distributes the catalog under the Creative Commons 0 1.0 license. Use of it
does not authorize use of the CISA Logo or DHS Seal and is not an endorsement by
CISA or DHS.

owatch holds those that apply to the host and reports their state, with the date
and version of each. `owatch osinfo`, `owatch audit`, and `owatch all` match the system, and
`owatch software`, `owatch audit`, and `owatch all` the installed packages,
against the host's dataset, mark the matches the KEV catalog lists, and score them
from the EPSS file, and the audit counts the catalog's entries by weakness class.

```bash
# Fetch the datasets this host needs, over HTTPS
owatch data refresh

# Fetch them into a directory to carry to a host with no network,
# for this host or for another one
owatch data refresh --to /media/usb/owatch-datasets
owatch data refresh --to /media/usb/owatch-datasets --for linux/ubuntu/22.04/amd64

# Fetch them for a Windows host, quoting its target since it holds spaces
owatch data refresh --to D:\owatch-datasets --for "windows/Microsoft Windows 11 Home/10.0.26300.10075/amd64/Client"

# Install the datasets in a directory, such as one carried from another host
owatch data import /media/usb/owatch-datasets

# Delete a dataset, after a question; --yes skips it
owatch data remove kev

# Show what is held, in the results browser, as text, or saved
owatch data status
owatch data status --plain
owatch data status -o json --report-file /path/to/reports
```

`owatch data refresh` connects over HTTPS to the address each dataset's source
publishes it at, follows a redirect only to a host that dataset names, and sends
nothing about the host: every request carries `User-Agent: owatch` and no other
detail. It reads no more than a dataset's origin may serve, allows a download its
size at 256 KiB a second and never less than 10 minutes, and gives up on one that
receives nothing for a minute. A proxy named by `HTTPS_PROXY` is used, and no
other environment variable changes where it connects. It says it is sizing the
datasets while it asks their servers their sizes, then prints each dataset's
size and the time its download is allowed before fetching it, and the number of
requests for a source that answers in pages, fetched up to four pages at a time, with how
many more it may take for pages asked for at a second address when their first holds
nothing; a server that states the most requests it takes in a window, as the National
Vulnerability Database does, is asked no faster, its requests starting evenly spaced
across the window, six seconds apart for NVD; a dataset kept current from less than its
source serves whole, as `nvd-applications` is from NVD's feed of modified CVEs, is planned
over the copy held, so its line states what this refresh will fetch, or that nothing is
fetched where the copy held is current; and it asks before one larger than 100 MiB or that may take more than 100 requests; `--yes` skips the
question, and with no one at the terminal such a dataset is fetched only with `--yes`.
What is fetched is checked as any
dataset is before it replaces the copy held, a download that fails because a
server is briefly unable to answer, or that stalls, is tried up to seven times, its waits growing to 32 seconds, one that reaches no
server three times, and one that fails for another reason once, and a dataset that
could not be refreshed keeps the copy held. A refresh that can make
no connection at all, as on a host with no network, stops there, fetches nothing
after it, and names the way to bring datasets to such a host: `--to` and `--for`
on a host with a network, then `owatch data import` here. While it runs, each
download shows what has been received of its size, for how long, and how fast,
and how long nothing has come once that is five seconds, and keeping the records
the host needs, the check, and the install are each named as they run; on a
terminal the line is rewritten in place, and anywhere else each step gets a line
as it begins and as it ends. `import` names its check and install the same way.
`--for` names another
host by the `Target` line `owatch osinfo` prints there, `os/platform/version/architecture`
and on Windows the installation type, on Linux under WSL the kernel's release, or in a
container the build its kernel states, and then on Linux the releases its snaps list
packages of, as `ubuntu:20.04,ubuntu:22.04`, copied as printed and quoted when it holds a
space, as on Windows and in a container. A target an
earlier owatch printed, without the architecture, the installation type, the kernel's
release, or the snaps' releases, still reads. It needs
`--to`. `refresh` never runs as root or from an elevated terminal, and no flag
changes that: a host whose only account is root imports datasets fetched
elsewhere.

`owatch data status` lists each dataset that applies to the host, held or not,
with the date of its data, when it was fetched, its size, and its state: current,
out of sync more than 7 days after it was fetched, stale more than 14 days
after, or unusable, with why. A dataset whose last refresh or import failed, or whose
install did not finish, says what needs attention and what to run. Datasets held that no longer apply to the host, or that this
version does not know, are listed with their size. Its report is delivered as the
other reports are, and `owatch browse` opens a saved one on its Datasets tab. Run
elevated, it first installs into the protected store what the account behind it holds
newer.

Every dataset is checked whenever it is read, wherever it came from: its
manifest is validated, its data is opened only as a regular file and never
through a link, held to the size its manifest gives, and hashed against the
checksum the manifest records, and its content must be what its source
publishes. `import` refuses a dataset that fails any of these with the reason, and an entry this
version does not know, one that is not a directory, or one whose name names no
dataset,
skips one that does not apply to the host, and leaves the held copy when it was
fetched no earlier. An install that fails because a file is in use is tried
three times; one that fails for another reason is recorded and shown until the
dataset is installed. The store keeps one copy of each dataset, and a dataset
leaves it only through `owatch data remove`.

## Third-Party Notices

owatch carries MITRE ATT&CK® data, references the Common Weakness Enumeration
(CWE™), and cites identifiers from the Common Attack Pattern Enumeration and
Classification (CAPEC™). MITRE's terms for each grant a royalty-free license for
commercial use on the condition that any copy reproduces MITRE's copyright
designation and the license. owatch also names the Center for Threat-Informed
Defense's mappings of NIST SP 800-53 and of CIS Controls to ATT&CK (Apache License
2.0, copyright MITRE) as the basis for technique links, cites CIS Controls
safeguards by number, bundles NIST SP 800-53 control titles
(public domain), and carries a port of FIRST's CVSS v4.0 scoring code (BSD
2-Clause, copyright FIRST.ORG, Inc., Red Hat, and contributors). It is built with the
Go standard library and with Go modules of other projects, each under an MIT, BSD, or
Apache 2.0 license, and one of them holds the Public Suffix List (Mozilla Public
License 2.0). `owatch notices` prints every notice and license, and the terms of each
dataset `owatch data refresh` fetches, which owatch does not carry; the text is
embedded in the binary, so a bare copy of owatch carries it, and it is kept in
[`internal/notices/THIRD_PARTY_NOTICES.md`](internal/notices/THIRD_PARTY_NOTICES.md).
MITRE ATT&CK and ATT&CK are registered trademarks, and CWE and CAPEC are trademarks,
of The MITRE Corporation.

## Skips and Partial Runs

Skipping is recorded, not hidden. `owatch audit` selects checks with `--ssh`,
`--fwall`, `--users`, and `--fperms`, and with none of them selects every check;
`owatch all` always selects every check. `--skip-checks` excludes checks from the
selection, and is refused if it names a check the selection left out. A check not
run appears in the report with result `notselected` and the reason, and a check with
no rules for the host's platform appears as `notchecked`; each is counted under its
result in the summary, so a report always accounts for every check in the canonical
set.

Under `owatch all`, a module excluded with `--skip-modules` (`osinfo`, `software`,
`listeners`, or `audit`) appears in the `Modules` block as `notselected`, with the
reason "excluded by --skip-modules". The flag also accepts `datasets`, `history`,
`logs`, and `remote`, modules `owatch all` does not run, so naming them changes
nothing and writes no row.

Skipping every check or every module is refused rather than producing an empty
report. `owatch audit` says "all available checks were skipped; at least one must
run". `owatch all` says "all audit checks were skipped; use --skip-modules audit to
skip the audit module", or, when every module is skipped, "all modules have been
skipped, at least one module must be run".

A run that exceeds `--timeout`, or is stopped with Ctrl-C, prints the results
collected so far and marks each check that did not finish as `error`, with the
reason "check did not complete". It then exits with an error: "audit timeout after
<duration>" or "audit interrupted" under `owatch audit`, and "scan timed out after
<duration>" or "scan interrupted" under `owatch all`, followed by "results shown are
incomplete" and which checks or modules to skip or allow more time for. A rule that could not be evaluated in full, such as
a filesystem scan that could not read some paths, reports `error` with the reason
rather than `pass` on partial coverage.

## Results and Evidence

Every check reports the rules it evaluated as conditions, each with one of the
XCCDF 1.2 result values: `pass`, `fail`, `error`, `unknown`, `notapplicable`,
`notchecked`, `notselected` or `informational`. A result other than `pass` or
`fail` always carries a reason. `error` means the evaluation could not complete,
typically for want of privilege; `unknown` means a tool's output was not
recognized. A check's own result is the aggregate of its conditions, except that a check that
did not finish is `error`, one not selected is `notselected`, and one with no rules
for the host's platform is `notchecked`.

A condition whose rule defines a finding states it (title, severity, description,
and the rest) in JSON and YAML whatever the result; it is a finding, counted and
listed under "Findings:" in the text report, only where the condition failed. A
finding carries the rule key, the registry description, and the evidence that caused
it: the files, accounts, or settings the rule failed on, each with the facts observed
about it. In JSON and YAML the evidence sits inside its condition. A finding whose
severity on this host is below `--min-severity` is left out together with its
evidence, but the summary still counts it: the text report gives the total as
"N (x present, y suppressed)", and JSON and YAML state `findings_suppressed` and
`min_severity_applied`. A finding left out is not associated with the vulnerability
match, so no vulnerability names it. Conditions that are not findings are always
shown.

A condition also states what its rule's control rests on, whatever it concluded, as `rests_on` in JSON and YAML and under "Rests on"
in the text report and the browser. Where the package managers could not be asked
which packages install the programs a check judged, those programs are left out of
`rests_on` and the check's details say why. Each entry has a `kind`:

- `package`: the package that installs a program the check judged, with the package
  manager that names it (`manager`) and the file the program's path leads to, links
  followed, which the manager was asked about (`file`). A program whose file lies under
  a snap's mount is that snap's, its manager `snap`, the revision in its path.
  `owatch audit` and `owatch all` name the package inside the snap that installs it, as
  `inside` (`package`, `version`, and `release`, the Ubuntu release it is of) and after
  the file in the text report and the browser. The package is the one the file lists of
  that release (`ubuntu-contents`) say installs a file at that path which the snap itself
  lists, found at either place a merged `/usr` states the file. Where it is not known,
  `inside` holds `not_known`, which says why: the lists, or the list of the release, are
  not held, with what to run; the lists keep no file under `usr/include`, `usr/share`, or
  `usr/src`; no package of the release installs a file there; the snap lists none, or more
  than one, of the packages that do; the snap lists no package or names no release; no
  dataset lists the files of its release for the host; the inventory was not read or lists no snap mounted above the file;
  or what the snap records of the packages inside it was not read.
- `program`: a program the check judged that no package is known to install, by its path.
- `component`: a part of the system no package of its own provides, such as the
  Linux kernel's packet filter (`netfilter`) or the Windows firewall, with its
  `title`.

A rule that judges account data or a file's owner, mode, or access control list, or
whose control is absent or turned off, rests on nothing and has no `rests_on`.

`owatch all` and `owatch audit` associate the audit with a vulnerability match of the
host. `owatch audit` reads the host's software inventory and matches the system and the
packages itself, ahead of its checks, against the datasets `owatch osinfo` and `owatch
software` match them against; its report lists the vulnerabilities in what a condition
rests on and no other, which `owatch all` lists in its Vulnerabilities section. A
condition lists the
matched vulnerabilities in what it rests on, whatever it concluded, as `vulnerabilities`
in JSON and YAML and under "Vulnerabilities in what it rests on" in the text report. A
vulnerability is tied to a condition in one of three ways, stated as the `kind` of each
entry of its `ties`, with what the condition rests on as `on`:

- `package`: the vulnerability is in a package the condition rests on. For a file inside a
  snap that is the package `inside` names, of the match of the packages inside the host's
  snaps: the one of the file's release that the revision holding the file carries. The
  host's own package of that name and version, the package in another revision, and another
  package of the snap are not tied, and a file whose package is not known lists none.
- `source path`: the vulnerability is in a unit of the host's system, and its record names
  source files of a component the condition rests on, listed as `by`.
- `component name`: the vulnerability is in a unit of the host's system, and its record
  names a component the condition rests on as its vendor names it, listed as `by`.

Each entry gives the vulnerability's `id`, the unit it is in (`package`, `installed`, and
`system` for a unit of the host's system), its `status`, `fixed` version, and `severity`,
and what its sources state as `mitigations` and `workarounds`. One of a package inside snaps
also gives the `release` the package is of and each revision that carries it (`carried_by[]`:
`snap`, `revision`, `disabled`), which the text report and the browser name with the unit,
as `sudo 1.9.9-1ubuntu2.5, of ubuntu 22.04; in core22 3177`. Every installed kernel is
covered, and `kernel_state` says whether one is running or installed and not running; the
text report counts the vulnerabilities of a kernel that is not running and does not list
them. In turn each vulnerability of the match lists the conditions it bears on as
`conditions`, each with its `check`, `key`, `result`, the `title` and `severity` of its
finding where it has one, and its `ties`, and the text report names them under "bears on".
The audit names the data the match was made against as `vulnerability_data`, or why no
match was made, in which case nothing is listed. Beside the dataset it states what the
match left out: each further dataset read, or why it was not, as `also_matched_against`,
the units of the system not judged as `systems_not_judged`, the packages not judged as
`packages_not_judged`, and, where `owatch audit` could not read the inventory and so
matched the system alone, why as `packages_not_read`. For the packages inside snaps it
states the dataset those of each release were matched against as
`snap_packages_matched_against` (`release`, then the dataset's keys), each snap holding a
file a condition rests on whose packages were not judged, with why, as `snaps_not_judged`,
so a condition that lists none there is not read as resting on a package that has none,
and the file lists the packages were named from, or why they were not read, as
`snap_file_data`. These are stated where the host's own match was not made as well, since
the packages inside snaps are matched on any Linux host. A vulnerability of FreeBSD's base system
is matched against the system whole, so it is tied to no condition that rests on one of
the base system's packages.

The summary counts checks and conditions by result, and findings by their severity
on this host, including those `--min-severity` leaves out.

## Report Output

`--report-file` takes a destination directory, not a file path. The directory must
exist, or the run is refused before it starts with `--report-file: directory is not
accessible: ...` or `--report-file: <path> is not a directory`. `owatch` names the
file itself:

```text
owatch-<hostname>-m.<module_codes>-c.<check_codes>-<timestamp>.<ext>
```

- `<hostname>` is the host's name, with each character other than a letter, digit,
  hyphen, or period replaced by a hyphen, cut to 63 characters. If the name can't be
  read, it is `unknown-<mac>`, using the hardware address of the first interface that
  is not loopback, or `unknown`.
- Each code segment is its section's prefix, `m.` for modules and `c.` for audit
  checks, followed by one letter for each module or check that ran, in the order of
  the tables below. A segment that is empty is left out along with its hyphen.
- `<timestamp>` is the time of writing in UTC, as `20261114T120000Z`.
- `<ext>` is `txt`, `json`, or `yaml`, matching the format. An explicit
  `-o/--output` value always wins; with `--report-file` and no `-o`, JSON is used;
  with neither, the report is text, which on a terminal is shown under `t` in the
  results browser.

The file is always created new, never written over an existing one, and on Unix only
its owner can read it (mode 0600). A destination in a protected location is refused
with `destination is a protected location: <reason>`, and one the account cannot
write to with `directory cannot be written` and why.
An elevated run writes only under the working directory or the operator's home, and
not into a directory other users can write to; each of these refusals ends with
`; pass --allow-elevated-write to permit it`. The directory is judged before anything
is collected, and an empty file is created in it and removed to tell whether it can be
written; it is judged again as the report is written. With `--report-file`, the results
browser does not open, and the only output on stdout is
`[+] Report saved to: <path>`.

### `m.`: Modules

| Letter | Module | Status |
|---|---|---|
| `d` | Dataset store status (`owatch data status`) | implemented |
| `h` | Shell/terminal history | reserved, not yet implemented |
| `l` | Log capture (syslog, Event Log, unified logging) | reserved, not yet implemented |
| `n` | Local listener enumeration (`owatch listeners`) | implemented |
| `o` | OS fingerprint | implemented |
| `r` | Remote network scanning | reserved, not yet implemented |
| `s` | Software inventory | implemented |

The audit module itself has a reserved letter (`a`), used only to validate
`--skip-modules audit`; it never appears in a filename. Whether the audit ran shows
in the presence or absence of the `c.` segment, so a module code would repeat it.

### `c.`: Audit checks

| Letter | Check | Status |
|---|---|---|
| `f` | Firewall configuration | implemented |
| `p` | File permissions | implemented |
| `s` | SSH configuration | implemented |
| `u` | User accounts | implemented |

`c.s` (SSH check) and `m.s` (software module) share a letter. Each category is its
own namespace, and the registry requires a letter to be unique only within its
category. `owatch all` with nothing skipped writes `m.nos-c.fpsu`: the modules `n`
(listeners), `o` (OS fingerprint), and `s` (software inventory), then the checks `f`
(firewall), `p` (file permissions), `s` (SSH), and `u` (user accounts). `owatch audit`
alone writes `c.fpsu`, and `owatch software` writes `m.s`.

## Shell Completion

`owatch completion <shell>` prints a completion script for bash, zsh, fish, or
PowerShell. The script is loaded into the shell, not executed, and completes
owatch's commands and flags. It does not complete flag values such as the names
`--skip-checks` takes; there the shell offers file names. Each command below loads it
into the current session. `owatch completion <shell> --help` gives the steps that
load it in every new session.

The [install script](#installation) for Linux, FreeBSD, and macOS sets it up for bash,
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

## Demo

> Coming soon: a recorded demo will be added after the first release tag.

---

## Installation

One command installs the newest release, checks it against the SHA-256 the release
states, and puts `owatch` on PATH, for a regular account and under `sudo` or in an
elevated terminal. While owatch has only pre-releases, it installs the newest of those.

| System | Installed at | State |
|---|---|---|
| Linux, 64-bit Intel or AMD, and 64-bit ARM | `/usr/local/bin/owatch` | Beta |
| Windows 10, Windows Server 2016, and newer, 64-bit Intel or AMD | `C:\Program Files\orkowatch\owatch.exe` | Beta |
| FreeBSD, 64-bit Intel or AMD | `/usr/local/bin/owatch` | Beta |
| macOS, Intel and Apple silicon | `/usr/local/bin/owatch` | Experimental: not yet run on a Mac |

OpenBSD, NetBSD, and any other processor have no released binary: [build owatch from
source](#from-source).

### Linux, FreeBSD, and macOS

Run it as root or as an account with `sudo`. It needs `awk`, and `curl`, `wget`, or
FreeBSD's `fetch`:

```sh
curl -fsSL https://raw.githubusercontent.com/papa0four/orkowatch/main/scripts/owatch.sh | sh
```

With `wget`, start it with `wget -qO-`, and with `fetch`, with `fetch -qo -`, in place of
`curl -fsSL`. To update or uninstall:

```sh
curl -fsSL https://raw.githubusercontent.com/papa0four/orkowatch/main/scripts/owatch.sh | sh -s -- update
curl -fsSL https://raw.githubusercontent.com/papa0four/orkowatch/main/scripts/owatch.sh | sh -s -- uninstall
```

The binary is root's, and no other account can write it. Where `sudo` does not search
`/usr/local/bin`, as on AlmaLinux and openSUSE, `/usr/bin/owatch` links to it. Tab
completion is installed for each of bash, zsh, and fish the system has.

### Windows

Run it in PowerShell opened with **Run as administrator**:

```powershell
irm https://raw.githubusercontent.com/papa0four/orkowatch/main/scripts/owatch.ps1 | iex
```

To update or uninstall:

```powershell
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/papa0four/orkowatch/main/scripts/owatch.ps1))) update
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/papa0four/orkowatch/main/scripts/owatch.ps1))) uninstall
```

owatch then runs in any new terminal, elevated or not. It is a terminal program: opened
from Explorer, its window closes at once. The binary is not signed with a certificate,
so a browser that downloads it may hold it until you say to keep it.

### Reading before running

Each command above runs a script from this repository. To read it first, download
[owatch.sh](scripts/owatch.sh) or [owatch.ps1](scripts/owatch.ps1), and then run
`sh owatch.sh` or `.\owatch.ps1`, followed by `update` or `uninstall` for those.

To install with no script, download the binary and `checksums.txt` from the
[releases](https://github.com/papa0four/orkowatch/releases). With the
[GitHub CLI](https://cli.github.com/), this shows that a binary was built by this
repository's release workflow:

```sh
gh attestation verify owatch_linux_amd64 -R papa0four/orkowatch
```

### What uninstalling leaves

Reports you saved stay where they are, and so do the dataset stores, at the paths listed
under [Vulnerability Datasets](#vulnerability-datasets).

### From source

Building needs Git and Go 1.27.5 or newer, as `go.mod` requires:

```sh
git clone https://github.com/papa0four/orkowatch.git
cd orkowatch
go build -o owatch ./cmd/owatch
```

On Windows, name the binary `owatch.exe`. To work on owatch, start with the
[contributing guide](docs/CONTRIBUTING.md). `make install` and `make uninstall` are for
that: on Linux, macOS, and WSL, they put a build of the working tree at
`/usr/local/bin/owatch` and remove it.

---

## Support
For issues or questions, please open a [GitHub Issue][issues].

[issues]: https://github.com/papa0four/orkowatch/issues

---

## License
This project is licensed under the Apache License 2.0 with Commons Clause.

It grants the rights of the Apache License 2.0 except the right to sell the
software: to provide it, or a modified version of it, to third parties for a fee or
other consideration, including fees for hosting, support, or consulting services.

See [LICENSE](LICENSE) for full terms.