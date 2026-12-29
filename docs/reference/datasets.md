# Dataset reference

[README](../../README.md) · [User guide](../user_guide.md) · Reference: [Commands](commands.md) · [Terminal display](results_browser.md) · [Reports](reports.md) · Datasets · [Citations](citations.md)

The vulnerability data owatch reads, where each comes from, how it is fetched and kept, and what a run without it does.

- [Vulnerability Datasets](#vulnerability-datasets)
- [Datasets Not Held](#datasets-not-held)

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
server three times, and one that fails for another reason, as on a full disk, once, and a dataset that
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
leaves it only through `owatch data remove`. A dataset's directory in the
store that is a symbolic link or a junction is refused, and nothing is
installed, read, or deleted through it.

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
