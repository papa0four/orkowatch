# Host identity, inventory, and sockets

[README](../../README.md) · [Contributing](../CONTRIBUTING.md) · [All developer guides](../CONTRIBUTING.md#developer-guides)

These packages read what the host is: its operating system and release, the
software installed on it, its sockets and the processes holding them, its Unix
accounts, and its Windows folders. Each reads the host's own records, through
the programs and paths the host access document describes, and owns the
serializable projection of what it read, so a live run and a saved report carry
the same data.

The subsystem reads and projects. It does not judge: matching the system and
its packages against datasets belongs to matching, the support of a release to
the datasets and the store, and what a listening socket or an account means for
the host's security to the audit. Delivering a report belongs to the command
tree.

## Packages

| Package | Owns |
|---|---|
| `internal/osfingerprint` | The host's operating system, platform, version, kernel, hostname, and architecture, with what each system states beyond them; the system's projection, its text, and the target that names it |
| `internal/softwarelist` | The installed software, as each package manager states it; which packages install a file; the repositories APT installs from; and the releases the host's snaps carry packages of |
| `internal/sockets` | Every socket the host reports, in every state, with the processes holding it or why they are missing; the sockets' projection and text |
| `internal/bsdsockets` | FreeBSD's and OpenBSD's socket tables and what FreeBSD's `sockstat` prints, read from bytes |
| `internal/account` | Unix account records as the system holds them, local and from a directory service, and the identifiers the account databases write |
| `internal/winfolder` | The Windows folders owatch reads or protects, wherever Windows has put them on the host |

### `internal/osfingerprint`

`GetOSFingerprint` (`osfingerprint.go`) reads the hostname, the platform, its
family and version, and the kernel's version, then the architecture and what
each system states beyond them. It takes the run's context, which every file it
reads and every command it runs ends with. It reads only the fields owatch reports, and not
gopsutil's whole host record, whose other reads would fail the fingerprint on a
host where they cannot be made. The parts each system reads differently are
`platformInformation`, `kernelVersion`, and `platformDetails`:

| System | Platform and version | Kernel | Beyond them | File |
|---|---|---|---|---|
| Linux | `linuxPlatform`, from the release files at their fixed paths | gopsutil, from `uname` | `DistroFamily`, the container, its kernel's build, WSL and its package, APT's repositories, the snaps' releases, and a SUSE product's end of life | `linuxrelease.go`, `osfingerprint_unix.go` |
| macOS | `darwin`, then `/usr/bin/sw_vers` for the release and its build | gopsutil, from the `kern.osrelease` sysctl | `ProductName`, which is `MacOS`, and `BuildVersion` | `osfingerprint_unix.go` |
| FreeBSD | `unameSystem`: the name and release `uname` states, in lower case | The same release | `ProductName`, which is `FreeBSD`, and `FreeBSDBaseOf`: whether the host is a jail from `/sbin/sysctl`, and the userland, running kernel, and, outside a jail, installed kernel from `/bin/freebsd-version` | `osfingerprint_unix.go` |
| OpenBSD, NetBSD | `unameSystem` | The same release | `ProductName`, which is `Unknown` | `osfingerprint_unix.go` |
| Windows | gopsutil, then the build and update revision from `RtlGetVersion` and the `CurrentVersion` key | The version, which `readWindows` writes over gopsutil's | `DisplayVersion`, `EditionID`, and `InstallationType`, and on Windows 10 version 22H2 the license of each year of the ESU program from WMI | `osfingerprint_windows.go` |

On Linux, gopsutil reads the release files under the directory `HOST_ETC` names
and runs `lsb_release` with the caller's environment, so a variable set where
owatch runs would choose what the host is reported as. `linuxPlatform`
(`linuxrelease.go`) reads the same files at their fixed paths, in gopsutil's
order: a distribution's own release file first, then `os-release`, then
`/etc/lsb-release` alone. It does not run `lsb_release`. A file that exists and
cannot be read fails it, since what the file states is not known. `LinuxFamily`
names a distribution's family: one of the family constants such as
`FamilyDebian` for the families the audit has rules for, a name of its own for
a distribution outside them, such as `gentoo`, and nothing for one owatch knows
none of. The finding registry chooses the rules the audit runs on Linux by the
families `LinuxFamily` gives for the `ID` and `ID_LIKE` that `OSRelease` reads
from the host's `os-release`.

gopsutil is not asked where it would not say a read failed. On macOS it runs
`sw_vers` through `PATH` and gives no error when that fails, so the release is
read by `macOSRelease`, and a release that cannot be read fails the
fingerprint. On OpenBSD and NetBSD it gives an empty name and release, and no
error, when their sysctls cannot be read, so the three BSDs read both through
`unameSystem`, which returns `uname`'s error.

The architecture is the host's machine and not the build's: `uname` on Unix,
and `IsWow64Process2` on Windows, which names it even to an emulated process.
A Windows release without `IsWow64Process2` is asked through `IsWow64Process`,
where a process WOW64 runs is on an amd64 host and any other runs natively. A
machine owatch does not name fails the fingerprint.

`OSInfo.WindowsRelease` names a Windows host's product, as `Windows 11`, by its build,
or a server's by the year in its platform's name, with the release `DisplayVersion`
states. Each is empty where the host does not state it. The ESU license is read by it,
and `nvd-applications` judges by it.

Reads differ in what a failure does. The hostname, platform, kernel version,
architecture, the Windows `CurrentVersion` key, and the macOS release fail the
fingerprint. The WSL package, the repositories, the snaps' releases, the ESU
license, and the FreeBSD base system record why they were not read in a
`NotRead` field, or `PackageNotRead` for WSL, and the fingerprint goes on.
Three Linux reads state nothing when they fail, since a host without the file
is the usual case: a SUSE product's end of life (`productEndAt`), the build an
Ubuntu kernel states (`signatureAt`), and the paths that mark a container or
WSL (`exists`).

Three fields of `OSInfo` are filled by others from what the run reads:
`Kernels` and `FreeBSD.Packages` by `matching.Inventory.System`, from the run's
inventory, and `Support` by `held.Run.Support`, from the datasets the run holds.

`OSInfo.View` returns the `SystemView`, the one structured shape of the system
for every command. It leaves out `Platform` where it equals `OS` and
`KernelVersion` where it equals `PlatformVersion`, by `DistinctPlatform` and
`DistinctKernelVersion`. `SystemView.Host` reads a view back as the system it
projects, so a saved report is judged as the host it names. `WriteViewText`
renders the view as labeled lines in a fixed order, the additional values
sorted by key, with each label and value written through `render.HostText`,
since a saved report's additional values and a dataset's support phases name
labels. Each fact beyond the fixed fields states its own lines through a
`Lines` method, and the kernels through `KernelPackage`, `KernelsNotRunning`,
and `KernelAwaitingRestart`; the results browser's system tab calls the same
methods, so the browser and the text state a fact alike, and lists the base
system's packages through `FreeBSDBase.PackageLines`. `RunningKernel` is the
kernel matching judges the host's kernel packages by: on FreeBSD the one
`freebsd-version -r` gives, where the base system was read, and the kernel's
version otherwise.

`OSInfo.Target` names the host as `os/platform/version/architecture`, then on
Windows the installation type, on Linux under WSL the kernel's release, or in a
container the build its kernel states, then on Linux the releases its snaps
carry packages of. `ParseTarget` reads it back on another host for
`owatch data refresh --for`. `Target` is empty for a system or architecture a
target cannot name, or a part that would not read back.

### `internal/softwarelist`

`GetInstalledSoftwareList` (`softwarelist.go`) returns a `SoftwareEntry` for each
installed package, as `getPlatformSoftwareList` reads it on each system:

| System | Read from | File |
|---|---|---|
| Linux | Every manager the host has: `dpkg-query`, `rpm`, apk's database at `/lib/apk/db/installed`, pacman's at `/var/lib/pacman/local`, and `snap`, asked only where `/run/snapd.socket` exists | `softwarelist_linux.go`, `carried_linux.go` |
| FreeBSD | `pkg query -a` | `softwarelist_freebsd.go` |
| macOS | `/usr/sbin/system_profiler SPApplicationsDataType -json` | `softwarelist_darwin.go` |
| Windows | The uninstall keys of the registry: the machine's in its 64-bit and 32-bit views, and the current user's with its `Wow6432Node` | `softwarelist_windows.go` |
| OpenBSD, NetBSD | Nothing: the inventory fails, saying it is not implemented | `softwarelist_otherbsd.go` |

On Linux a manager that is not there is passed over, and one that is there and
cannot be read fails the inventory, since a list missing its packages would read
as a host without them. A host with none of them fails it too. The entries are
sorted by `listed`, since rpm lists packages in no order, so a report is the
same from run to run; macOS sorts its applications too, and FreeBSD and Windows
list theirs in the order the host gives them. A dpkg package is kept only when
its status is installed, and rpm's imported signing keys are passed over. A
package that installs a kernel image under `/boot`, as dpkg or rpm says, or as
apk's database lists its files, carries that kernel's release in `Kernel`, and
a dpkg kernel image whose `Built-Using` names one source takes it, the
kernel's, as its `Source` and `SourceVersion`; a `Built-Using` that cannot be
asked for fails the inventory. Each snap revision is an entry with `Carries`,
the distribution packages the snap records it was built from, read from under
its mount alone (`carried_linux.go`).

On FreeBSD a `pkg query` that fails, or a line of it that is not a package,
fails the inventory, as on macOS does a `system_profiler` that fails or prints
what is not its report.

On Windows the inventory reads the registry and never runs `wmic`: listing
`Win32_Product` makes Windows Installer check, and can reconfigure, the packages
it lists. Windows gives a 32-bit process that names no view the 32-bit view of
`HKLM\Software`, so every key is opened in a named view, `registry.WOW64_64KEY`
or `registry.WOW64_32KEY`, and a 32-bit owatch lists what a 64-bit one does. A
key that does not exist holds nothing; one that exists and cannot be opened or
read fails the inventory with an error naming it, as do keys that together
yield nothing. An entry of one name and version found in several keys is listed
once. On Windows and macOS each entry is an application, `ManagerApplication`,
with the publisher the host states.

The `Manager` constants name the manager an entry comes from, since each
manager's vulnerability data and version order differ. `ManagerLinuxKernel`,
`ManagerWSL`, `ManagerMacOS`, and `ManagerWindows` name no package of the
inventory: the datasets state the system as an entry under them, so
`pkgversion` compares its versions by the right order. `Named` gives the name
and version an entry's manager's records use, `Running` the entries that
install the kernel the host runs, and `OfFreeBSDBase` whether an entry is a
package of FreeBSD's base system.

Three reads serve the system and the audit rather than the inventory:

- `Owners` (`owners.go`) names the packages that install each of a set of files,
  after following a link to the file a manager records, and states that file as
  `Owned.File`, so a caller reads the path the packages were decided by. Linux asks
  every manager the host has, a file under a snap's mount being that revision's
  alone, and a snap list that cannot be read fails it. dpkg, apk, and pacman answer
  with a name alone, so each owner is taken from that manager's inventory
  (`inventoried`), where it has its version. FreeBSD asks `pkg which`; other systems
  name none.
- `Repositories` (`repositories.go`) asks `apt-get indextargets` for the
  repositories APT holds the data of. An address that holds a login is kept
  without it, and the repository says a login is stored and where it is
  configured.
- `CarriedReleases` (`carried.go`) is each release the host's snaps carry
  packages of.

`View` returns the `SoftwareView`, and `WriteText` writes it as name and version
columns, each value through `render.HostText`.

### `internal/sockets`

`Read` returns a `View` of every socket the host reports, grouped by category:
internet, unix, raw, and packet. It reads the host's tables and connects to
nothing.

| System | Read from | File |
|---|---|---|
| Linux | `/proc/net/{tcp,tcp6,udp,udp6,raw,raw6,unix,packet}`, and each process's descriptors under `/proc/<pid>/fd` to find the processes holding each socket | `read_linux.go` |
| Windows | `GetExtendedTcpTable` and `GetExtendedUdpTable`, over IPv4 and IPv6, then each owning process | `read_windows.go` |
| FreeBSD | The kernel's tables through `sysctl` (`net.inet.{tcp,udp,udplite,divert,raw}.pcblist`, `net.local.{stream,dgram,seqpacket}.pcblist`), its list of open files (`kern.file`), and `sockstat` | `read_freebsd.go` |
| OpenBSD | The kernel's table of open files (`kern.file`), asked for every socket and then for every process's files | `read_openbsd.go` |
| Every other | Nothing: `ErrUnsupported` | `read_unsupported.go` |

Windows' tables hold no unix, raw, or packet sockets, so its view names them in
`NotRead`, and a category that is absent is not taken for a host with none of
it. On Linux a table the kernel does not provide is passed over, and a line of
a table that does not parse is skipped without a word: the kernel prints these
tables, and a line of another form is a change the reader does not guess at.

`internal/bsdsockets` reads what the BSDs answer, from bytes alone, so it runs and is
tested on every system. `read_bsd.go` holds what the readers of both share. FreeBSD's
tables are structures of the kernel's headers, alike on
FreeBSD 14 and 15 and on every architecture. Each states its length, and one of another
length is refused, never read from a place it may not have. `Holders` ties each socket to
the processes that hold it, by the kernel's address for it, which no report carries.
`sockstat` reads the same tables a moment later. `Combine` lists each socket of the two
once: one only one of them names carries a `Note` saying which, as every SCTP socket
does, whose table is not read. Where `sockstat` cannot be read, `View.Incomplete` says so
and the kernel's sockets stand.

FreeBSD can keep the sockets of other accounts from one that is not root
(`security.bsd.see_other_uids` and `see_other_gids`), and gives no sign of it. The reader
asks for those settings, and `View.Hidden` says when they apply. The audit then concludes
that nothing listens, or on loopback alone, for no rule.

OpenBSD's `netstat` and `fstat` read the same `kern.file`, so neither is run as a second
source. The kernel refuses to give more bytes of a structure than it has, which is how the
reader learns that its length is the one known, 632 bytes, or 624 on 386. Every account is
shown every socket and process, but only root the kernel's addresses. `bsdsockets.OpenBSD`
ties the two tables by those and by protocol, ends, and path, and names in `Host.Alike` the
sockets an account cannot tell apart, whose processes are then not determined. OpenBSD
gives no path of a running program, so a `Process` has its name alone, and does not say
whether a unix socket listens, so one that may carries a `Note`.

Listing the sockets needs no privilege. Naming the processes that hold one needs
the right to read them, so a socket whose processes are missing or incomplete
carries a `Gap` saying why, and what was read is kept. Linux gives one of the
`Gap` constants; Windows gives those and, where a process could not be opened
or one of its facts read, what the system said of it. A run that is not
elevated is told to elevate; one that is elevated and still refused,
`GapUnreadable`, is not, since elevating would not help. Both judge the run by
`elevation.AdministratorInEffect`. On Linux
a socket no readable process holds is concluded to have no owner only by a root
run refused nothing, since a run that is not root may not see every process.
`View.Unattributed` counts the sockets whose processes could not be read.

Linux, FreeBSD, and OpenBSD name the accounts of sockets and processes through
`account.ByID` (`accounts.go`), each identifier once a read. Windows names the account from the process's
token, or gives its SID where no name resolves. The states are the `State`
constants, in netstat's words, which every platform's reader and every rule that
reads a state share. Sockets are sorted by `compareSockets`, ports in numeric
order.

`Socket.Listening` is a TCP or SCTP socket in `LISTEN` or a UDP socket bound to a port
with no peer, and `View.Listeners` the internet sockets that are, which the audit's
checks read. `WriteText` (`text.go`) writes the view as the tables netstat
prints, with a footnote for each gap and note, why sockets are missing, how many sockets were not attributed to
a process, the categories not read, and a closing line that the report records
the remote end of every connection. Each value, footnote, and category is
written through `render.HostText`.

### `internal/account`

`ByID` and `ByName` (`account.go`) return an account's record, within ten
seconds, so an unreachable directory service cannot hold a run. A program built
without cgo, as owatch releases are, has a Go lookup that reads `/etc/passwd`
alone and falls back to the environment; this package reads no environment
variable.

- On Linux, FreeBSD, OpenBSD, and NetBSD (`lookup_nss.go`), the local file first,
  then `/usr/bin/getent passwd` with the identifier or name, which reaches every
  source the name service switch is configured for. getent's exit status 2 is no
  such account, not a failed lookup. `Local` returns the local file's accounts.
- On macOS (`lookup_darwin.go`), `dscacheutil` alone is asked, with no read of
  `/etc/passwd` first, through `hostcmd.RunProgram`, with no environment, since
  a variable of the caller's turns Directory Services off. `GroupByID` and
  `GroupByName` are macOS's alone, and so are `All`, which asks once for every
  account, and `AllGroups`, which asks once for every group and gives a group
  once for each source that holds it, since the two may list different members. `dscacheutil` then answers for an account once for each source that
  holds it, and macOS holds those of `/etc/passwd` in the local directory too, so
  `accountsIn` keeps the first record of a name, which is the one a lookup by
  that name is answered with.

A name holding a colon or a line break, or beginning with a hyphen, is refused
before anything is asked. An answer is held to the account asked for, so a reply
for another is not taken for it.

`ParseID`, `ParseSignedID`, and `FormatID` (`id.go`) read and write the
identifiers the account databases hold. They build on every platform, since a
test reads a Unix host's files on any of them; the records and the lookups are
Unix only.

### `internal/winfolder`

The `Folder` values (`winfolder_windows.go`) are the known folders owatch uses:
`Windows`, `System`, `ProgramFiles`, `ProgramFilesX86`, `ProgramData`, and
`UserProfiles`. `Folder.Path` resolves one through the known-folder API, joined
with any further elements, and need not exist. `Profile` returns the profile
folder Windows records for the account running the process, from its token, and
not `USERPROFILE`. `StartupFolders` returns every place the Startup folders, for
every user and for that account, may be: their default places under the
`ProgramData` folder and the profile, which the environment does not move, and
wherever the known-folder API resolves them, which it can. Its code builds only
on Windows; on every other system the package holds its `doc.go` alone.

## Imports

| Package | owatch packages it imports |
|---|---|
| `internal/osfingerprint` | `internal/hostcmd`, `internal/pkgversion`, `internal/radix`, `internal/render`, `internal/softwarelist` |
| `internal/softwarelist` | `internal/hostcmd`, `internal/render` |
| `internal/sockets` | `internal/account`, `internal/bsdsockets`, `internal/elevation`, `internal/hostcmd`, `internal/radix`, `internal/render` |
| `internal/bsdsockets` | none |
| `internal/account` | `internal/hostcmd`, `internal/radix` |
| `internal/winfolder` | none |

`internal/pkgversion` imports `internal/softwarelist`, so `internal/softwarelist`
must never import `internal/pkgversion` or `internal/osfingerprint`.
`internal/account` imports `internal/hostcmd` and is imported by
`internal/elevation`, so it must never import `internal/elevation`, nor
`internal/hostcmd` import it. `internal/winfolder` imports no owatch package and
is imported by both, so it must stay that way.

| Symbol | Called from |
|---|---|
| `osfingerprint.GetOSFingerprint` | `cmd/commands/matching/inventory.go` (`Inventory.System`), `cmd/commands/held/held.go` (`Run.Ask`), `internal/security/audit/audit.go`, where the caller supplies no fingerprint; and as the function `cmd/commands/data.go` and `cmd/commands/matching/matching.go` hand on for the host |
| `osfingerprint.WriteViewText` | `cmd/commands/all.go`, `cmd/commands/security/security.go` |
| `osfingerprint.OSRelease`, `LinuxFamily` | `internal/security/registry/registry.go` |
| `OSInfo.RunningKernel` | `cmd/commands/matching/matching.go` |
| The `SystemView` kernel methods and each fact's `Lines` | `osfingerprint.WriteViewText`, `cmd/commands/security/browse.go` |
| `softwarelist.GetInstalledSoftwareList` | `cmd/commands/matching/inventory.go`, where `Inventory.Read` is nil |
| `softwarelist.Owners` | `internal/security/checker/finding.go`, `internal/security/checker/pamunix_linux.go` (`moduleRelease`) |
| `softwarelist.Repositories`, `CarriedReleases` | `internal/osfingerprint/osfingerprint_unix.go` |
| `softwarelist.WriteText` | `cmd/commands/all.go` |
| `sockets.Read` | `cmd/commands/all.go` (`collectListeners`), `internal/security/audit/audit.go`, where the caller supplies no sockets |
| `sockets.WriteText` | `cmd/commands/all.go` |
| `account` | `internal/elevation`, `internal/sockets/accounts.go`, `internal/dataset/store/root_unix.go`, `internal/security/checker` |
| `winfolder` | `internal/hostcmd`, `internal/elevation`, `internal/report/report_windows.go`, `internal/dataset/store`, `internal/security/checker/permissions_windows.go`, `internal/security/checker/ssh_windows.go` |

## How data flows through it

`owatch osinfo`, `owatch software`, and `owatch listeners` are each a module of
`inventoryModules` (`cmd/commands/all.go`), run alone or under `owatch all`. A
run reads its inventory once, through `matching.Inventory`, for everything that
needs it, and divides it: a package that installs a kernel, and one of FreeBSD's
base system, is the system's.

- The OS fingerprint module (`collectOSInfo`) calls `Inventory.System`, which
  calls `GetOSFingerprint` and adds, from the inventory, the kernel packages on
  Linux and the base system's packages on FreeBSD. It then states the support of
  the release through `held.Run.Support`. An inventory that cannot be read does
  not fail the fingerprint; the system says why it has neither.
- The software module (`collectSoftware`) calls `Inventory.Software`, the
  inventory without the system's packages.
- The sockets module (`collectListeners`) calls `sockets.Read`. On a system whose
  sockets are not read its row is not applicable rather than an error.

Before a module that reads datasets runs, `held.Run.Ask` reads a fingerprint of
its own to name the datasets the host needs. Once the modules have run, matching
judges the system and the packages. Under `owatch all`, the audit is given the
fingerprint and the sockets of the modules that read them rather than reading
its own; where a module was skipped, failed, or does not apply, the audit reads
its own. A report carries `SystemView`, `SoftwareView`, and the sockets' `View`,
and each package's text is written from them, so a saved report renders as the
live run did.

## Extending it

- A Linux package manager: a reader returning its entries and whether the
  manager is present, added to `getPlatformSoftwareList`'s readers in
  `softwarelist_linux.go`, with its `Manager` constant; an owners query added to
  `platformOwners` where the manager records which package installs a file; and
  its kernel images marked through `markKernels` where its kernels are packages.
  A manager that is present and cannot be read returns its error.
- A system's inventory: a `softwarelist_<os>.go` defining
  `getPlatformSoftwareList`, and the system removed from the build constraint of
  `softwarelist_otherbsd.go`. Where it records which package installs a file,
  the file defines `platformOwners` too, and the system is removed from the
  build constraint of `owners_unrecorded.go`.
- A system's sockets: a `read_<os>.go` defining `Read` and reporting the
  categories it cannot read in `NotRead`, with the system removed from the
  build constraints of `read_unsupported.go` and added to those of `scope.go`.
  States are named by the package's `State` constants, and a socket whose
  processes cannot be read carries one of the `Gap` constants, or what the
  system said where none of them says it.
- A fact of the system: a field of `OSInfo` and `SystemView`, set by
  `platformDetails` and copied by `View` and `SystemView.Host`, with its lines in
  `WriteViewText` and in `systemTab` (`cmd/commands/security/browse.go`), which
  lists each fact's lines by name. A read that may fail without making the host unknown records
  why in a `NotRead` field rather than failing the fingerprint. A fact a dataset
  decides by is written into `Target` and read back by `ParseTarget`.
- A Windows folder: a `Folder` of its known-folder identifier, added to the
  `folders` the tests resolve (`winfolder_windows_test.go`), which confirm it
  resolves to the same place whatever the process's environment.

## Invariants

- Every program these packages run is run through `internal/hostcmd`, and every
  label, value, and note their text writes from the host, a saved report, or a
  dataset is written through `render.HostText`.
- A system's identity comes from the host's own records at their fixed paths,
  never from an environment variable, `PATH`, or a program found through it.
- A read that names the host either succeeds or fails the fingerprint; a read of
  a further fact that fails is stated with why, and the fingerprint goes on. The
  three Linux reads of a file most hosts lack state nothing instead.
- An inventory is whole or it fails: a package manager that is present, and a
  registry key that exists, fails it when it cannot be read.
- A socket whose processes are missing states why, and a category a platform
  cannot read is named as not read.
- A host that keeps sockets from the run is said to, and no rule takes one that is not
  listed for one that is not there.
- The projection a report carries is the one each package renders text from.
- A login in a repository's address is never stated.

## Tests

- `internal/osfingerprint` tests the release files of each distribution from an
  in-memory file system (`linuxrelease_test.go`), that a target reads back and
  refuses what would not (`TestTargetReadsBack`, `TestParseTarget`), that a view
  reads back as its host (`TestSystemViewReadsBack`), the lines of each fact, and
  that no label or value can act on the terminal
  (`TestTextLinesCannotActOnTheTerminal`). `osfingerprint_unix_test.go` and
  `osfingerprint_windows_test.go` read the machine and fingerprint of the host
  the tests run on; the Unix file shows a `uname` that fails failing the read
  (`TestUnameSystem`), and the Windows file reads
  the `CurrentVersion` values from a key of its own (`TestReadWindows`) and the
  host's ESU license from WMI (`TestLicenseStatusReadsWMI`).
- `internal/softwarelist` tests each manager's parser on its own output, and on
  the host the tests run on reads the inventory and the owners of its files
  (`TestInventoryOfThisHost`, `TestOwnersOnThisHost`, `TestSnapsOfThisHost`).
  `repositories_test.go` shows a login is left out of an address and of a
  refusal, `TestTextCannotActOnTheTerminal` that a name or version holding a
  control character is written quoted, and `softwarelist_windows_test.go` that
  every product of the machine's 64-bit view is listed, whichever build reads it
  (`TestTheHostsUninstallKeysAreRead`), and that a key that cannot be read fails
  the inventory (`TestUnreadableKeysFailTheInventory`).
- `internal/sockets` tests the Linux reader against a `/proc` of its own
  (`TestAttribution`), the Windows tables from bytes and a process reader of its
  own (`TestParseTables`, `TestReadStatesWhyAProcessIsIncomplete`), and the
  text, its footnotes and categories not read among what cannot act on the
  terminal (`text_test.go`).
- `internal/bsdsockets` tests FreeBSD's tables and `sockstat` as both printed on 14.5 and
  15.1, kept in `testdata` as root and as an account others are hidden from (`TestHost`,
  `TestHiddenHost`), and that a table of another form is refused
  (`TestOtherLayoutsAreRefused`). It tests OpenBSD's as 8.0 gave them, to root and to
  another account (`openfiles_test.go`).
- `internal/account` tests the identifiers on every platform (`id_test.go`), and
  on Unix the passwd and dscacheutil parsers and the lookups on the host, with,
  on macOS, that a lookup ignores the environment
  (`TestLookupIgnoresTheEnvironment`) and that every account is given once
  (`TestAllHoldsEveryAccount`).
- `internal/winfolder` tests that each folder resolves, and to the same place in
  a process whose environment points elsewhere (`TestFoldersIgnoreTheEnvironment`).
