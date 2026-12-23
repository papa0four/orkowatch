# Selection and report files

[README](../../README.md) · [Contributing](../CONTRIBUTING.md) · [All developer guides](../CONTRIBUTING.md#developer-guides)

A run of owatch is asked for some of what owatch can do, and may be asked to save
what it found. Two packages hold those two things: `internal/selection` names every
module and audit check a run can select, and `internal/report` writes a report file
to disk behind the guards that keep a privileged write from doing harm. They meet in
one place: the modules and checks a run selected are encoded into the name of the
file it saves.

The subsystem decides what can be selected, how a name on the command line becomes a
selection, where a report may be written, and what its file is called. It does not
define the flags, encode the report, choose between the terminal, a pipe, and a file,
or run anything: the commands and `cmd/commands/delivery` do those. It does not
describe what a check looks for, which is the finding registry's, nor read a saved
report back, which is the browse command's.

## Packages

| Package | Owns |
|---|---|
| `internal/selection` | The bit, code, name, and flag name of each module and audit check, the resolution of names into a mask, and the encoding of a mask into a filename segment |
| `internal/report` | Writing a report file: the refused locations, the guards on an elevated write, the creation of the file, its generated name, and the host's name in it |

### `internal/selection`

The package is one file, `checks.go`.

`CheckMask` is a 64-bit mask with one bit for each thing a run can select. It holds
two ranges, and `CheckCategory` names them:

| Category | Bits | Constants |
|---|---|---|
| `CategoryModule` | 0 to 23 | `ModuleAudit`, `ModuleHistory`, `ModuleLogs`, `ModuleListeners`, `ModuleOS`, `ModuleRemote`, `ModuleSoftware`, `ModuleDatasets` |
| `CategoryCheck` | 24 to 47 | `CheckFirewall`, `CheckPerms`, `CheckSSH`, `CheckUsers` |

Bits 48 to 63 are unassigned. The two boundaries are the constants `firstCheckBit`
and `firstUnassignedBit`. A check has one bit whatever the platform: the Unix and
the Windows firewall checks are both `CheckFirewall`.

The `registry` slice is the one table the package derives everything from. Each
`registryEntry` binds a bit to a one-byte code, a canonical name, a flag name, and a
category:

| Bit | Code | Name | Flag name |
|---|---|---|---|
| `ModuleAudit` | `a` | `audit` | `audit` |
| `ModuleDatasets` | `d` | `datasets` | `datasets` |
| `ModuleHistory` | `h` | `history` | `history` |
| `ModuleLogs` | `l` | `logs` | `logs` |
| `ModuleListeners` | `n` | `listeners` | `listeners` |
| `ModuleOS` | `o` | `osinfo` | `osinfo` |
| `ModuleRemote` | `r` | `remote` | `remote` |
| `ModuleSoftware` | `s` | `software` | `software` |
| `CheckFirewall` | `f` | `firewall` | `fwall` |
| `CheckPerms` | `p` | `permissions` | `fperms` |
| `CheckSSH` | `s` | `ssh` | `ssh` |
| `CheckUsers` | `u` | `users` | `users` |

The canonical name is what the help text of `--skip-modules` and `--skip-checks`
lists and what a report's rows carry. The flag name is the flag that selects a check
on the audit command (`--fwall`, `--fperms`, `--ssh`, `--users`); a module has no
flag of its own, so its two names are the same. Both skip flags accept either name,
so `--skip-checks fwall` skips the firewall check. A code is unique within its
category, not across them: `s` is the software module among the modules and the SSH
check among the checks.

The names of the modules that run are also constants, `NameAudit`, `NameDatasets`,
`NameListeners`, `NameOS`, and `NameSoftware`, so a command that runs a module and
the browser that shows what it collected name it by the constant and not by a string
of their own. `history`, `logs`, and `remote` have entries and no constant: their
bits and codes are held for modules that do not exist yet, and nothing runs them.

Three of the module bits are not what they look like:

- `ModuleAudit` is never set into the mask of what a run ran, the one handed to
  `delivery.Flags.Deliver`. It exists so that `audit` resolves as a name
  `--skip-modules` accepts, and the mask of skipped modules that `owatch all` keeps
  does carry it. Whether the audit ran is told by whether any check bit is set.
- `ModuleDatasets` is not run by `owatch all`. It is the module of
  `owatch data status`, whose report file is named by it.
- The match of the host against the datasets is a row of a report named
  `vulnerabilities` (`matching.Name` in `cmd/commands/matching`) and is not in the
  registry: it cannot be selected or skipped by name, and has no code.

The functions:

| Function | Gives |
|---|---|
| `MaskFromNames(names, category)` | The mask of the entries `names` name within `category`. A name is lowercased and the spaces around it removed. It matches a canonical name or a flag name. A name that matches nothing, or an entry of the other category, is an error that quotes the name and lists the category's canonical names |
| `ValidNamesFor(category)` | The category's canonical names, comma-separated, in registry order: the list in a flag's help text and in `MaskFromNames`' error |
| `AcceptedNames(category)` | Every name `MaskFromNames` resolves in the category, canonical and flag names both |
| `EnabledChecks(mask)` | The canonical names of the checks in `mask`, in registry order. Module bits are ignored |
| `CheckFlags(mask)` | The flag names of the checks in `mask`, in registry order |
| `Codes(mask)` | The filename segment for `mask`, described below |
| `SkipHint(category, names)` | The flag and list that would skip `names`, such as `--skip-checks firewall,ssh`, or nothing when `names` is empty |

`Codes` writes one segment per category that has a bit set: the category's letter,
`m` for modules and `c` for checks, a dot, then the code of each entry set, in
registry order. The segments are joined by a hyphen, and a category with nothing set
is left out. `ModuleOS | ModuleSoftware | ModuleListeners | CheckFirewall | CheckSSH`
is `m.nos-c.fs`; `ModuleDatasets` is `m.d`; a mask of the four checks is `c.fpsu`.

`checksByName`, the lookup `MaskFromNames` reads, is a package variable whose
initializer is `mustIndexRegistry(registry)`. `indexRegistry` builds the lookup and
checks the table as it does, so the lookup cannot exist for a table that breaks a
rule. It returns an error naming the first entry that does:

| Rule | Why |
|---|---|
| An entry's bit is exactly one bit, inside the range `CheckCategory.bits` gives for its category | A bit outside its range would be read as the other category's, or as nothing |
| No two entries have the same bit | Two names would select one thing |
| An entry's code sorts strictly after the code of the entry above it in its category | A code is unique within its category, and `Codes` gives one string for a mask |
| A name and a flag name are not empty, and are lowercase with no space around them | `MaskFromNames` lowercases and trims what it is given, so a key written any other way could never be matched |
| A name or a flag name is not held by another entry, as either its name or its flag name, in either category | The lookup has one slot per key, and a later entry would take an earlier one's |

`mustIndexRegistry` panics on that error with the prefix `selection: registry`. A
registry that is wrong therefore stops every run and every test as the program
starts, before a name is resolved against it.

### `internal/report`

`Write(path, data, opts)` in `write.go` is the only way a report reaches disk. It
runs these steps in order and stops at the first that refuses; the first three are
`destination`, which `ValidateDir` runs before a run as well:

1. The path is made absolute, and its parent directory is resolved with
   `fspath.Real`, so a directory reached through a link is judged by where it leads.
   A Windows extended-length or device path is `ErrRefusedLocation`. A parent that
   does not exist, that lies under a file, or that is not a directory is
   `ErrParentMissing`, naming the directory asked for. A parent that cannot be
   resolved for any other reason, such as one inside a directory the run may not
   search, is refused as `destination directory could not be resolved:` over the
   system's error, on every platform. `Write` never creates a directory.
2. `refusedReason` compares the resolved destination with every refused location
   `refusedBases` gives, using `fspath.Within`. A destination in one is
   `ErrRefusedLocation`, naming the location as the filesystem resolves it. If the
   locations cannot be listed or resolved, the write is refused as
   `ErrRefusedLocation` with the reason, because whether the destination lies in
   one is unknown.
3. When `elevation.Elevated` says the process is privileged, `guardElevatedWrite`
   applies two more refusals, unless `Options.AllowElevatedWrite` is set. A parent
   directory that `elevation.Exposure` says another user can change entries in is
   `ErrElevatedExposedDir`, naming what exposes it. A destination outside the
   allowlisted roots is `ErrElevatedWriteDenied`. When `elevation.Exposure` itself
   fails, the write is refused as `inspect destination directory:` over its error,
   which is neither sentinel. `AllowElevatedWrite` passes all of this step and
   neither of the first two.
4. `openAndWrite` creates the file with `fspath.CreateNew` and writes the data.
   `CreateNew` fails when anything is already at the path, a link included, so a
   report never overwrites a file and never follows a link planted where it will be
   written. The error is `create destination:` over `fs.ErrExist`. When the write or
   the close fails, the file is removed, so no part of a report is left under a
   report's name; the error is `write report:` over the cause, joined with the
   removal's error if the removal failed too. The file is created at the resolved
   parent joined with the name, so a destination given through a link is written
   where the link leads; the path `emit` prints afterward is the one it asked for.

The file is created with mode `0600` (`reportFileMode`), less whatever the process's
umask takes away: a report describes what is weak on the host, so it is kept to the
account that wrote it. On Windows `fspath.CreateNew` does not use the mode, and the
file takes its access from the directory it is made in.

The allowlisted roots, in `allowlistRoots`, are the working directory and the home
that `elevation.InvokingOperator` gives: on Unix the recorded home of the user behind
sudo or doas, on Windows the profile of the account running the process. Each root
is resolved with `fspath.Real` before the comparison, and one that cannot be
resolved admits nothing, and the working directory is left out when it cannot be
read. On Unix there is no invoking operator for a root login that came through
neither sudo nor doas, nor when the account `SUDO_USER` or `DOAS_USER` names, read in
that order, has no record or no recorded home; only the working directory is
allowlisted then.

The refused locations are listed per platform by `refusedLocations`, as they are
written, and resolved in one place for every platform: `refusedBases` in `write.go`
hands the list to `resolveLocations`, which resolves each location with
`fspath.Real`, as the destination is resolved, so a location is refused however it
or the destination is reached. A location that does not exist, or that lies under a
file (`absent`), is left out, since nothing can be written in it. One that cannot be
resolved for another reason is an error, which refuses the write.

On Unix (`report_unix.go`) the locations are the `systemRoots` and, under each
operator home, the `userPersistence` locations, joined by `locationsUnder`:

| List | Locations |
|---|---|
| `systemRoots` | `/etc`, `/usr`, `/bin`, `/sbin`, `/lib`, `/lib64`, `/boot`, `/sys`, `/proc`, `/dev`, `/root`, `/run`, `/var/run`, `/var/spool/cron`, `/System`, `/Library/LaunchDaemons`, `/Library/LaunchAgents` |
| `userPersistence` | `.ssh`, `.config/autostart`, `.config/systemd/user`, `.bashrc`, `.bash_profile`, `.profile`, `.zshrc`, `Library/LaunchAgents` |

`operatorHomes` gives the homes: the home of the account of the effective user, read
from the account records with `account.ByID`, and the home of the user behind sudo
or doas from `elevation.InvokingOperator`. `HOME` is not read, so the environment a
run was started with cannot move them. An account with no record, or one whose
record states no home, has no home to protect; any other failure to read the
account refuses the write. `account.ByID` bounds its wait on a directory service, so
a lookup that does not answer ends as that refusal and does not hang the write. The
invoking operator is consulted whether or not the process is privileged, so a run
that is not root and has `SUDO_USER` in its environment is also refused the
locations under that account's home. The one list serves every Unix: a location that
a system does not have, such as `/System` on Linux, is left out there.

On Windows (`report_windows.go`) the locations are every location
`winfolder.StartupFolders` gives and the `refusedFolders`, which are
`winfolder.Windows`, `winfolder.ProgramFiles`, and `winfolder.ProgramFilesX86`. A
folder Windows cannot state is an error, which refuses the write.

`ValidateDir(path, opts)` says before a run whether a report can be written into a
directory, so a destination that would be refused does not cost the run its report.
It confirms that the path is an existing directory, applies the guards of `Write`
through `destination`, and creates an empty file in it (`checkPattern`), which it
removes, since permissions alone do not tell on every platform whether a directory
can be written. A file it cannot remove is an error that names it. `Write` judges
the destination again, since it can change while a run goes on. Its errors name no
flag; the caller prefixes its own.

`DefaultPath(dir, hostname, codes, ext)` builds the file's path:
`owatch-<hostname>-<codes>-<timestamp>.<ext>` inside `dir`, or
`owatch-<hostname>-<timestamp>.<ext>` when `codes` is empty. The timestamp is the
time of the call in UTC, as `20060102T150405Z`. It has a resolution of one second,
so two reports of the same selection written into one directory in the same second
have the same name, and the second is refused by step 4. `owatch browse`, given no
path, finds the newest report in the working directory by the pattern
`owatch-*.<ext>` (`reportPath` in `cmd/commands/browse.go`), so the prefix of the
name is read by more than people.

`ResolveHostname` gives the host's name for the filename. It is `os.Hostname` with
every character outside letters, digits, hyphen, and dot replaced by a hyphen, cut
to 63 characters (`maxHostnameLen`). When the host has no name or its name cannot
be read, it is `unknown-`
followed by the hardware address of the first interface that is not a loopback and
has one, without separators, and failing that `unknown`. It does not read the name
from `internal/osfingerprint`, the reader of the host's identity everywhere else,
because a report must be nameable when the fingerprint was skipped or failed.

## Imports

`internal/selection` imports only the standard library.

`internal/report` imports `internal/elevation` and `internal/fspath`, and by
platform `internal/account` on Unix and `internal/winfolder` on Windows. It does not
import `internal/selection`: `DefaultPath` takes the codes as a string. It does not
import pflag or cobra, which is why the flags that lead to a write are bound in
`cmd/commands/delivery`.

No package under `internal` imports either. Their callers are under `cmd`:

| Caller | Uses |
|---|---|
| `cmd/commands/delivery` | `report.ValidateDir` in `Flags.Resolve`, given what `Flags.writeOptions` permits; `selection.CheckMask` in `Flags.Deliver` and `Flags.emit`; `selection.Codes`, `report.ResolveHostname`, `report.DefaultPath`, `report.Options`, and `report.Write` in `Flags.emit`, with `report.ErrElevatedWriteDenied` and `report.ErrElevatedExposedDir` |
| `cmd/commands` | `all.go`: `CheckMask`, both categories, the module names and bits, `MaskFromNames`, `ValidNamesFor`, `AcceptedNames`, `EnabledChecks`, and `SkipHint`. `data.go`: the name and bit of the datasets module. `osinfo.go`, `software.go`, and `listeners.go`: a module's name, which is what its command is called |
| `cmd/commands/security` | `security.go`: `CheckMask`, `CategoryCheck`, the check bits, `MaskFromNames`, `ValidNamesFor`, `AcceptedNames`, `EnabledChecks`, `CheckFlags`, and `SkipHint`. `progress.go`: `CheckMask`, `EnabledChecks`, and `CheckPerms`. `browse.go`: the module names |

## How data flows through it

A selection begins as flags and ends as a mask and a filename.

The audit command (`owatch audit`, in `cmd/commands/security/security.go`) binds
`--skip-checks` in `BindAudit` through `cliargs.NameList`, with `ValidNamesFor` as
the help text's list and `AcceptedNames` as the names a shell may have split off the
list. `AuditFlags.Resolve` turns the list into a mask with `MaskFromNames`.
`buildMask` starts from `EveryCheck`, or from the checks the selection flags name
when any is given, refuses a skipped check that the selection left out, and clears
the skipped bits. A mask with nothing left is an error. The names `EnabledChecks`
gives for the mask go to the audit as `audit.Options.Checks`, and
`AuditFlags.Unselected` gives the audit the reason each other check is not run.

`owatch all` (`cmd/commands/all.go`) binds `--skip-modules` the same way and attaches
the flags of `BindAudit`, which are `--skip-checks`, `--min-severity`, and `--yes`;
the flags that select a check are the audit command's alone. `resolveSkipModules` turns the list into a mask, and
`isModuleSkipped` tests a module's bit against it, so a name is read one way to
refuse it and to skip its module. A name of a module that `all` does not run
(`datasets`, `history`, `logs`, `remote`) is accepted and skips nothing.
`buildAllMask` sets the bit of each entry of `inventoryModules` that is not skipped
and, unless the audit is skipped, every check that `--skip-checks` did not name.
When the audit is not skipped and `--skip-checks` names every check, `buildAllMask`
refuses the run and says to skip the audit with `--skip-modules audit`. A mask with
no bit is a run with every module skipped, and is refused.

A module run alone (`newInventoryCmd` in `cmd/commands/inventory.go`) takes its bit
from its entry in `inventoryModules`, and `owatch data status`
(`cmd/commands/data.go`) carries `ModuleDatasets`.

Each command hands its report and its mask to `delivery.Flags.Deliver`.
`Flags.Resolve` has by then judged the directory with `report.ValidateDir`, which it
does only when `--report-file` was given. When the report goes to a file, `emit`
ends the payload with a newline, names the file with `report.DefaultPath` from the
directory given to `--report-file`, `report.ResolveHostname`, `selection.Codes` of
the mask, and the format's extension, and calls `report.Write` with
`AllowElevatedWrite` from `--allow-elevated-write`, as `Resolve` gave `ValidateDir`.
Any failure is returned as a failed write, and one refused as exposed or outside the
allowlist, there or in `Resolve`, carries the advice to pass that flag (`advised`).
On success `emit` prints `[+] Report saved to: <path>`. That line is the only thing
`emit` prints for a run with `--report-file`. The audit command withholds its plain
progress lines and its verbose lines from such a run (`Flags.ToFile`); on any other
they go to standard error. `owatch all` prints neither kind of line on any run, and
a module run alone has no progress display. The live progress display of the audit
command and of `owatch all` draws whenever standard input and output are both a
terminal, with `--report-file` as without.

When a run is interrupted or times out, `SkipHint` builds the part of the message
that says which modules and checks to skip next time. For modules, `incompleteDetail`
in `all.go` gives it the names of the rows whose result is an error; for checks, both
commands give it the audit's `IncompleteChecks`.

## Extending it

To add an audit check:

1. In `checks.go`, declare its bit in the check range, at the next free bit, and add
   its `registryEntry` at the position its code sorts to among the checks. Choose a
   code no check has had.
2. In `cmd/commands/security/security.go`, add its field to `auditCmd` and its
   selection flag, add its bit to `EveryCheck`, and add it to both places in
   `buildMask`: the test of whether any check was selected, and the bit set for it.
   The flag's name there is written by hand and must be the registry's flag name.
3. In `internal/security/audit/audit.go`, give `SecurityAuditor` its checker, built
   in `NewSecurityAuditor`, and add its `checkRunner` to `checkRunners`, with a name
   equal to the registry's canonical name. The audit keeps its own table of check
   names. `enabledSet` fails a run with `unknown check name` when a name the
   selection gives is no runner's; a runner whose name the selection never gives is
   reported as not selected on every run.
4. Begin each of the check's finding keys with that same name and a dot.
   `registry.Defines` in `internal/security/registry` decides whether a platform has
   definitions for a check by that prefix, and a check with none is reported as not
   checked.

`owatch all` needs no change: it runs `EveryCheck`. The check itself and its
definitions belong to the audit and the finding registry, not to this subsystem.

To add a module that `owatch all` runs:

1. In `checks.go`, declare its bit in the module range, add its `registryEntry` at
   the position its code sorts to among the modules, and declare its `Name`
   constant.
2. In `cmd/commands/all.go`, write its collect function and add its entry to
   `inventoryModules`, with what it reads in the entry's `reads` when it reads
   datasets. `all` selects, skips, shows, and runs a module from that entry.
3. Give what it collects a place in the report: a field of `ScanResult` and of
   `allResult`, set in `toAllResult`, and its text in `writeAllText` and
   `writeSingleModuleText`.
4. Give it a place in the results browser: a tab identifier in
   `internal/tui/tabs.go`, a field of `security.BrowserSource` that `allSource`
   fills, and its tab in `sourceTabs` and `landingTab` in
   `cmd/commands/security/browse.go`, with a note where the tab can have no records.
   A saved report is read as an `allResult`, so it holds the field with no more; set
   it in `TestSavedReportHoldsTheWholeProjection`, which fails until it is.
5. Build the command that runs it alone with `newInventoryCmd`, register it in
   `cmd/commands/root.go`, and add it to the `commands` map of
   `TestStandaloneCommandsAreInventoryModules`.
6. Name it in the text written by hand: the list in the `Long` text of `owatch all`
   and the subcommands the root command's error names.

`TestInventoryModulesMatchTheRegistry` fails when the entry's name and bit are not
the registry's.

To add a refused location: on Unix, add it to `systemRoots` or `userPersistence`. On
Windows, a folder is a `winfolder.Folder` added to `refusedFolders`, resolved by the
system and not from the environment. A `Folder` is declared in `internal/winfolder`,
so one that package does not have yet is declared there first. The Startup locations
are not listed in `refusedFolders` and come from `winfolder.StartupFolders`.

A new platform needs a `refusedLocations` in a file with its build tag, and
implementations of what `write.go` calls in `internal/fspath` and
`internal/elevation`. `write.go` itself is shared.

## Invariants

- A bit, once assigned, is never renumbered, and a code is never given to another
  entry of its category, even after its entry is removed. A report's filename is
  read by people and scripts long after the run, and both changes would give an old
  file a new meaning.
- Entries are in ascending order of code within a category, so `Codes` gives the
  same string for the same mask in every version. The order is the slice's and says
  nothing of the bits, which are never moved to match.
- `registry` is the only table of bits, codes, and names in the package, and
  `checksByName` cannot be built from one that breaks a rule of `indexRegistry`.
- The lists of names in the help text of `--skip-modules` and `--skip-checks` and
  in `MaskFromNames`' error are derived from the registry. The `Long` and `Example`
  text of the commands is written by hand.
- These outside the package are written by hand and must agree with the registry:
  the selection flags' names, the bit each sets in `buildMask`, and `EveryCheck` in
  `security.go`; the name and bit of each entry of `inventoryModules` and of the
  datasets module in `data.go`; and the prefix of each check's finding keys. The
  two skip flags' names are also written in messages in `all.go` and
  `security.go` beside `CheckCategory.skipFlag`. Of these, a test holds the
  `inventoryModules` entries to the registry
  (`TestInventoryModulesMatchTheRegistry`).
- `MaskFromNames` is the only resolution of a name an operator typed into a bit. A
  flag that takes names resolves them once into a mask and acts on the mask.
- Everything else that reads a name compares it as a string and resolves nothing:
  `cliargs.continues` with `AcceptedNames`, to decide whether a shell split a word
  off a list; `audit.enabledSet` and `registry.Defines` with the audit's own names;
  `newInventoryCmd` with the names of `inventoryModules`; and the code that reads a
  report's module rows, in `all.go` and `cmd/commands/security/browse.go`.
- The mask a run is delivered with never carries `ModuleAudit`.
- Every report file is written by `report.Write`. Nothing else under `cmd` or
  `internal` creates one.
- A destination and a refused location are compared as the filesystem resolves
  them, on every platform, and the locations are resolved in one function.
- A refused location that cannot be resolved refuses the write.
- A report whose write fails leaves no file.
- `--allow-elevated-write` lifts only the refusals that exist because the process is
  privileged. No flag lifts a refused location, a missing directory, or the refusal
  to write over what exists.
- A refused location, an operator's home, and an allowlisted root are not read from
  a path the environment states. Three things the environment still decides: the
  working directory, which is the process's own; on Unix, `SUDO_USER` or
  `DOAS_USER`, which name the account whose recorded home is used; and on Windows,
  two of the Startup locations, which the known-folder API resolves and the
  environment can move. Those two are refused in addition to the default Startup
  locations, which the environment does not move.

## Tests

`internal/selection/checks_test.go` runs on every platform. `TestDatasetsModule`
holds the codes of the datasets module and of a mask of modules and checks, and that
`datasets` resolves to its bit.
`TestAcceptedNames` holds the names the check category accepts, and that every
accepted name of both categories resolves. `TestMaskFromNamesTrimsSpaces` holds that
a name is read without the spaces around it and that a name of only spaces is
refused. `TestIndexRegistry` indexes a sound registry and the registry as it stands,
breaks the sound one in eighteen ways and expects each refused with the rule it
broke, and expects `mustIndexRegistry` to panic with its prefix. Every test in the
package also indexes the real registry, since loading the package does.

`internal/report/write_test.go` runs on every platform:
`TestWriteRefusesExistingFile`, `TestWriteRefusesMissingDirectory`,
`TestValidateDirLeavesNothing`, which expects a directory that can be written
accepted and left as it was, `TestValidateDirRefuses`, and
`TestFailedWriteLeavesNoFile`, which gives `openAndWrite` a file that is already
closed and expects the failed write and no file.

`internal/report/report_unix_test.go` builds a temporary home reached through a
link. `TestRefusedLocationsAreResolved` holds that a location under a linked home,
and one that is itself a link, resolve to where the links lead, and that a missing
location and one under a file are left out. `TestUnresolvableLocationIsAnError` uses
a directory that cannot be searched. `TestOperatorHomesIgnoreTheEnvironment` changes
`HOME` and expects the same homes. `TestWriteRefusesSystemLocation` writes into
`/etc` and into a temporary directory.
`TestWriteSaysWhyADirectoryCouldNotBeResolved` writes into a directory that cannot
be searched and expects the permission error and not `ErrParentMissing`.
`TestValidateDirJudgesAsWriteDoes` expects `/etc` refused as `Write` refuses it and
a directory that cannot be written refused as one. Those that need a
directory without a permission are skipped for the superuser, who has every one.

`internal/report/report_windows_test.go` holds `TestRefusedLocations`, which expects
a refusal in every refused location and none in a temporary directory or in
ProgramData outside its Startup folder; `TestWriteRefusesDevicePath`;
`TestValidateDirJudgesAsWriteDoes`, which expects the Windows folder refused with
nothing left in it; and `TestRefusedLocationsAreResolved`, which holds that a location given through a
junction resolves to where the junction leads and that a missing one is left out.

The commands' use of the selection is tested with the commands, in
`cmd/commands/inventory_test.go`: `TestInventoryModulesMatchTheRegistry`,
`TestStandaloneCommandsAreInventoryModules`, `TestAllRefusesWhenEveryModuleIsSkipped`,
and `TestSkipModulesSkipsEveryNameItAccepts`. Delivery to a report file is exercised
in `cmd/commands/data_test.go`, `cmd/commands/matching_test.go`, and
`cmd/commands/security/security_test.go`.

No test names `DefaultPath`, `ResolveHostname`, or the allowlist. The shape of a
filename is held only by the pattern `owatch-*-m.d-*.<ext>` that
`TestDataStatusReport` in `cmd/commands/data_test.go` finds its saved report by.

No test asserts the guards of an elevated write: `guardElevatedWrite` runs only in a
privileged process, and no test requires one. `elevation.Exposure` and
`fspath.CreateNew`, which those guards and the creation rest on, are tested in their
own packages and described in [host access](host_access.md).
