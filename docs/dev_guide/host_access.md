# Host access: programs, privilege, paths, and directory walks

[README](../../README.md) · [Contributing](../CONTRIBUTING.md) · [All developer guides](../CONTRIBUTING.md#developer-guides)

owatch reads a host it does not trust, often with root or an elevated token. Seven
packages hold the rules that keep that safe: how a program of the host is run, how
the privilege of the run is judged, how a path that may have been tampered with is
resolved, opened, and created, how a directory tree is walked, which names a
pattern in the host's configuration takes in, how the mounts of the host are listed, and
how owatch ends when one of them does not answer. Each is the one
place its rule lives, so no two parts of owatch can apply it differently.

The subsystem decides how to run, open, create, and walk. It does not decide what
to run or read, what a result means, or where a report or dataset goes: those
belong to the checkers, the inventory, the report writer, and the dataset store,
which call into it.

## Packages

| Package | Owns |
|---|---|
| `internal/hostcmd` | Running a program of the host: by an absolute path, found only in the system's own directories, with no environment or one the caller states |
| `internal/elevation` | Whether the process is elevated, the operator behind an elevated run, and whether a directory can be changed by someone the run should not trust |
| `internal/fspath` | The real path of a directory, whether one path lies within another, creating a file only where nothing is, opening a file only when it is a regular file, or a link leads to one, the file system a reader of the host's own files takes, the file a path leads to with every link met on the way, a reader's files each known by the file itself, expanding a pattern as glob(3) does, and why a file system call failed |
| `internal/treewalk` | Walking directory trees with a bounded set of workers |
| `internal/wildcard` | Matching a name with a pattern as the program that reads the pattern does |
| `internal/mounttable` | The mounts of the host as its kernel lists them, on Linux, FreeBSD, OpenBSD, and NetBSD, without asking any of them |
| `internal/worker` | Doing the work of owatch in a second process where a mounted filesystem could keep the first from exiting |

### `internal/hostcmd`

`Run` (`hostcmd.go`) runs a program with an empty environment and returns what it
printed; when the program fails, the error carries what it printed to standard error,
and a program killed by a signal while run with no environment says so, since a program
that cannot run without one dies that way. `RunWithPath` does the same with `PATH` naming
the system's own directories, for a program that runs others by their names. `RunWith` runs one with the variables its
caller states and no other, and `SystemPath` is that `PATH` variable for a caller of
`RunWith` whose program needs it beside others. All refuse a path that is not absolute,
since it would be searched for.

Every program is held to `standard`, its `limits`, so none can hold owatch or fill its
memory: it is killed once it has run 2 minutes, or printed 64 MiB to either output, or
when the run it is for ends, and the error says which. What a program it started still
holds open is let go of 2 seconds after it ended, and one the system cannot end, as one
waiting on a disk that does not answer, is left after twice that. The programs are kept
in owatch's own process group, so ctrl+c at a terminal reaches them too.

`RunProgram` runs a program by name, at the path `Find` gives. `ExitCode` reads the
status of a program that exited, for programs that answer by their status; a
program a signal killed gave none.

`Find` looks for a program by its bare name in the system's own directories, in
order, and never through `PATH`. A program in none of them is `fs.ErrNotExist`,
which is how a caller tells a program that is not installed. The directories are
those the base system installs programs in, which only an administrator can write:

| Platform | Directories, in order | File |
|---|---|---|
| Linux | `/usr/sbin`, `/usr/bin`, `/sbin`, `/bin` | `hostcmd_linux.go` |
| macOS | `/usr/bin`, `/bin`, `/usr/sbin`, `/sbin` | `hostcmd_darwin.go` |
| FreeBSD | `/sbin`, `/bin`, `/usr/sbin`, `/usr/bin`, `/usr/local/sbin`, `/usr/local/bin` | `hostcmd_freebsd.go` |
| OpenBSD, NetBSD | `/sbin`, `/usr/sbin`, `/bin`, `/usr/bin` | `hostcmd_otherbsd.go` |
| Windows | The system folder, as `winfolder.System` resolves it | `hostcmd_windows.go` |

`/usr/local` is left out on Linux, where it holds what was installed by hand, and on
macOS, where Homebrew gives it to the user who installed it. FreeBSD searches it
last, after the base system, because packages such as `pkg` and `sudo` install
there, so a package never stands in for a base program. On Windows a program in a
folder of its own under the system folder, as PowerShell is, is named by its path.

### `internal/elevation`

`Elevated` reports whether the process runs as root on Unix (`elevated_unix.go`) or
holds an elevated token on Windows (`elevated_windows.go`). It is the question for
guarding a write, and on Windows it errs toward yes: a token restricted from an
elevated one still reports elevated. `AdministratorInEffect` is the question for
advising the user whether elevating would let a run see more. On Unix it has the same
answer, and on Windows it is no when the Administrators group is deny-only or membership
cannot be checked.

`Unelevated` (`notice.go`) is the `Notice` a report carries when its run was not
elevated, or nil. It holds the words, with the advice for the platform the run was on, so
a saved report opened on another system still gives its own. `Notice.WriteText` writes it
at the head of a text report and `Notice.Text` gives it to the browser.

`InvokingOperator` returns the `Operator` an elevated run acts for, with the home
the run may still act in:

- On Unix (`operator_unix.go`), the user named by `SUDO_USER` or `DOAS_USER`, read
  from the system's account records through `internal/account`, a directory
  service's included, with the home recorded there. It reports false when the run
  came through neither or the account cannot be resolved, which leaves root as the
  only identity a directory is judged against.
- On Windows (`operator_windows.go`), the account running the process, from its
  token, with the profile folder Windows records for it, not `USERPROFILE`.

`Operator.Owns` asks whether an open file belongs to the operator. It is asked of the
open file and not of a path, so what is judged is what will be read.

Two rules judge a directory, and they differ on purpose:

- `Exposure` (`exposure_unix.go`, `exposure_windows.go`) names what lets anyone
  other than the system, the administrators, and the operator replace an entry in
  the directory, or returns the empty string. It is the rule for a place a file is
  written once. On Unix, the owner must be root or the user behind sudo or doas; a
  group that can write must be root's group or that user's primary group; and a
  world-writable directory must carry the sticky bit. On Windows, an access-allowed
  entry with any write right must name the system, the administrators, the creator
  owner, the directory's owner, or the account running the process; a missing or
  null access control list is open to everyone, and an entry that cannot be read is
  an error rather than the end of the list.
- `OpenBeyondAdmins` (`adminonly_unix.go`, `adminonly_windows.go`) is stricter, the
  rule for a directory a privileged run trusts what it reads from: here the operator
  is one of the others. On Unix, the owner must be root, no group but root's may
  write, and the world may not write at all, sticky bit or not, since anyone may
  still add an entry. On Windows, the owner must be the system or the
  administrators, and no other principal may write. A link (Unix) or reparse point
  (Windows) is refused, so the directory named is the one judged.

### `internal/fspath`

- `Real` returns a directory's path with every link resolved: on Unix through
  `filepath.EvalSymlinks` (`real_unix.go`); on Windows as the long-form path Windows
  resolves the directory to (`real_windows.go`), so 8.3 short names, links, and
  trailing dots and spaces cannot evade a rule about where it is. A Windows
  extended-length or device path (`\\?\`, `\\.\`) is refused with `ErrDevicePath`. A
  directory that cannot be resolved is `ErrMissing` to `errors.Is`, and otherwise the
  system's own error, so a caller that shows it shows why.
- `Within` reports whether a path lies at or beneath another, on path boundaries so
  a sibling is not taken for a child. On Windows the comparison is of cleaned,
  lower-case paths, as the filesystem ignores case (`within_windows.go`).
- `CreateNew` creates a file and fails with `fs.ErrExist` when anything is already
  there, a link included, so a link planted to redirect a write is refused: with
  `O_EXCL` on Unix (`create_unix.go`), and with `CREATE_NEW` and
  `FILE_FLAG_OPEN_REPARSE_POINT` on Windows (`create_windows.go`), where the mode is
  not used since a file takes its access from its directory.
- `openTarget` opens the regular file a path leads to, links followed, for a file an
  administrator may keep behind a link, as sshd's configuration. It does not wait on a
  FIFO. `openListed` opens a directory as well, for `Host.Open`. Both judge the open file.
- `OpenRegular` opens a file for reading only when it is a regular file, and fails
  with `ErrNotRegular` otherwise. It does not follow a link (`O_NOFOLLOW` on Unix,
  `FILE_FLAG_OPEN_REPARSE_POINT` on Windows), does not wait on a FIFO (`O_NONBLOCK`),
  and judges the type from the open file or handle, not from the path a second time.
- `Host` (`host.go`) is the file system under a root as a reader of the host's own
  files takes it, in place of `os.DirFS`. A file is read through `openTarget`, so a
  FIFO or a device in a directory a reader lists, or that an include names, fails with
  `ErrNotRegular` and is never waited on. A file read whole is read up to 16 MiB
  (`maxHostFile`, a chosen bound) and fails with `ErrTooLarge` beyond it. A link is
  described and read as itself (`Lstat`, `ReadLink`), and a Windows junction as the
  link it is, for `Follow`. `Host` takes the run's context and returns the file system
  under `bounded` (`bounded.go`): each read, and each read of a file it opened, is held
  to `treewalk.ReadBound` and ends with the context. A name that did not answer fails
  from then on with `treewalk.ErrNoAnswer`, as does every name under it, without being
  asked (`quietNames`), and every other name is read as before. Only the names are kept.
  A file with a read left running is closed without being waited for. Both rest on what
  was measured on a mount whose server was stopped, on Linux, Windows 11, FreeBSD 15.1,
  OpenBSD 8.0, and NetBSD 11.1: the mount point and everything under it gave no answer
  while its parent did, and on Linux and Windows the close of a file waited for the read
  of it.
- `Follow` (`walk.go`) walks a name one element at a time and returns a `Trail`: the
  file the name leads to and every directory, link, and file met on the way, the root
  of the file system first. A link
  is followed as the system follows it, and no more of them than the system crosses
  on one path (`maxLinks`, each platform's own). A link that points to a name that is
  not there is `ErrNowhere`, which is also `fs.ErrNotExist` to `errors.Is`; links that
  lead back to one another are `ErrLoop`; and one that leads out from under the root
  read is `ErrOutside`, as an `Outside` that holds the text of the link for a reader that
  has to say where it leads. `HostLeading` is `Host` with a function that says where the
  text of a link leads on a host that has another name for a path, which the SSH check
  gives on Windows for a share of the host itself. `Trail.Dead` is the link a walk ended at with `ErrNowhere` or
  `ErrLoop`, which is the one whose text names what is not there and not always the
  last link met, `Trail.Stopped` is the element the walk could not go on from, for a
  refusal or for no answer, `Trail.Absent` is the directory a name was not found in and what would be
  found there (`Sought`), a directory where the path goes on from it and a file where it
  ends, and `Trail.Reached` describes what the trail leads to. Two periods in
  a name or in what a link holds go up from where the walk has led, never above the
  root, and a period stays where it is. Nothing is reduced before the walk on Unix,
  where two periods after a link go up from where the link leads; on Windows, which
  takes them from the names before them, the text is reduced first (`linkText`,
  `absolute`). A test asks the system where each shape of name and link leads and
  compares.
- `HostPaths` (`hostpaths.go`, made by `OnHost` with the run's context) walks paths of
  the host for one reader: `Follow` and `Glob` take a path of the host and answer in
  paths of the host, split by `Rooted`. Each volume is read through one `Host` for as long as the
  `HostPaths` is used, so a path that stopped answering is waited for once however many
  paths lead through it. A `HostPaths` is for one goroutine. `Trail.OnHost` gives the
  trail of a walk in `Host(root)` in paths of the host, for a reader that walks through
  its own `Files`.
- `Files` (`files.go`, made by `In`) finds and reads the files of one file system for
  one reader. `Find` walks a name once and keeps where it led, a failure as well, and
  names the file by the file itself: on a host by its volume and file number, its
  `identity` (`identity.go`), read at the walk for every name and never kept beyond the
  run. On Unix `lstat` states it; on Windows the path is opened to read it
  (`identity_windows.go`), within the bound as every other read, which is why
  `os.SameFile`, which opens it at the first comparison and without a bound, is not used. A link
  and a hard link are so the file they lead to, known by where the first name that
  reached it led. Files are looked up by their identity, so what a name costs does not
  grow with the files found before it. `Read` reads the file whole within the
  bound, refuses what is no regular file, and fails with `ErrChanged` where the file
  opened is not the one the walk met, or with the reason where the walk could not read
  which file it met. `List` lists a directory for what is sought in it,
  files or directories, and `Search` records the same of one that is not listed. `Walks`
  yields each name asked for and each directory searched (`Walked`)
  with the trail its walk took, as much of it as was walked, the error it ended
  with, and what was sought there, in the order first asked: a check that judges who controls what a reader
  trusted takes the paths from there, so none the reader found is left out.
  `Unfinished` tells a walk that was cut short, by a refusal or a read that failed,
  from one that went as far as there is, which ends where nothing is, at a link to
  nowhere, or at links that lead back to one another. No content is kept, and a
  `Files` is for one goroutine.
- `Files.Glob` (`glob.go`) expands a pattern as glob(3) does: element by
  element, with a name that begins with a period matched only by an element that
  begins with one, and in the order of the whole paths, so `a-b/x` comes before `a/x`.
  An element that begins with a period also reaches the directory itself and the one it
  is in, except on Windows (`listedOfItself`). An element is matched by
  `wildcard.OpenSSH`, since sshd's `Include` is the only pattern a host's files give it;
  the others are written in owatch. A directory that is there and could not be searched is returned as
  an error beside what was matched, where `filepath.Glob` and `fs.Glob` read it as
  holding nothing. A caller passes the errors its program goes on past, as sshd does
  `ErrLoop` before OpenSSH 10.7; a plain name past such a loop is not there to any
  caller. `Matching` is the same for a program that lists a directory and
  compares each name itself, to which a leading period is a character like any other.
  An element with no wildcard matches a link that leads to no file, since glob(3) asks
  what the name is and follows no link. Each directory searched is walked to first, so a
  pattern that goes up after a link is searched where the system
  goes, and a match is named as the pattern is written. Each directory a wildcard is
  matched in and each path the last name is asked for by is among `Walks`, so a check
  judges the places a pattern is looked for in and not only what it matched. `Glob` is
  the same for a caller that keeps no `Files`. `Rooted` is the one place a path of the host
  is split into the root of its volume and the name under it: from the working
  directory where it is not absolute, as written on Unix, and as Windows resolves it
  there (`filepath.Abs`). `HostPath` puts the two together again, as written. On
  Windows `Share` (`share_windows.go`) gives the server and the share a path names, from
  its text alone, with either separator or through a device namespace.
  `FromRoot` and `Below` name what a configuration names, by a path from the root or by
  a name in a directory, with nothing reduced: a reader that used `path.Clean` or
  `path.Join` on such text would name another file where a link comes before two
  periods. A pattern that ends in a slash matches a directory and no file.
- `Cause` (`cause.go`) is why a file system call failed without the call and the path
  the file system put before it, for a message that names the file itself.

### `internal/wildcard`

A pattern in a host's configuration means what the program that reads it takes it for,
and that is not what Go's `path.Match` takes it for: `[!a]` is any character but `a` to
every one of those programs, and an exclamation mark or an `a` to `path.Match`. So a
pattern of a host's is matched by a `Dialect` of this package (`wildcard.go`), and
`path.Match` and `filepath.Match` are not used for one.

| Dialect | Reads | `[^a]` | `[[:alpha:]]` |
|---|---|---|---|
| `OpenSSH` | sshd's `Include`, by OpenSSH's own glob on every platform | `^` or `a` | a letter |
| `Glibc` | `sysctl.d`, by procps and systemd | any but `a` | a letter |
| `FreeBSDKernel` | an interface in a rule of ipfw | any but `a` | no class |

In all three a bracket that is not closed stands for itself, so no pattern is malformed.
`Path` reads a pattern into its elements once, for a caller that matches many names, and
says when nothing could match it. `Match` takes a pattern and one name. A match takes
time at most in the product of the two lengths, however many asterisks there are.

### `internal/treewalk`

`Run` walks the trees under a set of roots with a given number of workers, at least
one, and returns when every directory has been visited or the context is done, in
which case it returns the context's error and the walk is incomplete. The caller
supplies a `Visit`, which reads one `Dir` and returns its subdirectories and a
result, and a collect function, which receives each result. Several visits run at
once, so a `Visit` touches only its arguments, its locals, and state that guards
itself; collect is called by one goroutine at a time, so it may accumulate into
ordinary variables. Results arrive in no particular order. A `Dir` carries `State`,
what its parent decided its contents inherit, since workers reach directories in no
order and cannot rebuild it from the path they took. Several roots share the
workers, so trees bounded apart, as filesystems are, are walked as one.

`RunBounded` is `Run` for reads that may never return. Its caller supplies a `Read`, a
`Visit` that calls `alive` after each answer the filesystem gives it, and a `Bound`: how
long a read may go quiet and what is collected in its place. One goroutine watches the
workers, four times in each bound (`watchChecks`). A read that went quiet is given up
on: its worker is left where it is, another takes its place, and whatever it returns
later is dropped. `Within` (`within.go`) holds one read outside a walk to a bound the
same way, and `ReadBound`, 30 seconds, is the bound owatch gives a filesystem.
`ErrNoAnswer` is the error of a read that went unanswered for it, which the scan and
`fspath.Host` both return.

### `internal/mounttable`

`Read` gives the mounts of the host as the kernel lists them: `/proc/self/mountinfo` on
Linux, `getfsstat` on FreeBSD and OpenBSD, and `getvfsstat` on NetBSD, each asked for what
it already knows, so a server that does not answer holds no reader of the table. An `Entry`
holds what each system states of a mount, and what the mount is judged to be is the
caller's to say. A line of `mountinfo` that cannot be read fails the whole table, since a
mount left out is one its reader would take not to be there.

### `internal/worker`

owatch gives up on a read that does not answer and completes its report, but the read is
still in the kernel. On some filesystems no signal ends it, and a process does not exit
while one of its threads is in it, so owatch would stay after its report. `worker.Run` is
what `Execute` runs everything through. Where the mount table names a filesystem of that
kind, the first process reads nothing of the host: it starts owatch again, as the worker, on
the same input and output, and exits with the status the worker hands it.

| Platform | What starts a worker (`host_*.go`) | Why |
|---|---|---|
| Linux | `fuse`, `fuseblk`, `virtiofs` | A request the server has taken is waited for to its end, past `SIGKILL` |
| FreeBSD | `nfs` | A read takes no signal, unless the mount was made with `intr` or `soft` |
| | `fusefs` | Closing a directory waits for the mount's timeout, a minute unless it was given another |
| | `p9fs` | A request takes no signal for two minutes |
| | `autofs` | It can make an NFS mount after the table was read |
| | A jail shown no mount but its root | An NFS mount in it is not in the table |
| OpenBSD | `nfs`, `fuse` | A read takes no signal |
| NetBSD | `nfs`, `autofs` | As on FreeBSD |
| macOS, Windows | Nothing | A process reading an NFS mount on macOS ends by itself |

Each was seen on the system, but for `virtiofs` and `p9fs`, and `autofs` on NetBSD, which are
read from the kernel's source. A filesystem mounted while owatch runs, other than by `autofs`, is not
covered. Where the table cannot be read, or the worker does not start, the first process does
the work itself, and says so in the second case.

The worker is started with `run-apart` before the arguments, which means something only
with the pipe it is handed as its fourth descriptor; typed at a shell it is an unknown
command. When its work is done it closes its input and output, so that whoever reads them
sees their end, and then writes its status to the pipe. The pipe is closed in every program
the worker runs, so that one left running does not hold it open.

`parent.wait` ends in one of these ways:

| What happens | What the first process does |
|---|---|
| The worker gives its status | Exits with it, and after 2 seconds names on standard error a worker that is still there |
| The worker ends without one | Exits with the worker's own status where that is not 0, ends by the same signal where one ended it, and otherwise exits 1 and says so: never a success |
| `SIGHUP`, `SIGINT`, `SIGQUIT`, or `SIGTERM` arrives | Passes it on and waits up to `treewalk.ReadBound`, then ends by that signal |
| Another arrives a second or more after the first | Passes it on and ends at once. One that comes sooner is the same request, which `timeout` and `sudo` can send to the process and to its group |

A signal owatch was started to ignore stays ignored in both, so `nohup` works. A first
process that is killed leaves a worker that completes its report and ends.

## Imports

These packages sit beneath the rest of owatch. Each imports only the standard
library, `golang.org/x/sys/windows` where a Windows file needs it, and:

| Package | owatch packages it imports |
|---|---|
| `internal/hostcmd` | `internal/winfolder`, on Windows |
| `internal/elevation` | `internal/account`, on Unix; `internal/winfolder`, on Windows |
| `internal/fspath` | `internal/treewalk`, `internal/wildcard` |
| `internal/treewalk` | none |
| `internal/wildcard` | none |
| `internal/mounttable` | `internal/radix`, on Linux |
| `internal/worker` | `internal/mounttable` and `internal/treewalk`, on Linux, FreeBSD, OpenBSD, and NetBSD |

`internal/account` imports `internal/hostcmd`, so `internal/hostcmd` must never import
`internal/account` or `internal/elevation`.

The rest of owatch reaches the host through them. Only `internal/hostcmd` and
`internal/worker` import `os/exec`, and the second starts owatch itself and no program of
the host. A directory that a privileged write lands in or a privileged read
trusts is judged by `internal/elevation`, and a path owatch does not trust is
resolved, compared, created, or opened through `internal/fspath`.

| Symbol | Called from |
|---|---|
| `hostcmd.Run`, `RunProgram`, `Find`, `ExitCode` | `internal/security/checker`, `internal/softwarelist`, `internal/account`, `internal/osfingerprint` |
| `hostcmd.RunWithPath` | `internal/security/checker/firewall_unix.go`, for `ufw`, whose status runs `sysctl` |
| `hostcmd.RunWith` | `internal/security/checker/privilege.go`, which adds `LC_ALL=C` to the environment of `sudo`, which needs it to run and be read; `internal/security/checker/ssh.go`, which asks sshd for its release and whether it accepts a configuration; `internal/bsdfilter/host_bsd.go` |
| `hostcmd.SystemPath` | `internal/security/checker/ssh_windows.go`, for the sshd of Windows, which needs `PATH` and `ProgramData` |
| `elevation.Elevated` | `internal/report/write.go`, `internal/dataset/store`, `internal/dataset/fetch/fetch.go`, `cmd/commands/refresh/refresh.go`, `internal/security/checker/privilege.go` |
| `elevation.AdministratorInEffect` | `internal/sockets/read_linux.go`, `internal/sockets/read_freebsd.go`, `internal/sockets/read_windows.go` |
| `elevation.Unelevated` | `cmd/commands/all.go`, `cmd/commands/security/security.go` |
| `elevation.InvokingOperator` | `internal/report/write.go`, `internal/report/report_unix.go`, `internal/dataset/store/reading.go` |
| `elevation.Exposure` | `internal/report/write.go` |
| `elevation.OpenBeyondAdmins` | `internal/dataset/store/protected.go` |
| `Operator.Owns` | `internal/dataset/store/adopt.go` |
| `fspath.Real`, `Within` | `internal/report`, `internal/security/checker` |
| `fspath.CreateNew` | `internal/report/write.go`, `internal/dataset/store` |
| `fspath.OpenRegular` | `internal/dataset/store` |
| `fspath.Host` | `internal/security/checker` (`directory_linux.go`, `users_linux.go`, `users_freebsd.go`, `permissions_links_linux.go`, `permissions_links_freebsd.go`, `ssh.go`), `internal/osfingerprint` |
| `fspath.In`, `Files` | `internal/security/checker` (`pamstack.go`, `openpam.go`, `krb5conf.go`, `sssdconf.go`, `pamunix_linux.go`, `ssh.go`) |
| `fspath.OnHost`, `HostPaths` | `internal/security/checker` (`directory_linux.go`, `permissions_unix.go`), `internal/softwarelist` (`owners.go`, `softwarelist_linux.go`) |
| `Files.Glob`, `Rooted` | `internal/security/checker/ssh.go`, for sshd's `Include` |
| `fspath.Glob` | `internal/security/checker/pamstack.go`, for the module directories |
| `Files.List`, `Search` | `internal/security/checker` (`pamstack.go`, `openpam.go`, `krb5conf.go`, `sssdconf.go`) |
| `Trail.OnHost` | `internal/security/checker/pathcontrol.go` |
| `fspath.FromRoot`, `Below` | `internal/security/checker` (`pamstack.go`, `openpam.go`, `krb5conf.go`) |
| `fspath.HostPath` | `internal/security/checker` (`pathcontrol.go`, `ssh.go`) |
| `fspath.Share` | `internal/security/checker/shares_network_windows.go` |
| `fspath.Matching` | `internal/security/checker/openpam.go`, `pamunix_linux.go` |
| `wildcard` | `internal/fspath/glob.go`, `internal/security/checker/sysctlconf.go`, `internal/bsdfilter/ipfw.go` |
| `fspath.Cause` | `internal/security/checker`, `internal/osfingerprint/linuxrelease.go` |
| `treewalk.Run` | `internal/security/checker/permissions_windows.go` |
| `treewalk.RunBounded`, `Within`, `ReadBound`, `ErrNoAnswer` | `internal/security/checker/permissions_unix.go`, `scan_apart_unix.go`, `internal/fspath/bounded.go` |

## How data flows through it

A report written with `--report-file` (`report.Write`, `internal/report/write.go`)
resolves its directory with `fspath.Real`, refuses a protected location by
`fspath.Within`, and, when `elevation.Elevated`, refuses a directory
`elevation.Exposure` names and a destination outside the working directory and the
operator's home that `elevation.InvokingOperator` gives, unless
`--allow-elevated-write` is passed. It is then created with `fspath.CreateNew`.

The dataset store opens the protected store when `elevation.Elevated`, judging its
directories with `elevation.OpenBeyondAdmins`, and installs what the operator's own
store holds newer only from files `fspath.OpenRegular` opens and `Operator.Owns`
confirms. `fetch.New` and the refresh planner refuse an elevated process, so a
download never runs with privilege.

A checker or the inventory runs each program through `hostcmd`, by name or by an
absolute path. The permissions check resolves its scan root with `fspath.Real`,
decides which mounts lie beneath that root with `fspath.Within`, and reads
directories through `treewalk.Run` on Windows and `treewalk.RunBounded` on Unix, with
its own number of workers (`scanWorkers`).

## Extending it

- A program: call `hostcmd.RunProgram` or `hostcmd.Find` with its bare name, or
  `hostcmd.Run` with an absolute path for a program in a folder of its own. A
  program that needs an environment variable is run through `hostcmd.RunWith`, with
  the variables it is to have, as `privilege.go` does for `sudo`.
- A Unix platform: add a `hostcmd_<os>.go` that lists only the base system's
  directories, in the order its own shell searches them, and add the platform to
  the build constraints of the `_unix.go` files of `internal/elevation` and
  `internal/fspath`, which name `linux`, `darwin`, `freebsd`, `openbsd`, and
  `netbsd`.
- A rule about a path or a directory's trust: add it to `internal/fspath` or
  `internal/elevation` and call it from every place that needs it, rather than
  writing a second copy where it is first needed.

## Invariants

- No program runs from `PATH`, and none inherits the environment owatch was started
  with.
- A program found by name is in the system's own directories, which only an
  administrator can write.
- Ownership of a directory is judged first, since an owner can rename what is inside
  it whatever its mode says.
- A file is created only where nothing is, and a file trusted for reading is opened
  only when it is a regular file, judged from the open file.
- A link is judged as a link: `CreateNew`, `OpenRegular`, and `OpenBeyondAdmins`
  refuse one, and `Real` resolves one, so a rule about a place judges where it leads.
- A configuration file is known by the file itself and not by its name (`Files`), so
  a file reached under two names is read as one, and a file put in its place after it
  was found is not read as it.
- On Windows, a path is compared without regard to case, and a directory's identity
  comes from Windows rather than from an environment variable.

## Tests

- `internal/hostcmd/hostcmd_test.go` runs its own test binary as the program, through
  a helper argument `TestMain` reads, to show a program gets no environment, that a
  failure carries what it printed to standard error, that a relative path is
  refused, and that `RunProgram`, `ExitCode`, and `Find` behave as described.
  `hostcmd_unix_test.go`, built on every platform but Windows, shows a program a
  signal killed gives no status and says it ran with no environment.
  They also show one that hangs, that waits for another that does, or that prints
  without end held to its limits, and one left running not waited for.
- `internal/worker` runs its own test binary as the first process and as the worker
  (`worker_unix_test.go`): the input, output, arguments, and status that pass between them, a
  worker that stays after its status, one that gives none, and each signal. What a real
  mount does cannot be tested there, and is run on a host of each system.
- `internal/mounttable` tests reading a line of `mountinfo`, and reads the table of the
  host the tests run on.
- `internal/elevation` tests the Unix judgments as functions of owner, group, and
  mode (`TestExposed`, `TestBeyondAdmins`), and `Elevated`, `InvokingOperator`,
  `Operator.Owns`, `Exposure`, and `OpenBeyondAdmins` on the platform the tests run
  on (`elevation_unix_test.go`, `elevation_windows_test.go`, the latter with
  `AdministratorInEffect`), and what the notice says and when (`notice_test.go`).
- `internal/fspath` tests that `CreateNew` refuses an existing file and a link and
  keeps its mode, that `OpenRegular` refuses a link, a directory, and a FIFO, that `openTarget`
  follows a link to a file and refuses the other two, that `Host` reads a regular file
  within its limit and refuses what is none (`host_test.go`, `host_unix_test.go`), that
  `Follow` leads where each system leads and names a link to nowhere and a loop
  (`walk_test.go`, `walk_windows_test.go`), that a read that does not answer is given
  up on at the bound, refused with every name under it from then on, and its file closed
  without being waited for, while other names are read (`bounded_test.go`), that `Files` knows a file by each of its
  names, walks a name once, lists a directory where a link to it leads, and refuses a
  file replaced since it was found, by whichever name it was found
  (`files_test.go`), that an identity is one for two names where `os.SameFile` says they
  are one file (`identity_test.go`, `identity_windows_test.go`), that
  `Glob` matches as glob(3) does, orders whole paths, records where it looked, reports a directory it could not search, and passes over a loop only when told to
  (`glob_test.go`, `glob_unix_test.go`), what `Cause` returns, that
  `Real` resolves links and keeps the system's reason, and that `Within` compares on
  boundaries and, on Windows, without case.
- `internal/wildcard/wildcard_test.go` compares each dialect with what its program
  matched, asked of the program itself.
- `internal/treewalk/treewalk_test.go` walks several roots and none, and shows a quiet
  read given up on, one that answers left alone, a late read dropped, and a walk that
  ends with its context while a read waits. `within_test.go` shows the same of `Within`.
