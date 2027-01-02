# The command tree and delivery

[README](../../README.md) · [Contributing](../CONTRIBUTING.md) · [All developer guides](../CONTRIBUTING.md#developer-guides)

`owatch` is a tree of cobra commands. A command reads its flags, asks what it must
before it starts, collects, and hands its report to delivery, which shows it in the
results browser, prints it, or writes it to a file. This document covers how the tree is
built, how a command line is read, how `owatch all` runs its modules and ties their
reports together, how `owatch browse` reads a saved report, and what delivery does with
one.

The commands own composition. What a module reports and how it words it belongs to the
module: [Host identity, inventory, and sockets](host_identity_inventory_and_sockets.md),
[The audit](audit.md), which describes the audit command as well, and
[Matching](matching.md). Which modules and checks a run selects, and how a report file
is named and guarded, is in [Selection and report files](selection_and_report_files.md);
what the browser draws, in [Rendering and the results
browser](rendering_and_the_results_browser.md); how a dataset is fetched, stored, and
judged missing, in [Datasets and the store](datasets_and_the_store.md); and what `owatch
notices` prints, in [Notices](notices.md).

## The packages

| Package | Files | Owns |
|---|---|---|
| `cmd/owatch` | `main.go` | The entry point, which calls `Execute` |
| | `network_test.go` | The test that holds every network connection to one package |
| | `notices_test.go` | The test that holds the notices to what is linked, which [Notices](notices.md) describes |
| `cmd/commands` | `doc.go` | The package's comment |
| | `root.go` | `newRootCmd`, where every command is attached, `Execute`, `runRoot`, and `reportError` |
| | `all.go` | `owatch all`: `allCmd`, `inventoryModules`, the run, `ScanResult`, the projection `allResult`, `allReport`, and the text |
| | `inventory.go` | `standaloneModule`, `newInventoryCmd`, and `newModuleCmd`, which build a command that runs one module |
| | `osinfo.go`, `software.go`, `listeners.go` | The help of each such command |
| | `browse.go` | `owatch browse`: finding, reading, and decoding a saved report |
| | `data.go`, `data_refresh.go` | `owatch data` and its four subcommands, over `dataCmd` |
| | `refresh_browser.go` | The refresh behind `r`, which [Rendering and the results browser](rendering_and_the_results_browser.md) describes |
| | `version.go`, `notices.go` | `Version` and `owatch version`, and `owatch notices` |
| `cmd/commands/cliargs` | `cliargs.go` | `NameList`, `Rejoin`, `Timeout`, `None`, `One`, `Parent`, and `PointToHelp` |
| `cmd/commands/delivery` | `delivery.go` | `Report`, `Browsable`, `Flags` with `Bind`, `Resolve`, and `Deliver`, `Render`, `Encode`, and `Browse` |
| | `format.go` | `Format`, the table `formats`, and what derives from it |
| `cmd/commands/delivery/deliverytest` | `deliverytest.go` | `ReportFile`, which tests save a report with |

The package in `cmd/commands` is named `cmd`. The audit command is in
`cmd/commands/security`, and `cmd/commands/held`, `matching`, and `refresh` hold what
several commands share of the datasets.

## The tree

`newRootCmd` is the one place a command under `owatch` is attached; one not listed there
cannot be reached. `dataCommand` attaches the four under `owatch data`. The root sets
`SilenceUsage` and `SilenceErrors`, so a failed command prints its error alone, once.
`owatch` and `owatch data` only hold other commands, which `cliargs.Parent` makes of
them: with none named they print their help and the command to start with, and a word
that names none is refused with the names near it. `helpLayout` has every command's help
give its usage, examples, and flags before its details. Cobra adds `help` and `completion`, and `owatch --version`, or
`-V`, prints what `owatch version` does.

`Execute` is the binary's one exit. It hands `runRoot` to `worker.Run`, which runs it in
this process, or in a second one where a mounted filesystem could keep this one from
exiting ([Host access](host_access.md#internalworker)). `runRoot` passes the command line
through `cliargs.Rejoin`, runs the tree, and on an error writes it to standard error through
`reportError` and returns 1. An error may quote a file, a server, or the host, so `reportError` writes it
through `render.HostLines`.

`Version` is `dev` unless the build sets it with `-ldflags`, as the Makefile's `build`
and a release's `.goreleaser.yaml` do.

Each command is built by a function that returns a new `*cobra.Command` over state of
its own: `allCmd`, `browseCmd`, `dataCmd`, or variables of the function. Cobra binds the
flags into that state, so nothing about a run is held in a package variable and a test
builds a command as `Execute` does.

## Reading a command line

`cliargs` stands apart from `cmd/commands` because `cmd/commands/security` needs it and
`cmd/commands` imports `security`.

`NameList` defines a flag that takes a list of names and records the names it accepts,
in an annotation of the flag. `Rejoin` reads the annotation before cobra parses
anything. A shell splits `ssh, users` at the space, and one that reads a list as an
array splits `ssh,users` at the comma, which would leave `users` an argument. A word
goes back into the list it directly follows where the list ends in a comma, or where
every name in the word is one the flag accepts and the word is not a path that exists. A
word that starts with `-`, and everything after `--`, stays where it is.

`Timeout` defines `--timeout` for `owatch all` and `owatch audit`. A duration that is
not greater than zero is refused as the line is read, since a run under a deadline
already passed would report every part of itself as interrupted.

`None` is the argument rule of each command that takes no argument. It calls a stray
word an argument, where cobra would call it an unknown command, and leaves cobra's
answer to a command with subcommands. `owatch browse` takes at most one argument,
`owatch data import` and `owatch data remove` exactly one, and `owatch audit` the path
after a bare `--fperms`.

## `owatch all`

`runAllScans` runs in this order:

1. The flags are validated: the output flags by `Flags.Resolve`, `--skip-modules` by
   `resolveSkipModules`, and the audit's by `AuditFlags.Resolve`.
2. `buildAllMask` composes what runs, and a run with every module skipped is refused.
3. `held.Run.Ask` names each dataset the run would read and cannot, and at a terminal
   asks whether to go on without them.
4. `ConfirmFullScan` asks, at a terminal and without `--yes`, before a permissions check
   of the whole filesystem.
5. The modules run under one deadline, inside `tui.Run`, which shows their progress at a
   terminal and nothing anywhere else.
6. The report is delivered.
7. A run interrupted or out of time returns an error after its report was delivered,
   which names what to skip where a module or a check did not finish.

`inventoryModules` lists the modules that enumerate facts of the host, in the order they
run: the OS fingerprint, the software inventory, and the sockets. Each `inventory` entry
holds the module's name, its bit, its label on the display, the function that runs it,
and the datasets it reads. `all` selects, skips, asks for, shows, and runs a module from
its entry, and the command that runs it alone is built from the same one.

`runModules` runs each in turn, then the match of what they collected, then the audit.
It reads the inventory once, through `ScanResult.installed`, and gives the audit the
host and the sockets the modules read; the audit reads for itself what a skipped or
failed module did not give it. `held.Run.Ask` has fingerprinted the host before that, to
know which datasets apply to it. All of it reads datasets through one `held.Run`, which
opens the store once. The match needs the fingerprint or the inventory to have run to
its end. The audit runs last, since it reads what they collected, and `nameSnapFiles`
then names on the match the packages that install the files inside snaps its conditions
rest on.

Every module leaves a `moduleRun` in `ScanResult.Modules`, whether it ran, was skipped,
failed, or does not apply to the platform, so a module is never missing without a
reason. The match alone leaves no row where there was nothing to match. An inventory
module and the match are `informational`, since they judge nothing, and the audit's row
takes its result from its checks. A module that fails does not stop the run: its error
is in its row and in `Errors`, the others run, and the command exits 0.

### The projection

`toAllResult` turns a `ScanResult` into `allResult`, which is what JSON and YAML encode,
what the text and the browser are built from, and what `owatch browse` reads back. Each
module's part is that module's own view, held whole, and `all` adds only what is of the
run: its time, its duration, the module rows, what an elevated run did with the
operator's datasets, the notice of a run that was not elevated, and the errors.
`ScanResult.stateElevation` sets that notice only where the result holds the sockets or an
audit. Two things are composed there. The audit's view
leaves out its host where the report has a system section, so the host is stated once,
and `allResult.associated` ties the audit's conditions to the match's vulnerabilities
through `association.Associate`.

`writeAllText` writes the notice, then the module rows, each that failed, was skipped, or does not apply
with its reason (`moduleRun.outcome`), and then each part under a heading, by that
part's own writer. A report whose rows name one module, the match aside, is one
module's: `writeSingleModuleText` writes it with no heading of `all` around it.

## The commands that run one module

`newModuleCmd` builds `owatch osinfo`, `owatch software`, `owatch listeners`, and
`owatch data status`. `newInventoryCmd` finds the module's entry in `inventoryModules`
by the command's name, and panics when the tree is built for a name that has none. The
command asks about the datasets it reads as `all` does, collects, matches a fingerprint
or an inventory it collected, and delivers an `allReport` that holds the one module. So
its file is an `all` report, and `owatch browse` opens it with nothing particular to it.

It differs from `all` in three ways. It shows no progress and has no `--timeout`. It has
no `--yes`, since only the audit has a scan to confirm. And a module that fails is the
command's error, with no report, since it was all the command was asked for. A module
that does not apply to the platform is still a report, whose row says so in every
format; `writeNoData` writes the row as its text.

## `owatch browse`

`browseCmd.runE` judges `--input-format` and `--output`, refuses to go on with no
terminal, and then finds the file: the one named, or the newest by its time of change
among the `owatch-*.json` and `owatch-*.yaml` files of the current directory. The format
is `--input-format`, or the one the file's extension names. Only JSON and YAML are read,
since a text report does not hold the whole of one. A file larger than `maxReportBytes`,
512 MiB, is refused, judged by what is read and not by the size the file states.

`readSaved` decodes the file as `allResult`. One that names no modules is decoded again
as an `audit.View`, which is what `owatch audit` saves. `savedReport.isAll` and
`readable` then judge it: a report is one this version can read where every check and
condition of its audit states its result, and a file that is neither kind is refused by
name. The full report under `t` is rendered from the decoded projection in the format
`--output` names, by the same `delivery.Render` a live run uses.

## `owatch data`

`dataCmd` holds what the four subcommands read from the host, so a test gives each its
own. `hostData` takes it from `refresh.OnHost`, so `owatch data refresh` and `r` in the
browser refresh through one fetcher, one store, and one check of elevation.

- `status` is built by `newModuleCmd` over a module `all` does not run, and delivered as
  any module's report is.
- `import` installs the datasets of a directory, and prints a line for each. It fails
  where the directory holds none, or where one was refused or could not be installed.
- `refresh` plans, asks, fetches, and prints a line for each. `--for` names another host
  by its target and needs `--to`, the directory its datasets are written to. It fails
  where a dataset was not refreshed, one declined among them, or where no connection
  could be made.
- `remove` deletes one dataset. It asks first, and with no one at a terminal refuses
  without `--yes`.

## Delivery

A command's report implements `delivery.Report`: `View` is the value JSON and YAML
encode, and `WriteText` writes the text. One the browser can show implements `Browsable`
as well, whose `Browse` is given the full report as text.

`Bind` defines the flags every command that delivers a report shares, and `Resolve`
settles them before anything runs, so a wrong one is refused before a scan and not after
it. The format is `--output` where it was given, and otherwise JSON for a report file
and text for anything else. The directory of `--report-file` is judged then by
`report.ValidateDir`, as the write judges it again at the end, so a run does not lose
its report to a directory it may not write.

`Deliver` renders the report first, in the format settled, and then sends it to one
place:

| Where | When |
|---|---|
| A report file | `--report-file` was given |
| The results browser | It was not, nor `--plain`, and standard input and output are both a terminal |
| Standard output | Otherwise |

So `--output` does not choose the place: in the browser it is the format of the full
report under `t`. A report printed or written ends in a newline whichever encoder made
it. A report that cannot be printed is an error, and so is a line naming a saved file
that cannot be, which says that the file was saved and where.

`Render` is the one place a report is turned into bytes, for a live run, a saved report,
and one a refresh matched again. `Encode` is the one place a report's JSON and YAML are
made. `formats` is the one table of formats, with each one's extension and whether it
holds the whole report, and `ParseFormat`, the lists of names in the help, and the
reading of a file's extension derive from it.

## Exit codes and output

A command exits 0 or 1. It exits 0 where it did what was asked, whatever a report found:
no finding changes the exit. Answered no, the questions about the filesystem scan and
about deleting a dataset end with 0, since nothing went wrong; the one about missing
datasets ends with 1, since what to fetch is then the error, and so does a refresh with
a large dataset declined, since it was not refreshed. A run interrupted at its display
or out of time exits 1 after its report.

Standard output holds the report, or what a command was asked to print. At a terminal
`owatch all` and `owatch audit` draw their progress there first, with `--plain` and
`--report-file` as without. Questions, what a run goes without, the audit's verbose
lines, and errors go to standard error, so a report can be redirected or piped. `owatch
data import` and `owatch data refresh` print their progress and outcomes to standard
output, since those are what they have to say.

## Opening a connection

owatch opens a network connection only to fetch datasets.
`TestNoCommandOpensANetworkConnection` parses every Go file of the module that is not a
test and fails where one imports a package that connects, or names a function that
dials, listens, or resolves. `internal/dataset/fetch/fetch.go` alone may, and
`cmd/commands/refresh/refresh.go` alone may import that package, with the stand-in the
tests use, which may name only two of its types. It is a property of the source, so it
holds for every command, and a new one needs nothing to be held to it. The modules
owatch depends on are not read.

## Imports

- `cmd/owatch` imports `cmd/commands` alone.
- `cmd/commands` imports every package under it but the test helpers. None of them
  imports it.
- `cmd/commands/security` imports `cliargs`, `delivery`, `held`, `matching`, and
  `refresh`. None of those imports it.
- `cmd/commands/cliargs` imports nothing else of owatch.
- `cmd/commands/delivery` imports `internal/render`, `internal/report`,
  `internal/selection`, and `internal/tui`. It knows no command and no module.
- No package under `internal` imports one under `cmd`.

## How data flows through it

`Execute` rejoins the command line and cobra finds the command and parses its flags. The
command validates them, asks its questions on standard error, and collects into a
`ScanResult`, or for `owatch audit` an `audit.Result`. It wraps that in its report and
calls `Flags.Deliver` with the mask of what ran, which names a report file. Delivery
renders the projection or the text and opens the browser, prints, or writes. An error on
the way returns through cobra to `runRoot`, which writes it and returns the status 1.

## Extending it

A new command is a function that returns a `*cobra.Command`, attached in `newRootCmd`,
or in `dataCommand` under `owatch data`. It states `Args`: `cliargs.None`, `cliargs.One`,
or its own rule, the last two with its path in `takesArguments` in `root_test.go`. A
refused flag or argument ends with the help to run, which `cliargs.PointToHelp` gives
every command under the root. A command that only holds others is given to
`cliargs.Parent`. It returns its errors and does
not print them, writes what it prints through `OutOrStdout` and returns that failure,
and asks on standard error through `render.Confirm`, only at a terminal.

A command that delivers a report calls `delivery.Bind` as it is built and
`Flags.Resolve` before it collects, gives `Deliver` a type with `View` and `WriteText`,
and adds `Browse` for the browser. A new module of `all` is described in [Selection and
report files](selection_and_report_files.md#extending-it).

A new format is a constant and a row of `formats`, and a case in `Render` and, where it
is structured, in `Encode`. One that holds the whole report needs a case in
`decodeSaved`, so `owatch browse` can read it. A format with no case fails when it is
asked for.

A new list flag is defined with `NameList`, or a name a shell splits off it is refused
as an argument.

## Invariants

- Every command under `owatch` is attached in `newRootCmd`, and every error a command
  returns is written once, by `reportError`.
- A flag is refused before a question is asked, and a question is asked before anything
  is collected but the fingerprint that says which datasets apply.
- An inventory module `all` runs is defined once, in `inventoryModules`; the audit and
  the match are not among them.
- Every module of a run has a row, with a reason unless it passed or failed, and the
  match has one where there was something to match.
- `all` holds each module's view whole and computes nothing of a module's own.
- JSON, YAML, the text, and the browser are built from one projection, and a saved
  report is read back into it.
- A report goes to one place, one that could not be written is an error, and a directory
  it may not be written to is refused before the run.
- Redirected or piped, the standard output of a command that delivers a report holds the
  report, or the line that names its file, and nothing else.
- No finding changes the exit code.
- Only the dataset fetcher opens a connection.

## Tests

| Tests | Show |
|---|---|
| `cmd/owatch/network_test.go` | No file but the fetcher's connecting, and each package excepted as offline built from none that connects |
| `cmd/commands/root_test.go` | Every command refusing a stray argument, what a refused command line says to run, help that gives usage before details, an error that cannot act on the terminal, and `version` and `notices` failing when their output is lost |
| `cmd/commands/cliargs/cliargs_test.go` | Words put back into a list or left as arguments, the time refused, and the wording of a stray argument |
| `cmd/commands/inventory_test.go` | The modules agreeing with the registry and with their commands, and `all` skipping what is named and refusing to run nothing |
| `cmd/commands/ask_test.go` | A module's command asking about missing datasets, none of them taking `--yes`, and what `all` reads |
| `cmd/commands/exploited_test.go`, `matching_test.go`, `snapfiles_test.go` | What `all` composes of its modules, the match, and the audit |
| `cmd/commands/savedreport_test.go`, `listeners_test.go`, `hostscore_test.go` | A saved report holding the whole projection and showing what the run showed, and the text saying why a module has no data |
| `cmd/commands/elevation_test.go` | Which results state that their run was not elevated, and the notice in each report's text, browser, and saved file |
| `cmd/commands/data_test.go`, `data_refresh_test.go` | The four `owatch data` commands |
| `cmd/commands/delivery/delivery_test.go` | The payload in each format, what the encodings escape, a report or its line that cannot be printed, a report file's directory judged as the flags are read, and a browser closed by a `Leave` |

How `owatch browse` finds the newest report, refuses a file by its size, and settles its
format has no test.
