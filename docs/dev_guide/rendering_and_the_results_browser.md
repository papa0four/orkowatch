# Rendering and the results browser

[README](../../README.md) · [Contributing](../CONTRIBUTING.md) · [All developer guides](../CONTRIBUTING.md#developer-guides)

A report reaches its reader in three forms: JSON or YAML, which the encoders write;
text, which each package that owns data writes of its own; and the results browser,
which shows a finished report as tabs of records. This document covers what the last two
share, the browser, the live progress of a scan, and the refresh `r` runs from the
browser.

`internal/render` makes text from the host safe to print and words counts and lists.
`internal/tone` is the palette the terminal views color a meaning with. `internal/tui`
draws the live progress and the browser, and holds no projection of an audit, a match,
or a dataset. `cmd/commands/refresh` plans and fetches what `r` refreshes, and
`cmd/commands/security` and `cmd/commands` build what the browser shows and match a
report again.

This subsystem does not decide what a report holds or word a module's text: the document
of each module describes its projection and its text. How a command chooses between the
browser, standard output, and a file is in [The command tree and
delivery](command_tree_and_delivery.md). The plan and the fetch of the datasets are in
[Datasets and the store](datasets_and_the_store.md), and the match in
[Matching](matching.md).

## The packages

| Package | Files | Owns |
|---|---|---|
| `internal/render` | `errwriter.go` | `ErrWriter`, through which a text report is written and escaped |
| | `evidence.go` | `HostText`, `HostLines`, and `EvidenceText` |
| | `count.go`, `list.go` | `Count` and `List` |
| | `confirm.go` | `Confirm` |
| | `tty.go` | `AtTerminal`, `StdoutIsTerminal`, `StdoutWidth`, and `StdoutColors` |
| `internal/tone` | `tone.go` | `Tone`, the tones and their colors, `ForSeverity`, and `ForResult` |
| `internal/tui` | `tui.go` | `Run`, `Options`, `Task`, `Outcome`, `Finding`, `Reporter`, `Ending`, and the plain progress lines |
| | `model.go` | The live progress display, and `truncate` |
| | `browser.go` | `Report`, `SummaryLine`, `Browse`, `FoldHelp`, the browser's state, its keys, its layout, the left pane, the banner, and the footer |
| | `tabs.go` | `Tab`, `Switch`, `Filter`, `Record`, `ReferenceGroup`, `Reference`, `Line`, `Span`, the tab identifiers and their keys, and the list and detail of a tab |
| | `references.go` | `Report.Check`, the detail's reference cursor, following a reference, and going back |
| | `refresh.go` | `Refresher`, `Leave`, `SizingDatasets`, and the browser's side of a refresh |
| | `safe.go` | The `safe` methods, which make a report, the options of a run, and an outcome safe to draw |
| | `theme.go` | The colors of the frame |
| `cmd/commands/refresh` | `refresh.go` | `Planner`, `Plan`, `Fetcher`, `OnHost`, `ErrElevated`, `NoNetwork`, and `PrintOutcomes` |
| | `browser.go` | `Browser`, the `Refresher` every command offers, `Help`, and `lineWriter` |
| `cmd/commands/security` | `browse.go` | `BrowserSource`, `BrowserReport`, the order of the tabs, the System, Sockets, Datasets, and ATT&CK tabs, and the summary |
| | `findings.go`, `software.go`, `vulnerabilities.go` | The tab each is named for |
| | `rematch.go` | `Matched` and `Matched.Again`, `auditRun`, and `AuditBrowserReport` |
| | `progress.go` | `CheckTasks` and `Observe`, which report the audit's checks to the display, and `ConfirmFullScan` with `ErrScanDeclined` |
| `cmd/commands` | `refresh_browser.go` | `allRun`, and the refresh of a live and of a saved report |
| | `browse.go` | `owatch browse`: the file read, and the browser's report built from it |

## Text made safe

A file name, a process name, or a field of a saved report may hold a newline or a
terminal escape sequence. Written as it is, it would forge a line of the report or act
on the operator's terminal.

`HostText` returns text that takes one line. Text of printable characters alone is
returned unchanged, backslashes included, so a Windows path reads as it is written.
Anything else comes back as a quoted Go string literal. Text that opens with a quote is
quoted as well, so it cannot pass for the escaped form of something else.

`HostLines` keeps the line breaks of text of several lines, written as newlines, and
quotes each line that is not printable. It is for composed text that may hold what
`HostText` already quoted, so a line that opens with a quote is left as it is, and text
it gave is returned unchanged. A command's error is written through it, as is the text a
`Leave` holds.

`ErrWriter` is how a text report is written. `Printf` passes every argument that is
text, which is a string, a type of string kind, a `Stringer`, or an error, through
`HostText`, so a renderer cannot forget to. The format string is the renderer's own and
is not escaped, and an argument of any other kind is written as `fmt` writes it: a slice
of strings is not escaped, so a renderer joins it first. `Write` does not escape; it is
for a tabwriter over it whose cells are already escaped, as `writeRow` escapes those of
the sockets' tables. After the first failed write nothing more is written, and `Err`
returns that failure once at the end.

`EvidenceText` renders one evidence entry as its subject and its facts, and the text
report and the browser both call it.

## Counts, lists, and questions

`Count` writes a number and its noun in the form that agrees with it, and `List` joins
items with the serial comma. `Confirm` writes a question and `[y/N]`, and takes only `y`
or `yes`, in either case, as yes: an empty answer, at a newline or the end of the input,
is no. It does not escape its question, so a caller that puts a dataset's or a host's
text in one passes it through `HostText`.

`AtTerminal` reports whether standard input and output are both a terminal. The live
progress, the browser, and a question each need both, since each reads keys.
`StdoutIsTerminal` is enough for output that is only written, as the progress of a
dataset's download is. Both ask the terminal driver and not whether the file is a
character device, because the null device is one.

## Tones

A `Tone` is a meaning and not a color name: `KnownExploited`, `Critical`, `High`,
`Medium`, `Low`, `Negligible`, `None`, `Error`, and `Plain`, which is no meaning and the
terminal's own color. `ForSeverity` takes the words of both severity scales, a finding's
and a vulnerability's, without case, and gives `Plain` for a word it does not know, so
an unstated severity is not drawn as a clean one. `ForResult` gives `None` for a pass,
`Error` for a check that errored or whose outcome is unknown, and `Plain` otherwise,
since a failure takes its tone from the severity of what it found. Known exploitation,
critical, and error are drawn bold.

The frame's own colors, in `theme.go`, are none of the palette's, so nothing in the
frame reads as a severity in 24-bit or 256 colors; a terminal of 16 draws some of the
two alike. Bubble Tea converts what it draws to the colors the terminal shows, and the
dataset progress, which is colored outside it, writes through a `colorprofile.Writer`
for the profile `StdoutColors` gives, so `NO_COLOR` and a terminal of fewer colors hold
for both. A text report is never colored: no text renderer uses `tone`.

## The live progress

`tui.Run` calls the work it is given and shows its progress until it returns. `owatch
all` and `owatch audit` run through it; a command that runs one module, and `owatch data
status`, collect without it and show no progress. The work reports through a `Reporter`:
`Start`, `Progress` with a short note, and `Finish` with an `Outcome`. It knows nothing
of the display. At a terminal the methods may be called from several goroutines, since
each only sends a message to the display's event loop; without one, `Start` writes to
`Lines`, which must then take writes from each.

With `Options.Interactive` set, each `Task` has a row: waiting, running, finished with
its result or its count of findings in the tone of the worst, or skipped. `Verbose` adds
a feed of the ten most recent findings. Without `Interactive`, `Lines` gets one plain
line for each task as it starts and one for each skipped, or nothing where `Lines` is
nil. `owatch audit` sets `Lines` to standard error, so standard output holds the report
alone, for a verbose run whose report is not going to a file; `owatch all` never sets
it.

`Run` returns how the work ended: `Finished`, `TimedOut` where the deadline of its
context cut it short, or `Interrupted` where its context was canceled first. `ended`
reads it from the context the work ran under, the moment the work returns, so the time
the operator then spends in the browser is not counted against the deadline and a key
pressed later changes nothing. `ctrl+c` cancels the context and the display stays until
the work has returned; a SIGINT or SIGTERM ends the display, and `Run` then cancels the
context and waits, during which no further signal is caught. Either way nothing runs on
behind it, and the command delivers what was finished and then fails, saying the results
are incomplete. Without the display no signal is caught, so one ends the process at once
with no report. A finished run is held for up to `settleLimit` from its start for the
terminal's replies to what the display asked it, which would otherwise be left for the
shell to print.

## What the browser is given

A `Report` holds the banner's title, host, and time, the `Notice` drawn under the banner,
empty for none, the summary's lines, the tabs, the
tab to open on, the full report as text, and the `Refresher` behind `r`, nil for a
report that offers none.

A `Tab` holds records, or a `Note` that says why it has none, and never both. Its
identifier fixes its key: `f` Findings, `o` System, `s` Software, `v` Vulnerabilities,
`l` Sockets, `m` MITRE ATT&CK, and `d` Datasets. `Filters` are the groups the left pane
narrows it by, `Switch` a key that moves one of them between two options, `Alert` the
band drawn in the known-exploited tone, and `Attention` that its name is drawn as a
notice.

A `Record` is one row and its detail:

- `Title` and `Subtitle`, or `Row` in place of both, are its line of the list, and
  `Heading` a line above the title in the detail.
- `Fields` are its detail. A field has a `Value`, wrapped to the pane, or `Lines`, shown
  as they are. `Folds` marks a value that may run long.
- `Filters` is, for each filter of the tab in order, the options the record falls under.
- `Band` heads the part of the list it is in. A tab gives the records of a band
  together.
- `Key` names it within its tab, and `References` lead to records of other tabs by tab
  and key alone.

`Line` is text in spans, each with a tone, so only the words that carry a meaning are
colored.

`Report.Check` refuses what the browser cannot show whole: no tab; a tab with neither
records nor a note, or with both; two tabs of one identifier; two records of one key in
a tab; a reference to a tab or key the report does not hold; and a record with a key
that no option of one of its tab's filters would show. `Browse` asks it before opening,
and a refresh asks it before replacing the report.

A report, the options of a run, and an outcome pass through the `safe` methods as they
are taken, and a task's note and what a refresh plans, tells, and fails with through the
same functions of `render`, so a caller hands over text as it holds it. The text of a
`Leave` is made safe by delivery, which prints it. A field's value, a tab's note, the
full report, a task's reason, and why a refresh failed keep their lines; everything else
is one line. Names matched against each other, as a filter's options and a record's, go
through the same function and still match.

## Drawing it

The browser is a Bubble Tea model over the alternate screen. Under the banner comes the
report's notice, where it has one, wrapped to at most 3 lines. A window too short for it,
the list, and a line of detail leaves it out. Under those, the left
pane lists the sources, then the filters of the active tab with how many records of the
whole tab fall under each option, then on the Findings tab the summary. The main pane
holds the search line, the list, and the detail. A window narrower than 67 columns,
which are the left pane, its rule, and 40 beside them, leaves the left pane out, and a
tab bar stands in for the list of sources.

A tab of one record or none has nothing to choose between, so its detail takes the whole
main pane. The System tab is one such record.

Every line drawn is cut or wrapped to the window, and the frame to its height, because a
line the terminal wraps would scroll the screen and tear the display. The frame is never
shorter than 4 lines, or 5 with the tab bar.

Each tab has a `recordPane`, reached through a pointer, so its filters, cursor, and
scroll survive the copies Bubble Tea makes of the model. Each keeps its own search while
another tab is shown. A search is matched, without case, against everything a record
shows but its `Row`: its heading, title, subtitle, fields, and references.

A field of `Lines` past the first 500 is shown by those, and a value marked `Folds` that
is drawn on more than 6 lines by those, until `x` asks for the whole. While a search is
kept, a field of `Lines` lists only the lines that match, and a value that holds the
text is shown whole. `FoldHelp` states the folding, from the same constants, for the
help of each command whose browser shows findings or vulnerabilities.

## Keys

`onKey` routes a key, in this order: to a refresh under way, to the screen of one that
failed, which it only leaves, to the search while it is typed, to quit, to the full
report while it is shown, to the keys that act from any pane, and last to the pane with
the keyboard.

| Key | Does |
|---|---|
| A tab's letter, a digit, `[`, `]` | Opens that source, the source of that number, the one before, or the next |
| `tab`, `shift+tab` | Moves the keyboard to the next of the sources, the filters, the list, and the detail, or the one before, passing over the filters of a source that has none |
| Up, down, `pgup`, `pgdown`, `home`, `end` | Move through what has the keyboard; on the sources, the one the cursor comes to is opened |
| `enter` | On the sources, goes into the open one; on the filters, applies one and goes to the list; in the list, goes to the detail; in the detail, follows the reference under the cursor |
| `esc` | In the list or left pane, clears a kept search; in the list with none, goes to the left pane where it is shown, to the row its cursor was left on; in the detail, goes to the list |
| `/` | Searches the active tab, where it has a list |
| `backspace` | Goes back to where the last reference was followed from |
| `x` | Shows whole every field of the record that is shown in part, or the part again |
| `a` | On Findings, switches between what needs attention and every rule; on Software, where a match judged packages, between all and the affected |
| `t` | Shows the full report, in the format `--output` named; `t` or `esc` returns |
| `r` | Refreshes, where the report offers it |
| `q`, `ctrl+c` | Quits; `q` is text while a search is typed, while a refresh asks either cancels it, and on the screen of one that failed either only returns to the results |

`help` lists what the footer offers: keys that do something where the keyboard is, as
the pane stands. `motion` offers scroll and pan only where the text is larger than its
pane, a list offers move only where it has more than one record, and the filters where
they have more than one option or the left pane more lines than it shows. The sources
name the way to the filters first, so a narrow window keeps it. `helpView` drops, in a window
too narrow for all, those before the last from the end backward, so quit stays in any
window it fits. `TestFooterOffersOnlyKeysThatAct` holds the footer to this by pressing
each key it offers, with content larger and smaller than its pane. The footer does not
name every key that acts: `home`, `end`, `space`, `shift+tab`, the letters and digits of
the sources, `ctrl+c`, the page keys in the left pane, and, on a tab shown whole, `tab`
and `esc` are left out.

The left pane is two stops of the keyboard, `focusSources` and `focusFilters`, over one
cursor, `filterCursor`. On the sources the cursor is always on the open one, since a
source opens and draws in about a millisecond however many records it holds. The filters
need a stop of their own because they belong to the open source: a cursor that opened
each source on its way down could reach the filters of the last one alone.

Up and down move the detail's cursor to the next reference where a step reaches it and
scroll otherwise, so the text between references comes into view. The cursor is always
on a reference in view or on none, so `enter` never follows one off the screen.

`follow` opens the record a reference leads to, with the keyboard in its detail. A
filter that hides the record is set to one that shows it, and a search that hides it is
cleared; those that show it are left alone. It keeps the place it left, and `back`
returns there: the tab, the record, shown whole where it was, the reference, and the
line.

## What each command shows

`BrowserReport` builds the browser's report for every command from a `BrowserSource`,
which holds the projections a saved report carries. A live run and a saved file go
through the same source, `AuditSource` for an audit report and `allSource` for every
other, so the two open alike. The tabs, in order:

| Tab | Offered | Holds |
|---|---|---|
| Findings | Unless the audit ran and evaluated nothing | A record for each rule the audit evaluated, without a finding below `--min-severity`, and each check with none |
| System | Always | The fingerprint, as one record |
| Software | Always | A record for each installed package but those that install a kernel or FreeBSD's base system, which the System tab states |
| Vulnerabilities | Where the report holds a match, made or not | A record for each vulnerability of each affected package, and each that could not be judged, after one that says why where only the snaps' packages were matched |
| Sockets | Always | A record for each socket, after one that names the kinds the platform does not read, where there are any |
| Datasets | From `owatch data status`, or where an elevated run did something with the operator's datasets | What the run did, where it did anything, then a record for each dataset that applies to the host, held or not, and each other the store holds |
| MITRE ATT&CK | Where a finding makes a technique available | A record for each technique, with the findings behind it |

Findings, System, Software, and Sockets that the run did not collect have their tab with
the reason as its note, from how the run recorded the module or, where it recorded none,
naming the command that collects it. `landingTab` opens the browser on the findings
where the audit was selected, and otherwise on the first module that was.

**Findings.** The list names a rule by its finding's title where it failed with one, and
by its key otherwise, and a check with no rule by its name. The tab opens on what needs
attention: a finding, a rule that errored or whose outcome is unknown, and a rule that
lists vulnerabilities in what it rests on, whatever it concluded. It filters by severity
and by check as well. The detail states what was found, what triggered it, its weakness
and scores, the registry's text, its techniques, what it rests on, and its evidence. Its
vulnerabilities are references where the report holds a match that was made and a field
otherwise, as in the audit's own report.

**Vulnerabilities.** The list is in a band for each `vulnmatch.Certainty`, named by
`bandOf`, and where the catalog of known-exploited vulnerabilities was read, those it
lists come first in bands of their own, the confirmed in the known-exploited tone. The
tab opens on all, so none known to be exploited is hidden until a filter is chosen. It filters by status and severity, and by
known exploitation, exploitation stated by a publisher, and what carries the package,
each only where it applies. A record leads back to the audit conditions it bears on.

**Software and System.** A package's record leads to each of its vulnerabilities, and a
snap's to the first of each affected package inside it. Where a match judged packages,
the tab filters to the affected and to those with a fix available. The System record
leads to the vulnerabilities of each unit of the host's system.

A record's key is built the same way at both ends of a reference. A vulnerability's is
`vulnerabilityKey`, from its identifier, unit, installed version, and whether it is the
system's, or `carriedKey`, which adds the release, for a package inside snaps;
`recordKey` chooses between them. A finding's is its rule's key.

## Refresh

`r` is offered where `Matching.Refreshed` says a refresh would fetch a dataset the match
was made against: the host's own, whether or not it was read, or, where it has none, one
that judges the packages inside the host's snaps. `liveRefreshFor` asks it for `owatch
all` and each command that runs one of its modules, `auditReport.refreshFor` for `owatch
audit`, and `savedRefreshFor` for `owatch browse`. A saved audit report holds no
inventory, so none is offered on it. A live command builds its refresh only when the
browser opens.

The browser side, in `internal/tui/refresh.go`, runs these phases:

1. `r` calls `Refresher.Plan` in the background. The results are dimmed, and the footer
   says `SizingDatasets`.
2. The plan is listed, a line for each dataset, with `[y/N]`. `y` fetches, and any other
   key returns to the results.
3. `Refresher.Fetch` runs in the background, the footer showing the last line of its
   progress, and returns the report matched again.
4. The browser is built again over that report, on the tab that was showing. Filters,
   searches, and the places to go back to start afresh.

`esc` cancels while sizing or fetching, and `q` cancels to quit. In both the browser
waits for the call to return and takes nothing it gives, so no fetch is left running
behind it and no two run at once. A refresh that fails, or returns a report `Check`
refuses, leaves the results as they were and says why in their place, until a key,
whatever it is, returns to them.

`refresh.Browser` is the one `Refresher`. Its `Plan` identifies the host through `Host`,
asks `Check` where one is set, and plans through `Planner.Plan`. An elevated run fetches
nothing: once the host is identified and `Check` passes, `Plan` returns a `tui.Leave`,
which closes the browser, and `delivery.Browse` prints its text, what to run instead, on
standard error. Its `Fetch` fetches every dataset planned. Unless every one is brought
or found current, it returns an error and matches nothing again. The error says what
came of each, or, where no connection could be made, how a host with no network is
brought its datasets. Otherwise it calls `Rematch` with the data of a new `held.Run`,
since a run reads each dataset once.

`refresh.OnHost` gives the planner, the store, and the new run, and each command adds
`Run`, `Host`, and `Rematch`. Every `Rematch` goes through `Matched.Again`, which works
from what the report's projection holds, and for `owatch audit`, whose projection holds
neither, from the run's inventory and match. It states the support of the release again,
matches the system and the packages, recounts the audit's known-exploited
vulnerabilities, names the packages that install the files inside snaps, and associates
the audit with the new match. No check runs again and no inventory is read again. The
result replaces what the next `r` matches again.

A saved report is matched on the system it names, not the one owatch runs on; one that
names none has its packages alone matched. `allRun.check` first refuses a host of
another architecture, where the report's system or audit names its own, one whose own
packages are matched against another dataset or release, and one whose packages are
matched against a dataset where the report's were against none. It refuses as well where
the release of the report or of this host cannot be told. The banner says when the
report was matched again and that the file is unchanged; `owatch browse` never writes
it.

## Imports

- `internal/render` imports `internal/security/finding`, for an evidence entry, and
  nothing else of owatch.
- `internal/tone` imports `internal/security/finding`, for a check's result, and nothing
  else of owatch.
- `internal/tui` imports `internal/render`, `internal/tone`, and
  `internal/security/finding`. It imports no module's projection and nothing under
  `cmd`, so what a tab holds is decided by the package that builds it.
- `cmd/commands/refresh` imports `internal/tui`, `internal/render`,
  `cmd/commands/held`, `internal/dataset` with its `fetch`, `progress`, and `store`,
  `internal/elevation`, and `internal/osfingerprint`. Its `refresh.go` is the one file a
  command is built from that may import `internal/dataset/fetch`, which
  `cmd/owatch/network_test.go` holds.
- `cmd/commands/security` imports `cmd/commands/refresh`; the reverse is not allowed, so
  a report is matched again through the `Rematch` its command gives.

## How data flows through it

`owatch all` and `owatch audit` report to `tui.Run` as they work. When any command's run
ends, it hands delivery its report. Delivery renders it in the format chosen and, at a
terminal with neither `--plain` nor `--report-file`, calls its `Browse` with that text.
`Browse` builds a `BrowserSource` from the projection the report would be saved as, and
`BrowserReport` turns it into tabs of records. `tui.Browse` checks the report, makes
every string safe, and draws it. `r` goes back through the `Refresher` to the command's
`Rematch`, whose result is a new `tui.Report` that replaces the first. `owatch browse`
reads a file into the same projection and joins the flow there.

## Extending it

A new tab is a `Tab` constant and its letter in `tabLetters`, a projection in
`BrowserSource` set by `allSource`, a function that builds the tab, and its place in
`sourceTabs`. If a module of `all` collects it, `landingTab` names it. It has a note
wherever it can have no records, or `Report.Check` refuses the report.

A new field of a record is a `SummaryLine`: `Lines` for a list that may run to
thousands, `Folds` for prose. A new reference needs a key built by one function that
both ends call. A new filter is added to the tab's `Filters` and, in the same place, to
every record's.

A new key is handled in `onKey` or a pane and named in `help`, and the states of
`TestFooterOffersOnlyKeysThatAct` include one where it acts. A letter that opens a tab
cannot be one: the letters are read before a pane's keys.

A command that offers `r` starts from `refresh.OnHost`, sets `Run`, `Host`, and
`Rematch`, asks `Matching.Refreshed`, and matches again through `Matched.Again`.

Text for a report is written through an `ErrWriter`, and a count through `render.Count`.

## Invariants

- No text from the host, a report file, or a dataset reaches the terminal in a text
  report, a question, an error, or a view without passing through `HostText` or
  `HostLines`. JSON escapes every control character of it, and YAML every one but the
  newlines and tabs of text of several lines, which it writes as an indented block.
- A text report is never colored, and no color of the frame is one of the palette's.
- Nothing interactive starts unless standard input and output are both a terminal.
- A tab holds records or a note, never both and never neither.
- Every reference on screen leads to a record, and that record can be shown.
- The footer offers only keys that do something where they are shown, and the key that
  leaves the screen of a failed refresh does nothing else.
- How a run ended is settled when its work returns.
- A live report and the same report saved open to the same tabs and records.
- One refresh runs at a time, and no key closes the browser or starts another until a
  canceled one has returned.
- A refresh replaces the results whole or leaves them as they were.
- An elevated run fetches nothing, and a saved report's file is never written.

## Tests

| Tests | Show |
|---|---|
| `internal/render/*_test.go` | What `Printf`, `HostLines`, and `EvidenceText` escape, `Count`, `List`, what `Confirm` takes as yes, and the colors following the environment |
| `internal/tone/tone_test.go` | The tone of each severity and result, and no two tones of one color |
| `internal/tui/tui_test.go`, `model_test.go` | The ending read when the work returns, whether finished, timed out, or canceled first, the elapsed time as written, lines cut one by one, and a reason of several lines |
| `internal/tui/browser_test.go`, `sources_test.go` | The left pane and its scrolling, the tab opened on, the search, the folds, an empty list saying why, the banner, and the rules |
| `internal/tui/notice_test.go` | The notice on every tab and over the full report, and the frame held to the window with a notice of any length |
| `internal/tui/footer_test.go` | Every key the footer offers acting, with content larger and smaller than its pane, the keys that move offered where they do, `r` exactly where it refreshes, quit kept in a narrow window, the footer while a refresh asks, and the summary beside another tab |
| `internal/tui/filters_test.go` | Filters, their counts, bands, every band narrowed, the switch, and a note wrapped |
| `internal/tui/references_test.go` | What `Report.Check` refuses, following a reference and going back, to a record shown whole or not, a hidden record shown, and the cursor reaching every reference |
| `internal/tui/refresh_test.go` | The plan asked first, the report replaced, a refresh that fails, is canceled, quits, or leaves, and the key that leaves a failure doing nothing else |
| `internal/tui/safe_test.go` | Every string of what the package is given made safe, names still matching, and nothing drawn that acts on the terminal |
| `internal/tui/theme_test.go` | The frame's colors apart from the palette, and only the word with a meaning colored |
| `cmd/commands/refresh/browser_test.go`, `refresh_test.go` | A report matched again through a new run, and the plan and the fetch |
| `cmd/commands/security/browse_test.go`, `findings_test.go`, `software_test.go`, `vulnerabilities_test.go` | The records, filters, and references of every tab but Sockets, and the tab opened on |
| `cmd/commands/security/refresh_test.go` | When `owatch audit` offers `r`, what it matches again, and how it fails |
| `cmd/commands/security/security_test.go` | `TestVerboseLeavesStandardOutputToTheReport`: the verbose lines on standard error |
| `cmd/commands/refresh_browser_test.go` | The refresh of a live and of a saved report, the hosts a saved one refuses, and the refresh built only for the browser |
| `cmd/commands/listeners_test.go`, `savedreport_test.go` | A saved report's Sockets tab and time as the live run's, the records of the Sockets tab, and a saved report holding the whole projection |
| `cmd/commands/delivery/delivery_test.go` | A browser closed by a `Leave` printing what to run instead, and the control characters JSON and YAML escape |
