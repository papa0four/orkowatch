# Terminal display

[README](../../README.md) · [User guide](../user_guide.md) · Reference: [Commands](commands.md) · Terminal display · [Reports](reports.md) · [Datasets](datasets.md) · [Citations](citations.md)

What a terminal shows while owatch runs, and the browser its results open in.

- [Progress Display](#progress-display)
- [Results Browser](#results-browser)
- [Keys](#keys)

## Progress Display

When standard output is a terminal, `owatch audit` and `owatch all` show their
progress while they run: one row per module, check, and the vulnerability match with
its state, an overall bar counting completed tasks, and the time elapsed. A finished
row ends with its finding count, or with its result where it found nothing; the
permissions row also shows how many entries the scan has read. `-v` adds a feed of
the most recent findings as they arrive. When the display finishes, the results open
in the results browser ([below](#results-browser)) where input is a terminal too and neither
`--plain` nor `--report-file` is given. `owatch osinfo`, `owatch software`, and
`owatch listeners` show no progress display.

Press ctrl+c to stop a run. Whatever is still running is asked to stop, whatever
finished is reported, and the command exits with an error naming what did not
complete. A run that reaches its `--timeout` ends the same way.

Each program a check or the inventory runs, as a firewall's own tool, `getent`,
`sudo`, or a package manager, is run from the system's own directories, by its path
there, with no environment but `LC_ALL=C` for `sudo`, which it needs to run and be
read, and a `PATH` of those directories for `ufw`, which runs `sysctl`, so neither `PATH` nor a variable set where owatch runs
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
Pseudo-filesystems and network mounts are not walked. The report
names every mount left out, grouped under the reason it was left out. On Linux,
overlay and ZFS mounts are walked, while 9p and virtiofs are left out as network
filesystems. A mount whose filesystem type has no judgment, a mount not in the mount
table when the scan began, and a mount table that cannot be read are named as
warnings, and the scan rules that found nothing then report `error` rather than
`pass`. A mount of a filesystem already walked through another path, and one hidden
beneath another mount, are named as left out.

On Linux a FUSE mount is walked when root mounted it and the program serving it is one
known to hold its files on the host, as the `snapfuse` and `squashfuse` mounts of snaps
are. A FUSE mount another account made for itself alone is named as one only that
account can reach, since Linux refuses it to every other account, root included. Any
other FUSE mount is named as a warning, as one that could not be judged local, and the
scan rules that found nothing then report `error`.

A filesystem that gives no answer for 30 seconds is given up on, named with where it
stopped, and the rest of the scan goes on; the scan rules that found nothing then report
`error`. A scan root that does not answer is refused the same way. A FUSE mount is read
by a second owatch process, so that one whose program has stopped cannot hold the scan.
If Linux cannot end that process, the report names it, and it ends when the filesystem
is unmounted. On macOS, OpenBSD
and NetBSD the scan keeps to the scan root's filesystem and names each directory
where another filesystem begins.

On Windows the scan with no path covers every local volume, each walked once: fixed
drives, volumes mounted in folders, and volumes with no drive letter, which are shown by
their volume path. Removable, optical, and network drives are not walked, and a volume
whose filesystem keeps no access control lists is reported once. The report names every
volume left out with the reason.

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
the sources as a bar along the top. The keyboard is on the sources or on the
filters, and the heading of the one it is on is lit. On the sources, the cursor is
on the open one, and moving it opens the source it comes to. On the filters, it stops
on their options; up and down go to the next one when it is on the next line or in
view, and otherwise scroll the pane a line, so every line of it, the summary's last
included, can be brought into view, and the line the cursor is on stays in the row
at that edge. `more above` and `more below` mark an edge with more beyond it.
Findings, Software where its packages were matched, and Vulnerabilities have
filters, each option counting what falls under it in the whole source, whatever
else is chosen or searched, and a source with none reads n/a there; the summary
belongs to findings. A report made without elevated privileges says so under the banner on every
source and over the full report, wherever the window has room for it beside the list.
The browser has a source for each part of the run: Findings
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
many have a tracking bug open or no fixed version stated, and how many are
unconfirmed, with the worst severity among them, its detail lists them with their
weaknesses (CWE) where the detail data states them, each line a reference that
enter opens in Vulnerabilities, and its filter chooses all, the affected packages,
or those with a fix available; a snap's row gives those counts across the packages
inside it, and its detail lists each affected one, a reference that enter opens at
that package's first vulnerability; Vulnerabilities, when the system or the
software was matched, or why no match was made, lists each CVE of each affected
package in that order, those known to be exploited first, where the catalog was
read, and marked on their rows, then the rest, each part under a rule that counts them
for the confirmed, whose installed version is in a range a record gives, for the
unconfirmed, whose source names the product and gives no version, and for the
undetermined, which have only a tracking bug open or a fix with no version stated or
could not be matched; the confirmed of those known to be exploited are in crimson with
each severity in its own color, under a crimson rule; each row giving, in that order, the severity, the EPSS score when the scores were read,
and the fixed version, with `needs a subscription`, `terms not stated`, `upstream`,
or `not released for this edition` after a fix the host's repositories do not
carry, or that none is available, and `kernel` with its state for a kernel
installed and not running and `in a snap` for a package inside a snap, and opens
on all: its filters choose
fix available, fix needs a subscription, fix whose terms are not stated, fixed
upstream, and fix not released for this edition where the match holds them,
unfixed, tracking bug open, no fixed version stated, and unconfirmed
where the match holds them, not matched, or all, a severity, and, where the catalog
was read, known exploited, not in the catalog, or all, and, where a publisher
states any is exploited, stated by its publisher, not stated, or all, and, where
the packages inside snaps were matched, what carries the package, the host or a
snap, each option with how many fall under it, each narrowing the known exploited with
the rest, and `/` searches within them; the detail gives the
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
count or result and the severity in the feed. A confirmed known-exploited row is crimson and
bold, under a crimson rule, but for its severity, which keeps its own color. A
severity the records do not state, a status of a match, and the rows outside that
band keep the terminal's own color. The row the cursor is on is
shown reversed, without color. The frame, the banner, headings, labels, the
spinner, the progress bar, and notices of what to do, as a failed refresh in the
browser, is drawn in colors of its own that no meaning uses. A pane's headings are
lit while the pane has the keyboard and gray while another pane has it, as is the
line above a list while no search is under way. On a terminal, a step of `owatch
data refresh` or `import` that fails ends in magenta. Reports are never colored: a
report file, a pipe, `--plain`, and the full report under `t` are plain text, for
the tools that read them.

## Keys

The README has [a short guide](../../README.md#moving-around-the-results) to the keys
used most. These are all of them, and exactly what each one does.

| Key | Action |
|---|---|
| the key in the left pane's `key` column (`f`, `o`, `s`, `v`, `l`, `d`, `m`) | Switch to that source from any pane, with the keyboard on the sources when it was in the left pane; the left pane lists each source under the headings `key` and `source`, so a new source adds a row |
| `[`, `]`, `1` to `9` | Step to the previous or next source, or go to a source by its number |
| `tab`, `shift+tab` | Move between the sources, the filters, the list, and the detail, passing over the filters of a source that has none; the filters are come to on the option last under the cursor, or else on the one chosen in the first of them |
| up/down, pgup/pgdn, home/end | Move through what the keyboard is on; on the sources, open the one come to |
| left/right | Pan the detail pane or the full report sideways |
| `enter`, and `space` in the left pane | On the sources, move into the open one; on the filters, apply one and move to the list it narrowed; in the list, open the selected item in the detail pane; in the detail pane, on a reference to a record, open the source that holds it on that record, with any filter or kept search there that would hide it set to show it, and the keyboard in its detail, where up/down move through it and `esc` goes to its list |
| up/down in a detail with references | Go to the next reference, shown reversed, or scroll a line where the next is not yet near; a reference scrolled out of view gives the cursor to the nearest one in view |
| `backspace` | Go back to the record a reference was followed from, on that reference; each `backspace` goes back one more |
| `esc` | In the left pane or the list, clear a kept search; with none kept, go from the list back to the left pane, to the filter the cursor was last on or to the source last switched to; in the detail pane, go back to the list |
| `/` | Search the active source, where it lists more than one record: each record's heading, title, fields, and references; the detail then shows, of each field of many lines, as a finding's evidence, only the lines that match. The keyboard moves to the list, and every key types into the search but `enter`, which keeps it, `esc`, which clears it, `backspace`, and ctrl+c. Each source keeps its own |
| `a` | On Findings, switch the `show` filter between the rules that need attention (findings, rules that could not be evaluated, and rules that list CVEs in what they rest on) and every rule, the checks that list none among them; on Software, where its packages were matched, switch between every package and the affected ones |
| `x` | Show whole every field of the selected record that is shown in part, and move the detail to the first, and the part again; the footer names each field it opens or closes: a field of many lines, as a finding's evidence, past its first 500 lines, and a text, as a vulnerability's description or workaround, of more than 6 lines, which is shown by its first 6. A text that holds what a search is kept for is already shown whole, and `x` does not act on it |
| `r` | On `owatch osinfo`, `owatch software`, `owatch audit`, or `owatch all` whose system or packages were matched against a dataset, or whose packages inside the host's snaps were, refresh every dataset this version of owatch knows that applies to the host and match again: each dataset is named with its size and you are asked first, and `y` fetches while any other key fetches nothing; the results are faded under a line of progress while the datasets are fetched, then replaced by the report matched again, with the audit's known-exploited counts recounted. Under `owatch audit` no check is run again: each condition stands as the run found it and lists again the vulnerabilities in what it rests on. `esc` cancels and keeps the results shown, and a refresh that fails shows why until the next key, then the results as they were. Elevated, it fetches nothing: the browser closes and prints what to run. In `owatch browse`, a saved report matched the same way is matched again from the system it names and its saved packages, the banner says so, and the file is never written; the system judged is the one the report names, its kernels and Windows build as they were when it was saved, and a report with no system section, as one of `owatch software`, has its packages alone matched; a report can be matched again only on a host of its release and, where its system or audit names one, its architecture, one whose dataset was not read is judged by the release of the system it names, and one whose own packages no dataset covered only on a host no dataset covers; a saved report of `owatch audit` holds no inventory to match again, so `r` is not offered on it, and a saved report of `owatch all` holds one |
| `t` | Show the complete plain report, where only scrolling, `t` or `esc` to return, and quitting act |
| `q`, ctrl+c | Quit; while a search is typed only ctrl+c quits, and at a refresh's question `q` declines it |
