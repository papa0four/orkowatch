# Report reference

[README](../../README.md) · [User guide](../user_guide.md) · Reference: [Commands](commands.md) · [Terminal display](results_browser.md) · Reports · [Datasets](datasets.md) · [Citations](citations.md)

The formats of a report, what it holds, how it states what was not done, and where it is written.

- [Output Formats](#output-formats)
- [Results and Evidence](#results-and-evidence)
- [Skips and Partial Runs](#skips-and-partial-runs)
- [Report Output](#report-output)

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

A report of `owatch audit`, `owatch listeners`, or an `owatch all` that runs either says
when its run was not elevated, since an elevated one may show more: at the head of the
text report, under the banner of the results browser, and under the top-level `unelevated`
key in JSON and YAML, which holds the `statement` and the `advice` for the platform the
report was made on. The key is absent from an elevated run's report and from one an
earlier version of owatch saved. `owatch osinfo` and `owatch software` read the same
either way and never state it.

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
check with none to list says "No findings at or above" the threshold when its result
is `pass` or `fail`; under any other result the text report has no "Findings:" block
for it, because the check judged nothing. A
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
  `title`. For the packet filters of Linux and FreeBSD, `in_use` says which parts the
  host had in use when it was checked: the kernel modules loaded (`loaded`) and built in
  (`built_in`), and the words of rules a known vulnerability needs (`rules`), or why the
  modules were not read whole (`not_read`).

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
vulnerability is tied to a condition in one of five ways, stated as the `kind` of each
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
- `advisory`: the vulnerability is in a unit of the host's system, and its advisory is
  named for a component the condition rests on, as FreeBSD's `SA-26:14.pf` is for pf.
- `record`: the vulnerability is in a unit of the host's system, and its record places it
  in a component the condition rests on in words alone. `by` is where they are read.

Each entry gives the vulnerability's `id`, the unit it is in (`package`, `installed`, and
`system` for a unit of the host's system), its `status`, `fixed` version, and `severity`,
and what its sources state as `mitigations` and `workarounds`. One tied to a part of the
system also gives:

- `parts`: the kernel modules it is in and the module or word of a rule it needs, each with
  its `state` when the host was checked: `loaded`, `built into the kernel`, `not loaded
  now`, `used by a rule`, or `used by no rule now`. A part not in use now does not clear the
  host, since a local user may be able to have a module loaded. No state is given where the
  host's modules were not read.
- `reached`: where it is exploited from, by its CVSS vector.
- `weakens_firewall`: a source says it lets by what a firewall is to block.
- `source_says`: the source's own words on that, or on who is affected, and where they are
  read. owatch holds these for the few vulnerabilities no dataset states it of.

One of a package inside snaps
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
