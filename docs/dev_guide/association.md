# Association

[README](../../README.md) · [Contributing](../CONTRIBUTING.md) · [All developer guides](../CONTRIBUTING.md#developer-guides)

Association ties the conditions of an audit to the vulnerabilities a match found in what
their controls rest on. One function does it, `association.Associate`, in
`internal/association`. It takes an audit view and a match view and returns both, each
condition of the audit listing the vulnerabilities that bear on it, and each of those
vulnerabilities listing the conditions. The types the two sides state it in are declared
by `internal/vulnmatch`, in `associated.go`, `carried.go`, and `snapfiles.go`, with
`Vulnerability.Conditions` and `View.SnapFiles` in `view.go`, and by
`internal/security/finding`, whose `RestsOn` and `Inside` a condition states.

Association decides which vulnerability bears on which condition and by what tie, and
how a condition resting on a file inside a snap is tied to the package inside the snap
that installs it, and it attaches to the audit what the match states it was made
against. It decides this whatever a condition concluded: a rule that passed lists the
vulnerabilities in what its control rests on as one that failed does.

Association does not say what a control rests on: a checker records it, and the audit
carries it; [The audit](audit.md) describes both. It does not declare a component or
what identifies a vulnerability as in one: the registry does, and [The finding
registry](finding_registry.md) describes it. It does not find a vulnerability or name
the package inside a snap: matching does, and [Matching](matching.md) describes it. It
renders nothing itself: the audit and the match each render their own side.

## The packages

| Package | Files | Owns |
|---|---|---|
| `internal/association` | `association.go` | `Associate`; the lists of both sides, through `list` and `conditionOf`; the ties a rest gives a vulnerability, through `tiesOf`, `carriedTies`, `componentTies`, `packageTied`, and `keep`; the package inside a snap a rest states, through `inside`; and the copies, through `unlisted` |
| `internal/vulnmatch` | `associated.go` | The tie kinds, `ConditionTie` and its `String`, `Condition` with `Text` and `Tied`, `Associated` with `Unit`, `Text`, and `Stated`, `View.Associated`, `Installs`, `AssociatedUnit` and `ByUnit`, `AssociatedHeading`, `WriteAssociated`, and `Against` with `View.Against` and `Lines` |
| | `carried.go` | `Carrier` and `CarriedMatch.Associated` |
| | `snapfiles.go` | `SnapFile`, `RestsInSnap`, `SnapFileOf`, and `InstalledBy` |
| `internal/security/registry` | `components.go`, `data/components.yaml` | `Component`, `ComponentOf`, `HasFile`, `HasName`, the bundled components, `Rests`, `validateRests`, and `CheckRest` |

## What a condition rests on

A condition states what its rule's control rests on as `finding.RestsOn` values, in its
`RestsOn`. There are three kinds:

- A package, `finding.RestPackage`, named as the host's package manager names it, with
  the manager and the file of it the check judged, the one the program's path leads to.
- A program, `finding.RestProgram`, the path of one no package is known to install.
- A component, `finding.RestComponent`, a part of the system no package of its own
  provides, as the registry names it, with the registry's title for it.

A checker records a program by its path or a component by its name, through
`restsOnProgram` and `restsOnComponent` in `internal/security/checker/finding.go`. When
the check finishes, `resolve` there asks the host's package managers, once for the whole
check, which packages install each program, through `softwarelist.Owners`. A program
becomes a package rest for each package that installs it. The rest names the file the
program's path leads to, links followed, which is the file the packages were decided
for, so every later reader of the rest reads that path. A condition states such a
package once however many of its programs lead to that file. A program stays a program
where no package installs it, and where its path names no file. Where the managers
cannot be asked, or a program's path cannot be followed to its file for a reason other
than its not existing, every program rest of the check is left unstated, its components
kept, and the check's details say why, since a program is then not known to be no
package's. On Linux a file under an installed snap's mount is that snap's, and no other
manager is asked of it; every other file is asked of each of dpkg, rpm, apk, and pacman
the host has, and their answers are combined. On FreeBSD `pkg which` is asked, then
`pkg query` for each package it names. Every other platform has none to ask, so its
programs stay programs.

A definition declares what its control may rest on in `rests_on`, packages, bundled
components, or both, or why it rests on nothing in `rests_on_nothing`, and the registry
refuses a definition that declares neither or both, a `rests_on` with neither packages
nor a component, a component it does not bundle, and one listed twice. A checker that
states a rest its definition does not declare panics: `restsOn` refuses what `CheckRest`
reports undeclared.

## The ties

`tiesOf` reads each rest of a condition against one vulnerability of one unit of the
host's own match, and `ConditionTie` states each way the vulnerability bears on the
condition. There are three kinds. A package inside snaps is tied by `carriedTies`, as
[Files inside snaps](#files-inside-snaps) describes.

`TiePackage` ties a vulnerability of a package the condition rests on. `Installs`
reports whether the rest's package, of the rest's manager, is one the matched unit is
built into: the unit's order, or the view's where the unit names none, must be the
manager, and the unit's `Binaries` must hold the name. A unit of the host's system is
never one, though a kernel's unit names the packages it is built into, because the match
does not say which of them a vulnerability of the system is in. A condition names a
package once for each file of it the check judged, and `packageTied` ties it once.

`TieAdvisory`, `TieSourcePath`, and `TieComponentName` tie a vulnerability of a unit of
the host's system to a component, the last two only one whose records gave a `Detail`.
`componentTies` reads the component through `registry.ComponentOf`. An advisory the
records refer to that `HasAdvisory` finds named for the component ties it by advisory:
FreeBSD names each after the part of the system it is of, as `SA-26:14.pf`. A file the records name that `HasFile`
holds, one of the component's source paths or under one and under none it excludes, ties
it by source path; the CVE List's `programFiles` give the files. A component name the
records give that `HasName` finds among the component's vendor names ties it by
component name; the names come from the tag in Microsoft's Security Update Guide and
from the CVE List's `modules`. Each tie keeps in `By` the files or names that identify
it. FreeBSD's filters state no vendor names, though CVE records name them as modules: a
record can name the wrong one, and each entry VuXML has of the kernel names an advisory. A
component that states none of the three identifies no vulnerability, and a name the
registry does not bundle identifies nothing.

`TieRecord` ties one whose record places it in a component in words alone. The registry
lists those by hand under `vulnerabilities` in `components.yaml` (`registry.Known`), each
with the words and where they are read, and `KnownOf` gives one for the component it is
said of. It ties only where nothing else does.

A program rest ties nothing: a program no package is known to install is in no unit.

### What a tie says of the host

`bearing` adds to each vulnerability of a component what the registry and the host say of
its part in it. `Component.Module` gives the kernel module a source file is built into:
the one of the file's own name, or the one `modules` in `components.yaml` lists it under,
from the kernel's Makefiles. `moduleState` and `ruleState` compare it, and what `Known`
says is needed, with the `finding.InUse` the check recorded on the rest. A part is stated
only of a kernel that runs, and its state only where the host's lists were read. Nothing
is left out for a part that is not in use.

On Linux `netfilter.Modules` reads `/proc/modules` and the running kernel's
`modules.builtin`, ahead of the rules, since reading those can load a module. On FreeBSD
`inUse` looks in `kldstat -v` and the filter's rules for what `registry.Asked` names.

The registry refuses at load a path one component lists twice, among its source paths
and those it excludes together, or a vendor or advisory name it lists twice; a vendor or advisory name two
components give; and a source path of one component that is another's code, the same
path or one under a directory of the other's it does not exclude, so no one source path
or vendor name identifies more than one component. It refuses a module with no name or
no files, and a file of a module that is not a bare name, without directory and
extension, or that the component lists twice, under one module or two, so
`Component.Module` gives a file one module. A vulnerability whose records name
files or names of two components is tied to each. `ConditionTie.String` states a tie as
every view states it: the kind and the package, or the kind, the files or names, and the
component.

## Associate

`Associate` copies before it writes, so neither view it is given is changed:

1. It sets the audit view's `Associated` to `m.Against()`, what the match was made
   against and left out.
2. It copies the match's packages and those of each release of its snap matches through
   `unlisted`, which clears every vulnerability's `Conditions`. A view associated before
   is associated again with what it lists replaced, never added to.
3. For each check, it copies the conditions. For each condition it sets `RestsOn`
   through `inside`, which states the package inside a snap of each file the match
   names, and `Vulnerabilities` through `list`.

`list` reads the host's own packages only where the match was made, `NotDone` empty, and
then the packages inside snaps of each release, whether or not the host's match was
made. For each vulnerability with a tie it appends `Associated`, the vulnerability as
the condition lists it, and appends to the vulnerability's `Conditions` the condition as
`conditionOf` builds it: its check, rule, result, the title and severity of its finding
where it has one, and the ties. A condition lists its vulnerabilities in the order the
match holds them, the host's own first and then each release's; a vulnerability lists
its conditions in the audit's order of checks and conditions.

`Associated` holds the vulnerability's identifier, its unit's package and installed
version, whether the unit is the system's and the kernel's state where it is a kernel,
the release and the revisions that carry it for a package inside snaps, the ties, the
status, the fix, the severity, and what its sources state of a mitigation and a
workaround. It is what an operator acts on; the match holds the rest under the same
identifier and unit.

## Files inside snaps

On Linux a program whose path, with links followed, lies under an installed snap's mount
resolves to a package rest whose manager is `snap`, named as the snap, not as the
package inside it that installs the file; its `File` is the file under the mount of the
revision that holds it, whatever path the check recorded. `RestsInSnap` reports such a
rest. `Matching.SnapFiles` in `cmd/commands/matching` names the package, as `SnapFile`
values on the match view, with the snap and revision where the package is known;
[Matching](matching.md) describes how. `SnapFileOf` finds the one for a rest by its
file. The view's `SnapFiles` is not serialized.

`inside` sets a rest's `Inside` to what the match states: the package, its version, and
its release, or why it is not known. A rest the match states nothing of keeps the
`Inside` it had, as a saved report's does until it is matched again.

`carriedTies` ties a vulnerability of a package inside snaps where `InstalledBy` holds:
the file's package is known, the match is of the file's release, the affected package is
built into the package the file names, and a revision that carries it is the one that
holds the file. A package of that name in another revision, another release, or on the
host itself is another copy, and is not tied. Every vulnerability of a tied package is
in it, so each is listed with the same ties: a package tie on the package the file
names. `CarriedMatch.Associated` adds the release.

## What the audit says of the match

`Against` is what a match was made against and what it left out, as the audit states it
where no view of the match is beside it. It holds the dataset, or why no match was made;
each further dataset read, or why it was not; the units of the host's system that were
not judged, and the packages not judged; the dataset the packages inside snaps of each
release were matched against; each snap whose packages were not judged that holds a file
a condition rests on whose package is known; and the file lists the packages inside
snaps were named from, or why they were not read. Without it a condition that lists no
vulnerability would read as one resting on nothing vulnerable, where the match did not
look.

`PackagesNotRead` is why the run read no inventory for the match to judge. It is the
run's fact, so the audit command sets it on its own report and `View.Against` never
does; under `all`, the software module's row states it. `Against.Lines` states the
dataset on its first line, words the further datasets and what was not judged as the
text of a match words them, then states the datasets the packages inside snaps were
matched against, each snap not judged, the file lists, and why no inventory was read.

## Who associates

`Associate` is called in two places, each owning its composition:
`allResult.associated`, which serves `owatch all` and the refresh of a saved report in
`owatch browse`, and `auditReport.view`, which serves `owatch audit`. Both associate the
audit view already filtered by `--min-severity`, which leaves out only a failed
condition whose finding falls below the threshold; every other condition stays and lists
its vulnerabilities. A vulnerability lists only the conditions the report shows.

`owatch all` keeps both views. `allResult.associated` associates when the result holds
both an audit and a match, and returns it unchanged otherwise. `toAllResult` calls it
each time `View`, `Browse`, or `WriteText` renders the report. A run matches before it
audits, so `nameSnapFiles` names the files inside snaps on the match once the audit
ends. With the audit skipped or ended in an error there is no audit view, and the
match's vulnerabilities list no conditions. With neither the system nor the software
collected to the end there is no match, and the audit view has no `Associated`.

`owatch audit` keeps the audit view alone. `auditReport.view` associates the audit with
the match the command made of the host and discards the returned match: the match is no
part of the audit's report. It then sets `Associated.PackagesNotRead`. `matchHost`
always gives a match, one not done that states why where the host could not be
identified, so every audit report states `vulnerability_data`.

Pressing `r` in the browser matches again, and the report is associated again when it
renders. Every report is matched again by `Matched.Again`, in
`cmd/commands/security/rematch.go`: it matches again and, where the report holds an
audit, recounts it, names the files inside snaps again, and associates the copy.
`allRun.rematch` calls it for a live run of `all` and for a saved report, and
`auditRun.rematch` for a live audit. [Rendering and the results
browser](rendering_and_the_results_browser.md) describes when `r` is offered and when a
saved report refuses it. A saved report's file is never written. A saved report opened
with `owatch browse` shows the association the file holds until then, and a saved audit
report is never associated again. The match's `SnapFiles` is not saved, so only a new
match can state a rest's package inside a snap afresh.

## Rendering

In JSON and YAML the audit view states `Against` under `vulnerability_data`, and each
condition its `rests_on` and its `vulnerabilities`. Each vulnerability of the match
states its `conditions`, each with its `ties`. Under `all` the two views are the
report's `security` and `vulnerabilities`.

Where the audit was associated, its text states
`Vulnerabilities in what conditions rest on:` and the lines of `Against`, after the
known-exploited data and before the checks. Under each condition, `Rests on:` lists each
rest as `audit.RestsOnText` words it, and `WriteAssociated` writes `AssociatedHeading`
with the count, then each unit with its count, each vulnerability on one line with its
ties, and what its sources state of a mitigation or a workaround under it. `ByUnit`
groups the vulnerabilities by unit; a kernel installed and not running is counted and
none of its vulnerabilities is listed, as the text of a match states one. The text of a
match ends a vulnerability's lines with `bears on:` and each condition's
`Condition.Text`, without its ties.

The browser's records are built in `cmd/commands/security`. The summary states the first
line of `Against` as `vulnerability data`. A rule's row on the Findings tab counts its
vulnerabilities, those of a kernel installed and not running among them, in the tone of
the worst severity, and a rule that lists any is shown by the default filter whatever it
concluded. Its record states what it rests on. Where the report holds a match that was
made, of the host or of the packages inside its snaps, the record leads to each
vulnerability's record on the Vulnerabilities tab, and that record leads back to each
condition under `bears on`, with its ties; a report whose vulnerability names a rule the
audit does not hold is refused. Otherwise, as in the audit's own report, the record
states the vulnerabilities as a field.

## Imports

- `internal/association` imports `internal/security/audit`, `internal/security/finding`,
  `internal/security/registry`, and `internal/vulnmatch`. `cmd/commands` and
  `cmd/commands/security` import it.
- `internal/security/audit` imports `internal/vulnmatch`, for the types a condition
  lists, `Against`, `WriteAssociated`, and `RestsInSnap`. `internal/vulnmatch` imports
  `internal/security/finding`, among others. Neither imports `internal/association`.

## How data flows through it

A checker records what each rule's control rests on, and `resolve` turns programs into
packages when the check finishes. The audit's view carries the rests. The match is made
of the host, and the files inside snaps the audit's conditions rest on are named on it.
The command hands the filtered audit view and the match view to `Associate`, which
copies what it writes, states each file's package inside its snap, and ties each
condition to each vulnerability by the rests. The audit view renders the conditions with
their vulnerabilities and what the match was made against, and the match view renders
the vulnerabilities with the conditions they bear on. A run keeps no association between
renderings: each is associated from the views as they stand. A saved report keeps the
one it was written with until it is matched again.

## Extending it

A new component is an entry in `data/components.yaml` with a title and the source paths,
the paths under them excluded, or vendor names that identify a vulnerability as in it,
measured against the records of the source that names them. The registry panics at load
on one that overlaps another or is malformed. A rule that rests on it declares it in
`rests_on`, and its checker records it with `restsOnComponent`. A component that states
neither identifier may still be rested on, and lists no vulnerability. A component rest
never ties a package inside snaps.

A new way of identifying a vulnerability as in a component is a field the records'
`Detail` carries, a `Component` field with its `Has` method, its check in
`Component.check` and its overlap refusal in `mustLoadComponents`, a `ConditionTieKind`,
and a case in `componentTies`. A new kind of rest is a `finding.RestKind`, its
declaration in `registry.Rests`, `validateRests`, and `CheckRest`, a checker helper
beside `restsOnProgram` and `restsOnComponent`, a case in `tiesOf`, and a case in
`RestsOnText`, whose default states any other kind by its kind, name, and title, as it
states a component.

A program on a platform where `softwarelist.Owners` cannot yet name its packages stays a
program and ties nothing. Giving that platform an owner lookup makes its programs
package rests with no change here; they tie a vulnerability where the match holds units
whose order is that manager and whose `Binaries` name the package.

## Invariants

- `Associate` changes neither view it is given; it copies every slice it writes.
- Associating again replaces what an earlier association listed, on both sides.
- A vulnerability lists a condition exactly when the condition lists it, with the same
  ties.
- A package rest ties only a unit that is not the system's; a component rest ties only a
  unit of the system; a program rest ties nothing.
- A package is tied once to a condition however many of its files the check judged.
- A vulnerability is never left out, or said not to affect the host, for a part that is not
  in use.
- What a source is quoted as saying is in the registry with the address it is read at.
- The host's own vulnerabilities are listed only where its match was made; those of the
  packages inside snaps are listed whether or not it was.
- A package inside snaps is tied only by the revision and release that hold the file.
- A rest the match names nothing of keeps the `Inside` it had.
- `View.Associated` is nil exactly when no match was associated with the audit.
- `PackagesNotRead` is set only by the audit command.
- A checker states only rests its definition declares, and panics otherwise.
- A package rest names the file its program's path leads to, the one its packages were
  decided for.

## Tests

| Tests | Show |
|---|---|
| `internal/association/association_test.go` | A package rest tied once, by the manager's unit and its binaries, and a program rest tying nothing; a system unit not tied by a package rest, nor a kernel's packages; a source path tie in every kernel, with the excluded subtree, lookalike paths, a unit with no detail, and a package that is not the system's untied; a component name tie with what an operator acts on, and an unknown component tying nothing; the views unchanged and association again replacing; a match not done listing nothing of the host's; the package inside a snap stated on a rest; and a snap rest listing its package's vulnerabilities for its release and revision alone |
| `internal/vulnmatch/associated_test.go` | `WriteAssociated`, the conditions a vulnerability bears on in the text of a match, `Against` and its lines, and an associated package inside snaps |
| `internal/vulnmatch/snapfiles_test.go` | `SnapFileOf`, the file lists in `Against`, and `InstalledBy` |
| `cmd/commands/matching_test.go` | `TestAllAssociatesTheAuditWithTheMatch`: `all` associating its audit with its match |
| `cmd/commands/snapfiles_test.go` | `all` and a saved report matched again naming the package inside a snap, listing its vulnerabilities, and saying a snap was not judged |
| `cmd/commands/security/security_test.go` | `TestAuditReportAssociatesItsMatch`: the audit command associating its report |
| `cmd/commands/security/snapfiles_test.go` | `TestAuditNamesThePackageInsideASnap` |
| `cmd/commands/security/findings_test.go` | A rule's row marked with its vulnerabilities, its record leading to them or stating them, a kernel not running counted, a vulnerability leading to its conditions, one naming a rule the report does not hold refused, a snap package's vulnerabilities reached, and a report with no match stating them |
| `cmd/commands/refresh_browser_test.go` | `TestSavedRefreshMatchesAgain`: a saved report associated again on refresh |
| `cmd/commands/security/refresh_test.go` | `TestAuditRefreshMatchesAgain`: a live audit associated again on refresh |
| `internal/security/checker/finding_test.go`, `finding_linux_test.go` | A rule stating what it was recorded as resting on, once each; a rest its definition does not declare panicking; and, on Linux, a program recorded by a link naming the file it leads to, and one through a snap's link to its revision in use being that snap's, naming the file under the revision's mount |
| `internal/security/registry/components_test.go` | The netfilter paths; `HasFile` and `HasName`; a malformed components file, a path or vendor name of two components, one a component lists twice, and a malformed module or a file of two modules refused, and a path under a directory the other component excludes loading; a definition saying what it rests on or why nothing, and not both; and what the bundled rules declare they rest on |
| `internal/security/audit/text_test.go` | What a condition rests on, the vulnerabilities it lists with the lines of `Against` and none without them, and the package inside a snap, in the text of an audit |
