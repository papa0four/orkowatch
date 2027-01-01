# Matching

[README](../../README.md) · [Contributing](../CONTRIBUTING.md) · [All developer guides](../CONTRIBUTING.md#developer-guides)

Matching says which vulnerabilities the records held for a host name in what a run
collected of it: its installed packages and applications, the units of its system (a
kernel, a Windows build, a macOS release, FreeBSD's base, the Windows Subsystem for
Linux and Microsoft's kernel for it), and the packages inside its snaps. Five packages
do it. `internal/vulnrecord` is the one form every source gives a record in,
`internal/pkgversion` orders two versions as their package manager does,
`internal/apptie` says when an installed application is a vendor's product,
`internal/vulnmatch` judges records against what is installed and holds the result, and
`cmd/commands/matching` reads the datasets of a host and runs the match for every
command that matches.

Matching decides which datasets a host is matched against and in what order, what of the
inventory is a package and what is the system's, whether an installed version lies in a
record's ranges, how the records of one vulnerability combine into one status, the
severity a vulnerability is placed at and the one order vulnerabilities are listed in,
what is counted, and the reason given wherever something was not judged. It also names
the package inside a snap that installs a file an audit condition rests on.

Matching does not fetch or store a dataset, and it converts no publisher's format: a
source gives `vulnrecord.Record` values, and [The sources](sources.md) describes each.
It does not collect the host itself: `internal/osfingerprint` and
`internal/softwarelist` do, and matching calls them. It does not compute a CVSS score:
`internal/cvss` does, and matching places the result. It does not tie a vulnerability to
an audit condition: `internal/association` does, with the types `vulnmatch` declares in
`associated.go`, and the association document describes both. A match is never an error
of a run: one that cannot be made is a view that says why.

## The packages

| Package | Files | Owns |
|---|---|---|
| `internal/vulnrecord` | `vulnrecord.go` | `Record`, `Affected`, `Bound`, `Text`, `Detail`, `Reference`, `Score`, and the vocabularies `Kind`, `Claim`, `Terms`, and `Combining` |
| `internal/pkgversion` | `pkgversion.go`, one file a scheme, and `freebsd.go` | `Compare`, the registry `For` reads, `Newest`, each order (`Dpkg`, `RPM`, `APK`, `Pkg`, `Pacman`, `Windows`, `LinuxKernel`, `WSL`, `MacOS`, `Application`), `WindowsBase` and `WindowsOnBase` beside `Windows`, and `FreeBSDRelease` |
| `internal/apptie` | `apptie.go` | `Names`, `Of`, `Tied`, `Fold`, and the `Evidence` a vendor's name was stated by |
| `internal/vulnmatch` | `match.go` | `Matcher`, `New`, `Add`, `From`, `Result`, and how the records of one vulnerability and one unit are decided |
| | `evaluate.go` | `judge`: one record's ranges against one installed version |
| | `severity.go` | `Severity`, the scales, `Places`, and the rank the order reads |
| | `view.go` | `View` and the types it holds but those of snaps and `Severity`, `Counts`, `Tally`, the marking methods, and `WriteText` |
| | `carried.go`, `snapfiles.go` | What a view holds of snaps: `SnapJudged`, `CarriedMatch`, `Carrier`, `SnapFile` |
| | `associated.go` | The types an association of a match with an audit is stated in |
| `cmd/commands/matching` | `matching.go` | `Matching`, `ForHost`, `Judged`, `Collects`, `Run`, `Match`, `NotDone`, `SystemReads`, `PackageReads`, `Release`, `Name`, `Label`, and the covered lists |
| | `inventory.go` | `Inventory`: the inventory read once and divided between the system and the software |
| | `snaps.go` | The match of the packages inside snaps |
| | `snapfiles.go` | `SnapFiles`: the package inside a snap that installs a file, and `FileReads` |
| `cmd/commands/matching/matchingtest` | `matchingtest.go` | The records, hosts, and run's data the tests of matching and of the commands that match share |

## A record

A source converts its own records to `vulnrecord.Record`, so the matcher and the
commands that give it records name no source. The package imports nothing of owatch and
refuses nothing: a record is judged where it is read.

A `Record` has an `ID`, the `Vulnerabilities` it covers (each a CVE, or the identifier
its source gives one that has none), `Published` and `Modified`, the `Advisory` it
names, the source's own `Rating`, its `Scores`, the packages it is `Affected` of, and
its `Claim` of them. A record that names no vulnerability is the vulnerability itself,
by its `ID`. Beyond what a match rests on it carries `References` to other advisories, a
`Description` or one `Described` for each vulnerability, a `Detail`, and `ExploitedPer`,
the publisher that states the vulnerabilities are exploited.

An `Affected` names a `Package` in an `Ecosystem` with `Ranges`, and a version in any
one range is affected. Its other fields say how the name is read and what a fix takes:

| Field | Says |
|---|---|
| `Vendor` | `Package` is a vendor's product, as NVD names one, and is looked up among the applications |
| `Source` | `Package` is a source package, and each installed package built from it is named |
| `Module` | Only a package built for that module and stream is named, as `nodejs:20` |
| `ReleaseHolds` | Only a package whose version holds that text after its last hyphen is named |
| `Marked`, `MarkedBy` | The source's own word on the package, and whose word it is |
| `Terms`, `Needs` | What a fix published in `Ecosystem` takes, and the source's words on it |
| `ByProduct` | `Ecosystem` is a product of the release that a host may not have |

A range is a list of `Bound` values, each a `Kind` and a version. `From` and `After`
enter a range, `Before` and `UpTo` leave it, `Exactly` is inside at its version alone,
and no version at or past a `Limit` is in the range. `Before` is the version that fixes
the range, and `UpTo` the last version affected with no fix stated. A range with no
bound that enters it affects no version, so a source whose range names no lower bound
gives `From` at `First`. `First` (`0`) sorts before every version and `Infinity` (`*`)
after.

`Claim` and `Terms` each have a zero value that is what a record states by stating
nothing, and every source states its `Combining` through `held.Source` or
`held.SnapSource`:

| Type | Values | Meaning |
|---|---|---|
| `Claim` | `Affects`, `Tracks`, `FixUnversioned`, `NoVersion` | What the record says of the packages: that the versions in its ranges are affected, that a vulnerability is tracked against them, that a fix is named with no version, or that the package is named at no version |
| `Terms` | `Carried`, `Subscription`, `Unstated`, `Upstream`, `NotReleased` | What a fix takes: the release's own repositories carry it, a subscription gives it, its vendor does not say, the software's own project has published it, or it is published only for an edition the host is not |
| `Combining` | `FixClears`, `AnyRange` | How a source's records of one vulnerability combine: a range a version has passed settles it as not affected, or a range any record holds it in settles it as affected |

`Text` is a statement as its dataset keeps it, with whether it was `Cut`, who it is
`By`, and its `Address`. `Detail` is what a source states beyond what a match rests on:
files, components, routines, CWE and CAPEC identifiers, and texts of configurations,
exploits, mitigations, workarounds, and solutions. `Detail.Add` adds what another states
that the receiver does not hold, a text being the same where its words are, however
their white space is written. `CVSS` types a vector by its opening, v3 or v4; a v2.0
vector states no version, so only a `Score` of type `ScoreCVSS2` is one.

## Version orders

Whether a package is affected comes down to whether its version is older than the one
that fixed it, and every manager orders versions by its own rules. A `Compare` orders
two versions of one scheme and returns an error when either is not a version of it, or,
for `Application`, when the two cannot be ordered against each other. A caller then has
no order to act on: the package is neither affected nor clear, and the match says so.

`For` gives the order of a manager's packages from one map, keyed by the manager names
of `softwarelist`:

| Manager | Order | Written from | Refuses, beyond an empty string and a NUL |
|---|---|---|---|
| `dpkg` | `Dpkg` | deb-version(7) | A space, tab, or newline, an epoch that is empty, not a number, or above 2147483647, nothing after the epoch, and an empty upstream version or revision: what dpkg refuses to compare |
| `rpm` | `RPM` | rpm-version(7) and `rpmvercmp` | Nothing |
| `apk` | `APK` | `version.c` of apk-tools 2.14 | What `apk version --check` rejects |
| `pkg` | `Pkg` | `pkg_version_cmp` of libpkg | Nothing |
| `windows` | `Windows` | `System.Version` | Anything but four 32-bit numbers in digits |
| `linux-kernel` | `LinuxKernel` | kernel.org's release numbers | More than four numbers, or a part that is not a 32-bit number in digits |
| `wsl` | `WSL` | Microsoft's versions of WSL and its kernel | More than four numbers, or a part that is not a 32-bit number in digits |
| `macos` | `MacOS` | Apple's release numbers | More than three numbers, or a part that is not a 32-bit number in digits |
| `application` | `Application` | The forms applications and their vulnerability data write | A version with no number, and a word that names no pre-release where the other version has a number |

`Pacman` orders as libalpm's `vercmp` does and is tested like the rest, but it is in no
map entry: `For` knows no order for `pacman`, and no dataset names what pacman installs;
matching Arch Linux's packages is the work that would read it. Nothing orders a snap,
which is judged by the packages inside it.

`unusable` is the first statement of every comparison and refuses an empty string and
one holding a NUL. A refused string is reported as `<scheme>: "<version>" is not a
version: <why>`, and a pair `Application` cannot order as `application: "<a>" and "<b>"
cannot be ordered: one has a word where the other has a number`. `LinuxKernel`, `WSL`,
and `MacOS` share `releases`: numbers joined by dots, the first that differs deciding, a
number left out being zero, so `6.13` and `6.13.0` are one version. `Windows` requires
all four numbers.

`Application` reads a version piece by piece: each run of digits is a number and each
run of letters a word, and what stands between only parts them. A number left out is
zero. A word where the other version has nothing comes after it, unless it names a
pre-release (`alpha`, `beta`, `rc`, `pre`, `preview`, `dev`, `snapshot`, `nightly`) or
is an `a` or `b` with a digit on each side. A word where the other has a number is
refused unless it names a pre-release, since nothing orders `6.x` and `6.2`. A `v` that
is the first piece, with a digit right after it, is no part of the version, and two
versions written alike are one version without being read.

`Newest` gives the newest of a list of candidates above a version, passing over one that
cannot be ordered. `WindowsBase` and `WindowsOnBase` rewrite a build to the product it
is of and back, for the sources of Windows. `FreeBSDRelease` rewrites what
`freebsd-version` prints into the form `Pkg` orders, `15.1_8` for `15.1-RELEASE-p8`, and
is false for a version that names no release.

## Tying an application to a product

An installed application states no identifier a CVE carries, so `apptie` makes the tie
from what the host states of it: its name, who published or signed it, and the web
addresses it gives. A product is the application's only where its name is the
application's and its vendor is one the host states. Nothing nearer than equal ties,
since a product of the same name from another vendor is other software. The package
holds no table of vendors or products.

`Of` reads an entry into a `Names`. An entry whose origin is Apple is the system's own:
it has no names and is judged as the system. Otherwise:

- The version the name states is the one word of it, its parentheses trimmed, that is
  two or more numbers joined by dots, leading `v` or `V` letters allowed and kept. Two
  different such words state none.
- Vendor names come from the publisher: its words joined, and its first word, each also
  without the words of a company's form (`inc`, `ltd`, `gmbh`, `software`, `foundation`,
  and the rest of `companyForm`). A publisher holding a backslash, written as a path,
  names no vendor, and one written as a web address is read as an address. The evidence
  is `Signer` where the entry has a publisher ID, as macOS reports a signature, and
  `Publisher` otherwise.
- Each web address gives the registered name of its host, by the public suffix list,
  with the evidence `Address`. The first evidence recorded for a name stays.
- Product names come from the entry's name without architecture words, then also without
  versions, a trailing number, and parenthesized text. Where the first words of a form
  are a vendor's name, the rest is a product too, since data names a vendor's product
  without the vendor.

Names are compared by `Fold`, which lower-cases and keeps letters, digits, `+`, and `#`.
`Tied` reports whether a vendor's product is the application, and the evidence that
stated the vendor.

## The matcher

A `Matcher` holds what is installed as units, takes records one at a time, and builds a
`View`. The records are never held together.

### Units

`New` is given the manager the match is of, how its records combine, the inventory, the
units of the host's system, and the release of the running kernel. It refuses a manager
whose version order is not known, and a system unit of such a manager.

A unit is one name at one version under one manager. For `rpm` and `pkg` the name and
version are the package's own; for the others the name is its source package's where the
entry states one, and the version its source version where it states that, so the
binaries built from one source at one version are one unit that lists them. A unit of
the system is kept apart from the packages and never counted as one, and an installed
package named as a system unit at its version is part of that unit, so it is not judged
twice. A system unit is ordered by its own manager's order, which may be another than
the packages', and a unit with a kernel release is a kernel, running where that release
is the host's.

An application is held whatever manager the match is of, since no manager installed it,
and is ordered by `Application`. The version it is compared by is the one its name
states, unless the name states none or the entry's own is that version or begins with it
and a dot: `4.8.03928` for a name stating `4.8` is compared by the entry's, and
`3.12.3150.0` for a name stating `3.12.3` by the name's. Applications that are the
system's own are counted and not held. An entry of any other manager than the match's is
not held.

### From a record to a pair

`Add` judges a record against the units of the match's manager. `From` returns the same
for another dataset: its records are judged against the units of that dataset's manager
alone, so a record never judges a unit of another manager that has its package's name.

For each `Affected`, the units it names are looked up by product among the applications
where it states a `Vendor`, by source package where `Source` is set, and by name
otherwise. A unit is passed over where the entry states a `Module` or `ReleaseHolds` the
unit is not, and an application where `Tied` does not confirm the vendor. A unit a
record names is covered, whatever is then found.

`judge` reads the ranges against the unit's version:

1. A range that has `Limit` bounds is skipped where the version is at or past every one.
2. The other bounds are sorted by version, bounds of one version keeping the record's
   order.
3. The bounds are walked. `From` at or below the version, `After` below it, and
   `Exactly` at it enter the range. `Before` at or below the version, `UpTo` below it,
   and `Exactly` below it leave it. A `Before` above the version is a fix above it.

The verdict is `inside` where any range holds the version, `cleared` where the version
entered a range and has left every one it entered, and `outside` where it never entered
one. A record whose ranges the version is outside says nothing: it gives no advisory,
rating, score, or description.

Every other verdict is noted on the pair of the vulnerability and the unit, which every
record naming both adds to, from any dataset. The pair keeps each record's advisory with
its address, references, severity, fixed versions, and the package's marking, the
descriptions and detail, the scores and ratings, and the fixes by their `Terms`.

### Deciding a pair

`Result` decides each pair:

- A pair is not matched, `the versions cannot be compared` with the comparison's error,
  where a record's bounds cannot be ordered against the version or against one another,
  or where the fixes above the version that decide its status cannot be ordered among
  themselves.
- A module build (`.module_el` or `.module+el` in the version) is not matched where the
  records give fixed versions that state no module stream, of the first terms that have
  a fix, and so cannot be told apart: more than one under `FixClears`, and under
  `AnyRange` any that is itself a module build, given by a record that holds the
  version.
- Under `FixClears`, one record whose range the version has left settles the pair as not
  affected, whatever another says. Under `AnyRange`, one record of the claim `Affects`
  that holds the version settles it as affected.
- With a record of the claim `Affects` holding the version, the status is `unfixed`, or
  that of the first terms with a fix above the version, in the order carried,
  subscription, unstated, upstream, not released, and `Fixed` is the lowest such fix. A
  carried fix is chosen whatever lower fix other terms give.
- With only records of another claim holding the version, the status is that of the
  first claim made, in the order `claimStatuses` gives: a fix named without a version,
  since it says a fix exists, then a package named at no version, then a tracking bug. A
  record whose range the version has left clears the pair.

| Status | From |
|---|---|
| `fix available` | A fix above the version that the release's repositories carry |
| `fix needs a subscription` | A fix above it under `Subscription` |
| `fix whose terms are not stated` | A fix above it under `Unstated` |
| `fixed upstream` | A fix above it under `Upstream` |
| `fix not released for this edition` | A fix above it under `NotReleased` |
| `unfixed` | Affected, and no fix above the version |
| `tracking bug open` | The claim `Tracks` |
| `no fixed version stated` | The claim `FixUnversioned` |
| `unconfirmed` | The claim `NoVersion` |

`Vulnerability.Certainty` places each status: the fixes and `unfixed` are `Confirmed`,
`unconfirmed` is `Unconfirmed`, and any other, a status it does not name among them, is
`Undetermined`. `Certainty.Heading` is the heading every view gives each.

Each advisory lists the products its fixes are published for as `ProductFix` values,
with what each needs. The release's own stream is named among them only beside a product
that publishes the same version.

### Severity and the order

`severitiesOf` places a vulnerability by the first scale that gives it a severity, and
keeps what the other gives beside it. The general scale has the levels critical, high,
medium, low, and negligible. It takes the most severe of the distribution's own words,
an Ubuntu priority or an advisory rating of Critical, Important, Moderate, or Low; with
none it takes the band of the highest score among the v3 and v4 vectors, a score of zero
being placed at negligible. `scoreOf` scores a v3 vector, which states its Base metrics
alone, and names the score by its version, as `CVSS v3.1 base`; it scores a v4.0 vector
with every metric it states, as NVD does, and names the score by the vector's
nomenclature, so a vector that states an Exploit Maturity is `CVSS v4.0 CVSS-BT`. The
`CVSS 2.0` scale has high, medium, and low, and reads v2.0 vectors alone. No scale reads
what another does. A vulnerability neither places is `none stated`. `Places` is the nine
places in order, and `Worse` compares two by their place.

`vulnerabilityOrder` is the one order every view lists vulnerabilities in: known
exploited first, then by certainty, then by place, then by exploit prediction score from the highest with
the unscored last, then by status in the order of the table above, then by identifier.

## The view

`View` is the one shape the vulnerabilities section has in every report. It embeds the
`dataset.Use` of the dataset the match is of, so a view that was not done has `NotDone`
and nothing else of a match.

| Field | Holds |
|---|---|
| `Order` | The manager the match is of |
| `Also` | The other datasets read, and those tried and not read |
| `KnownExploited`, `ExploitPrediction`, `Detail` | The use of the catalog, of the scores, and of each dataset of detail |
| `Systems` | Every unit of the system, each a `System` with `NotJudged` where it was not |
| `NotJudged` | The packages of a manager nothing judged, by manager, with a count and the reason |
| `NotMapped` | The applications no record was tied to |
| `Counts` | The totals: units and those not covered, vulnerabilities by status and by exploitation, packages with each status, pairs not matched, and applications of the system |
| `Packages` | Each unit with a vulnerability, as `PackageMatches`: the system's first, then by name, version, and manager |
| `NotMatched` | Each pair that could not be judged, with the reason |
| `Snaps`, `Carried` | Each snap with what was judged inside it, and the match of each release's packages |
| `SnapFiles`, `SnapFileData` | The files inside snaps that were named, and the use of the file lists; not serialized |

A `PackageMatches` states the version it was compared by, the entry's own version where
that is another, its binaries, the vendor and product an application was tied as
(`Tied`), the snaps that carry it (`CarriedBy`), and its vulnerabilities in order. A
`Vulnerability` states its status, the lowest fix, its `Severity` and `OtherSeverities`,
its scores, descriptions, records, and advisories, and what was marked onto it. A
`System` whose unit is the running kernel states in `Newer` the newest kernel installed
above it, with the running kernel's vulnerabilities that one neither has nor left not
matched.

A package is never called clean. A unit no record names is not covered and is counted
so, a system unit no record names says `no record names it`, and a judged system with
nothing found says that this does not say it has none.

`Tally` counts one package's vulnerabilities by status, a case each, and every count
reads it, so a status is counted in one place. `Counts` totals the tallies. The
vulnerability totals include the system's, and the counts of packages with each status
do not. Snaps and the matches of their packages are not in `Counts` or `Packages`, which
are the host's own.

Four methods add to a view after the match. `ReadFrom` sets the uses, and gives a
description that states no address the one its dataset was fetched from. `MarkExploited`
and `MarkPredicted` set each vulnerability's catalog entry and prediction and order and
count the view again. `MarkDetailed` adds a dataset's detail to what the records gave.
Each records the use even where the dataset was not read, so the view says why.

`WriteText` is the one text of a match. It states the datasets, each system unit, the
packages not judged, and the counts. It lists one a line the vulnerabilities known or
stated to be exploited, those with a fix available, the tracking bugs, and those with no
fixed version stated; it counts by package those that are unfixed, whose fix the host's
updates do not install, or that are unconfirmed, since a release can carry
thousands. Pairs not matched follow, then the snaps and the match of each release's
packages. A kernel installed and not running is counted, on its system's line and in the
totals, and its vulnerabilities are left out of every list. Text read from the host goes
through `render.HostText`.

## Running a match

`cmd/commands/matching` is the one place a host is matched, so it is judged one way
whichever command asks. `Matching` holds what matching reads from the host apart, so a
test can give each its own: `Host`, the sources in `Matched`, the sources of snaps in
`Snaps`, the file lists in `Files`, and the text of what is covered in `Coverage`.
`ForHost` fills them from `osfingerprint.GetOSFingerprint`, `held.Matched`,
`held.SnapSources`, `held.SnapFileSource`, and the covered lists.

A `Judged` is what a run collected: the system it fingerprinted, nil for none, and the
packages it inventoried, with whether it did. `Run` matches it, identifying the host
where the run did not. `Match` is `Run` of a host it has. The host picks the datasets;
the records are read for the system judged where the run names one, as a saved report
names the system it was taken of.

### The inventory and the system

`Inventory` reads the software inventory once for everything that needs it and divides
it. `Software` is the inventory without the packages that install a kernel and without
those of FreeBSD's base system. `System` is the fingerprint with those added: a Linux
host's installed kernels, and FreeBSD's base packages. An inventory that could not be
read does not fail the system, which says why it has neither.

`systemsOf` asks every source for the units of the system its records name, and each
source also returns the units it cannot judge, with why. On a Linux host it then adds
each installed kernel of the match's manager. Where no source and no installed package
of that manager names the running kernel, it adds a unit `Linux kernel` that is not
judged, for the reason that applies: its packages were not collected or not read,
another manager's package installs it, it is the kernel of a container's host, no
package installs it, or under WSL it is a custom kernel, WSL 1 has none, or no dataset
of the match names Microsoft's.

### The sources of a host

`sources` is every `held.Source` that applies to the host, in the order of
`held.Matched`: the distributions' datasets, then those of applications, Windows, macOS,
and FreeBSD, then the datasets of a kernel alone, and `msrc.WSL` last. The first is the
one the match is of. On a host whose inventory is applications, the dataset of
applications judges the inventory alone and the others the system alone, so each is read
only where the run collected what it judges.

No match is made, and the view says why, where the host cannot be identified, where no
source applies (the reason names everything matching covers, from the covered lists),
where the run inventoried nothing and no source can judge its system (on Linux any
source that applies can, and elsewhere one that names a unit of it or one it cannot
judge), where two sources of one manager combine their records differently, and where
`New` refuses the first source's manager or a system unit.

`judge` makes the matcher of the first source and reads that source with `Matcher.Add`
as its records are checked. Each other source is read whole into a slice first and then
added through `Matcher.From`, so a dataset that fails partway adds nothing. A system
unit no record read covered says, where a dataset that was not read names it, that that
dataset was not read.

Where the first source is not read, its use is kept for `Also`, every source of its
manager is dropped, since a tracker read beside a distribution's records says nothing
alone, and the packages of that manager are stated as not judged for that reason. The
match is then tried of the sources left. With nothing left for them to judge, no match
is made, for the reason the first was not read. A source beside the first that is not
read is named in `Also`, and in `NotJudged` of each system unit it names that no record
covered, and the match is made of the rest. The packages of a manager no source names
are stated as not judged; a snap is never among them.

### Snaps

A package inside a snap is another copy than the host's of that name, and is fixed by
the snap's publisher. `carried` judges the packages each snap lists as a match of their
own for each release, whether or not the host's own match was made. A snap whose list
was not read, that lists no package, that names no release, or whose release no
`held.SnapSource` carries is stated as not judged, with the reason, and so is one whose
dataset was not read or does not hold its release, or whose release's match `New`
refused.

One read of a snap source serves every release it judges: `held.Run.ReadPart` gives
`CarriedRecords` the names wanted of each release. Each release is matched with no
system unit. Every fix is rewritten to the terms `Upstream`, named with the product that
publishes it, so none reads as a fix the host's own updates install. Each package and
each pair not matched names the snap revisions that carry it.

### Marking what was matched

`mark` reads, once for the host's match and every snap match together, CISA's catalog
through `held.Run.Exploited`, then `epss.Scores`, then `redhat.Statements` where it
applies to the host, then `cvelist.List`. The last three are read for the
vulnerabilities matched alone. With no match made nothing is read. A pair that was not
matched is not among the vulnerabilities matched.

### What a run reads

A command asks before a run for the datasets it will read. `SystemReads` is those of a
run that fingerprints, none where no source can judge the system. `PackageReads` is
those of one that inventories, the snap sources included, none where neither a source
nor a snap source applies. To the sources each adds the catalog, the scores, Red Hat's
statements where they apply, and the CVE list. `FileReads` is the file lists, where the
host has snaps they list.

`Release` is the dataset and release a match of a host reads, by which a saved report is
judged against the host it is matched again on.

### Files inside snaps

An audit condition may rest on a file inside a snap, and a snap holds no package
manager's record of its files. `SnapFiles` names the package: the one the file lists of
the snap's release say installs a file at that path, which the snap itself lists. The
lists are read once, in part, and not at all when no file is one they could name. Each
file is a `vulnmatch.SnapFile` that states the package, or in `Inside.NotKnown` why it
is not known: the inventory was not read, no snap is mounted where the file lies, what
the snap records of its packages was not read or lists none, the snap names no release,
no dataset lists the release's files, the lists keep no file at that path, the lists
were not read or do not hold the release, no package installs one there, or the snap
lists none or more than one of those that do.

### Not read, and where it is said

| Not read | Stated in |
|---|---|
| The first source, with nothing left to judge | The view's own `NotDone` |
| The first source, with another manager's read | `Also`, and `NotJudged` for its packages |
| A source beside the first | `Also`, and `NotJudged` of each system unit it names that no record read covered |
| The catalog | `KnownExploited` |
| The scores | `ExploitPrediction` |
| Red Hat's statements, the CVE list | `Detail` |
| A snap source | `NotJudged` of each snap |
| The file lists | `SnapFileData`, and `Inside.NotKnown` of each file asked |

The four files of `cmd/commands/matching` start no goroutine and set no deadline. The
context they are given is the caller's, and `held.Run` is read by one module after
another.

## Imports

- `internal/vulnrecord` imports nothing of owatch. Every matched source, `cvelist`,
  `redhat`, `internal/dataset`, `internal/vulnmatch`, `cmd/commands/held`,
  `cmd/commands/matching`, and `matchingtest` import it.
- `internal/pkgversion` imports `internal/softwarelist`, for the manager names, and
  `internal/radix`. `internal/vulnmatch` imports it, and so do `internal/osfingerprint`
  and the datasets that read or order a version: `apple`, `elts`, `msrc`, `vuxml`, and
  `lifecycle`.
- `internal/apptie` imports `internal/softwarelist` and `golang.org/x/net/publicsuffix`.
  Outside tests only `internal/vulnmatch` imports it.
- `internal/vulnmatch` imports the three above, `internal/softwarelist`,
  `internal/dataset` and the types of `epss` and `kev`, `internal/cvss` and its `v2` and
  `v4`, `internal/security/finding`, `internal/security/registry`, and
  `internal/render`. It imports no source of records and nothing under `cmd`.
- `cmd/commands/matching` imports `cmd/commands/held`, `internal/vulnmatch`,
  `internal/vulnrecord`, `internal/dataset`, `internal/osfingerprint`,
  `internal/softwarelist`, `internal/security/finding`, `internal/render`, and `epss`,
  `redhat`, and `cvelist` to read them. `cmd/commands` and `cmd/commands/security`
  import it; nothing under `internal` does.
- `matchingtest` does not import `matching`, whose own tests import it, and nothing
  outside a test imports it.

## How data flows through it

A command collects: `Inventory.System` and `Inventory.Software` give the system and the
software, and the command makes a `Judged` of what ran to its end. `Matching.Run` picks
the sources that apply, asks them for the system's units, and makes a `Matcher` of the
first source's manager with the packages and those units. The first source's `Records`
gives its records to the matcher as they are checked, and each other source's are given
once it was read whole. The matcher judges each record against the units it names as it
arrives and keeps only what a pair needs. `Result` decides every pair and returns the
`View`.

The packages inside snaps are matched the same way, one view a release. The catalog, the
scores, and the detail are then read for what was matched and marked onto every view.
Where the run audited, `SnapFiles` names the packages of the files its conditions rest
on, and `internal/association` ties the view's vulnerabilities to the audit's
conditions. The view is rendered as text by `WriteText`, serialized in a report, and
browsed.

## Extending it

A new source of records is a `held.Source` listed in `held.Matched`; a missing method
fails the build. Its place in that list decides whether a match is of it. Its `Manager`
must be one `pkgversion.For` knows.

A new version order is a `Compare` written from its manager's own specification or
source and added to the map `For` reads. Where the manager has a tool that orders
versions, a corpus of its answers goes under `testdata` with an entry in the test table
`schemes`, as seven of the orders have; the others are tested by tables of their own.

A new status is a constant in `view.go` with its place in `statusOrder`, its case in
`Certainty` and in `Tally`, its counts, and its lines in `WriteText`; a test fails for a status without a
place in the order, a field of its own in `Tally`, or the certainty of its kind. One that comes of a fix's terms is
also a `Terms` value with its entry in `fixStatuses`, its words in `needsOf`, and its
cases in `needRank` and `needText`. One that comes of a claim is a `Claim` value with
its place in `claimStatuses`.

## Invariants

- A package is never called clean: one no record names is not covered, and a judged unit
  with nothing found says that this does not say it has none.
- A version that cannot be ordered is neither affected nor clear. The pair is not
  matched, with the reason.
- A record judges only the units of its dataset's manager.
- A unit of the system is never counted as a package, and a package that is a unit of
  the system is not judged twice.
- A record whose ranges the version is outside says nothing of the vulnerability.
- No dataset of the first source's manager is read without it, and two datasets of one
  manager that combine their records differently are not matched together.
- A dataset read beside the first adds its records only once it was read whole.
- A match that cannot be made is a view that says why, and never an error of what was
  collected.
- A package inside a snap is another copy than the host's: it is matched apart, and its
  fix is never one the host's updates install.
- Vulnerabilities are listed in one order everywhere, and a status is counted in one
  place.
- A fix the host cannot install is never worded as one it can.
- An application is tied to a product only by an equal name and a vendor the host
  states.
- Each version order is written from its manager's own specification or source, and none
  by analogy with another.
- A dataset that was not read is named with why, and is never taken for one that states
  nothing.

## Tests

| Tests | Show |
|---|---|
| `vulnrecord/vulnrecord_test.go` | A vector typed by its opening, an empty detail, and detail added once whatever its white space |
| `pkgversion/pkgversion_test.go`, `corpus_test.go` | Each of seven schemes agreeing with every recorded answer of its tool, being an order, and refusing what none can order; a fuzz that each orders and refuses a pair alike both ways round; the orders the specifications of dpkg, rpm, apk, pacman, and pkg document, and the equalities those of rpm, pacman, and pkg do; what `Windows` refuses, `WindowsBase` and `WindowsOnBase`; and the orders of the kernel, WSL, and macOS |
| `pkgversion/order_test.go`, `application_test.go`, `freebsd_test.go` | The order `For` gives a manager and none for pacman, `Newest`, the pairs applications are ordered and refused by, and FreeBSD's releases rewritten |
| `pkgversion/live_linux_test.go`, `live_freebsd_test.go` | On a host that has the tool, the same answers as dpkg, rpm, apk, vercmp, and pkg |
| `apptie/apptie_test.go` | Each rule of tying by a case named for it, the system's own, the version a name states, and the products a name answers to |
| `vulnmatch/match_test.go` | `judge` over every kind of bound, system units, matching by source, module builds and streams, fixes by their terms and products, both ways of combining, tracking bugs and unversioned fixes, markings, kernels and the newer one installed, descriptions, the marking methods, the one order, each status counted apart, the claims ranked, units of one name listed in one order, and the text |
| `vulnmatch/severity_test.go` | A severity from a distribution's word, a v3, v4, or v2.0 vector, each scale apart, and the places |
| `vulnmatch/application_test.go` | Applications tied to vendors' products, held once, compared by the version a name states, the unconfirmed, and why an entry has no match |
| `vulnmatch/snapfiles_test.go`, `associated_test.go` | The package of a file inside a snap and which copy installs it, and what an association states of a match |
| `matching/matching_test.go` | A match held and not done for each reason, a match not made stating no packages not judged, the sources and reads of each kind of host, the fallback between managers, every kernel's unit and reason, applications beside the Windows build and the macOS release, FreeBSD's base, WSL, and a container's host kernel |
| `matching/inventory_test.go` | The inventory read once and divided, and a failed read not tried again |
| `matching/snaps_test.go` | Snaps judged by their packages with the host's own counts unchanged, each reason a snap is not judged, and a host no dataset covers whose snaps are judged |
| `matching/snapfiles_test.go` | Each outcome of naming a file's package, and the file lists not read |
