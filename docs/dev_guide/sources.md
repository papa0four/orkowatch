# The sources

[README](../../README.md) · [Contributing](../CONTRIBUTING.md) · [All developer guides](../CONTRIBUTING.md#developer-guides)

A source is a package that knows one publisher's data: where it is fetched from, the
format it is published in, what of it a host needs, and how it is read back. Fourteen
packages under `internal/dataset` are sources, and between them they hold the datasets
owatch knows, which `held.Known` lists.

A source decides what its dataset is named, which hosts it applies to, where it is
fetched from and under what terms, the most it may hold, what is kept of what was
fetched, what is left out and counted, what its check refuses, and the facts a report
states of the copy read. A source that is matched against software also decides how a
kept record becomes a `vulnrecord.Record`.

A source does not fetch, and opens no network connection: it states an origin, and
`internal/dataset/fetch` asks it. It does not hold anything on disk: the store gives it
readers and a writer. It does not match a record to a package, or score:
`internal/vulnmatch` and `cmd/commands/matching` do, and the matching document describes
them. It renders nothing. What every source is given, the helpers of `internal/dataset`,
the store, and how a source is added are in [Datasets and the
store](datasets_and_the_store.md); this document is what each source does with them.

## The packages

| Package | Dataset | Type | Hosts | Kept by the source | Read by |
|---|---|---|---|---|---|
| `osv` | `osv-<distribution>`, twelve | `Dump` | The distribution's hosts, or a kernel's | yes | matching, as a `held.Source` |
| `osv` | `osv-ubuntu-snaps` | `Snaps` | A Linux host with snaps of an Ubuntu release | yes, in blocks | matching, as a `held.SnapSource` |
| `elts` | `freexian-elts` | `Tracker` | Debian 9, 10, and 11 | yes | matching |
| `fedora` | `fedora-updates` | `Updates` | Fedora | yes | matching |
| `fedora` | `fedora-tracking-bugs` | `TrackingBugs` | Fedora | yes | matching |
| `oracle` | `oracle-oval` | `OVAL` | Oracle Linux | yes | matching |
| `nvd` | `nvd-applications` | `Applications` | Windows and macOS | yes | matching |
| `msrc` | `msrc-windows` | `Guide` | Windows | yes | matching |
| `msrc` | `msrc-wsl` | `WSL` | A Linux host under WSL | yes | matching |
| `apple` | `apple-macos` | `MacOS` | macOS | yes | matching |
| `vuxml` | `vuxml` | `Document` | FreeBSD | no | matching |
| `kev` | `kev` | `Catalog` | every | no | `held.Run.Exploited` |
| `epss` | `epss` | `Scores` | every | no | `matching`, for the CVEs matched |
| `cvelist` | `cve-list` | `List` | every | yes | `matching`, for the CVEs matched |
| `redhat` | `redhat-vex` | `Statements` | Red Hat Enterprise Linux, its rebuilds, and CentOS Stream | yes | `matching`, for the CVEs matched |
| `contents` | `ubuntu-contents` | `Ubuntu` | A Linux host with snaps of an Ubuntu release | yes, in blocks | `matching`, as a `held.SnapFiles` |
| `lifecycle` | `lifecycle` | `Releases` | A host whose product endoflife.date records | no | `held.Run.Support` |
| `lifecycle` | `lifecycle-vendor` | `Vendor` | A Linux host whose distribution publishes its own record | no | `held.Run.Support` |

Each package's files are in its section. `elts` (`elts.go`), `vuxml` (`vuxml.go`),
`contents` (`contents.go`), `kev` (`kev.go`), and `epss` (`epss.go`) are one file each.

## What the sources share

Every type above is a `dataset.Dataset`, and its six methods are the whole of what the
store, the fetcher, and a refresh know of it. What follows is how the sources use the
contract, so that each section below can state only what is its own.

**Applying to a host.** `AppliesTo` is decided from the `osfingerprint.OSInfo` given
and nothing else: no source reads the host itself. Where the address depends on the
host, one function decides both `AppliesTo` and `Origin`, so a host the dataset does
not apply to has no origin: `releaseFor` in `elts`, `targetOf` in `oracle`,
`productOf` in `msrc.Guide` and `lifecycle.Releases`, `vendorOf` in
`lifecycle.Vendor`, `indexesFor` in `contents`, and in `fedora` an `Origin` that asks
`AppliesTo`. The other origins are the same for every host and do not read it.

**Keeping.** A source whose origin serves more than a host reads is a
`dataset.Keeper`. Its `Keep` is given what was fetched and writes what the store
holds, and from then on only the kept form is checked and read. `apple`, `msrc`,
`nvd`, `cvelist`, and `redhat` read `Fetched.From` and refuse data from a place they
do not name, and `apple` and `msrc`, each with a second place in another format, keep
by it. `cvelist` and `nvd` read the copy held (`Fetched.Held`) and bring it up to
date from what changed in place of fetching the whole again, and `redhat` reads it to
keep it as it is where it is of the archive its origin names. `vuxml`, `kev`, `epss`,
and `lifecycle` keep nothing: the store holds the file as served.

**The kept form.** Most kept datasets are gzip JSON lines written through
`dataset.BeginKept` or `dataset.WriteKept`: a first line, the header, that states
the form's number and what the data is of (a release, a product, a place), then a
line for each record. The counts of what was kept and left out are in the header
(`elts`, `fedora.TrackingBugs`, `msrc`, `apple`) or in a last line written once they
are known (`osv`, `oracle`, `nvd`, `cvelist`, `redhat`). A change to what is kept
changes the number, and a copy of another number is refused, so it is fetched again
and never read as something it is not. A line is decoded so that a member the type
does not have is refused, by `dataset.DecodeLine` or a decoder set to the same. Three
are kept otherwise: `fedora.Updates` as gzip XML, the release's security updates as
the updateinfo holds them, and `osv.Snaps` and `contents.Ubuntu` in blocks
(`dataset.BeginBlocks`), since a run reads only the part of them that names what a
host's snaps hold.

**Leaving out and counting.** What a source reads and does not keep is either
refused with the whole dataset or left out, and what is left out for being unreadable
is counted and stated in the note. Each section says which is which. Prose never
refuses: `dataset.Undescribed.Keep` ends a text longer than `dataset.MaxProse` at the
last word that fits, and leaves out and counts only one that holds a character a
terminal would act on.

**The check and the read.** A matched source's `Check` is its `Records` given no
function to take the records, or in `nvd` the reader `Records` calls, given one that
takes nothing. The check of each other source runs the same reader its `Read` does
with nothing asked for. So the store's check before a copy is
installed and a run's read of it judge the data alike, and each judges every record
again and does not trust that `Keep` wrote it: an imported copy was kept on another
host. The two in blocks differ in how much is read: their `Check` walks every block
(`dataset.WalkBlocks`), and a run opens only the blocks it needs
(`dataset.OpenBlocks`, `dataset.ReadBlocks`) through the same reader of a block.

**Bounds.** Beyond the dataset's `MaxBytes`, a source that expands what it reads
bounds what it may expand to (`dataset.Limited`, `dataset.OpenGzipped`), and each
states its further bounds in its section: a record or a file of an archive, a count
of entries, a line in `epss` and `contents`, and each text kept
(`dataset.CheckText`). Data
past a bound is refused whether or not what was read up to the bound was sound
(`dataset.ErrPast`). `kev` and `lifecycle` decode a file whole within `MaxBytes`
alone. A bound on a line is the most the line may hold: a line of exactly that many
bytes is read.

**A source of records.** `held.Source` adds what matching reads to a dataset:
`Manager`, the `softwarelist` manager whose packages its records name; `Combining`,
how its records of one vulnerability combine; `Records`, which gives each record as
it is checked; `Release`, the release whose records a host's match is of; and
`Systems`, the units of the host's system the records name beside its packages, with
those it cannot judge. `held.Matched` lists each source by that interface, and each
that keeps by `dataset.Keeper` too, so a source missing a method does not build.

**Identifiers.** A CVE is judged by `dataset.ValidCVE` in every source, so one that
is matched in one dataset is found by the same name in `kev`, `epss`, `cvelist`, and
`redhat`.

## `osv`: OSV's records, and SUSE's

The package holds thirteen datasets of two types. `Dump` is one of the twelve
`Datasets` lists, each a distribution's records or a kernel's, and `Snaps` is the
records of the Ubuntu releases a host's snaps are built on. All are `Keeper`s and
combine by `vulnrecord.FixClears`.

| File | Owns |
|---|---|
| `osv.go` | `Dump`, `Datasets`, `Ubuntu`, the zip and tar readers (`zipWorked`, `fromTar`, `readRecord`), `Keep` and `keeping`, the kept form (`header`, `trailer`, `keptLine`), `Records`, `reading`, `finish`, and `noteOf` |
| `record.go` | A record as OSV writes it (`record`, `affected`) and as owatch keeps it (`Record`, `Affected`), `keptFor`, `matching`, and each `valid` |
| `release.go` | `release`, what a dataset accepts and states of one release, and the function for each distribution |
| `sources.go` | Binaries listed by source: `sourceList`, `sources`, `marks`, `byBinary`, and `heldLines`, the records held while a dump is read |
| `snaps.go` | `Snaps`, its kept form in blocks, `Keep`, `Check`, and `CarriedRecords` |
| `built.go` | The kernel of a container's host: `keptOf`, `kernelSources`, `builtRelease`, and `builtOf` |
| `stated.go` | What a record's details state of each CVE: `afterTitle` and `itemsNaming` |

### The datasets of `Dump`

| Dataset | Read from | For a Linux host | Release by |
|---|---|---|---|
| `osv-almalinux` | OSV's `AlmaLinux` | platform `almalinux` | `major` |
| `osv-alpine` | OSV's `Alpine` | platform `alpine` | `alpine` |
| `osv-centos-stream` | OSV's `Red Hat` | platform `centos-stream` | `centOSStream` |
| `osv-debian` | OSV's `Debian` | platform `debian` | `major` |
| `osv-linux` | OSV's `Linux` | under WSL on Microsoft's kernel | `linuxKernel` |
| `osv-opensuse-leap` | SUSE's archive | platform `opensuse-leap` | `leap` |
| `osv-opensuse-tumbleweed` | SUSE's archive | platform `opensuse-tumbleweed` | `tumbleweed` |
| `osv-redhat` | OSV's `Red Hat` | platform `redhat` | `redHat` |
| `osv-rocky` | OSV's `Rocky Linux` | platform `rocky` | `major` |
| `osv-suse` | SUSE's archive | platform `sles` | `suseEnterprise` |
| `osv-ubuntu` | OSV's `Ubuntu` | platform `ubuntu` | `ubuntu` |
| `osv-ubuntu-kernel` | OSV's `Ubuntu` | a container whose host's kernel Ubuntu built | `ubuntu` |

A `Dump` is told apart by its fields, not by a type for each: where it is read from
(`directory`, or `from` with an `archive` reader), the host it is for (`platform`,
`kernel`, or `built`), its package manager, its bounds (`fetchMax`, `keptMax`), and its
`release` function. `Dump.AppliesTo` reads the platform alone, or for the two kernel
datasets (`KernelAlone`) the kernel. The version is judged by the release function,
in `releaseOf`, but for the built kernel, whose release is named by the host's kernel
build (`builtName`). No dataset here reads the architecture.

A release function gives a `release`: its name, the ecosystems it accepts, and what
the dataset states of them. The ecosystems are where the distributions differ:

- `major` accepts the one ecosystem of the major release, and `alpine` and
  `tumbleweed` one exact name.
- `ubuntu` accepts the release, its LTS name, and both under `Ubuntu:Pro:`.
  `ubuntuTerms` marks a fix of a Pro ecosystem as needing a subscription, and records
  whose identifier opens `LSN-`, Livepatch notices, are left out.
- `redHat` accepts the major release's own ecosystem, its extended streams, and from
  release 10 the minor streams up to the host's. `redHatTerms` marks a fix of any
  stream but the release's own as needing a subscription.
- `centOSStream` reads Red Hat's records of the release the stream is built ahead of,
  and its `build` drops the minor release from the suffix of each version a range
  states.
- `suseEnterprise` accepts SUSE's ecosystems of the major release and service pack
  by pattern, and `suseTerms` tells those the release carries, those that need a
  subscription, and those of which SUSE states neither. `leap` accepts Leap's own
  and, for Leap 15, every one `suseEnterprise` accepts.
- `linuxKernel` accepts the ecosystem `Linux`, leaves out records whose identifier
  opens `GSD-`, and states every fix as `vulnrecord.Upstream`.

**Origin.** One file, with no index, pages, or further place: OSV's `all.zip` of the
directory under `bucket`, or `suseFeed`, a bzip2 tar. Datasets that read the same file
and apply to one host share one download (`store.SharesDownload`), which those of
`Ubuntu` do: `osv-ubuntu` or `osv-ubuntu-kernel` with `Snaps`.

**Format.** One OSV record of JSON for each entry of the zip or file of the tar.
`record` and `affected` name the fields read, and a field they do not name is passed
over. `zipWorked` expands and decodes the entries on several goroutines through
`dataset.InOrder` and gives them in the zip's order, within `maxEntries` entries,
`maxRecord` a record, and `maxExpanded` in all. The tar is read twice (`tarRecords`):
once for its index, `suseIndex`, and once for the records, of which only those the
index lists are given. `readRecord` refuses an entry that is not a record, that holds
text after it, or that expands past its bound.

**Kept.** `Dump.Keep` gives each record to `keeping.take`. `record.keptFor` leaves out
a withdrawn record, one the release leaves, and one that affects nothing of the
release, and keeps of the others a `Record`: the identifier, its CVEs (`record.cves`),
the times it was published and modified, its advisory's address, a rating where its
summary opens with one, its description, what its details state of each CVE where the
dataset has a `details` function, its scores, and each `Affected` of an ecosystem the
release accepts, with its ranges. A release with `binaries`, SUSE's, keeps each binary
package the record lists at its own version (`binariesOf`), and a record that lists
none by its source package. A record of the release that is not in OSV's form refuses
the dump, so nothing is kept from a dump that would not pass whole. Two things are left
out and counted without refusing: a record whose identifier `identifier` does not
match (`Misnamed`), and a record any of whose texts, its description or what its
details state of a CVE, cannot be kept (`Undescribed`).

The records are held compressed in `heldLines`, within `keptMax`, until the dump is read
whole, since only then is what is written ahead of them known. A dump with no record of
the release is refused, naming the ecosystems it does hold (`named`). What is written is
gzip JSON lines: a `header` (`Format`, `keptFormat`; the release; and for the built
kernel what it is of), each `Record`, and a `trailer` with the counts and the latest
time a record was modified, compared as times (`laterThan`).

**The kernel of a container's host.** For `osv-ubuntu-kernel` the dump is read once
before keeping. `kernelSources` notes, for each release and source package, the
versions its records list and the flavours of kernel image it builds, and
`builtRelease` chooses the one that lists the host's kernel version and flavour. The
records kept are that source package's alone (`release.only`), and the header's
`keptOf` names the release, the source, and its versions. `builtOf` reads that back and
refuses kept data that does not list the kernel's version.

**Check and read.** `Dump.Check` is `Dump.Records` with no receiver. The header must be
of `keptFormat` and of the host's release. The lines are decoded and judged through
`dataset.Lines`. `Record.valid` and `Affected.valid` refuse what `Keep` would not
write: an identifier or a time that is not one, CVEs not listed once each in order, an
advisory that is not an HTTPS address, a rating that is not one, a description not read
at its own page, a package of another ecosystem, a marking the dataset is not kept
with, and a range with no introduced event or with both a fixed and a last affected
one. `finish` refuses a trailer whose counts or newest change are not those of the
records read, or that counts fewer than no records misnamed, or fewer than none or
more than its records kept without some of their text.

`Record.matching` gives a `vulnrecord.Record` with, for each package, its ranges
(`boundOf` maps OSV's events to bounds), whether the fix is the release's own or
another product's with its terms (`release.productOf`), what it needs, and how it is
marked. `Dump.Systems` gives the one unit a kernel dataset matches, the kernel at its
version, and nothing for a distribution's.

**Facts.** `Date` is the trailer's newest change, `NewestPublished` the latest a record
was published, and `Version` the release's name. `noteOf` joins what applies: what the
built records are of, the dataset's `untracked` note, for Debian only where no tracked
record was read, the release's note, its stream note, the meaning of each marking read
(`dataset.Marking`), how many records are matched by source, and the two counts.

### `osv.Snaps`, `osv-ubuntu-snaps`

It gives "matching of the packages inside snaps" on a Linux host of any distribution
whose snaps list packages of an Ubuntu release (`snapVersions`, `Carries`). It reads
the same file as `osv-ubuntu`.

**Kept.** `keepForSnaps` reads the zip once for every release wanted. Records are kept
as a `Dump`'s are but with `builds` set (`ubuntuBuilt`): the binaries each source
builds are listed (`listingsOf`), and each record keeps the binaries whose version is
not the fix's (`ownVersions`). What is written is the blocks format: a `snapsLead`
with the form, `snapsFormat`, then for each release blocks of `sourceList` (a source,
its binaries, and those marked as having versions of their own) and blocks of records
ordered by source, each block about a `snapsAbout` that names the sources its records
are of, and a `snapsHead` with a `snapsCount` for each release and the releases the
dump holds nothing of (`Without`).

**Check.** `Snaps.Check` walks every block (`dataset.WalkBlocks`), judges each line as
a `Dump`'s is (`Dump.readSnapsBlock`), and holds each release's lines to its count
(`snapsWalked.counted`). Data that lacks a release the host's snaps name is held, and
the note says which.

**For a run.** `Snaps.CarriedRecords` is given the kept data through `Store.ReadPart`
and `wanted`, the binary package names asked of each release. It reads the blocks of
source lists of the releases asked of, finds the sources that build a wanted binary,
and reads only the blocks of records that name one. `Record.byBinary` gives each record
under the binary's name: at the binary's own version where the record holds one, with
the claim `vulnrecord.NoVersion` where the record states a fix, the source's list
marks the binary as versioned, and the record gives it no version, and by the
source's ranges otherwise.

## `elts`: Freexian's Extended LTS tracker

`elts.Tracker` is the dataset `freexian-elts`, a `Keeper` and a `held.Source`, for a
Debian host of a release in `releases`: 9, 10, and 11, those past Debian's own LTS. It
is read beside `osv-debian` and gives "the vulnerabilities Freexian's Extended LTS
tracker records of the installed packages".

**Origin.** The tracker's data at `tracker`, then as `Origin.Files` the six source
indexes of Debian's archive for the release (`release.indexes`): `main`, `contrib`,
and `non-free` of the archive and of its security suite. The seven are fetched as one
file, in order, and given to `Keep` as one.

**Format.** The tracker is one JSON object in the form of Debian's security tracker:
for each package, each issue, with its description and for each release a status, a
fixed version, and an urgency (`trackedRelease`). `readTracker` reads it a package at
a time, so the whole is never held. The indexes follow it, each gzip, and
`readIndexes` reads from them the newest version of each source package (`take`, by
`pkgversion.Dpkg`), within `maxIndexes` in what they expand to.

**Kept.** `trackedRelease.entry` keeps an issue of the host's release as an `entry`: the
package, the issue, the fixed version where it is resolved, and the word it is marked
with (`marking`: `end-of-life`, `unimportant`, or `undetermined`). An issue that never
affected the release (`notAffected`) is left out, and a status the tracker does not
give, or an issue resolved at no version, refuses the data. `entry.judge` marks a fix as
Freexian's alone (`Freexian`) where the fixed version is above every version Debian's
indexes hold of the package, or the indexes hold none: such a fix is in Freexian's
archive and not Debian's. What is written is gzip JSON lines (`dataset.WriteKept`): a
`header` (`Format`, the release's name, the count of issues, and how many are kept
without a description) and the entries in order of package and issue.

**Check and read.** `Tracker.Check` is `Tracker.Records` with no receiver.
`header.check` refuses another form than `keptFormat`, another release than the host's,
a header that counts no issue, and one that counts fewer than none or more than its
issues kept without a description. `entry.validAfter` refuses an issue that does not
follow the one before it, so each is read once and in the order `Keep` writes them
(`entry.place`). `entry.valid` refuses a package's name or fixed version
`dataset.CheckText` refuses, an issue that is neither a CVE nor one of the tracker's
temporary names (`tempIssue`), an entry that is Freexian's alone with no fix, a marking
that is not one kept, and a description `dataset.CheckOwnPage` refuses.

`entry.record` gives a record for each entry, named by its issue with its page under
`issuePage`, affecting the package from `vulnrecord.First` and to before its fix where
it has one. A fix that is Freexian's alone is of the product `product` and needs a
subscription (`vulnrecord.Subscription`), unless `carries` finds Freexian's archive
for the release among the host's package repositories.

**Facts.** `Version` is the release's name. The tracker states no date, so the data
is dated by its fetch. `note` says whose tracker it is and of which packages, in
Freexian's words, that a fix above Debian's last version needs a subscription or that
the host's repositories carry it, Freexian's words on the kernel where an issue of
`kernelPackage` is kept, which markings were read, of which Freexian states no
meaning, and how many issues are kept without a description.

## `fedora`: Fedora's updates and tracking bugs

Two datasets, both `Keeper`s and `held.Source`s, for a Linux host whose platform is
`fedora` and whose version `releasePattern` matches, a release number. Neither asks the
host's architecture: the updateinfo is the same file in every architecture's
repository.

### `fedora.Updates`, `fedora-updates`

**Origin.** The release's repository index, `repomd.xml`, under `repository`, and under
`archive` as a second place with the standing "fetched from Fedora's archive", for a
release moved there. It is an `Index`: `locate` reads the index, refuses one that is not
in `repoNamespace`, finds the data of type `updateinfo`, and gives its address, SHA-256
checksum, and size as a `dataset.Location`. It refuses an updateinfo that is not a
`.xml.zst` file under `repodata/` or whose checksum is not SHA-256.

**Format.** The updateinfo is XML compressed with zstd: a root `updates` of `update`
elements. Of each, `update` reads the type, the identifier, the times it was issued and
updated, the release, the severity, the titles of its references, and its packages
(name, epoch, version, release, and architecture). The update's own description is of
the update and not of what it fixes, and is not read.

**Kept.** `Updates.Keep` expands the file within `maxExpanded` and writes, as gzip,
`keptHead`, the bytes of each security update of the host's release as the file holds
them, and `keptTail`: what is kept is itself an updateinfo. Updates of another release
or another type are left out. Each update kept is judged by `update.record` first, so
one that is refused refuses the file, as does a file with no security update of the
release.

**Check and read.** `Updates.Check` is `Updates.Records` with no receiver of records.
`reader` reads either form, and reading what was kept (`kept`) it refuses an update of
another release or type where `Keep` passes it over. `update.record` refuses an
identifier `updatePattern` does not match, a time that is not one as `stated` writes it,
an update that states no time it was issued or ships no binary package, a name,
version, release, architecture, or severity `dataset.CheckText` refuses, and an epoch
that is not a number.

A record is one update: its identifier, when it was issued and last changed, its page
under `updatePage`, the CVEs its reference titles name (`update.named`), each title as
the description of its CVEs, and its severity, where it states one that is not
`None`, as the rating. `update.affected` gives one
`vulnrecord.Affected` for each binary build, once for a package and fixed version, from
`vulnrecord.First` to before the build's version (`build.version`, with its epoch when
that is not zero). Source builds are left out. An update with a title that cannot be
kept is counted, and the count is the note.

**Facts.** `Date` is the latest time an update was issued or updated, `NewestPublished`
the latest it was issued, and `Version` "Fedora" and the release.

### `fedora.TrackingBugs`, `fedora-tracking-bugs`

It gives "the open tracking bugs of the installed packages": what Fedora has filed
against a component and not yet fixed, which the updateinfo does not hold.

**Origin.** Red Hat Bugzilla's REST interface, by `Pages` with a `Gate`. The gate asks
Bugzilla for Fedora's versions (`versions`), and `activeVersion` reads whether the
host's release is an active one. For a release that is not, the gate's answer is the
data, with the standing `inactiveStanding` gives, and no listing is asked. Otherwise
the listing at `Origin.URL` gives the identifiers of the open bugs of the product
Fedora with the keyword `SecurityTracking`, of the release or of rawhide, and `list`
names a page for each `pageSize` identifiers, asking for `bugFields` alone.

**Kept.** The fetched file opens with the gate's answer. `TrackingBugs.Keep` reads it,
and for a release that is not active writes a `trackedHeader` alone, with `Active`
false, refusing any page after it. Otherwise `keptPages` reads every page and
`bug.kept` keeps a `tracked` for each component of each bug: the identifier, the
component, the status, when it last changed, the CVEs its summary opens with
(`summaryCVEs`), and the summary without its trailing tracker tag as the description. A
bug of another release, a rawhide bug that does not say `allReleases`, a closed bug, and
one whose summary opens with no CVE are left out. A bug that is not public or whose
identifier is not a positive number refuses the pages, whatever release it is of, and
so does a bug that would be kept whose time, status, or component cannot be, or that
names no component. No bug kept of an active release is refused.

**Check and read.** `TrackingBugs.Records` refuses another form than `trackedFormat`,
another release, a header that does not say whether the release is active, a count of
bugs below none, a count kept without a description below none or above the bugs, bugs
kept for a release that is not active, and none kept for one that is. `tracked.record`
judges each bug and gives a record with the identifier `rhbz#<n>`, the bug's page under
`bugPage`, its CVEs, and the claim `vulnrecord.Tracks`, affecting the component as a
source package from `vulnrecord.First` with no fix.

**Facts.** `Date` is the latest change of a bug kept, `Version` "Fedora" and the
release, as `Updates` states it, and the note counts descriptions that could not be
kept.

## `oracle`: Oracle Linux's advisories

`oracle.OVAL` is the dataset `oracle-oval`, a `Keeper` and a `held.Source`.

| File | Owns |
|---|---|
| `oracle.go` | `OVAL` as a dataset, `targetOf`, the kept form (`header`, `advisory`, `scored`, `fix`, `counts`, `closing`), `scan`, `Records`, and each `valid` |
| `keep.go` | `Keep`, `keepWithin`, the OVAL document's types, the `keeper` that reads it, and the criteria read as `condition`s within a `scope` |
| `lines.go` | `confine` and `linesOf`: the repository lines a package's fixes fall in |

**Hosts.** `targetOf`: a Linux host whose platform is `oracle`, whose version names a
major release, and whose architecture is in `architectures` (`amd64` as `x86_64`,
`arm64` as `aarch64`).

**Origin.** One file for each major release, `feed` with the release's number, for
every architecture, compressed with bzip2.

**Format.** OVAL definitions in XML: a `generator` with the time the file was written,
then `definitions`, `tests`, `objects`, and `states`. A definition names its advisory,
its severity, the day it was issued, its CVEs with their CVSS scores, the repositories
it is of, and criteria: tests joined by AND and OR. A test names an object, a package or
a file, and a state, what is tested of it. The criteria name tests the file holds after
them, so `keeper` holds the definitions, tests, objects, and states until the document
is read, within `maxExpanded`.

**Kept.** `keeper.fixes` reads every definition's criteria, whether or not the advisory
is for the host, so a condition owatch does not read anywhere in the file refuses it
and nothing is kept from a file that would not pass whole. `packageOf` and `moduleOf`
read a test as a `condition`: the release (`ofRelease`), the architecture (`ofArch`), a
module stream enabled (`ofModule`), a package below a version (`fixedAt`, with the
series of versions it holds for where one is stated), the key a package is signed by
(`signedBy`, read and not kept), and text the package's release holds (`releaseHolds`,
as Ksplice builds are told). An AND group narrows the `scope`, and its package tests
are joined into one `fix` by `fixOf`. Each test of an OR group must be a package's fix
and is one alone (`keeper.either`). `scope.add` keeps a fix only where the scope
states the host's release and no other architecture than the host's. `confine` then
marks with `FromEpoch` each fix of a repository line that is apart
(`repoLine.apart`): its advisories name a repository, the package has another line,
no other line takes an epoch it takes, and its lowest epoch is above 0. A range of
such a fix begins at that epoch, so a build of a lower epoch, which is the release's
own and not of that line, is not judged by it.

What is written is gzip JSON lines: a `header` (`Format`, `Release`, `Arch`,
`Generated`), an `advisory` for each definition with a fix for the host (`ID`, `Issued`,
`Severity`, `CVEs` with their scores, and `Fixes`), and a `closing` with the `counts`.
A score `vectorOf` cannot read as a CVSS vector is left out and counted in
`LeftScores`. `keepWithin` refuses a file that expands past its bound whether or not
the read failed.

**Check and read.** `scan` reads the header with `dataset.FirstLine` and the lines
after it through `dataset.Lines`. `header.valid` refuses another form, a release or
architecture that names no host or is not the host's, and a generated time that is not
one. `advisory.valid` and `fix.valid` refuse an identifier `idPattern` does not match,
a day that is not one, an advisory with no fix, a CVE that is not one or is named
twice, scores `dataset.CheckScores` refuses, and a fix whose version, series, epoch,
module, or release text is not in its pattern. `counts.valid` refuses counts that are
not of the lines read.

`advisory.records` gives a record for each CVE the advisory names, or one by the
advisory's identifier when it names none: the advisory's page under `errata`, its
rating (`ratingOf`), and an `Affected` for each fix, from `vulnrecord.First`, or from
the fix's series or its repository line's epoch, to before the fixed version, with its
module and what its release holds.

**Facts.** `Date` is when the file was generated, `NewestPublished` the latest day an
advisory was issued, `Version` the release and architecture, as `target.String` writes
them, and the note opens with `untracked`: Oracle publishes advisories of updates it
ships, so a vulnerability no update fixed is not listed.

## `nvd`: the National Vulnerability Database

The package is two things: a dataset, the CVEs of applications from NVD's feeds, and
NVD's CVE API as a place other sources name.

| File | Owns |
|---|---|
| `nvd.go` | The API: `Place`, `Read`, `Detail`, the types of a CVE as NVD writes one (`Page`, `Entry`, `CVE`, `Configuration`, `Node`, `Match`, `Metric`, `Stated`, `Product`, `Version`), `CVE.Times`, `CVE.Description`, `CVE.Scores`, and the terms (`License`, `Attribution`) |
| `feed.go` | The feeds and their META files: `readMetas`, `listMetas`, `listFeeds`, `newestYear`, `wholeFeeds`, and `readFeed` |
| `applications.go` | `Applications`, `choose`, `Keep` (`keepWhole`, `keepCurrent`), the kept form, CPE names read (`cpeFields`, `Match.application`), `scan`, and each `valid` |
| `systems.go` | The systems a configuration joins an application to (`Configuration.joined`, `systemsOf`, `runsOn`), and how a host stands to them (`systemOf`, `hostSystem.toAll`) |
| `records.go` | The dataset as a `held.Source`: `Records`, `kept.records`, and how versions as NVD and its sources write them become bounds |

### `nvd.Applications`, `nvd-applications`

It gives "matching of the installed applications" on Windows and macOS hosts, a
`Keeper` and a `held.Source` that combines by `vulnrecord.AnyRange`.

**Origin.** NVD's feeds: a gzip file of CVEs for each year from `firstYear`, and one of
those modified in the last days, each with a META file that states when it was written,
its size compressed, and its SHA-256 expanded. By `Pages`: `listMetas` names the META
file of the modified feed and that of the year it was written in. `Otherwise` asks for
the modified feed's again where the year's holds nothing, as before NVD has written a
new year's feed, and `newestYear` then takes the year before. `listFeeds`, the `Then`,
names the feeds `choose` picks over the copy held, and `Then.Ahead` is set, so the
refresh states what it will fetch before it asks.

`choose` picks every feed (`wholeFeeds`) where no copy is held, where the copy cannot
be read, or where the copy's modified feed was written more than `currentWindow`
before the new one, and records which as the reason. It picks no feed where the copy
is current to the same modified feed, and the modified feed alone otherwise. A
modified feed written before the one the copy is current to is refused.

**Format.** A feed is one JSON object: its form and version, a count, and
`vulnerabilities`. `readFeed` reads it by tokens and gives a CVE at a time
(`eachEntry`), refusing a feed in another form or whose count is not of its CVEs.
`readCompressed` expands it within its bound and holds the modified feed to the
checksum its META file states.

**Kept.** `lineOf` gives what is kept of a CVE. A rejected CVE is written nowhere. One
with configurations is kept with its applications (`applicationsOf`): each vulnerable
match whose CPE name is of an application, as an `application` (vendor, product,
edition, software edition, and target) with a `span` for each version or range of
versions. Where a configuration joins the application by AND to nodes that name
operating systems alone, `RunsOn` holds those systems, a list for each node, and the
same application on other systems is another `application`. A node with software or
hardware in it, and one NVD negates, is not kept, and the application is matched
without it. One with no configuration is kept by what its own source states it affects
(`statedOf`), each product as a `statement`. A CVE that names no application, or
states nothing that can be kept, is written as a `leftOut` with the reason, so a later
refresh knows the copy held it. The description is the first in English, addressed to
the CVE's page (`Detail`).

`keepWhole` reads the modified feed first and then each year's, writing a CVE the
modified feed gives later as that feed gives it. `keepCurrent` reads the modified feed
and the copy held, writes each line held as it is unless the feed gives the CVE anew,
and counts what it did in a `tally`. What is written is gzip JSON lines: a `header`
(`Format`, the `stamp` of the modified feed it is current to, and of the last fetch
of every feed, when the modified feed read with them was written and why they were
fetched), a `kept` or `leaving` for each CVE, and a `closing` with the
`counts` and, in a copy kept current, the `tally`.

**Check and read.** `scan` reads the header with `dataset.FirstLine` and the lines
after it through `dataset.Lines`. `header.valid`, `kept.valid`, `leftOut.valid`,
`application.valid`, and `statement.valid` refuse what `Keep` would not write, and
`counts.check` and `tally.valid` refuse counts that are not of the lines read.

`kept.records` gives a CVE as up to one record of the products with ranges of
versions, one of each product it names so on other releases of the host's system
alone, and one, with the claim `vulnrecord.NoVersion`, of those named at no version, in
that order. Each `Affected` names the product and its vendor in the ecosystem
`applicationsRelease`. `application.on` passes over an application that states a
target that is not the host's system, whether another system's or no system's at
all, or an edition `cpeSystems` names for another system.

`hostSystem.toAll` judges the systems in `RunsOn`, of which the host must be one of each
list. `OSInfo.WindowsRelease` gives a Windows host's product and release.

| The record names | At a version or a range | At no version |
|---|---|---|
| The host's system, or none | Matched | Matched, claiming no version |
| Other releases of the host's system alone | Matched in a record of its own, whose `Detail.Configurations` states those releases | No record |
| Systems of another kind alone | No record | No record |

A record names the releases there were when it was written, so an installed version in
its range is matched on a later one. A release the host does not state, and a system
NVD names with a range of versions, are taken as the host's own.

`span.bounds` and `statement.ranges` read versions into bounds: NVD's four range
members, a version with its update, a wildcard (`wildcards`), a comparison written
into the version (`comparisons`), a range written as a sentence (`sentence`), and the
words a source writes for no version at all (`unstated`).

**Facts.** `Date` is the latest time a CVE kept was modified, `Version` names the
modified feed the copy is current to by when it was written, and `counts.note` says
how the copy came to be kept and what was left out.

### The API as a place

`Place` gives a `dataset.Place` for a query of NVD's CVE API: its listing, which
`listPages` reads for the count and names a page for each `PageSize` CVEs, NVD's
terms, and its `Rate`, five requests in thirty seconds as NVD states for a client
with no key. `Read` reads the pages fetched, a `dataset.CountedPages`. `msrc` names it
as the further place of `msrc-wsl`, and `apple` as the further place of `apple-macos`.

## `msrc`: Microsoft's Security Update Guide

Two datasets, both `Keeper`s and `held.Source`s that combine by `vulnrecord.FixClears`.

| File | Owns |
|---|---|
| `msrc.go` | `Guide`, `productOf`, the guide's rows and titles (`page`, `row`, `article`, `titlePage`, `titled`), the listing and lead, `readGuide`, the kept form (`keptHeader`, `kept`, `fix`), `Records`, `servicing`, and `cumulative` |
| `cvrf.go` | The guide's second place, Microsoft's monthly CVRF documents: `listDocuments`, `keepDocuments`, `windowsProducts`, `documentEntries`, and `entry` with the merge both of the guide's places share |
| `statement.go` | What both datasets keep of a vulnerability's own statement (`statement`, `titled.statement`), the counts of what was left out (`left`), and `mergeSeverity`, how the severity of a vulnerability named twice and of its fixes is merged |
| `wsl.go` | `WSL`, its kept form (`wslHeader`, `wslKept`, `wslFix`), `unitOf`, and `Records` |
| `wslnvd.go` | WSL's second place, NVD: `nvdPlace`, `keepNVD`, `wslKeptOf`, and `wslFixes` |

### `msrc.Guide`, `msrc-windows`

**Hosts.** `productOf`: a Windows host whose build `pkgversion.WindowsBase` reads,
whose architecture is in `guideArchitectures` (`amd64`, `386`, and `arm64`, which the
guide names `x64`, `x86`, and `ARM`), and whose
installation, from `OSInfo.Installation`, is in `installationFilters` (`Client`,
`Server`, `Server Core`). The `product` is the base build, the architecture, and the
installation, and `product.release` writes it, as "10.0.26300 x64 client".

**Origin.** The guide's `affectedProduct` rows at `guide`, filtered to the product
(`product.filter`), by `Pages`:

- `product.lead` is the `Lead`. It asks for the first product of the filter, then the
  first above it, at most `maxProducts` times, and gives the listing's address: the
  rows of the products it found, by their identifiers.
- `list` reads the count of rows and names a page for each `pageSize` of them
  (`listPages`), at most `maxPages`.
- `listTitles` is the `Then`. It reads the rows fetched and names pages of the guide's
  `vulnerability` answer for the CVEs and advisories they name, `titlesPerPage` a page,
  which give each one's title, tag, weaknesses, whether it is exploited, and what
  Microsoft states of it.

`Elsewhere` holds one further place, `documentsListing`, tried when the guide's address
answers that it is gone: Microsoft's monthly CVRF documents, asked for as JSON, with
the standing `documentsStanding` and its own bound, `maxDocumentsFetched`.
`listDocuments` names each document the listing gives, at most `maxDocuments`.

**Kept from the guide.** `Guide.Keep` takes the place the data came from and refuses a
third. `readGuide` parts the fetched file into the pages of rows and, after them, the
pages of titles, and refuses a page whose address cannot be read or a page of rows
after a page of titles. The rows are read by `guidePages`, a `dataset.CountedPages`,
which refuses pages that do not state one count or that hold a row twice, as pages do
when the rows changed while they were fetched. `gathered.add` keeps each row named by a
CVE or an advisory (`identified`) as a `kept` (`row.kept`) and merges the rows of one
identifier (`entry.merge`): each `article` of a row is a `fix`, its KB, its page, its
build moved onto the product's base (`pkgversion.WindowsOnBase`), and its kind
(`kindOf`: a hotpatch, a servicing stack update, or neither). A build that is not four
numbers is left out and counted, and the fix kept without it. Every product the rows
name must have a row of the host's base and architecture.

**Kept from the documents.** `keepDocuments` reads the documents twice. The first pass
(`windowsProducts`) finds which products of the documents are the host's: those named
for Windows 10, Windows 11, or Windows Server whose name gives the host's architecture
and installation (`archOfName`, `installationOfName`) and whose ordinary fixed builds
are most often on the host's base (`baseOf`). A Windows Server name that states no
architecture is x64, a name without "server" is a client's, and a product whose two
most common bases tie is not picked. The second (`documentEntries`) keeps each
vulnerability of those products from the newest document that names it, and drops one
a newer document names without them. `eachDocument` refuses a page that is not an
object and `readDocument` one that names no products. A document states a
vulnerability's title alone, so what is kept from documents has no summaries, detail,
or word on exploitation, and its `Modified` is the time it was first published.

**The statement.** `titled.statement` gives what both places keep of a vulnerability's
own words: the title as its description, addressed to its page (`pageOf`), whether it
is exploited, its tag as one component, its weaknesses by CWE identifier
(`statedWeakness`), and each article of type summary, mitigation, or workaround as
prose (`dataset.ProseOf`). What cannot be kept is left out and counted in `left`.

What is written is gzip JSON lines (`dataset.WriteKept`): a `keptHeader` (the form,
`keptFormat`, the release, the products named, the count of records, and the counts of
what was left out) and a `kept` for each identifier in order.

**Check and read.** `Guide.Check` is `Guide.Records` with no receiver.
`keptHeader.check` refuses another form, another release than the host's, a header
that counts no vulnerability, and one whose counts cannot be. `kept.valid`,
`statement.valid`, and `fix.valid` refuse an identifier that is neither a CVE nor an
advisory, times that are not times, text `dataset.CheckText` refuses, a statement not
read at the vulnerability's page or with detail of a kind the guide states none of, a
kind of fix that is not one kept, and a build not on the base. `kept.records` refuses
an update that restates the vulnerability's severity as its own. An identifier named
twice, text after the
records counted, and a member cut short are refused.

`kept.records` gives one record for each fix: the identifier `KB` and the article's
number, the vulnerability, the fix's page, its own severity or the vulnerability's, and
the host's platform affected from `vulnrecord.First` to before the fix's build. A fix
with no build or of a kind is given with the claim `vulnrecord.FixUnversioned`, and only
where the vulnerability has no ordinary fix. `cumulative` holds back a vulnerability
that names ordinary updates of which none states a build and bounds each such update by
the lowest build of a later update (`bar`), since Windows updates are cumulative.
`servicingOf` reads the host's support and `servicing.judge` marks each fix by when its
vulnerability was published: within security support as it is, after it as needing
Extended Security Updates (`extendedProduct`, with `vulnrecord.Subscription` unless the
host is licensed for that year), and after both as `vulnrecord.NotReleased`.

`Guide.Systems` gives the host's platform at its build as the one unit matched.

**Facts.** `Date` is the latest time a record was modified, `NewestPublished` the
latest it was published, `Version` the product's release, and the note names the
products and each count: left out, not matched for want of an update, rated apart, and
what `servicing.note` says of fixes after the end of servicing.

### `msrc.WSL`, `msrc-wsl`

**Hosts.** A Linux host under WSL (`host.WSL`), whatever its distribution.

**Origin.** The guide's rows whose product names the Subsystem for Linux
(`wslProducts`), listed by `listWSL` with the same `listTitles` after it. Its further
place is NVD's CVEs of the WSL product (`nvdPlace`, built by `nvd.Place`), with the
standing `nvdStanding` and NVD's rate.

**Kept.** From the guide, `row.wslKept` keeps each row as a `wslKept` with a `wslFix`
for each article `unitOf` can tell: a version of three numbers is the WSL package's
(`unitPackage`), and one of four whose address or download address is of the kernel's
release notes or its source (`kernelAddresses`) is Microsoft's kernel's
(`unitKernel`). Any other is left out and
counted. `wslKept.merge` joins the rows of one identifier, taking a severity only one
of them states as the vulnerability's (`mergeSeverity`), and refuses two that differ
in when they were published, their impact, or their scores. From NVD, `keepNVD` keeps
each CVE (`wslKeptOf`) with a fix of the package for each version the source marks
affected below a version of three numbers (`wslFixes`), and its description. A fix of
the kernel is not told from the package's there: a version of another form is left
out and counted, and a CVE whose source names products of which none is the
Subsystem for Linux is left out.

**Check and read.** `wslHeader.check` and `wslKept.valid` refuse as the guide's do, and
a fix whose unit is neither, whose version `pkgversion.WSL` does not read, or whose
article is no address. A text may be read at the guide's page or NVD's.
`wslKept.records` gives a record for each fix, affecting `wslPackageUnit` or
`wslKernelUnit` in the ecosystem `wslRelease` to before the fixed version.

`WSL.Systems` gives the two units: the WSL package at its version, or as not judged
with the reason where its version was not read, and Microsoft's kernel at its release
where the host runs one.

**Facts.** `Date` and `NewestPublished` as the guide's, `Version` `wslRelease`, and a
note that opens with `wslNote` and counts what was left out.

## `apple`: Apple's security releases

`apple.MacOS` is the dataset `apple-macos`, a `Keeper` and a `held.Source` that
combines by `vulnrecord.FixClears`, for a macOS host, and gives "matching of the macOS
release".

| File | Owns |
|---|---|
| `macos.go` | `MacOS` as a dataset and a source of systems, `Origin`, the listing (`listAdvisories`, `rowAdvisory`), `Keep` from both places, an advisory read as CSAF (`readCSAF`) and as its page (`readPage`), and the kept form (`header`, `kept`, `fix`) |
| `records.go` | `Check`, `Records`, `read`, which judges a vulnerability for a host of one major release, `header.check`, and `kept.valid` |

**Origin.** Apple's security releases page, `releasesPage`, by `Pages`.
`listAdvisories` reads its table and names, for each row whose first cell links a
release of macOS to an advisory (`rowAdvisory`), the advisory's CSAF file. Apple
publishes no CSAF of an older advisory, so `Otherwise` is `asPage`: where the CSAF
address holds nothing, the advisory's own page is asked for. `Elsewhere` holds NVD's
CVEs that Apple assigned (`nvdPlace`), tried when the releases page answers that it
is gone, with the standing `nvdStanding`.

**Format.** `readPart` reads each part by its address. `readCSAF` reads a CSAF
document: its title, which names the release (`titleVersion`), the dates it was
released and revised, its one product version, and each vulnerability with its CVE,
the note titled `impactNote`, and whether it is fixed in that version. `readPage`
reads an advisory's page with patterns: its one heading that names a release of
macOS, the dates it was released and revised, and each CVE under the impact stated
before it. The page's title is not read, since Apple leaves some empty.

**Kept.** From the advisories, `keepAdvisories` keeps each CVE as a `kept` with a
`fix` for each advisory that names it: the release's version, the advisory's number,
and the impacts that advisory states of it as descriptions. It is published at the
earliest release and modified at the latest revision of those advisories. From NVD,
`keepNVD` keeps each CVE with a fix for each version of the product macOS its source
marks affected below a version (`macOSFixes`), its scores, and NVD's description. A
CVE of another product is left out. What is written is gzip JSON lines
(`dataset.WriteKept`): a `header` (`Format`, which place it is from, how many
advisories were read and how many as their page, and the counts of what was left out)
and a `kept` for each CVE.

**Check and read.** `MacOS.Check` is `MacOS.Records` with no receiver. `header.check`
refuses another form than `keptFormat`, a place that is neither, a header that counts
no vulnerability, and one whose counts cannot be. `kept.valid` refuses an identifier
that is not a CVE, times that are not times, scores `dataset.CheckScores` refuses, a
vulnerability with no fix, a fixed version `pkgversion.MacOS` does not read, an
advisory that is no number, and a description not read where its place gives it.

`read.take` judges each vulnerability for the host's major release: the oldest fix of
that major is the one given, as a record affecting `release`, "macOS", from
`vulnrecord.First` to before that version, with the advisory's page and its impacts
as the description. A vulnerability fixed only in a later major release is given to
none and counted, since Apple does not say whether the host's release is affected.
`MacOS.Systems` gives the one unit matched, macOS at the host's version, or a
`vulnmatch.System` that is not judged where the version is not stated or is not one
Apple numbers macOS by.

**Facts.** `Date` and `NewestPublished` are the latest a vulnerability was modified
and published, `Version` "macOS" and the newest release the data names, and
`read.note` says which place the data is from, how many advisories were read as their
page, that a Background Security Improvement is not read, where the data's reach for
the host's release begins, and each count.

## `vuxml`: FreeBSD's VuXML

`vuxml.Document` is the dataset `vuxml`, for a FreeBSD host of any release, and a
`held.Source`. It is no `Keeper`: the file is held as fetched, the same bytes
`pkg audit` reads, and expanded on every read.

**Origin.** One address, `address`, a bzip2 file, the same for every host.

**Format.** An XML document in `namespace`: a root `vuxml` of `vuln` entries. `entry`
reads the identifier, the topic, the description as markup, whether the entry is
canceled, the packages affected, each a set of names and of ranges whose bounds are
`ge`, `gt`, `lt`, `le`, and `eq` (`kinds`), the CVEs and FreeBSD security advisories it
refers to, and the dates it was discovered, entered, and modified.

**Check and read.** `Document.Check` is `Document.Records` with no receiver. `read`
expands the file within `maxExpanded`, refusing one that expands past it whether or not
the read failed, and `reader` gives each entry as it is read and holds none.
`entry.record` refuses an identifier that is not a UUID, an entry with no date it was
entered or with a date that is not one, an entry that names no package, a package
element with no name or no range, a range with no bound or a bound that is not one, and
a name, version, or advisory `dataset.CheckText` refuses. A document that gives no
entry is refused.

A canceled entry is not given, and only its identifier is judged. A CVE name
`dataset.ValidCVE` refuses, as the CAN- names of 2005 are, is left out. A range that
`holdsNone` finds can hold no version is left out, and one whose versions cannot be
ordered is kept for the matcher to report. A package element whose every range is left
out gives nothing, and an entry all of whose elements give nothing is not given: it is
not counted among the entries and does not date the data. The description is the topic
and the description's prose (`dataset.ProseOf`), or the topic alone where that cannot be
kept, and an entry any of whose text could not be kept is counted, once.

A record is one entry: its identifier, its page under `entryPage`, its CVEs, each
security advisory as a `vulnrecord.Reference` (addressed under `advisoryPage` where its
name is in `advisoryName`'s form), and an `Affected` for each name of a package element
with that element's ranges, in the ecosystem `release`, "FreeBSD ports". `bounds.bounds`
reads a version `*` as `vulnrecord.First` and opens a range with no lower bound from it.

**The base system.** `Document.Systems` gives the units VuXML names beside the ports:
`baseUserland` at the userland's version, and `baseKernel` at the running kernel's and,
where it differs, the installed one's, each converted by `pkgversion.FreeBSDRelease`.
A version that does not convert, a jail's kernel, and versions that were not read are
given as `vulnmatch.System`s that are not judged, with the reason.

**Facts.** `Date` is the newest date an entry given states, `Version` is `release`, and
the note counts the entries any of whose text could not be kept.

## `kev`: CISA's catalog

`kev.Catalog` is the dataset `kev`, for every host, and gives "known exploitation". It
is a `dataset.Dataset` and no `Keeper`: the store holds the file as CISA serves it.

| | |
|---|---|
| Origin | One address, `feed`, the same for every host, with no index, pages, or further place |
| Format | One JSON object: `catalogVersion`, `dateReleased`, `count`, and `vulnerabilities`, each with `cveID`, `dateAdded`, `dueDate`, `knownRansomwareCampaignUse`, and `cwes`. A member owatch does not name is passed over |
| Bound | `maxBytes`, 16 MiB |
| Facts | `Date` from `dateReleased`, `Version` from `catalogVersion` |

`Catalog.Check` is `Catalog.Read` with its index dropped. `Read` decodes the whole
catalog and refuses one that is not the catalog's JSON, is followed by text, states no
version, a release date that is not a date and time, no count, or a count that is not
the number of its entries, holds no entry, or names an identifier that
`dataset.ValidCVE` refuses or that an earlier entry names. It refuses a catalog
version `dataset.CheckText` refuses, and `entry.stated` refuses a date added or a due
date that is stated and is not a day and a word on ransomware that is stated and
that `dataset.CheckText` refuses. What passes is kept as written.

A run reads it through `held.Run.Exploited`, once, into a `kev.Index`. `Index.Entry`
gives the `Entry` of a CVE (`Added`, `Due`, `Ransomware`) and whether the catalog lists
it, and `Index.ClassCount` gives how many entries name a CWE, an entry counted once
however often it names it.

## `epss`: FIRST's scores

`epss.Scores` is the dataset `epss`, for every host, and gives "exploit prediction". It
is no `Keeper`: the store holds the gzip file as served, and every check and read
expands it.

| | |
|---|---|
| Origin | One address, `feed`, which redirects to the day's file on the same host |
| Format | One gzip member of lines: a comment `#model_version:<version>,score_date:<date and time>`, the header `cve,epss,percentile`, then a row of three unquoted fields for each CVE |
| Bounds | `maxBytes`, 32 MiB compressed; `maxExpanded`, 128 MiB expanded; `maxLine`, 1 KiB a line |
| Facts | `Date` from the score date, `Version` from the model version |

`read` scans the member a line at a time through `dataset.OpenGzipped`, with its own
`splitLines`, which parts lines at a line feed alone so a carriage return stays in the
line and fails its row. It refuses a file that is not gzip, a line past `maxLine`, a
first line or header in another form, a model version `modelVersion` does not match, a
row that is not three fields, an identifier `dataset.ValidCVE` refuses, a score or
percentile that `probability` does not match or that is outside 0 to 1, a CVE an earlier
row names, and a file with no rows. The member's end is judged by `Gzipped.End` before
a row's fault is reported, so a file cut short is refused as that. Every CVE read is
remembered as a `cveKey`, a fixed-size key, until the read ends, so a repeat is found
without holding each identifier's text.

`Scores.Read` takes `wanted`, and keeps the `Prediction` (`Score`, `Percentile`) of each
CVE it reports true for; `Check` passes none and keeps nothing. `cmd/commands/matching`
reads it with the CVEs a run matched, and `Index.Prediction` gives one. `Percent` writes
a probability as a percentage to three significant digits.

## `cvelist`: the CVE Program's list of records

`cvelist.List` is the dataset `cve-list`, for every host, a `Keeper`, and gives "detail
of each CVE from its own record".

| File | Owns |
|---|---|
| `cvelist.go` | `List` as a dataset, the kept form (`header`, `whole`, `kept`, `counts`, `closing`), a release's tag read (`release`, `readRelease`), `scan`, `Check`, `Read`, and `Index` |
| `keep.go` | `Origin`, the files of a release (`wholeAssets`, `hourAsset`, `dayAsset`), `choose`, `Keep` (`keepWhole`, `keepCurrent`), and `tally` |
| `record.go` | One CVE record read: `record`, `container`, `lineOf`, and what is kept of it |
| `zip.go` | The zips: `changedRecords`, `wholeRecords`, and `stream`, which reads a zip within a zip from its local headers |

**Origin.** The list's repository publishes a release each hour, tagged by day and
hour or as closing a day (`tagPattern`). `latest` redirects to the newest, whose
address names its tag (`releaseAt`). By `Pages`: `listNotes` names the release's notes
as the one page, which is fetched for its address alone, and `listAssets`, the `Then`,
names the files `choose` picks over the copy held. `Elsewhere` holds the same address
again with the standing `beforeStanding`, which reads the release before the newest
(`release.before`), for when a file the newest should hold is gone. `RedirectHosts`
names `assetHost`, where a release's files are served from.

`choose` picks the whole list at the day's midnight and the changes since
(`wholeAssets`) where no copy is held, the copy cannot be read, or the copy is of an
earlier day, since no file states all that changed between two days. It picks nothing
where the copy is of the newest release, or of the release that opens the day after
the one the newest closes, and the one file of what changed since
midnight (`currentAsset`) where the copy is of the same day. A newest release before
the one the copy is current to is refused.

**Format.** A file of changes is a zip of JSON records, read by `changedRecords`. The
whole list is a zip that holds one file, `wholeEntry`, itself a zip of every record.
`wholeRecords` reads the inner zip as a stream: `stream.next` reads each file's local
header, expands it, and holds it to its CRC-32, so 3.75 GB of records are read without a
second file on disk. A record is bounded by `maxRecord` and the records of one file by
`maxListExpanded`. A file that is encrypted, that does not state its sizes in its
header, or, being a record's, that is neither stored nor compressed by deflate is
refused.

**Kept.** `lineOf` reads a record: a rejected one is named and not kept, and a
published one is kept where it states something (`kept.state`). From the CNA's
container and each ADP's it takes the files, modules, and routines affected, the CWE
and CAPEC identifiers (`dataset.ValidCWE`, `dataset.ValidCAPEC`), and the
configurations, exploits, workarounds, and solutions stated in English (`inEnglish`).
An entry or a text that cannot be kept is left out and counted (`LeftEntries`,
`LeftTexts`), and a workaround that states only Red Hat's sentence that it gives no
mitigation is left out and counted (`kept.mitigating`, `NoMitigation`). A record's
description, products, references, and scores are not read: a match takes those from
the source it matched in.

`keepWhole` reads the changes, then streams the whole list, writing a CVE the changes
also give as they give it. `keepCurrent` reads the changes and the copy held and
counts in a `tally` what became of each CVE. What is written is gzip JSON lines: a
`header` (`Format`, the release it is current to, and the release and reason the whole
list was last read), a `kept` for each CVE, and a `closing` with the `counts` and, in a
copy kept current, the `tally`.

**Check.** `scan` reads the header with `dataset.FirstLine` and the lines after it
through `dataset.Lines`. `header.valid` refuses a release that is none, a whole list
read after the release the copy is current to, and a reason for reading it that is
none. `kept.valid` refuses an identifier that
is not a CVE, a CVE that states nothing, a mitigation, which no record states, a
workaround that opens with Red Hat's sentence, and whatever `dataset.CheckDetail`
refuses. `counts.check` and `tally.valid` refuse counts that are not of the lines
read.

**Facts.** `Date` is the time the release is current to, `Version` its tag, and
`counts.note` says how the copy came to be kept and what was left out.

**For a run.** `List.Read` takes `wanted` and keeps the `vulnrecord.Detail` of each CVE
it reports true for, each text addressed to the record's page (`recordPage`).
`Index.Detail` gives one. `cmd/commands/matching` reads it with the CVEs a run matched.

## `redhat`: Red Hat's statements of mitigations

`redhat.Statements` is the dataset `redhat-vex`, a `Keeper`, and gives "what Red Hat
states of a mitigation for each matched CVE".

| File | Owns |
|---|---|
| `statements.go` | `Statements` as a dataset, the kept form (`header`, `statement`, `kept`, `counts`, `closing`), `Check`, `Read`, `Index`, and `majorOf` |
| `keep.go` | `Origin`, `Keep`, `keepArchive`, the listing and checksum readers (`listed`, `listChecksum`, `listArchive`, `readChecksum`, `holds`), and every bound on the archive |
| `vex.go` | One VEX file read: `readFile`, the product tree, `releaseOf`, and `found.statements` |

**Hosts.** `majorOf`: a Linux host whose platform is in `platforms` (`redhat`,
`almalinux`, `rocky`, `oracle`, `centos-stream`) and whose version names a major release
from 1 to `maxMajor`.

**Origin.** Three answers, by `Pages` with a `Then`. `latest` is a text file naming the
newest archive. `listChecksum` reads it and names the archive's `.sha256` file as the
one page. `listArchive`, the `Then`, reads that checksum file and names the archive as a
further page unless `holds` finds the copy held is already of that archive and checksum,
so an archive of 473 MB is fetched only when Red Hat has published a newer one.
`listed` reads a listing or a checksum file and refuses one longer than `maxListing`.
`Then.Ahead` is set, so the refresh knows before it asks the operator whether the
archive will be fetched.

**Format.** The archive is a tar compressed with zstd, a CSAF VEX file of JSON for each
CVE. `keepArchive` expands it a file at a time, bounded by `maxArchive` in all,
`maxFiles` files, `maxFile` a file, and `maxWindow` for the zstd window. `readFile`
reads a file by tokens and holds only what it keeps. From `product_tree` it takes each
product whose CPE `stream` matches, a release of Red Hat Enterprise Linux or one of its
extended streams, as a bit of a `releases` set, and each component a relationship places
in such a product. From `vulnerabilities` it takes the CVE and each remediation whose
category is `workaround`, with the products it is of. A file must state its products
before its vulnerabilities and its branches before its relationships.

**Kept.** `Statements.Keep` requires that the data came from `latest` and that
something was fetched, each refused in its own words, and that the first part is the
checksum file of the archive it names. With no further part and a copy held of that
archive, it writes the copy held again. Otherwise the one further part must be the
archive and hash to the checksum stated. What is written is gzip JSON lines: a `header`
(`Format`, `Archive`, `SHA256`), a `kept` for each CVE with a statement (`ID` and its
`statement`s, each a `vulnrecord.Text` and the major releases it is of), and a `closing`
with the `counts`. `found.statements` takes Red Hat's opening sentence that it gives no
mitigation from each text with `dataset.NoMitigation`, keeps the rest with
`dataset.Undescribed`, and keeps a text stated twice once for the releases of both. A
statement left with no text after the sentence, one of no release kept, and one whose
text cannot be kept are each left out and counted (`NoMitigation`, `OtherProducts`,
`LeftTexts`). A statement with no text at all is passed over. An archive that states a
mitigation of something that is not a CVE, names a CVE in two files, or yields no
statement is refused.

**Check.** `scan` reads the header with `dataset.FirstLine` and the lines after it
through `dataset.Lines`. `header.valid` refuses another form, an archive name
`archiveName` does not match, or a checksum that is not one. `kept.valid` refuses an
identifier that is not a CVE, a CVE with no statement, a statement
`dataset.CheckOwnPage` refuses, one with no text, one that opens with the no-mitigation
sentence, releases that are not major releases in order each once, and a text kept
twice. `counts.valid` refuses counts that are not of the lines read. A CVE named twice,
text after the counts, and data that ends without them are refused.

**Facts.** `Date` is the day in the archive's name, `Version` the archive's name
without its suffix, and `Note` is `counts.note`: how many CVEs and files, and each count
of statements left out.

**For a run.** `Statements.Read` takes the host and `wanted`. For each CVE wanted it
keeps the statements of the host's major release as the `Workarounds` of a
`vulnrecord.Detail`, each stated by Red Hat of that release and addressed to the CVE's
page under `cvePages`. `Index.Detail` gives one. `cmd/commands/matching` reads it for
the CVEs a run matched, on a host it applies to.

## `contents`: the file lists of Ubuntu's archive

`contents.Ubuntu` is the dataset `ubuntu-contents`, a `Keeper`, and also a
`held.SnapFiles`. It gives "the package inside a snap that installs a file an audit
condition rests on".

**Hosts.** `indexesFor` decides: a Linux host with snaps (`host.Snaps`), of an
architecture in `architectures` (Go's `amd64`, `386`, `arm64`, and `arm`, as Ubuntu's
`amd64`, `i386`, `arm64`, and `armhf`), at least one of whose snaps lists packages of a
release in `suites`, 16.04 to 26.04. The host's own distribution is not asked: a snap
carries packages of the Ubuntu release it was built on whatever the host runs.

**Origin.** One Contents index for each such release, in the order of `suites`:
`<archive>/dists/<suite>/Contents-<arch>.gz`, the first as `Origin.URL` and the rest as
`Origin.Files`. The archive is `primary` for `amd64` and `i386` and `ports` for the
other two.

**Format.** Each index is gzip text of two columns: a path beneath the root, which may
hold spaces, and after the last space or tab the packages that install it, separated by
commas, each with its section before a slash. An older index opens with text that ends
at the line `FILE LOCATION`, which `pastPreamble` reads past, within `maxPreamble`
lines, and that line may be the first. An index is read as every gzip member it holds,
not through `dataset.OpenGzipped`, because each of Ubuntu's ends with a second member
that expands to nothing. Each is bounded by `indexExpanded` in what it expands to and
`maxLine` a line.

**Kept.** `Ubuntu.Keep` takes part `i` of what was fetched as the index of release `i`
and writes the blocks format of `internal/dataset`: a lead (`lead`: the form,
`keptFormat`, and the architecture), blocks of `line` (`Path`, `Packages`) each closed
with a `span` (the release and the least and greatest path it holds), and an index
headed by `counts`, a `tally` for each release. A block closes at `blockFiles` files or
`blockText` bytes of lines and at the end of each index, so none spans two releases.
`fileOf` leaves out, uncounted, every file under a directory in `left` (`usr/include/`,
`usr/share/`, and `usr/src/`), and keeps of each package its name alone. A path
`checkPath` refuses is left out and counted in `tally.Left`. A line that is not two
columns, or that names something `isPackageName` refuses, refuses the index, but for a
line under a directory left, which is not judged past its path. An index that gives
no file kept is refused.

**Check.** `Ubuntu.Check` walks every block with `dataset.WalkBlocks`, bounded by
`blockExpanded`. `checkLead` refuses another form or another architecture than the
host's. `readBlock` and `readLine` refuse a path `checkPath` refuses, one in a directory
that is left out, a line with no package or a package that is not one named once, and a
block whose least and greatest paths are not those its span states. `countsOf` refuses
counts of no release, of a release not in `suites`, or out of order, and `Check` refuses
counts that are not of the releases and files read. Lists that lack a release the host's
snaps name are held, and the note says which is missing.

**Facts.** `factsOf` gives `Version`, the releases held and the architecture, and
`Note`: `leftNote`, each release's count of files left out, and each release a snap
names that is not held. It states no date, so the data is dated by its fetch.

**For a run.** `Ubuntu.Files` is given the kept data through `Store.ReadPart` and
`wanted`, the paths asked of each release. `asked` and `asking.needs` choose the blocks
whose span a path can lie in, `dataset.ReadBlocks` expands those alone, and each is
judged as `Check` judges it. `places` asks a path under a merged directory (`merged`:
`bin`, `sbin`, `lib`, and its variants) both with and without `usr/`. It returns each
path's packages by release and every release the data holds. `Ubuntu.Lists` says
whether the lists cover a release for the host, and `Ubuntu.NotKept` gives the reason a
path under a directory left out has no answer.

## `lifecycle`: when a release's support ends

Two datasets, neither a `Keeper`: each is held as its source publishes it. They are
not matched against software. A run reads them into the host's support
(`held.Run.Support`), an `osfingerprint.Support`, which `msrc` judges a fix by.

| File | Owns |
|---|---|
| `lifecycle.go` | `Releases`, the products (`linux`, `freebsd`, `windows`, `windowsServer`), `productOf`, `checked`, and how the host's release is found in a record (`record.releaseOf`, `ofServer`, `ofEdition`) |
| `vendor.go` | `Vendor`, the `vendors` and what each reads its record with (`columns`, `alpineBranches`, `bodhiRelease`, `redHatVersions`), and `vendorChecked` |
| `support.go` | `Releases.Read`, `Vendor.Read`, `HostStates`, and `Statement`, which joins the two into an `osfingerprint.Support` |

### `lifecycle.Releases`, `lifecycle`

**Hosts and origin.** `productOf` gives the host's product at endoflife.date: for a
Linux host the entry of `linux` for its platform, twelve distributions; `freebsd`;
and for Windows `windowsServer` or `windows` by `OSInfo.Installation`. The origin is
the product's record under `products`, one JSON object. openSUSE Tumbleweed has no
release there and so no product.

**Check.** `checked` reads the record whole and refuses one that is not JSON or is
followed by text, whose schema does not open with `schema`, that is of another
product, that holds no release, whose time of last change is not one, or that gives a
release no name or a date that is not a day. A record that names no release of the
host is held: the note says why.

**The host's release.** `record.releaseOf` finds it. For a product numbered by release
it is the release named by the leading numbers of the host's version (`leading`, one or
two by the product's `numbers`). For Windows it is a release that carries the host's
build: `ofServer` prefers one that is not of the Semi-Annual or the Annual channel
(`channels`), and `ofEdition` takes the one of the class of the host's edition
(`editions`), or one named for no class where the edition is not an LTSC one, and none
for an edition `editions` does not name, since Home and Pro, Enterprise and Education,
and the LTSC editions of one build end support on different days.

**Facts.** `Date` is when the record was last changed, `Version` its schema's, and
the note names the host's release, or says why none is named.

### `lifecycle.Vendor`, `lifecycle-vendor`

The distribution's own record of its releases, for a Linux host whose platform is in
`vendors`:

| Platform | Record | Read by |
|---|---|---|
| `alpine` | Alpine's list of releases, JSON | `alpineBranches` |
| `debian` | `debian.csv` of distro-info-data | `columns` |
| `fedora` | Bodhi's record of the one release, JSON | `bodhiRelease` |
| `redhat` | Red Hat's product life cycle data, JSON | `redHatVersions` |
| `ubuntu` | `ubuntu.csv` of distro-info-data | `columns` |

Each `vendor` states its address, its terms, and its `read`, which gives each release as
a `stated`: its name, the day each phase ends (`active`, `security`, `extended`), and
any `further` phase. Fedora's is asked by release (`byRelease`), so a Fedora host whose
version names no release has no origin, and its record must be of the host's release.
`vendorChecked` refuses what the vendor's `read` refuses: a record not in its form or
with no release, a release with no name, and a date that is not one. A record that names
no release of the host is held with the version `noRelease`.

### What a run reads

`Releases.Read` gives a `Release`: the host's release by name, its vendor's page, and
the day each of the three phases ends with the product's label for it. `Vendor.Read`
gives a `VendorRelease`. `HostStates` gives one from the end of life the host's own
product file states, for a host with no vendor's record. `Statement` joins them:
each phase endoflife.date dates is an `osfingerprint.Phase` marked as an estimate
from endoflife.date, and where the vendor dates the same phase its day and source
replace the estimate, which is kept beside it where the two differ. Each `further`
phase of the vendor's follows. Whether a phase has ended is judged against the day
given.

## Imports

- Every source imports `internal/dataset` and `internal/osfingerprint`, for the
  contract and the host a dataset is judged for.
- A matched source (`osv`, `elts`, `fedora`, `oracle`, `nvd`, `msrc`, `apple`,
  `vuxml`) also imports `internal/softwarelist`, `internal/vulnrecord`, and
  `internal/vulnmatch`: its manager and units, the records it gives, and the systems
  it cannot judge.
- `elts`, `vuxml`, `msrc`, `apple`, and `lifecycle` import `internal/pkgversion`, to
  read or order a version where applying, keeping, or giving a record depends on
  one.
- `fedora`, `oracle`, and `vuxml` import `internal/dataset/xmldoc`.
- `msrc` and `apple` import `internal/dataset/nvd`, for the place NVD's API is and
  the types of its pages. No other source imports another.
- `cvelist` and `redhat` import `internal/vulnrecord`, and `contents` imports
  `internal/softwarelist`. `epss` imports `internal/radix`.
- No source imports `internal/dataset/fetch`, `internal/dataset/store`, or anything
  under `cmd`. `cmd/commands/held` imports every source and lists the datasets
  (`Known`, `Matched`). `cmd/commands/matching` names `epss`, `redhat`, and `cvelist`
  to read them, and `internal/vulnmatch` the types of `epss` and `kev`.

## How data flows through it

A refresh asks each dataset that applies for its `Origin` and fetches what it names:
one file, a file an index locates, the pages a listing names, or further files in
order. For a keeper the store then calls `Keep` with what was fetched, the place it
came from, and the copy held, and `Keep` writes the kept form. For the others what
was fetched is what is held. Either way `Check` reads the result whole before it is
installed. Its `Facts` are not stored: every read gives them again.

A run that matches reads each source that applies through `held.Run.Read`: `Records`
reads the header where the kept form has one, refuses a copy whose header names another
release or product than the host's, and gives each record as it is judged, but for
`msrc`, which holds back the vulnerabilities whose updates state no build until the rest
are read. `osv.Snaps` and `contents.Ubuntu` are read through `Run.ReadPart`: the index
of their blocks, and then only the blocks that can name what is wanted. After the match,
`matching` reads `epss`, `redhat` where it applies, and `cvelist`, each for the CVEs
matched alone. `kev` is read once into a `kev.Index`, and the two `lifecycle` datasets
into the host's `osfingerprint.Support`.

## Invariants

- A source opens no network connection and no file: it reads the readers and writes
  the writer it is given.
- A source asks nothing of the host but the `osfingerprint.OSInfo` it is given.
- A dataset whose address depends on the host has no origin for a host it does not
  apply to.
- `Check` and a run's read judge a record by the same code, and each judges every
  record it reads.
- A copy kept in another form is refused, and so is one whose header names another
  release, product, or architecture than the host's. The two kept in blocks hold
  several releases, and a release a host's snaps name that the copy does not hold is
  stated in the note.
- Data past a bound a source sets is refused on every path.
- Prose never refuses a dataset: it is cut to fit, or left out and counted where it
  holds a character a terminal would act on, and the note states the count.
- A CVE is judged by `dataset.ValidCVE` everywhere.
- A matched source is listed in `held.Matched` as a `held.Source`, and a keeper as a
  `dataset.Keeper`, so a missing method fails the build.
- The order in which a source keeps does not follow the iteration of a
  map: records are kept in the order they are served or sorted.

## Tests

Each package's tests are beside it. Those named `live_*` compare with a host's own tools
and run only on that platform, where the tool and the file their environment variable
names are present.

| Tests | Show |
|---|---|
| `osv/osv_test.go` | The twelve datasets and the hosts each applies to, the recorded excerpts of each distribution kept and read back, each distribution's terms (Red Hat's streams, SUSE's and Leap's products, Ubuntu Pro, Debian's markings), what is left out and refused, the zip and tar readers and their bounds, and the kernel's records matched by upstream version |
| `osv/sources_test.go`, `stated_test.go`, `built_test.go` | Binaries listed by source and held within their bounds, what a record's details state of each CVE, and the kernel of a container's host |
| `osv/snaps_test.go` | `Snaps` kept in blocks and in passes, checked after the snaps change, each refusal, and a read of only the blocks that name a source |
| `elts/elts_test.go` | Keep and records, descriptions, a fix carried by Freexian's archive, each refusal, and the indexes held to their bound |
| `fedora/fedora_test.go`, `tracking_test.go` | The index located and refused, the excerpt's records, matching as dnf does, the expansion bound, the tracking bugs' pages and gate, and an inactive release |
| `fedora/live_linux_test.go` | On a Fedora host, the same answers as its own tools by advisory and by CVE |
| `oracle/oracle_test.go` | Advisories kept, the criteria judged as stated, epochs and repository lines, a damaged file, and the bound on what expands |
| `nvd/nvd_test.go`, `applications_test.go`, `records_test.go`, `systems_test.go` | The API as a place and its pages, the feeds and META files, keeping whole and current and from the copy held, each refusal, the bounds a statement of versions becomes, and how a host stands to the systems a record names |
| `msrc/msrc_test.go`, `cvrf_test.go`, `statement_test.go` | The host's product, the listing and lead, updates as records and their builds, fixes judged by the end of servicing, titles, the monthly documents keeping what the guide keeps, and each refusal |
| `msrc/wsl_test.go`, `wslnvd_test.go` | The rows of the Subsystem for Linux, its units, matching by version, NVD as the second place, and each refusal |
| `apple/macos_test.go` | The advisories listed, a CSAF file and a page read, the oldest fix of the host's major release, the reach of the data, NVD's CVEs of macOS, and each refusal |
| `vuxml/vuxml_test.go` | The excerpt's records, matching as `pkg audit` did, the base system, contradictory ranges, and each refusal |
| `vuxml/live_freebsd_test.go` | On a FreeBSD host, the same answers as `pkg audit` |
| `kev/kev_test.go`, `epss/epss_test.go` | The recorded catalog and excerpt accepted, each refusal, the index and counts, every form of score, and the expansion bound |
| `cvelist/*_test.go` | A release's files and the choice between them, keeping whole, from the release before, and current, the zips read, what a record's line keeps and leaves out, and each refusal |
| `redhat/*_test.go` | An archive kept within its bounds, the copy held kept as it is where it is of the archive named, a VEX file read, the release a product names, and each refusal |
| `contents/contents_test.go` | The indexes kept in blocks and read by path, a path that cannot be kept, a block of long lines, and each refusal |
| `lifecycle/*_test.go` | The host's release named as each record names it, the Windows product told by the installation, each refusal, and the statement of support from both records with each phase apart |
| `internal/dataset/fetch/cvelist_test.go`, `redhat_test.go` | The two origins located and fetched end to end against a server the test starts |
