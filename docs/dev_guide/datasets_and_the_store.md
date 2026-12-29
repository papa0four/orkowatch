# Datasets and the store

[README](../../README.md) · [Contributing](../CONTRIBUTING.md) · [All developer guides](../CONTRIBUTING.md#developer-guides)

A dataset is a body of security data owatch holds on the host: a source's records of
vulnerabilities, a catalog, a list of scores, the releases of a product. owatch fetches
each from its source, keeps it in a store on the host, and reads it from there. A run
never reads a source directly and never fetches while it reports.

Seven packages make it up. `internal/dataset` is the contract: what a source states of a
dataset, the manifest kept beside the data, how old held data is, and the helpers every
source reads and keeps its data with. `internal/dataset/fetch` brings data from an
origin over HTTPS. `internal/dataset/store` holds datasets on disk and is the one place
one is read from. `internal/dataset/progress` shows what a change of the store is doing.
`internal/dataset/xmldoc` reads the ends of an XML document. `cmd/commands/held` lists
the datasets owatch knows and reads them for a run. `cmd/commands/refresh` plans and
runs a refresh.

The subsystem decides what a dataset must state, where it may be fetched from and how
much of it, what a held copy must pass before it is read, where the store is and who may
change it, how a copy enters the store, and what a run is told when it cannot read one.
It does not know any source's format: each source's reader is its own package, described
in the sources document, and the store, the fetcher, and the refresh read every source
through `dataset.Dataset`. It does not match records to software or score them:
`cmd/commands/matching` and `internal/vulnmatch` do. It does not define the `owatch
data` commands: `data.go` and `data_refresh.go` in `cmd/commands` do, and call into the
packages here.

## The packages

### `internal/dataset`

| File | Owns |
|---|---|
| `doc.go` | The package comment |
| `dataset.go` | `Dataset`, `Facts`, `Later`, `ValidID`, and `ValidCVE` |
| `keeper.go` | `Keeper`, `Fetched`, `Held`, `Part`, and `FetchLimit` |
| `origin.go` | `Origin`, `Place`, `Index`, `Location`, `Pages`, `Gate`, `Then`, `Further`, `Rate`, and what an origin answers of itself: `Places`, `PagesAt`, `TermsAt`, `RateAt`, `Hosts`, `Allows`, and `Place.Limit` |
| `sink.go` | `Sink`, `Partition`, and `ErrSpentPart` |
| `manifest.go` | `Manifest`, `ManifestFormat`, `DecodeManifest`, `Manifest.Encode`, `Manifest.Validate`, and `ErrManifest` |
| `state.go` | `State`, the three states of a held copy, `OutOfSyncAfter`, `StaleAfter`, and `StateAt` |
| `view.go` | The four states of a dataset that is not read, `View`, `Row`, `Provenance`, `Use`, `Operator`, `Refusal`, `ProvenanceOf`, `WriteText`, `WriteOperatorText`, and `Size` |
| `limit.go` | `Counted` and `Limited`, a reader that counts what it reads and knows when its source held more than a limit |
| `gzip.go` | `Gzipped` and `OpenGzipped`, `Kept`, `BeginKept`, and `WriteKept`, `DecodeLine`, and `FirstLine` |
| `blocks.go` | Data kept in blocks: `BlockWriter` and `BeginBlocks`, `Blocks`, `BlocksIndexAt`, `OpenBlocks`, `ReadBlocks`, and `WalkBlocks` |
| `inorder.go` | `InOrder`, work done on several goroutines and given in the order of its items |
| `lines.go` | `Lines`, `InOrder` over the lines of a reader |
| `counted.go` | `CountedPages`, a reader of pages that each state the one count their entries add up to |
| `text.go` | The bounds and checks on text a dataset keeps: `MaxText`, `MaxProse`, `CheckText`, `Printable`, `Undescribed`, `ProseOf`, `NoMitigation`, `CheckAbridged`, `CheckScores`, `CheckOwnPage`, `CheckReadAt`, `CheckDetail`, `KeepsEntry`, `ValidCWE`, and `ValidCAPEC` |
| `release.go` | `MajorOf`, `MajorMinorOf`, `ReleaseNumbers`, and `NotRelease` |
| `marking.go` | `Marking`, the words a source marks a package with and what it states they mean |

### `internal/dataset/store`

| File | Build | Owns |
|---|---|---|
| `store.go` | every | The package comment, `Store`, `ForProcess`, `At`, `Root`, `Read`, `ReadPart`, `Usable`, `ErrUnusable`, the layout's names (`manifestName`, `dataSuffix`), and `maxEntries` |
| `reading.go` | every | `ForReading` and `Adoption` |
| `adopt.go` | every | `Adopt`, `Owner`, `stageOwned`, and `openOwned` |
| `protected.go` | every | `protection`, `protectedStore`, `ensure`, `judged`, and `ErrOpen` |
| `import.go` | every | `Import`, `Outcome`, `Result` and its five values, `importEntries`, `importOne`, `check`, `install`, `retry`, `copyVerified`, `writeFile`, `writeReplacing`, and `sweep` |
| `refresh.go` | every | `Refresh`, `Fetch`, `Held`, `SharesDownload`, `ErrUnreachable`, `stageAll`, `obtain`, `stage`, `keep`, and the `counted` sink |
| `failure.go` | every | The record of a failed import or refresh: `failure`, `recordFailure`, `readFailure`, `attention`, and `strays` |
| `status.go` | every | `Status`, `heldRow`, `sizedRow`, `unknownDirs`, `dirSize`, and `readDirBounded` |
| `remove.go` | every | `Remove` and `ErrNotHeld` |
| `progress.go` | every | `Progress`, `Step` and its four values, `Reporting`, and the `receiving` sink |
| `lock.go` | every | `lock`, `ErrBusy`, `lockName`, and `dirMode` |
| `lock_unix.go`, `lock_windows.go` | Unix, windows | `openLockFile`, `tryLock`, and `unlock` |
| `transient_unix.go`, `transient_windows.go` | Unix, windows | `transient`, the failures of a file briefly held |
| `root_unix.go`, `root_windows.go` | Unix, windows | `accountRoot` and `RootOf` |
| `root_xdg.go`, `root_darwin.go` | linux and the BSDs, darwin | `underHome` |
| `sysdata_linux.go`, `sysdata_bsd.go`, `sysdata_darwin.go`, `sysdata_windows.go` | each | `systemData` |
| `protect_unix.go`, `protect_windows.go` | Unix, windows | `makeProtected` and `beginProtected` |

Unix here is linux, darwin, freebsd, openbsd, and netbsd.

### The other packages

| Package | File | Owns |
|---|---|---|
| `internal/dataset/fetch` | `fetch.go` | `Client`, `New`, `Locate`, `Fetch`, `TimeLimit`, `Source`, `Page`, `Error`, `ErrElevated`, and every bound on a request |
| `internal/dataset/progress` | `progress.go` | `Report`, `New`, `Expect`, `Nothing`, `Start`, `Stop`, and the three methods of `store.Progress` |
| `internal/dataset/xmldoc` | `xmldoc.go` | `Root` and `End` |
| `cmd/commands/held` | `held.go` | `Known`, `Matched`, `Source`, `SnapSource`, `SnapFiles`, `Run`, `ForHost`, `New`, `Opener`, `Gap`, `Reads`, `ErrDeclined`, `Carried`, and the help text every reading command shares (`ElevatedHelp`, `AskHelp`) |
| `cmd/commands/refresh` | `refresh.go` | `Fetcher`, `NewFetcher`, `Planner`, `Plan`, `Asking`, `OnHost`, `ErrElevated`, `LargeDownload`, `ManyRequests`, `NoNetwork`, and `PrintOutcomes` |
| `cmd/commands/refresh` | `browser.go` | `Browser`, `Help`, and `lineWriter` |
| `internal/dataset/datasettest` | `datasettest.go` | A dataset for tests and the functions that put one in a store |
| `cmd/commands/refresh/refreshtest` | `refreshtest.go` | `Served`, a `Fetcher` that connects to nothing |

## A dataset

A source is a type that satisfies `dataset.Dataset`:

| Method | States |
|---|---|
| `ID` | The dataset's name, which is its directory's in the store and must satisfy `ValidID`: lower-case letters and digits in words joined by single hyphens, at most `maxIDLen` bytes |
| `AppliesTo(host)` | Whether the dataset holds anything about the host, so a host holds only what it can use |
| `Gives` | What a run lacks without it, which a run names before it starts when the dataset is not held |
| `Origin(host)` | Where it is fetched from and under what terms. Only a fetch reads it |
| `MaxBytes` | The most its data may hold |
| `Check(data, host)` | Whether the data is what the source publishes and is for the host, and the `Facts` it learns: the data's date, its version, the newest record's publication for data of one release, and a note |

`Check` is what makes a held copy usable. A manifest says where a copy came from and
what it must hash to, and what is said of the data comes from the data: `Facts` come
from `Check` reading it. Only where a check gives no date is the data dated by its fetch
(`ProvenanceOf`). Every dataset states a version, and status shows a held copy whose
check gives none as unusable.

A dataset that keeps less than its origin serves is also a `dataset.Keeper`.
`FetchMaxBytes` bounds the file fetched, and `Keep` reads that file and writes what the
host needs of it. The store holds what was kept, judged by `Check` as any data is, and
the manifest records the checksum and size of the file fetched (`OriginSHA256`,
`OriginSize`) so what was kept can be traced to it. `Keep` is given a `Fetched`: the
file as an `io.ReaderAt`, its size, the `Place` it came from, the `Part`s it was fetched
in, and `Held`, which reads the copy the store held as the refresh began. `FetchLimit`
gives the most a download may hold for either kind. A place may state less
(`Origin.MaxBytes`, `Place.MaxBytes`), and `Place.Limit` gives the bound a fetch from
that place is held to.

### Origins

`Origin` is one HTTPS address or a way of finding the data from one:

| Field | Means |
|---|---|
| `URL` | The data, or its index or listing |
| `MaxBytes` | The most the data at `URL` may hold, when that is less than the dataset's origin may serve |
| `Elsewhere` | Further places of the same thing, each a `Place`, tried in order when the one before answers that it holds nothing there |
| `Index` | The data's address, checksum, and size are read from an index at `URL` (`Index.Locate` gives a `Location`) |
| `Pages` | The data is in pages a listing at `URL` names (`Pages.List`), at most `MaxPages` of them, kept as one file in the listing's order |
| `Files` | Further addresses fetched after `URL`, in order, and kept with it as one file |
| `RedirectHosts` | The hosts, beyond those of its places and files, a redirect may lead to |
| `License`, `Attribution` | The terms recorded in the manifest of every copy fetched |

`Pages` has further parts. A `Gate` is read before the listing and can stand it down, in
which case its answer is the data and its standing is recorded. A `Lead` finds the
listing's address from up to `MaxAsks` further answers. `Accept` is the media type asked
for. `Otherwise` gives a page's second address, asked when its first holds nothing.
`Then` names further pages from the pages fetched and from the copy held, at most
`PerPage` for each page, and with `Ahead` they are named as the refresh is planned. A
`Place` may state its own `Pages`, `MaxBytes`, `License`, `Attribution`, `Standing`, and
`Rate`: a standing is what holding the data there says of it, recorded in the manifest
and shown in every report, and a rate is the most requests the place's server takes in a
window.

`Origin.Hosts` lists every host a fetch may reach and refuses an origin with a place or
file that is not an HTTPS address of a host, a place whose standing or terms are too
long or hold a control character, a rate that is none, or a redirect host that is not a
host. `Origin.Allows` refuses an address that is not HTTPS, names a user, or is on a
host not in that list, and every request and every redirect passes it.

### The manifest and a copy's age

`Manifest` is written when a copy is fetched: `Format`, `ID`, `Source`, `Standing`,
`Fetched`, `SHA256`, `Size`, `OriginSHA256`, `OriginSize`, `License`, and `Attribution`.
`DecodeManifest` reads at most `maxManifestBytes` and refuses an unknown field or
anything after the manifest. `Manifest.Validate` refuses one that is not of
`ManifestFormat`, has an ID that cannot name a dataset or is another dataset's, states
no fetch time or one later than now, gives a checksum that is not lower-case SHA-256,
gives a size outside what the dataset may hold, records a fetched file by a checksum
that is not one, a size outside what the origin may serve, or one of the two without the
other, names a source that is not an HTTPS address of a host or that names a user, or
holds text longer than `maxTextLen` or with a control character. Every refusal wraps
`ErrManifest`.

`StateAt` gives a copy's age from when it was fetched, not from the date of its data:
`StateCurrent`, `StateOutOfSync` after `OutOfSyncAfter` (seven days), and `StateStale`
after `StaleAfter` (fourteen). A source that publishes rarely would otherwise read as
stale straight after a fetch.

### What a source reads and keeps with

The helpers in `internal/dataset` are the shared way to do what every source does, so
two sources refuse the same input alike.

| Need | Helper |
|---|---|
| Read no more than a limit and know when the source held more | `Limited`, which gives a `Counted` |
| Read one gzip member to its end, bounded in what it expands to | `OpenGzipped`, then `Gzipped.Err` and `Gzipped.End` |
| Keep records as gzip-compressed JSON lines under a head line | `BeginKept`, `Kept.Add`, `Kept.End`, or `WriteKept` |
| Decode a kept line, refusing a member the type does not have | `DecodeLine`, and `FirstLine` for the head |
| Keep data of which a run reads part | `BeginBlocks`, `BlockWriter.Add`, `Close`, and `End`; read with `OpenBlocks` and `ReadBlocks`, or whole with `WalkBlocks` |
| Work items or lines on several goroutines and take the results in order | `InOrder` and `Lines`, on at most `maxWorkers` goroutines |
| Read pages that each state one count | `CountedPages.Read` |
| Bound and check an identifier, a name, or a version | `CheckText`, not empty, at most `MaxText` bytes, with no control character |
| Keep prose | `ProseOf` for markup, `Undescribed.Keep` to keep it within `MaxProse` or leave it out and count it, and `CheckAbridged` to check what was kept |
| Show text from a dataset in a refusal | `Printable` |
| Read a release from a dotted version | `MajorOf`, `MajorMinorOf`, `ReleaseNumbers` |
| Judge a CVE identifier | `ValidCVE`, so one that matches in another dataset is judged the same in both |

Data kept in blocks is a lead frame, block frames, an index frame, and the index's
offset in the last eight bytes. Each frame is one gzip member of JSON lines, and the
index states each block's size, checksum, and what it is about. `Store.ReadPart` checks
the whole file against its manifest and then gives the reader the file, the place of the
index, and the index, and `ReadBlocks` holds each block it reads to the checksum the
index states before it expands it.

## Fetching

`fetch.New` builds the one client that connects, and returns `fetch.ErrElevated` in an
elevated process: a privileged process that reads what a server sends puts that server's
input in front of everything the process can do. The check is made where the client is
built.

A fetch is two steps, and `refresh.Fetcher` names them. `Client.Locate` finds where a
dataset's data is for a host, over the copy held, and how large it is there, and returns
a `fetch.Source`. `Client.Fetch` writes the data from that source to a `dataset.Sink`.

`Locate` refuses an origin whose ways contradict (`checkWays`), then tries each of
`Origin.Places` in order, moving to the next only when an address asked while locating
at a place answers 404 or 410. What it asks depends on the origin: a HEAD of a plain
address for its size, the index, the gate and the listing, a lead's answers, each file's
size, or with `Then.Ahead` the pages themselves. Every answer it reads into memory is
bounded by the limit the dataset states for it, and every address an index or a listing
gives is held to `Origin.Allows`. An index's checksum must be 64 lower-case hexadecimal
digits and its size within what the place may serve. The whole of `Locate` is allowed
`sizeTimeout` for each answer it may need (`locateTimeout`).

`Fetch` draws every byte of every download of one call from one budget, the source's
`Limit`, so pages together are held to what the place may serve. A single file is
written as one part. Pages are fetched up to `pagesInFlight` at a time and written in
the listing's order by the caller's goroutine alone; a page is held in memory up to
`spillAt` and past it in a file in the scratch directory the store gives, and a page
that has arrived and waits its turn still counts as in flight. A page at neither of its
addresses, or any page that fails for good, ends the fetch. With an index, the body's
SHA-256 is compared with the one the index stated. Nothing is signed and no signature is
checked.

What a request carries and what bounds it:

| Thing | Value |
|---|---|
| Method | HEAD or GET, with no body |
| Headers | `User-Agent: owatch`, `Accept-Encoding: identity`, and the dataset's `Accept` when it states one |
| Success | Status 200 alone |
| TLS | Version 1.2 or later, the system's roots |
| Proxy | The address in `HTTPS_PROXY`, and no other variable |
| Redirects | Five followed and the sixth refused (`maxRedirects`), each held to `Origin.Allows`, with no `Referer` |
| Connecting | `connectTimeout` to dial and to complete the handshake, `headerTimeout` for the response's headers |
| A download's time | `TimeLimit`: the size at `floorRate` bytes a second, and never under `downloadTimeout` |
| A stall | `stallTimeout` with nothing received |
| A host's rate | One request every `Rate.Per` divided by `Rate.Requests`, where the place states a rate (`paced`) |

No conditional request is made. A source asked for no more than what changed is asked
through its own readers, which are given the copy held.

A failure is a `fetch.Error`, classified in `failure` and `do`. One that may clear is
tried again by `again`, each wait a random time up to a bound that starts at
`firstRetryWait` and grows by `retryGrowth` to `maxRetryWait`, or the wait a 503 or 429
states in `Retry-After`. A 404 or 410, any other answer below 500 but 429 and 408, a
refused redirect, an unusable proxy, a certificate that does not verify, the time limit,
the caller's own ending, and a write to the sink that fails, as on a full disk, do not
clear. Every other failure may: a 5xx, 429, or 408
answer, a stall, a connection that could not be made or that dropped. The tries also end
when a server states a wait longer than `maxRetryWait`, or when another wait would pass
the time the caller allowed. A connection that could not be made at all, to the server
or to a proxy on the way, is also `Unreachable`, and is tried `unreachableRetries` times
more. A single file tried again is fetched from its start, after `Sink.Restart`, since
not every origin answers a request for the rest of a file; a page tried again is fetched
alone.

## The store

A store is a directory:

| Path | Is |
|---|---|
| `<root>/<id>/manifest.json` | The manifest of the dataset `<id>` |
| `<root>/<id>/<sha256>.data` | Its data, named by the checksum the manifest records, so replacing the manifest is the whole of replacing the data a reader is pointed at |
| `<root>/<id>/failure.json` | The record of a failed import or refresh, until one succeeds |
| `<root>/.lock` | The lock every change of the store takes |
| `<root>/.staging-*` | Where a refresh or an adoption stages what it brings in |
| `<path>.partial` | A file while it is written |

Directories are made with `dirMode` and files with `fileMode`, the owner's alone. A
directory holds at most `maxEntries` entries, and one with more is refused
(`readDirBounded`).

### Which store

`store.ForProcess` gives the store of the account running the process, or the protected
store when the process is elevated. `store.At` gives the store in any directory, which
is how a directory written to carry to another host is one.

| Platform | The account's store | The protected store |
|---|---|---|
| Linux | `<home>/.local/share/owatch/datasets` | `/var/lib/owatch/datasets` |
| FreeBSD, OpenBSD, NetBSD | `<home>/.local/share/owatch/datasets` | `/var/db/owatch/datasets` |
| macOS | `<home>/Library/Application Support/owatch/datasets` | `/Library/Application Support/owatch/datasets` |
| Windows | `<profile>\AppData\Local\owatch\datasets` | `owatch\datasets` under the ProgramData folder |

The home is the one the system records for the account (`account.ByID` on Unix,
`winfolder.Profile` on Windows), and no environment variable is read for it: a run
started with another environment would otherwise use another store.

An elevated run does not use the account's store, because a store in an ordinary account's
home is a directory that account can change. The protected store's own two directories are
made protected (`makeProtected`): mode 0700 on Unix, and on Windows a protected access
control list that gives the system and the administrators full access, with the
administrators made the owner of what is created while the store's lock is held
(`beginProtected`). `Store.judged` asks `elevation.OpenBeyondAdmins` of those two
directories each time the store is locked, made, or listed by `Status`, and of them and a
dataset's directory each time `Store.manifest` reads that dataset, `importOne` is about to
read the copy held of it, `recordFailure` is about to write there, or `Store.attention` is
about to read what needs attention there. A directory someone who is not an administrator
can change is `ErrOpen`. Locking the store, making it, and `Status` return that error, so
a store whose own directory is open is not changed or listed. `Store.manifest` wraps it in
`ErrUnusable`, so an open directory of one dataset makes that dataset unusable and leaves
the rest readable, and `importOne` gives a `Refused` outcome.

A store that is not protected is its account's own, so who can change its directories is
not judged. At the same four places `Store.judged` holds a dataset's directory there to
being a directory itself (`directories`, by `os.Lstat`): a symbolic link or a junction in
its place is refused with "is not a directory", wherever it leads, because an install
deletes every other file it finds beside the dataset. The store's own directory may be a
link, as a data directory kept on another disk is.

### Reading

Every read checks the copy again, since a file on disk is untrusted however it got
there.

1. `Store.manifest` judges the directory in a protected store, opens `manifest.json` as
   a regular file (`fspath.OpenRegular`), decodes it, and validates it for the dataset
   at now.
2. `openData` opens the data file the manifest names and refuses one that is not a
   regular file of the size the manifest records.
3. `readData` gives the data to the caller's `consume` through a reader that hashes and
   counts, then reads whatever `consume` left, and refuses data that is short, long, or
   does not match the manifest's checksum.

The checksum is known only once the last byte is read, so `consume` has already seen data
that may then be refused: nothing it learned may be used unless `Read` returns nil.
`Store.ReadPart` is the same for data kept in blocks, checked whole before the caller is
given any of it. `Store.Usable` does the first two steps and reads none of the data, so a
run can learn before it starts what it cannot read. A dataset is held when its directory
has a manifest in it (`Store.held`); `Store.has` is a directory of the name, whatever is
in it. A dataset not held is `ErrNotHeld`, one held that fails any step is `ErrUnusable`
with the reason, and a directory or a manifest that could not be looked for is the error
of looking.

### Changing the store

`Import`, `Refresh`, `Adopt`, and `Remove` each take the store's lock, waiting up to
`lockWait`, and fail with `ErrBusy` when another process holds it. The lock is `flock`
on Unix and `LockFileEx` on Windows, on a file that is never deleted, so a holder that
is killed leaves the lock free.

A copy enters the store by one path, `importEntries`, whoever brings it:

1. An entry whose name begins with a dot is the store's own and is passed over with no
   outcome. An entry that is not a directory, whose name cannot name a dataset, or that
   this version does not know is `Refused`. One that does not apply to the host is
   `Skipped`.
2. A dataset's directory in a protected store that someone who is not an administrator
   can change, and one in any other store that is a link or a junction, is `Refused` with
   the reason before the copy held there is read, and `recordFailure` writes nothing into
   such a directory.
3. `check` reads the offered copy as any read does, through the dataset's own `Check`,
   then reads the copy held. A copy that fails is `Refused`. A held copy fetched no
   earlier than the offered one is `Kept`.
4. `install` copies the data into the dataset's directory, checking its size and
   checksum again as it copies (`copyVerified`), and writes the manifest over the one
   held (`writeReplacing`), which is the moment the new copy is the one read.
5. A file is written under its `.partial` name, flushed, and renamed into place
   (`writeFile`), so a reader sees the old manifest or the new one.
6. A step that fails because a file is briefly held (`transient`) is tried up to
   `maxAttempts` times (`retry`). An install that still fails is `Failed`, and
   `recordFailure` writes `failure.json` beside the copy held, which stays in place.
7. After an install, `sweep` removes everything else in the directory: the data replaced,
   a record of failure, a partial file. It is tried as any step is (`retry`) and stops at
   the first file it cannot remove. A copy whose leftovers could not all be removed is
   still `Installed`, and its outcome's `Reason` says so with the error of that removal.

`Import` reads a directory in the store's layout and runs that path on each entry. `Adopt`
is how an elevated run comes by what the operator fetched: for each known dataset that
applies, `stageOwned` reads the operator's manifest and data only through open files that
are regular and the operator's own (`openOwned`, `Owner.Owns`), copies a copy fetched
later than the one held into a staging directory of the protected store, the one held read
through `Store.manifest` so that a copy that cannot be used, its directory open to others
included, is not what the operator's is compared with, and the path above then judges it
there, where the operator cannot change it after the copy. `store.ForReading` opens the
process's store and, elevated, adopts first; it returns an `Adoption` holding every
outcome of the adoption, or saying that no account is behind the run.

`Refresh` fetches into a staging directory and then takes the same path:

1. `obtain` makes the dataset's staging directory and has the `Fetch` it was given write
   the download into a `counted` sink, which hashes, counts, records the parts, and
   refuses the write that would pass `dataset.FetchLimit`, whatever the fetch itself
   allows.
2. `stage` writes the manifest: the place fetched from and its standing, the place's
   terms or the origin's, the time, the checksum and the size. For a `Keeper`, `keep`
   first writes what `Keep` keeps, bounded by `MaxBytes`, and the manifest records both
   files.
3. Two keepers whose origins state the same address, with no index, no pages, and no
   further files, share a download (`SharesDownload`): the file the first fetched from
   that address is held until no later dataset reads it. A file fetched from another place
   of the origin is not held, and one larger than the later dataset's `FetchLimit` is
   refused for that dataset.
4. A fetch that could make no connection stops the staging: the dataset is `Failed` and
   recorded as any failed fetch is, what was fetched before it is still installed, and the
   error is `ErrUnreachable`.
5. `installStaged` runs the import path over the staging directory. What that path refuses
   is `Failed` under a refresh, and recorded as a failed refresh unless the refusal was of
   an open directory, where nothing is written.

The store does not know how data is fetched: `store.Fetch` is a function it is given,
and the store tries a fetch again only for a file briefly held, never for the network.
`Store.Reporting` gives a store that tells a `Progress` each `Step` of each dataset
(`StepDownload`, `StepKeep`, `StepCheck`, `StepInstall`).

`Remove` deletes one directory of the store, whether or not it holds a manifest, and
nothing else. A name the store has no directory for is `ErrNotHeld`, and a directory
that could not be looked for is the error of looking. It is the only way a dataset
leaves the store: nothing is removed for being old, for no longer applying, or for being
unknown to this version, since a host without a network cannot fetch it again.

### Status

`Store.Status` gives a `dataset.View`: a `Row` for each known dataset that applies to
the host, and one for each directory in the store that does not apply or that this
version does not know. A held dataset is read whole through its `Check`, so a row that
says current says the data was read and found sound.

| State | Means |
|---|---|
| `StateCurrent`, `StateOutOfSync`, `StateStale` | Held and sound, by its age |
| `StateNotHeld` | Applies and is not held: no directory, or one with no manifest |
| `StateUnusable` | Held and refused, with the reason |
| `StateNotApplicable` | A directory of a dataset that no longer applies to the host, with its size |
| `StateUnknown` | A directory this version does not know, with its size |

A row's `Attention` is what the operator must deal with of a dataset that applies to the
host, held or not: a failed import or refresh from `failure.json`, a `failure.json` that
cannot be read, or an install that did not finish, which `strays` tells by a partial file
or data the manifest does not name, any data where there is no manifest. Nothing is read
for it from a directory open to others: a dataset held there is already `StateUnusable`
with that as its reason and carries no `Attention`, and for one not held the open
directory is the `Attention`. A row of a dataset that does not apply, or that this version
does not know, carries none. The text of a row whose size could not be read says so with
the reason.

## The commands

### `held`: what a run reads

`held.Known` lists every dataset this version knows, in name order, and `held.Matched`
lists those installed packages are matched against, in the order a host's match takes
them. A source is added to one of them. Both are typed so a source that drifts from its
contract does not build: `Matched` lists each as a `held.Source`, and each dataset that
keeps less than it fetches is listed through `keepers` in `Known` or `kept` in
`Matched`, whose parameters require `dataset.Keeper`. `held.go` names the sources it
lists and the three it reads itself, the catalog and the two records of releases;
nothing else in the subsystem names one.

`held.Run` is the datasets one run reads. `ForHost` makes one over `store.ForReading`,
`Known`, and the time; `New` makes one for a test.

| Method | Does |
|---|---|
| `Open` | Opens the store the first time it is asked and keeps it, so an elevated run adopts once |
| `Read`, `ReadPart` | Read a dataset and return a `dataset.Use`: its `Provenance`, or `NotDone` with why nothing was read and what to run |
| `Exploited` | Reads the catalog of known-exploited vulnerabilities once, however often it is asked for |
| `Support` | States the support of the host's release from the records of releases held |
| `Operator` | What an elevated run installed from the operator's store and what it refused, as a `dataset.Operator` |
| `Ask` | Settles before a run collects anything whether it goes on without the datasets it cannot read |
| `ToFetch` | What to run to hold what a run reads |

A dataset that cannot be read is never an error of the module reading it: `Read` returns
a `Use` whose `NotDone` says the store could not be read, the dataset is not held, or it
cannot be used, and the report says so. `Ask` opens the store, so an elevated run adopts
there, and judges each dataset the run reads that applies to the host with
`Store.Usable`, without reading any data. A run that reads no dataset is not asked and
opens nothing. With nothing missing the run goes on. With no one at the terminal it goes
on and says in one line what it goes without. Otherwise it names each `Gap` with what
the run would lack and asks; anything but yes is `ErrDeclined` with what to run. No flag
answers the question.

### `refresh`: bringing datasets in

`refresh.go` is the one file a command is built from that may import
`internal/dataset/fetch`, so it is the one way owatch reaches a network connection.
`owatch data refresh` runs the steps below, and `r` in the results browser runs the plan
and the fetch.

`Planner.Plan` refuses an elevated process with `ErrElevated` before it opens a store or
builds a fetcher. It takes the known datasets that apply to the host, opens the
destination store, builds the fetcher, calls `Sizing` once where it is set, which is how
`owatch data refresh` says it is sizing the datasets, and has the fetcher `Locate` each
dataset over the copy that store holds. Each becomes a `planned`: where the data was
found, its size as the origin states it or the most its place may serve, the time
`TimeLimit` allows, and the dataset before it whose download it shares. A dataset that
could not be located is still planned, by its origin's first address, and located again
when it is fetched.

`Plan.Choose` prints each download and decides which are fetched. One is asked about
when it is larger than `LargeDownload` or may take more than `ManyRequests` requests.
`--yes` fetches all; with no one at the terminal a large one is not fetched and the line
says to pass `--yes`. `Plan.Fetch` gives the store a `store.Fetch` that fetches each
dataset from where the plan found it and calls `Store.Refresh`. `PrintOutcomes` writes a
line per `store.Outcome` and counts those that need the operator, and `NoNetwork` words
the end of a refresh that could not connect, with the route for a host with no network
(`held.Carried`).

`Browser` is the same refresh for the results browser. `Browser.Plan` gives the lines
the browser shows before it asks, and leaves the browser with what to run when the
process is elevated. `Browser.Fetch` fetches, shows progress through `progress.Report`,
and on a refresh that brought every dataset matches the report again through a new
`held.Run`, since a run keeps the store it opened and the catalog it read. It fetches
every dataset planned; `Plan.Choose` is `owatch data refresh`'s alone. `OnHost` gives
the planner, the store, and the new run every command on this host refreshes with, and a
command adds `Run`, `Host`, `Rematch`, and where it needs one `Check`.

### Progress

`progress.Report` is a `store.Progress`. `Expect` tells it how large a download is to
be, and `Nothing` that none is made. On a terminal, `Start` begins rewriting the line of
the step under way every half second, with what was received, of how much, for how long,
and how fast, and `Stop` ends it and returns the first write that failed. Anywhere else
each step gets a line as it begins and as it ends, and nothing is rewritten. Every line
passes through `render.HostText`.

### `xmldoc`

`xmldoc.Root` reads a decoder up to the root element and refuses a document whose root
is not the one named. `xmldoc.End` reads past the root to the end of the file and
refuses an element or text after it. The source reads what lies between.

## Imports

- `internal/dataset` imports no other package of the subsystem. It imports
  `internal/osfingerprint` for the host a dataset is judged for, `internal/vulnrecord`
  for the record types its checks judge, `internal/render`, `internal/duration`, and
  `internal/radix`.
- `internal/dataset/store` imports `internal/dataset`, and `internal/osfingerprint`,
  `internal/elevation`, `internal/fspath`, `internal/account` or `internal/winfolder`,
  and `internal/render`. It does not import `fetch`.
- `internal/dataset/fetch` imports `internal/dataset`, `internal/elevation`,
  `internal/osfingerprint`, and `internal/radix`. It does not import the store.
- `internal/dataset/progress` imports `internal/dataset`, `internal/dataset/store`,
  `internal/render`, and `internal/tone`.
- `internal/dataset/xmldoc` imports `internal/dataset`.
- `cmd/commands/held` imports every source's package, the store, and the packages a
  source's records are stated in. It does not import `fetch`.
- `cmd/commands/refresh` imports `held`, `internal/dataset`, `fetch`, `progress`, the
  store, `internal/elevation`, `internal/osfingerprint`, `internal/render`, and
  `internal/tui`.
- Only `fetch.go` may open a network connection and only `refresh.go` may import
  `fetch`, but for `refreshtest.go`, the stand-in for tests, which may name
  `fetch.Source` and `fetch.Page` alone and which no file but a test may import.
  `cmd/owatch/network_test.go` reads every file of the module that is not a test and
  fails on any other.

## How data flows through it

A refresh, not elevated: `Planner.Plan` locates each dataset that applies; `Plan.Choose`
settles which are fetched; `Store.Refresh` locks the store, has each fetched into
staging through `Client.Fetch`, has a keeper keep what the host needs, writes each
manifest, and installs what passes `Check`; `PrintOutcomes` reports each.

A run: a command gives `Run.Ask` the datasets it reads, and each module then calls
`Run.Read` with a function that reads the data and returns its `Facts`. The store is
opened once, by `Ask` or by the first read, and elevated it then adopts what the
operator holds newer. The store validates the manifest, gives the data, and checks it to
its last byte. The module gets a `dataset.Use` and puts it in its report, where
`Provenance` says which copy was read and `NotDone` why none was.

A host with no network: `owatch data refresh --to <directory> --for <target>` on a host
with one writes a store with `store.At`, and `owatch data import <directory>` on the
host runs `Store.Import` on it.

## Extending it

A source is added as a type in its own package under `internal/dataset`:

1. Give it `ID`, `AppliesTo`, `Gives`, `Origin`, `MaxBytes`, and `Check`. `Check`
   refuses data that is not what the source publishes or is not for the host, and
   returns the data's date and version. State every host a fetch may reach in the
   origin; a redirect to any other is refused.
2. If the host needs less than the origin serves, give it `FetchMaxBytes` and `Keep` as
   well, and have `Check` judge what `Keep` writes. Keep with the helpers above, so the
   kept form is bounded and refused as every other is.
3. Bound and check every text it keeps (`CheckText`, `Undescribed.Keep`,
   `CheckAbridged`). A description that cannot be kept is left out and counted; only a
   fact a match depends on refuses the data.
4. List it in `held.Known`, or in `held.Matched` when installed packages are matched
   against it, which also requires `held.Source`. List a keeper through `keepers` or
   `kept`.
5. Nothing in the store, the fetcher, or the refresh changes. The help of `owatch data`
   names the datasets, so it gains the new one, and [the notices](notices.md) state its
   terms. The sources document describes what a source's reader does.

## Invariants

- Only `fetch.go` opens a network connection, and only `refresh.go` and the tests'
  stand-in import it.
- An elevated process never fetches: `fetch.New` and `Planner.Plan` each refuse it.
- An elevated process reads datasets for a run only from the protected store, and reads no
  dataset, no manifest, and no record of a failure there from a directory, the dataset's
  or the store's own, that someone who is not an administrator can change. An elevated
  `owatch data import` reads the directory it is given, and installs from it only what
  passes the import path.
- Nothing is read from the operator's store by an elevated run but through open files
  that are regular and the operator's own, and nothing is judged there.
- A request goes only to an HTTPS address on a host the dataset's origin lists, and so
  does every redirect.
- A download is bounded by `dataset.FetchLimit`, by the fetcher and again by the store's
  own sink.
- A dataset is read from the store only, and every read validates its manifest and
  checks its data to the last byte against the manifest's size and checksum.
- A copy enters the store by one path, whether fetched, imported, or adopted, and only
  after its dataset's `Check` passed.
- A failed refresh or import leaves the copy held in place, and an outcome of
  `Installed` means the new copy is the one read.
- Nothing is installed or recorded in a dataset's directory of the protected store that
  someone who is not an administrator can change.
- A dataset leaves the store only by `Remove`.
- The store, the fetcher, and the refresh name no source: each is read through
  `dataset.Dataset` and `dataset.Keeper`. The sources are named in `held.go`, and in
  `cmd/commands/matching` for the three read beside a match: `epss.Scores`,
  `redhat.Statements`, and `cvelist.List`.
- A dataset a run cannot read is a line of its report, never an error of the module that
  reads it. A run ends over one only at `Ask`: when the operator does not answer yes, or
  what it prints could not be written or the answer read.
- Text from a manifest or a dataset reaches a terminal only through `render.HostText`.

## Tests

Tests sit beside the code they test, and those of a platform's file carry its build
constraint.

| Tests | Show |
|---|---|
| `internal/dataset/dataset_test.go` | Identifiers, the manifest's round trip and each refusal, `FetchLimit`, `StateAt`, and an origin's hosts, places, terms, and rate |
| `blocks_test.go`, `gzip_test.go`, `lines_test.go`, `inorder_test.go`, `counted_test.go`, `limit_test.go`, `sink_test.go` | The helpers: what is kept is read back, each damaged form is refused, and work is given in order with the first error in item order |
| `text_test.go`, `release_test.go`, `marking_test.go`, `view_test.go` | The checks on text, release numbers, markings, and what status and a report write |
| `store/store_test.go` | A held dataset's status, each damaged copy as unusable, `Read`, `ReadPart`, and `Usable` |
| `store/import_test.go` | Install, refuse, keep, skip, replace and sweep, the record of a failure, and `retry` |
| `store/refresh_test.go` | A refresh's manifest, the copy held given to fetch and keep, a keeper, a shared download, and a refresh stopped as unreachable |
| `store/adopt_test.go` and its platform files | What an elevated store adopts and refuses, including a link and a file that is not the operator's |
| `store/protected_test.go`, `protect_windows_test.go` | A protected store is made protected and is never read when open |
| `store/linked_test.go`, `linked_windows_test.go` | A dataset's directory that is a symbolic link or a junction is refused by import, refresh, and an elevated install, and what it leads to is left as it was |
| `store/lock_test.go`, `remove_test.go`, `root_test.go`, `progress_test.go` | The lock across processes, removal, the account's root on Unix whatever `HOME` says, and the steps a change reports |
| `fetch/fetch_test.go` | What a request sends, every way of locating, the bounds, redirects, which failures are tried again, pages in flight, and the refusal of an elevated process, against servers the tests start |
| `fetch/cvelist_test.go`, `fetch/redhat_test.go` | Two sources' origins located and fetched end to end |
| `progress/progress_test.go`, `xmldoc/xmldoc_test.go` | The lines on a terminal and off one; the documents read and refused |
| `cmd/commands/held/held_test.go` | The store opened once, a dataset not read, the question and how it settles, and what to run |
| `cmd/commands/refresh/refresh_test.go`, `browser_test.go` | The plan, what is asked about, a dataset located again, and the browser's match through a new run |
| `cmd/owatch/network_test.go` | No command can reach a connection but through the two files allowed |

`datasettest.Dataset` is a dataset for tests, and `datasettest.Put` and its siblings
write a copy into a store as a refresh would. `refreshtest.Served` is a
`refresh.Fetcher` that serves from memory and records what it was asked, so a command's
refresh is tested without a connection.