# Notices

[README](../../README.md) · [Contributing](../CONTRIBUTING.md) · [All developer guides](../CONTRIBUTING.md#developer-guides)

owatch is built with other projects' code, carries data others publish, and reads
datasets it does not carry. The notices state the terms of all three. They are one file,
`internal/notices/THIRD_PARTY_NOTICES.md`, embedded in the binary and printed by
`owatch notices`, so a bare copy of the binary carries the licenses that ask to come
with a copy.

The notices state terms and where a thing came from. They do not decide what a dataset's
origin or attribution is: each dataset states its own, and the notices repeat it.
[Datasets and the store](datasets_and_the_store.md) describes how a dataset's terms are
recorded with every copy fetched and shown in reports, and [The sources](sources.md),
what each dataset is. owatch's own license is `LICENSE`, which is no part of them.

## The packages

| Package | Files | Owns |
|---|---|---|
| `internal/notices` | `THIRD_PARTY_NOTICES.md` | The text |
| | `notices.go` | The embedding, and `Text`, which returns it |
| `cmd/commands` | `notices.go` | `newNoticesCmd`, which builds `owatch notices` |
| | `notices_test.go` | The test that holds the text to every dataset |
| `cmd/owatch` | `notices_test.go` | The test that holds the text to what is linked |

`internal/notices` imports nothing else of owatch. `cmd/commands/notices.go` is the one
file outside the tests that imports it. The tests are under `cmd` since each needs what
is known only there: the binary's own package, and the datasets `held.Known` lists.

## What the text holds

It opens with what it covers, and then holds a section for each source, in three parts:

1. **Data and code owatch bundles.** MITRE's ATT&CK, CWE, and CAPEC; the Center for
   Threat-Informed Defense's mappings; FIRST's CVSS v4.0 calculator, ported in
   `internal/cvss/v4`; and NIST SP 800-53. Each section states what owatch carries, from
   where, and the license as published.
2. **Code compiled in.** The Go standard library and every Go module linked into owatch
   on a platform it supports. Each license, notice, or patent grant is there once, after
   the names of the modules it is of, each name in backticks. A second section holds
   what those modules took from others under terms their own license files do not state:
   the Public Suffix List, Unicode's tables, Ryan Juckett's code, and the parts whose
   source names an origin without a license's text.
3. **Datasets owatch reads.** Each section states where the data is fetched from, what
   is kept of it, that owatch does not carry it, what its tests carry of it where they
   do, its license or that none is stated, and the attribution every report that reads
   it states.

A text inside a fenced block is its publisher's, as published. Everything else is
owatch's own statement.

An address that differs by host is written with a placeholder: `<release>`, or
`<product>` for endoflife.date's. An address asked with a query is written without it.

A few sentences quoted elsewhere in the binary carry their source beside them and no
section here: the passages of FIRST's Implementation Guide in
`internal/security/registry/data/cvss_guide.yaml` are held with the guide's title, its
address, and the date they were read.

## How data flows through it

`go:embed` puts the file in the variable `text` as owatch is built. `owatch notices`
writes `notices.Text` to its output unchanged, and fails where it cannot be written.
`.gitattributes` keeps the file's line endings as LF in every working tree, so the text
is the same bytes on every platform owatch is built on.

## How it is held complete

`TestNoticesStateWhatIsLinked` asks the go command for every package linked into owatch,
for each platform of `SUPPORTED_TARGETS` in the Makefile, without cgo. For each linked
package it takes the files that state terms (`termsFile`: a name that opens with
license, licence, notice, copying, copyright, or patents) from the package's directory
and each above it to the module's own, so a license beside a package a module copied in
is found too. The standard library's are those of `GOROOT`. It fails where the notices
do not name a module, where a module has no such file, and where the text of a file is
not in the notices whole, but for line endings and blank lines around it.

`TestNoticesStateEveryDataset` goes through `held.Known` and, for each host of
`matchedHosts` a dataset applies to, looks for the attribution and address of each place
it may be fetched from. `varying` says which part of an address differs by host and what
the notices write in its place. A dataset with files beside its first is held to those
of the part `main`. It fails for a dataset that applies to no host in the list.

`TestTextsStateThePagesAtATime` holds the count of the phrase "at most four requests at
a time" to the places fetched in pages, so each such section states it.

What no test finds:

- A notice held only in a module's source files. The files are not read, since a comment
  that names an origin has no one form.
- What a dataset's section says of its license, of what is kept, and of the tests. Only
  the attribution and the addresses are compared.
- Bundled data, or code ported by hand, with no section.
- A module no longer linked, whose name and license stay until they are removed.

## Extending it

**A dependency added or updated.** Run `go test ./cmd/owatch`. For each file the test
names, add its text in a fenced block, or, where the same text is there already, add the
module's name to the ones before it. A new version whose license differs only in its
year replaces the old text, and where the old text covered other modules too, is a block
of its own. Then search the linked source of a new module for copyright lines and for
code or data taken from others, and state what its license file does not. Remove what a
module dropped left behind.

**A dataset added.** Add a section with its addresses and attribution as its `Origin`
gives them, and the rest as the sections around it do. Where its address differs by
host, add it to `varying`; where no host of `matchedHosts` in `data_test.go` reads it,
add one. One fetched in pages states the requests at a time.

**Data bundled or code ported.** Read its license before it is added. Add its section in
the same change, with what is carried, where it is kept, where and when it was read, and
the license as published, and name the notices in the file that holds it, as
`attack.yaml`, `cwe.yaml`, and `internal/cvss/v4` do.

## Invariants

- Every copy of the binary carries the whole text, and `owatch notices` prints it
  unchanged.
- Every module linked on a supported platform is named, and each file that states the
  terms of what is linked of it is reproduced whole.
- Every dataset owatch knows has its addresses and attribution stated as the dataset
  gives them.
- A publisher's text is in a fenced block and is not edited.

## Tests

| Tests | Show |
|---|---|
| `cmd/owatch/notices_test.go` | Every linked module named and its terms reproduced |
| `cmd/commands/notices_test.go` | Every dataset's addresses and attribution stated |
| `cmd/commands/data_test.go` | The requests at a time stated of each place fetched in pages |
| `cmd/commands/root_test.go` | `owatch notices` failing when its output is lost, and refusing an argument |
