# Contributing to orkowatch

[README](../README.md) · [Developer guides](#developer-guides) · [The pipeline](#the-pipeline) · [User guide](user_guide.md) · [Security policy](../SECURITY.md)

orkowatch (binary `owatch`) audits the security of the host it runs on, on Linux,
macOS, Windows, and the BSDs. This guide says how work on it is proposed, made, checked,
and merged. How a part of it is built is in the [developer guides](#developer-guides).

## Getting started

1. Install the Go version `go.mod` names, or a newer one.
2. Install the tools of the pipeline. The top of the [Makefile](../Makefile) lists each
   one with its install command or its page. Install `golangci-lint` with `go install`
   and not from a system's package manager, so it is built with the Go version the
   project is:

   ```sh
   go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@latest
   ```

   CI pins a version of each tool in
   [its workflow](../.github/workflows/ci.yml). Where a tool's newest version reports
   something CI does not, compare the versions first.
3. Run owatch from the source, and then every gate:

   ```sh
   go run ./cmd/owatch --help
   make check
   ```

The Makefile is for Linux, macOS, and WSL. On Windows, run the commands under
[The pipeline](#on-windows) below.

## Developer guides

Read the guide of a subsystem before changing it. Each says what the subsystem is
responsible for, what each file owns, the imports allowed, how to extend it, the
invariants it keeps, and its tests.

| Guide | Covers |
|---|---|
| [The command tree and delivery](dev_guide/command_tree_and_delivery.md) | The commands, how `owatch all` composes its modules, and where a report goes |
| [Selection and report files](dev_guide/selection_and_report_files.md) | The modules and checks a run can select, and the guards of a report file |
| [Host identity, inventory, and sockets](dev_guide/host_identity_inventory_and_sockets.md) | The operating system, its software, sockets, accounts, and Windows folders |
| [Host access](dev_guide/host_access.md) | Running a host's programs, privilege, untrusted paths, and directory walks |
| [The audit](dev_guide/audit.md) | The four checks, their results, and the audit's report |
| [The finding registry](dev_guide/finding_registry.md) | The definitions of findings, their severity, and their citations |
| [Datasets and the store](dev_guide/datasets_and_the_store.md) | How a dataset is fetched, kept, and read |
| [The sources](dev_guide/sources.md) | Each publisher's data and how it is read |
| [Matching](dev_guide/matching.md) | Which vulnerabilities are in what a host runs |
| [Scoring](dev_guide/scoring.md) | CVSS vectors, scores, and severity bands |
| [Association](dev_guide/association.md) | Audit findings tied to vulnerabilities |
| [Rendering and the results browser](dev_guide/rendering_and_the_results_browser.md) | Text safe to print, the live progress, and the browser |
| [Notices](dev_guide/notices.md) | The licenses of what owatch carries and the terms of what it reads |
| [Releases and installation](dev_guide/releases_and_installation.md) | How a release is made, and the scripts that install one |

A change to what a guide states updates the guide in the same pull request. So does a
change to a flag, a default, or a report for the [reference](reference/commands.md), the
[user guide](user_guide.md), and the command's own help, and for the
[README](../README.md) where it shows a command or states what works on a platform.

## Priorities

Every decision is weighed in this order, and none is given up for short-term ease:

1. Scalable
2. Optimal
3. Thorough
4. Safe
5. Modular

## Issues

Open an issue before cutting a branch, from the template that fits:

| Template | For |
|---|---|
| Bug | A confirmed defect with observed behavior |
| Enhancement | A new capability, or an improvement to existing behavior |
| Chore | Maintenance with no change a user sees |
| Docs | Documentation added or corrected |
| Infrastructure | CI, builds, releases, or environments |
| Test | New tests, test infrastructure, or corrections to tests |

Blank issues are disabled. If no template fits, reconsider the scope.

An issue states the work and what was decided, in the template's sections, so someone
who was not part of the discussion can do it. Its acceptance criteria are things that
can be shown to be true.

Report a defect from what was run and seen, with the command and its output. Leave out
what identifies a person or a host: names of hosts and accounts, home directories,
addresses, and serial numbers.

## Branches

`<type>/<issue#>-<short-description>`, for example `bug/12-refused-report-directory`.

- The type is `bug`, `enhancement`, `chore`, `docs`, `infrastructure`, or `test`.
- The description is lowercase and hyphenated, and short enough to read at a glance.
- An issue has one branch, and a branch one issue.

`dev` is always known-good and only receives merges. It is not merged into a branch,
not even to pick up newer work: a branch meets that work when it merges. `main` holds
releases.

Work found along the way that is not the issue's own, a defect, a missing document, or a
piece large enough to stand alone, becomes a child: an issue of its own, attached to the
parent, and a branch cut from the parent's and merged back into it. Children are taken
one at a time, in the order they depend on each other, and a parent merges once its
children have.

Commit each change as it is finished, with a message that says what is now true, and
`Refs #N` on a line of its own at the end.

## Pull requests

Fill in the template's sections: Summary, Scope, Acceptance criteria, and Notes.

- The base is the parent's branch for a child, and `dev` for anything else.
- The acceptance criteria are the issue's, each checked only where it was shown. In a
  comment, say what was run, on which systems, and what was not.
- Keep `Closes #N`. GitHub acts on it only for a merge into the default branch, so close
  the issue by hand after a merge into any other.
- Every merge is by a maintainer.

Write *merge*, and not *promote*, for moving a branch into another.

## The pipeline

A change passes every gate on Linux and on Windows before it merges.

### `make check`

`make check` runs these in order and stops at the first that fails:

| Target | Checks |
|---|---|
| `makefile-check` | The Makefile, with `checkmake`, and a help line for every target |
| `fmt-check` | `gofmt` |
| `vet` | `go vet` |
| `lint` | `golangci-lint` for the system it runs on, with the settings in `.golangci.yml` |
| `lint-platforms` | The same for each supported operating system |
| `govulncheck` | Known vulnerabilities in what owatch calls |
| `gosec` | Security analysis of the code |
| `gitleaks` | Secrets in the history |
| `betterleaks` | Secrets in the history and its commit messages, and private details of a machine: a private address, a home folder, a Windows account's identifier, or a file that belongs on one machine |
| `syft-grype` | An SBOM of the tree, and vulnerabilities in it |
| `test` | Every test, with the race detector |
| `check-platforms` | A build for every supported platform |

Two more are run by hand when a script changes, since `make check` does not run them:
`make shell-lint` for the shell scripts, with `shfmt`, `shellcheck`, and `shellharden`,
and `make ps-lint` on Windows for the PowerShell scripts, with PSScriptAnalyzer.
[Releases and installation](dev_guide/releases_and_installation.md#tests) says how the
install scripts are tested.

The rules for private details are in `.betterleaks.toml`, each with its own tests. In a
test or a document, write addresses of the ranges set aside for examples (192.0.2.0/24,
198.51.100.0/24, 203.0.113.0/24, and 2001:db8::/32) and names such as `alice`. When
`betterleaks` reports a value that is neither a secret nor private, add what
`betterleaks fingerprint` prints for it to `.betterleaksignore`, with the reason.

The `Text Scan` workflow reads each issue, pull request, comment, review, and release
note the same way when it is written or edited. By then the text is public, so check one
that holds captured output first: pipe it to
`betterleaks stdin --config .betterleaks.toml --ignore-file .betterleaksignore --redact`.

A vulnerability `govulncheck` reports in the Go standard library is fixed by updating Go
on the machine that runs it.

### On Windows

```powershell
gofmt -l .
go build ./...
go vet ./...
go test ./...
golangci-lint run --timeout=5m
gosec ./...
govulncheck ./...
```

`gofmt -l` names each file that is not formatted, and nothing where all are.

### CI

CI runs on every push to a branch named as above, and on every pull request into one.
Secrets are always scanned for. The rest is chosen by what changed:

| Changed | Runs |
|---|---|
| A Go file, `go.mod`, `go.sum`, the Makefile, `.goreleaser.yaml`, or anything under `cmd/` or `internal/` | Formatting, vet, lint, tests with the race detector on 64-bit Intel and ARM, `govulncheck`, `gosec`, a build for each of eight platforms, and the SBOM's scan |
| `.golangci.yml` | Lint |
| The Makefile | Its own checks |
| A shell or PowerShell script | That language's formatting and lint, and the test of its install script |

A change to how a release is built runs every job above and builds the release without
publishing it, as `make build-all` does.

CI lints on Linux alone and builds fewer platforms than `make check`, so a passing CI
run does not stand in for it.

## Code

### Design

- One implementation of a job. Before adding a type, a helper, or a field, look for every
  place that does the same job, in every package, and share one. The copy is removed in
  the change that adds the shared one.
- No dead code. What has no caller is removed, exported or not. Before extending or
  documenting code, confirm something calls it: a passing build does not show that.
- Let the compiler hold a contract. A list of implementations has the interface as its
  type, so one missing a method does not build.
- Fail loudly, and validate at the boundary. Nothing that is not done reports success:
  return an error that says what was not read or done, and why.
- No `init` functions. What a platform needs set up is called by name.
- Name a constant for every value of the domain. 0, 1, -1, and an index of a structure
  may stay literal.
- Support 32-bit and 64-bit platforms, and Windows from Windows 10 and Server 2016. A
  count of bytes is an `int64`.

### Rules a check holds

- Only `internal/hostcmd` runs a program of the host, by its fixed path. The linter
  refuses `os/exec` anywhere else but in tests.
- A command reaches a check through `internal/security/audit`. The linter refuses
  `internal/security/checker` anywhere under `cmd`.
- Only `internal/dataset/fetch` opens a network connection.
  `TestNoCommandOpensANetworkConnection` fails for any other.
- Everything linked into owatch, and every dataset, is stated in the notices.
  `TestNoticesStateWhatIsLinked` and `TestNoticesStateEveryDataset` fail where one is
  not.
- A finding's severity is what its CVSS vector computes. The registry refuses a
  definition that states another.

### Text from outside

Text from the host, a file, or a server can hold what a terminal acts on. Print it
through `internal/render`, as [Rendering and the results
browser](dev_guide/rendering_and_the_results_browser.md) describes.

### Naming

- A checker's receiver is named for its check on every platform: `f` for the firewall,
  `p` for permissions, `s` for SSH, and `u` for users.
- American spelling, in code and in text: license, behavior, canceled.

### Comments

- Every package has a `// Package X` comment that says what it does and where it fits.
- Every exported symbol has a comment that begins with its name and tells a caller what
  it does, without the code in view. An unexported one has a comment where it is not
  obvious.
- A comment inside a function says why, where the code cannot.
- Say it in as few sentences as it takes. The history of a change belongs in its commit
  and its pull request.
- No issue or pull request number in code, data, comments, or errors. Describe later work
  in words.
- `#nosec` and `//nolint:` are separate directives and are not put on one line. Each
  names its rule and gives the reason.

## Registry citations

A definition in the finding registry cites what it rests on, and a citation is never
guessed at or stretched. NIST controls come from the bundled catalog. A CIS reference or
a URL gets a `verified` date only after it was compared with its source, and until then
it is kept and not shown to a reader. [The finding
registry](dev_guide/finding_registry.md) gives the rules and the steps.

## Tests

- Tests use the standard `testing` package, and are in a `_test.go` file beside what they
  test, in the same package.
- Most are table-driven: a map or a slice of cases, each named for what it shows.
- `FuzzCompare` in `internal/pkgversion` is the one fuzz test. What it found is kept
  under `testdata/fuzz/`.
- Files a test reads are in `testdata/` beside it. Data taken from a source is named with
  the day it was taken, and what is taken of it is unchanged. Nothing in it identifies
  a person or a host.
- Helpers shared by the tests of several packages are in a package of their own, as
  `internal/dataset/datasettest` is.
- A test of one platform has that platform's build constraint, as the code does.
- A test that compares owatch with a tool of the host skips where the host lacks it.

Show that a test tests something: break the change on purpose, in a way that compiles,
see the test fail for that reason, and restore it. If it still passes, either the test
misses the case or the code was not needed.

A change that reads a host is run on a real one of each platform it touches, and a
change that reads a dataset on the data its source publishes.
