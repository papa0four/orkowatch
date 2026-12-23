# Releases and installation

[README](../../README.md) · [Contributing](../CONTRIBUTING.md) · [All developer guides](../CONTRIBUTING.md#developer-guides)

A tag on `main` builds a release of owatch, and two scripts install, update, and
uninstall one. This guide covers both, since the scripts depend on what a release holds
and what its files are named.

## The files

| File | Owns |
|---|---|
| `.goreleaser.yaml` | What a release holds: the platforms, the names of the assets, and the build |
| `.github/workflows/release.yml` | When a release is built, the gates before it, and its attestation |
| `scripts/owatch.sh` | Installing on Linux, FreeBSD, and macOS |
| `scripts/owatch_test.sh` | Its test |
| `scripts/owatch.ps1` | Installing on Windows |
| `scripts/owatch_test.ps1` | Its test |

`make install` and `make uninstall` are not among them: they put a developer's build of
the working tree in place.

## What a release holds

One binary for each platform `.goreleaser.yaml` lists, named `owatch_<os>_<arch>`, with
`.exe` on Windows, and `checksums.txt`, which gives the SHA-256 of each on a line with
its name. `<os>` and `<arch>` are Go's names. A binary states its tag, as
`owatch version v0.1.0-beta.1`.

The same commit gives the same bytes wherever it is built, so `goreleaser release
--clean --skip=publish` on a checkout of the tag gives the `checksums.txt` of the
release.

## Making a release

1. Merge `dev` into `main` with a merge commit, so `main` holds every commit of `dev`.
2. Tag that commit `v<major>.<minor>.<patch>`, with `-beta.<n>` for a pre-release, and
   push the tag. The workflow refuses a tag that is not on `main`, runs every job of CI,
   builds, attests where each asset was built, and leaves the release as a draft.
3. Check the draft: every checksum, `gh attestation verify` for each asset, and
   `--version` on each platform at hand.
4. Write its notes and publish it, as a pre-release where the tag names one.

A tag is not moved once it is pushed, since a copy of it may be kept elsewhere. What is
wrong with a release is fixed in the next one. A change to a script needs no release:
users run the scripts from `main`.

## What the scripts do

Each takes `install`, `update`, or `uninstall`, and installs where none is named. They
ask nothing of their own, install no other package, and stop at the first thing that is
wrong. `owatch.sh` has `sudo` ask for its password, and looks for `awk`, before it
downloads anything.

Install and update are the same steps, but for update stopping where owatch is not
installed:

1. Read the version installed. One that is no release's, as a developer's build, stops
   the script.
2. Read GitHub's list of releases and take the newest stable one, or the newest
   pre-release while there is no stable one. The order is Semantic Versioning's. Where
   it is no newer than the one installed, nothing is downloaded.
3. Download `checksums.txt` and find the platform's asset in it. A platform with no
   binary is found here, so the scripts hold no list of the platforms.
4. Download the asset, and copy it to where only root, or administrators, can write.
5. Check the SHA-256 of that copy, and run it to see that it states the release's
   version.
6. Move it over the installed one.

Everything before the last step leaves an installed owatch as it was.

| | `owatch.sh` | `owatch.ps1` |
|---|---|---|
| Binary | `/usr/local/bin/owatch` | `%ProgramFiles%\orkowatch\owatch.exe` |
| Copy being checked | `/usr/local/bin/.owatch.new` | `owatch.new.exe` beside the binary |
| Found when elevated | A link at `/usr/bin/owatch`, where `sudo` does not find the binary | The one entry of the machine's PATH |
| Tab completion | Files for bash, zsh, and fish, where the host has them | A line to add to the profile, printed |

Uninstall removes what the table names and nothing else. Reports and dataset stores are
left.

## Extending them

**A platform released.** Add it to `.goreleaser.yaml` and to `SUPPORTED_TARGETS` in the
Makefile. A new operating system also needs its place in `set_platform` of `owatch.sh`,
and both need a run of the script on a host of it and a line in the README.

**An asset renamed.** The scripts on `main` install every release, so a new name breaks
either the releases before it or the ones after. Keep the names.

**A step added.** Put it before the move over the installed binary if it can fail, and
add the case that fails to the test.

## Invariants

- No account but root, or administrators on Windows, can write the installed binary, the
  copy being checked, or the link. The file is copied and never moved from the
  download, since a moved file keeps the access of the account that made it.
- Nothing is installed whose SHA-256 is not the one the release states. This shows a
  download that was damaged or changed on the way. It does not show a release that was
  itself replaced, which `gh attestation verify` does.
- `/usr/bin/owatch` is made, replaced, and removed only where it is a link to the binary.
- The machine's PATH on Windows is read and written with its variables unexpanded, so
  every other entry stays as it was.
- `owatch.sh` is written for `sh`: Alpine and FreeBSD ship no bash.
- `owatch.sh` runs nothing until its last line, whose braces make a script cut short
  anywhere a syntax error, since `sh` runs a piped script as it arrives.
- `owatch.ps1` never calls `exit`, which would close the terminal of a user who runs it
  with `Invoke-Expression`, and defines nothing in that user's session.

## Tests

Each test makes up its own releases and stands in for the download, so it needs no
network. It installs to the real paths, so it refuses to run where owatch is installed.
CI runs both, the second in PowerShell 7 and in Windows PowerShell.

```sh
sh scripts/owatch_test.sh
```

```powershell
.\scripts\owatch_test.ps1
```

| Case | Both show |
|---|---|
| Choosing a release | The newest pre-release, by number and not by text; a stable one over it; never an older one |
| A download refused | One changed, one with no `checksums.txt`, one with no line in it, and one that does not run, each leaving the installed owatch as it was |
| Access | The binary writable by no regular account |
| Uninstall | Nothing of owatch left, and on Windows the PATH as it was |

They do not show that a real release installs. Before a change to either script is
merged, run it against the published release:

- On Linux, in the official image of each family. Start from the image with nothing
  installed, since the packages a test adds bring tools the script may need. Run it as
  root, and as an account whose `sudo` asks for a password, takes a wrong one, and is
  not allowed.
- With `curl` alone, with `wget` alone, with neither, with no network, and interrupted.
- On FreeBSD, as root.
- On Windows, from an elevated terminal, a 32-bit PowerShell, and under the
  `Restricted` execution policy, which is Windows' default. Then run owatch from a
  terminal that is not elevated.
