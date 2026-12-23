# Orko Watch (owatch)

![Orko Watch][logo]

[logo]: /images/orkowatchv2.png "Orko Watch Logo"

owatch audits the security of the machine it runs on, and matches its operating system
and software against public vulnerability data. It is one program for the terminal, on
Linux, Windows, and FreeBSD, and it scans no other machine and no network.

Developed under Project Orko by Purple Packet Eaters.

**[Install](#installation)** · **[First scan](#your-first-scan)** ·
**[What works today](#what-works-today)** · **[Documentation](#documentation)** ·
**[Contribute](#contributing)** · **[Report a problem](#support)**

> owatch is in its first beta. Expect rough edges, and output that may change between
> releases.

![owatch browse showing the findings, vulnerabilities, software, and sockets of a server][demo]

[demo]: /images/demo.gif "The results browser, on a server made up for this recording"

- **What is wrong with the settings.** SSH, the firewall, accounts, and file permissions
  are judged by rules, and each finding states what was read, why it matters, and how to
  fix it.
- **What is vulnerable.** Installed packages, the kernel, and the system are matched with
  the CVEs their own distribution or vendor states, with the version that fixes each,
  and whether it is known to be exploited.
- **Nothing leaves the machine.** `owatch data refresh` downloads public data. Every scan
  then runs with no network, and no result is sent anywhere.

---

## Installation

One command installs the newest release, checks it against the SHA-256 the release
states, and puts `owatch` on PATH, for a regular account and under `sudo` or in an
elevated terminal. While owatch has only pre-releases, it installs the newest of those.

| System | Installed at | State |
|---|---|---|
| Linux, 64-bit Intel or AMD, and 64-bit ARM | `/usr/local/bin/owatch` | Beta |
| Windows 10, Windows Server 2016, and newer, 64-bit Intel or AMD | `C:\Program Files\orkowatch\owatch.exe` | Beta |
| FreeBSD, 64-bit Intel or AMD | `/usr/local/bin/owatch` | Beta |
| macOS, Intel and Apple silicon | `/usr/local/bin/owatch` | Experimental: not yet run on a Mac |

OpenBSD, NetBSD, and any other processor have no released binary: [build owatch from
source](#from-source).

### Linux, FreeBSD, and macOS

Run it as root or as an account with `sudo`. It needs `awk`, and `curl`, `wget`, or
FreeBSD's `fetch`:

```sh
curl -fsSL https://raw.githubusercontent.com/papa0four/orkowatch/main/scripts/owatch.sh | sh
```

With `wget`, start it with `wget -qO-`, and with `fetch`, with `fetch -qo -`, in place of
`curl -fsSL`. To update or uninstall:

```sh
curl -fsSL https://raw.githubusercontent.com/papa0four/orkowatch/main/scripts/owatch.sh | sh -s -- update
curl -fsSL https://raw.githubusercontent.com/papa0four/orkowatch/main/scripts/owatch.sh | sh -s -- uninstall
```

The binary is root's, and no other account can write it. Where `sudo` does not search
`/usr/local/bin`, as on AlmaLinux and openSUSE, `/usr/bin/owatch` links to it. Tab
completion is installed for each of bash, zsh, and fish the system has.

### Windows

Run it in PowerShell opened with **Run as administrator**:

```powershell
irm https://raw.githubusercontent.com/papa0four/orkowatch/main/scripts/owatch.ps1 | iex
```

To update or uninstall:

```powershell
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/papa0four/orkowatch/main/scripts/owatch.ps1))) update
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/papa0four/orkowatch/main/scripts/owatch.ps1))) uninstall
```

owatch then runs in any new terminal, elevated or not. It is a terminal program: opened
from Explorer, its window closes at once. The binary is not signed with a certificate,
so a browser that downloads it may hold it until you say to keep it.

### Reading before running

Each command above runs a script from this repository. To read it first, download
[owatch.sh](scripts/owatch.sh) or [owatch.ps1](scripts/owatch.ps1), and then run
`sh owatch.sh` or `.\owatch.ps1`, followed by `update` or `uninstall` for those.

To install with no script, download the binary and `checksums.txt` from the
[releases](https://github.com/papa0four/orkowatch/releases). With the
[GitHub CLI](https://cli.github.com/), this shows that a binary was built by this
repository's release workflow:

```sh
gh attestation verify owatch_linux_amd64 -R papa0four/orkowatch
```

### What uninstalling leaves

Reports you saved stay where they are, and so do the dataset stores, at the paths listed
under [Vulnerability Datasets](docs/reference/datasets.md#vulnerability-datasets).

### From source

Building needs Git and Go 1.27.5 or newer, as `go.mod` requires:

```sh
git clone https://github.com/papa0four/orkowatch.git
cd orkowatch
go build -o owatch ./cmd/owatch
```

On Windows, name the binary `owatch.exe`. To work on owatch, start with the
[contributing guide](docs/CONTRIBUTING.md). `make install` and `make uninstall` are for
that: on Linux, macOS, and WSL, they put a build of the working tree at
`/usr/local/bin/owatch` and remove it.

---

## Your first scan

```sh
owatch data refresh    # download the vulnerability data this machine needs
owatch all             # scan, and open the results
```

`owatch data refresh` can download more than 1 GB, and asks before any download over
100 MiB. Run it as your regular account, since it refuses to run as root or from an
elevated terminal. Without it, owatch still scans, and says what it could not match.

`owatch all` asks before it checks the permissions of every file, which can take several
minutes. Answer `y`, give `--yes` to skip the question, or leave that check out with
`--skip-checks permissions`. In the results, the keys are listed along the bottom, and
`q` quits.

Some settings can be read only by root or an administrator. For the fullest audit, run
the scan again with `sudo owatch all`, or from an elevated terminal on Windows.

| To | Run |
|---|---|
| Audit the settings alone | `owatch audit` |
| List software, with its vulnerabilities | `owatch software` |
| Identify the system, its support, and its vulnerabilities | `owatch osinfo` |
| List open sockets and the programs behind them | `owatch listeners` |
| Save a report, and open it later | `owatch all --report-file .`, then `owatch browse` |
| See every command | `owatch --help` |

A report names the machine's accounts, software, and weaknesses. Take care where you
keep it and whom you send it to.

---

## What works today

| | Linux | Windows | FreeBSD | macOS |
|---|---|---|---|---|
| System and its vulnerabilities (`osinfo`) | yes | yes | yes | untested |
| Software and its vulnerabilities (`software`) | yes | yes | yes | untested |
| Sockets (`listeners`) | yes | yes | not yet | not yet |
| Security audit (`audit`) | yes | yes | yes | not yet |
| Everything at once (`all`) | yes | yes | yes, without sockets | untested |

- **Linux.** The beta was run on Ubuntu 26.04.1, and in containers of Debian 12, Ubuntu
  22.04 and 24.04, AlmaLinux 9, Fedora 43, Arch Linux, openSUSE Leap 15.6 and
  Tumbleweed, and Alpine 3.20. Vulnerabilities in Arch Linux packages are not matched.
  The 64-bit ARM build passes the test suite, and the beta has not been run on an ARM
  machine.
- **Windows.** The beta was run on Windows 11 and Windows 10.
- **FreeBSD.** The beta was run on FreeBSD 15.1.
- **macOS.** The beta has not been run on a Mac.
- **OpenBSD and NetBSD** are built from source, and have not been run.

What each system is matched against, and what owatch cannot judge yet, is under
[Known limitations](docs/user_guide.md#known-limitations).

---

## Documentation

**Using owatch**

| Read | For |
|---|---|
| [User guide](docs/user_guide.md) | Common tasks step by step, a machine with no network, scripts and scheduled runs, and every rule the audit judges |
| [Command reference](docs/reference/commands.md) | Every command and flag, and tab completion |
| [Terminal display](docs/reference/results_browser.md) | The keys and tabs of the results browser |
| [Report reference](docs/reference/reports.md) | Text, JSON, and YAML reports, and what they hold |
| [Dataset reference](docs/reference/datasets.md) | Where the vulnerability data comes from, how it is kept, and where |
| [Citations and notices](docs/reference/citations.md) | The CWE, NIST, CIS, and ATT&CK references, how severity is reached, and third-party terms |

**Working on owatch**

| Read | For |
|---|---|
| [Contributing guide](docs/CONTRIBUTING.md) | Setting up, the checks a change must pass, and how work is proposed and merged |
| [Developer guides](docs/CONTRIBUTING.md#developer-guides) | How each part is built, with a guide for each |
| [The command tree and delivery](docs/dev_guide/command_tree_and_delivery.md) | Where to start reading the code |
| [Releases and installation](docs/dev_guide/releases_and_installation.md) | How a release is made, and the install scripts |

---

## Contributing

Bug reports, ideas, and pull requests are welcome. Start with the
[contributing guide](docs/CONTRIBUTING.md), and open an
[issue](https://github.com/papa0four/orkowatch/issues) before a large change, so the
approach is agreed on first.

---

## Support

For a bug or a question, open an [issue](https://github.com/papa0four/orkowatch/issues).
Leave out your machine's name, addresses, and accounts, since issues are public.

To report a vulnerability in owatch itself, follow the [security policy](SECURITY.md),
which keeps it private until it is fixed.

---

## License

owatch is source-available, under the Apache License 2.0 with the Commons Clause. You
may use, change, and share it. You may not sell it, or a modified version of it, to
third parties for a fee or other consideration, including fees for hosting, support, or
consulting services.

See [LICENSE](LICENSE) for the full terms. `owatch notices` prints the terms of the code
and data of others that owatch carries.
