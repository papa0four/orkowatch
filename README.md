# Orko Watch (owatch)

![Orko Watch][logo]

[logo]: /images/orkowatchv2.png "Orko Watch Logo"

owatch checks the security of the machine it runs on. It looks at how the machine is
set up, then compares its operating system and software with public vulnerability data.
It runs in the terminal on Linux, Windows, and FreeBSD. It doesn't scan networks or
other machines.

Developed under Project Orko by security researcher
[papa0four](https://github.com/papa0four).

**[Install](#installation)** · **[First scan](#your-first-scan)** ·
**[Keys](#moving-around-the-results)** ·
**[What works today](#what-works-today)** · **[Documentation](#documentation)** ·
**[Contribute](#contributing)** · **[Report a problem](#support)**

> owatch is in its first beta. Expect rough edges, and output that may change between
> releases.

<img src="images/demo.webp" width="720" alt="Running sudo owatch all --yes on a server, then looking through the results: a critical SSH finding and how to fix it, a vulnerability in sudo that is known to be exploited and the version that fixes it, the installed software, the open sockets, the datasets used, and the MITRE ATT&amp;CK techniques">

*A scan of a server made up for this demo, with its vulnerability data already
downloaded.*

- **Finds risky settings.** owatch checks SSH, the firewall, user accounts, and file
  permissions. Each finding shows what it saw, why it matters, and how to fix it.
- **Finds vulnerable software.** It checks installed packages, the kernel, and the
  operating system against the CVEs published by your distribution or vendor. It shows
  which version fixes each one, and which are known to be exploited.
- **Keeps results on your machine.** `owatch data refresh` downloads public data. After
  that, scans run without a network connection, and your results aren't sent anywhere.

---

## Installation

The installer downloads the newest release, checks its SHA-256 checksum, and adds
`owatch` to your PATH. There is no stable release yet, so you'll get the newest beta.

### Linux and FreeBSD

Run these as root, or from an account that can use `sudo`.

**Install or update**

```sh
curl -fsSL https://raw.githubusercontent.com/papa0four/orkowatch/main/scripts/owatch.sh | sh
```

**Uninstall**

```sh
curl -fsSL https://raw.githubusercontent.com/papa0four/orkowatch/main/scripts/owatch.sh | sh -s -- uninstall
```

<details>
<summary>No curl? Use wget or fetch</summary>

With `wget`:

```sh
wget -qO- https://raw.githubusercontent.com/papa0four/orkowatch/main/scripts/owatch.sh | sh
```

With `fetch`, on FreeBSD:

```sh
fetch -qo - https://raw.githubusercontent.com/papa0four/orkowatch/main/scripts/owatch.sh | sh
```

To uninstall, add `-s -- uninstall` to the end.

</details>

The installer needs `awk`, which most systems already have. It puts owatch in
`/usr/local/bin`, where only root can change it. On systems such as AlmaLinux and
openSUSE, `sudo` doesn't look there, so the installer also adds a link in `/usr/bin`. It
sets up tab completion for bash, zsh, and fish if you have them.

### Windows

You can use PowerShell or Command Prompt. Find either one in the Start menu, right-click
it, and choose **Run as administrator**.

#### PowerShell

**Install or update**

```powershell
irm https://raw.githubusercontent.com/papa0four/orkowatch/main/scripts/owatch.ps1 | iex
```

**Uninstall**

```powershell
irm https://raw.githubusercontent.com/papa0four/orkowatch/main/scripts/owatch.ps1 -OutFile "$env:TEMP\owatch.ps1"
powershell -ExecutionPolicy Bypass -File "$env:TEMP\owatch.ps1" uninstall
```

#### Command Prompt

**Install or update**

```bat
curl -fsSL -o "%TEMP%\owatch.ps1" https://raw.githubusercontent.com/papa0four/orkowatch/main/scripts/owatch.ps1
powershell -ExecutionPolicy Bypass -File "%TEMP%\owatch.ps1"
```

**Uninstall**

```bat
curl -fsSL -o "%TEMP%\owatch.ps1" https://raw.githubusercontent.com/papa0four/orkowatch/main/scripts/owatch.ps1
powershell -ExecutionPolicy Bypass -File "%TEMP%\owatch.ps1" uninstall
```

Windows Server 2016 doesn't come with `curl`, so use PowerShell there.

#### What these commands do

`irm` and `curl` download the installer script. `iex` runs it right away, and the other
commands save it to your temporary folder and run it from there. `-ExecutionPolicy Bypass`
allows that one script to run, and doesn't change your computer's settings.

The installer puts owatch in `C:\Program Files\orkowatch`. Once it's there, open a new
terminal and run it. You don't need to be an administrator.

#### Without the installer

Download `owatch_windows_amd64.exe` from the
[releases page](https://github.com/papa0four/orkowatch/releases), rename it to
`owatch.exe`, and run it from a terminal in that folder: `.\owatch.exe all`. Your browser
may warn you about the file, because owatch isn't signed with a certificate. To remove
owatch, delete the file.

Double-clicking `owatch.exe` won't work. It's a terminal program, and its window closes
right away.

### macOS

The Linux commands also work on macOS, but this is **experimental**: the security audit
checks user accounts on a Mac and nothing else there yet.

### Supported systems

| System | Processor | State |
|---|---|---|
| Linux | 64-bit Intel, AMD, or ARM | Beta |
| Windows 10, Windows Server 2016, or newer | 64-bit Intel or AMD | Beta |
| FreeBSD | 64-bit Intel or AMD | Beta |
| macOS | Intel or Apple silicon | Experimental |

For OpenBSD, NetBSD, or another processor, [build owatch from source](#from-source).

### Check it before you run it

You can read the installer first: [owatch.sh](scripts/owatch.sh) for Linux, FreeBSD, and
macOS, or [owatch.ps1](scripts/owatch.ps1) for Windows. Download it, then run
`sh owatch.sh` or `.\owatch.ps1`. Add `update` or `uninstall` to do those instead.

You can also skip the installer. Download owatch and `checksums.txt` from the
[releases page](https://github.com/papa0four/orkowatch/releases). If you have the
[GitHub CLI](https://cli.github.com/), this confirms that the file was built from this
repository:

```sh
gh attestation verify owatch_linux_amd64 -R papa0four/orkowatch
```

### What uninstalling keeps

Uninstalling doesn't delete your saved reports or the vulnerability data owatch
downloaded. To remove the data too, delete the folders listed under
[Vulnerability Datasets](docs/reference/datasets.md#vulnerability-datasets).

### From source

You need Git and Go 1.27.5 or newer:

```sh
git clone https://github.com/papa0four/orkowatch.git
cd orkowatch
go build -o owatch ./cmd/owatch
```

On Windows, use `-o owatch.exe`. If you want to work on owatch itself, start with the
[contributing guide](docs/CONTRIBUTING.md). On Linux, macOS, and WSL, `make install`
puts your own build in `/usr/local/bin`, and `make uninstall` removes it.

---

## Your first scan

```sh
owatch data refresh    # download the vulnerability data this machine needs
owatch all             # scan, and open the results
```

The first command can download more than 1 GB, and it asks before any download over
100 MiB. Run it from your regular account, not as root or administrator. If you skip it,
owatch still scans, and tells you what it couldn't check.

The second command asks before it checks the permissions of every file, because that can
take several minutes. Answer `y` to go ahead. You can also run `owatch all --yes` to skip
the question, or `owatch all --skip-checks permissions` to skip that check.

When the results open, use the arrow keys to move and `q` to quit. See
[Moving around the results](#moving-around-the-results) for the rest.

Some settings can only be read by root or an administrator. For the most complete audit,
run `sudo owatch all`, or use an administrator terminal on Windows. Otherwise, a notice
at the top of the results says that some details may be missing.

| To do this | Run |
|---|---|
| Check only the settings | `owatch audit` |
| List your software and its vulnerabilities | `owatch software` |
| Check the operating system, how long it is supported, and its vulnerabilities | `owatch osinfo` |
| List open network connections and the programs using them | `owatch listeners` |
| Save a report in this folder, then open the newest one saved here | `owatch all --report-file .`, then `owatch browse` |
| See every command | `owatch --help` |

Reports list your machine's accounts, software, and weaknesses, so be careful where you
keep them and who you share them with.

---

## Moving around the results

The results have three parts:

- **Left:** the tabs, with filters for the open tab below them.
- **Top right:** the list, such as findings or vulnerabilities.
- **Bottom right:** the details of whatever is selected in the list.

You start in the list. `Enter` takes you into the details, and `Esc` takes you back: from
the details to the list, then from the list to the left side.

In a narrow window, the left side is hidden and the tabs run along the top. Widen the
window to get the filters back.

### Try it

1. Press the up and down arrows to move through the list.
2. Press `Enter` on a finding, then the down arrow to read why it matters and how to fix
   it.
3. Press `Esc` twice to get to the tabs on the left. The up and down arrows open each one.
4. Go back to **Findings** and press `Tab` to get to its filters. Move to one, such as
   **critical**, and press `Enter`. The list now shows only those.
5. To undo a filter, press `Esc`, move to **all**, and press `Enter`.

### Tabs

Press a tab's letter from anywhere. Datasets and MITRE ATT&CK only appear when they have
something to show.

| Key | Tab | What it shows |
|---|---|---|
| `f` | Findings | The settings owatch checked, how serious each problem is, and how to fix it |
| `o` | System | Your operating system and kernel, and their vulnerabilities |
| `s` | Software | Your installed packages, and which ones have vulnerabilities |
| `v` | Vulnerabilities | Every CVE that matches your machine, and the version that fixes it |
| `l` | Sockets | Open network connections, and the programs using them |
| `d` | Datasets | The vulnerability data owatch has, or that this scan installed |
| `m` | MITRE ATT&CK | The attack techniques your findings make possible |

### Keys

| Key | What it does |
|---|---|
| Up, down | Move one line. On the tabs, open the next or previous one. In details with links to other results, go to the next link |
| `Page Up`, `Page Down` | Move one page |
| `Home`, `End` | Go to the top or bottom |
| Left, right | Scroll long lines sideways in the details |
| `Enter` | Open what's selected, follow a link, or apply a filter |
| `Esc` | Go back, or clear a search |
| `Tab`, `Shift+Tab` | Go to the next or previous part of the screen: the tabs, the filters, the list, and the details |
| `[`, `]` | Go to the previous or next tab |
| `/` | Search the list. Press `Enter` to keep the search, or `Esc` to clear it |
| `a` | On Findings, switch between what needs attention and everything checked. On Software, switch between everything and what's affected |
| `x` | Show all of a long text that was cut short, or shorten it again |
| `Backspace` | After following a link to another result, go back |
| `t` | Show the full report as plain text. Press `t` again to return |
| `r` | Download newer vulnerability data and match again. It asks first |
| `q` | Quit |

The keys that work where you are appear along the bottom of the screen, as many as fit.
The [full key reference](docs/reference/results_browser.md#keys) covers every detail.

---

## What works today

| | Linux | Windows | FreeBSD | macOS |
|---|---|---|---|---|
| System and its vulnerabilities (`osinfo`) | yes | yes | yes | untested |
| Software and its vulnerabilities (`software`) | yes | yes | yes | untested |
| Sockets (`listeners`) | yes | yes | yes | not yet |
| Security audit (`audit`) | yes | yes | yes | user accounts only |
| Everything at once (`all`) | yes | yes | yes | untested |

- **Linux:** the beta was run on Ubuntu 26.04.1, and in containers of Debian 12, Ubuntu
  22.04 and 24.04, AlmaLinux 9, Fedora 43, Arch Linux, openSUSE Leap 15.6 and
  Tumbleweed, and Alpine 3.20. On Arch Linux, owatch lists packages but can't match them
  with vulnerabilities. The ARM version passes the test suite, but hasn't been run on an
  ARM machine yet.
- **Windows:** the beta was run on Windows 10 and Windows 11.
- **FreeBSD:** the beta was run on FreeBSD 15.1.
- **macOS:** on an Intel Mac with macOS 15.8.5, the install script works and `audit`
  checks user accounts. The other audit checks aren't available there yet, and the rest
  hasn't been run on a Mac.
- **OpenBSD:** built from source, `osinfo` and `listeners` work on OpenBSD 8.0, and
  `audit` checks the firewall. The software list and the other audit checks aren't
  available there yet.
- **NetBSD:** owatch can be built from source, but hasn't been run there.

The user guide lists [what owatch checks on each system, and what it
can't](docs/user_guide.md#known-limitations).

---

## Documentation

**Using owatch**

| Read | For |
|---|---|
| [User guide](docs/user_guide.md) | Common tasks step by step, offline machines, scheduled scans, and every rule the audit checks |
| [Command reference](docs/reference/commands.md) | Every command and flag, and tab completion |
| [Terminal display](docs/reference/results_browser.md) | The keys and tabs of the results browser |
| [Report reference](docs/reference/reports.md) | Text, JSON, and YAML reports, and what is in them |
| [Dataset reference](docs/reference/datasets.md) | Where the vulnerability data comes from, and where it is stored |
| [Citations and notices](docs/reference/citations.md) | The CWE, NIST, CIS, and ATT&CK references, how severity is decided, and third-party licenses |

**Working on owatch**

| Read | For |
|---|---|
| [Contributing guide](docs/CONTRIBUTING.md) | Getting set up, the checks a change must pass, and how to propose one |
| [Developer guides](docs/CONTRIBUTING.md#developer-guides) | How each part of owatch works |
| [The command tree and delivery](docs/dev_guide/command_tree_and_delivery.md) | Where to start reading the code |
| [Releases and installation](docs/dev_guide/releases_and_installation.md) | How releases are made, and how the installers work |

---

## Contributing

Bug reports, ideas, and pull requests are welcome. Start with the
[contributing guide](docs/CONTRIBUTING.md). For a large change, please open an
[issue](https://github.com/papa0four/orkowatch/issues) first to agree on the approach.

---

## Support

Found a bug, or have a question? Open an
[issue](https://github.com/papa0four/orkowatch/issues). Issues are public, so leave out
your machine's name, addresses, and account names.

If you find a security flaw in owatch itself, please don't open an issue. Follow the
[security policy](SECURITY.md) to report it privately.

---

## License

owatch is source-available under the Apache License 2.0 with the Commons Clause. You can
use it, change it, and share it. You can't sell it, or a modified version of it. That
includes charging for hosting, support, or consulting built on it.

See [LICENSE](LICENSE) for the full terms. Run `owatch notices` to see the licenses of
the third-party code and data it includes.
