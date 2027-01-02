# owatch User Guide

[README](../README.md) · Reference: [Commands](reference/commands.md) · [Terminal display](reference/results_browser.md) · [Reports](reference/reports.md) · [Datasets](reference/datasets.md) · [Citations](reference/citations.md)

This guide lists every owatch command and flag, walks through the tasks owatch is
run for, and states what each audit check evaluates on each platform. To install
owatch, see the [README](../README.md#installation). The reference describes the rest in
full, and this guide links to it rather than repeating it:

| Reference | Covers |
|---|---|
| [Commands](reference/commands.md) | Every flag, what each command reports, and tab completion |
| [Terminal display](reference/results_browser.md) | The progress display and the results browser |
| [Reports](reference/reports.md) | Formats, contents, skips, and file names |
| [Datasets](reference/datasets.md) | The vulnerability data, its sources, and its stores |
| [Citations](reference/citations.md) | References, severity, ATT&CK, and third-party terms |

On this page: [commands and flags](#commands-and-flags), [tasks](#tasks), [what each audit
check evaluates](#what-each-audit-check-evaluates), and [known
limitations](#known-limitations).

## Commands and flags

| Command | Arguments | Flags |
|---|---|---|
| `owatch osinfo` | none | report flags |
| `owatch software` | none | report flags |
| `owatch listeners` | none | report flags |
| `owatch audit` (alias `owatch security_audit`) | none | report flags, check flags, `--timeout` (default `10m`) |
| `owatch all` | none | report flags, check flags but the four selection flags, `--skip-modules`, `--timeout` (default `30m`) |
| `owatch browse` | an optional report file | `--input-format`, `-o` |
| `owatch data status` | none | report flags |
| `owatch data refresh` | none | `--to`, `--for`, `--yes` |
| `owatch data import` | a directory | none |
| `owatch data remove` | a dataset's name | `--yes` |
| `owatch notices` | none | none |
| `owatch version` | none | none |
| `owatch completion bash`, `zsh`, `fish`, or `powershell` | none | `--no-descriptions` |
| `owatch help` | an optional command | none |

Every command takes `-h` or `--help`. `owatch -V` and `owatch --version` print the
version as `owatch version` does; the flag belongs to `owatch` alone, and a command
given it refuses it as unknown.

The report flags are taken by each command that produces a report:

| Flag | Meaning | Default |
|---|---|---|
| `-o`, `--output` | Format of the full report: `text`, `json`, or `yaml` | `text`, or `json` for a report file |
| `--plain` | Print the report instead of opening the results browser | off |
| `--report-file <dir>` | Write the report to a file owatch names in that directory | none |
| `--allow-elevated-write` | Let an elevated run write a report outside the working directory and home, or into a directory other users control | off |

The check flags are those of the audit:

| Flag | Meaning | Default |
|---|---|---|
| `--ssh`, `--fwall`, `--users` | Select the SSH, firewall, or users check (`owatch audit` only) | none; with no selection flag every check is selected |
| `--fperms [path]` | Select the permissions check, over the whole system or over the directory or file named, also given as `--fperms=path` (`owatch audit` only) | none |
| `--skip-checks <list>` | Leave out checks, by `firewall`, `permissions`, `ssh`, or `users`, or the flag names `fwall` and `fperms`; a check outside the selection is refused | none |
| `--min-severity <level>` | Leave out findings below `NONE`, `LOW`, `MEDIUM`, `HIGH`, or `CRITICAL`, judged on the severity on this host | `NONE` |
| `-v`, `--verbose` | On a terminal, add the live findings feed to the progress display. `owatch audit -v` also writes its configuration first, and where standard output is not a terminal a line as each task starts, both to standard error, so standard output holds the report alone; neither is written when the report goes to a file | off |
| `-y`, `--yes` | Start a permissions check of the whole filesystem without asking | off |

`--skip-modules` takes `osinfo`, `software`, `listeners`, and `audit`, the modules
`owatch all` runs. It also accepts `datasets`, `history`, `logs`, and `remote`, which
`owatch all` does not run, so naming them changes nothing.

`owatch browse` takes `--input-format json` or `yaml` for a file whose extension does
not name its format, and `-o` for the format shown under `t` (default `text`).
`owatch data refresh` takes `--to <dir>` to write the datasets to a directory instead
of the store, `--for <target>` to fetch for another host (it requires `--to`), and
`--yes` to fetch without asking a dataset larger than 100 MiB or that may take more
than 100 requests. `owatch data remove` takes `--yes` to delete without asking.
Neither has a short `-y`.

What each command reports is in the reference:
[osinfo, software, and listeners](reference/commands.md#osinfo-software-and-listeners),
[the audit's flags](reference/commands.md#audit-flags-owatch-audit-alias-owatch-security_audit),
[all's flags](reference/commands.md#all-flags-owatch-all),
[datasets not held](reference/datasets.md#datasets-not-held),
[the progress display](reference/results_browser.md#progress-display),
[the results browser](reference/results_browser.md#results-browser) and [its keys](reference/results_browser.md#keys),
[output formats](reference/reports.md#output-formats),
[vulnerability datasets](reference/datasets.md#vulnerability-datasets),
[skips and partial runs](reference/reports.md#skips-and-partial-runs),
[results and evidence](reference/reports.md#results-and-evidence),
[report output](reference/reports.md#report-output), and
[shell completion](reference/commands.md#shell-completion).

## Tasks

### A first run on a host with a network

```bash
owatch data refresh
owatch all
```

`owatch data refresh` fetches the datasets this host needs into the account's store.
`owatch all` then fingerprints the system, lists the software and the sockets, matches
the system and its packages against the datasets, and runs the audit. A command that
reads datasets names each one not held or not usable and asks whether to go on; no
flag answers that question.

### A host with no network

On the host with no network, `owatch osinfo` prints a Target line that names it. On a
host with a network, fetch for that target into a directory, carry the directory
across, and install it:

```bash
# On the host with a network
owatch data refresh --to /media/usb/owatch-datasets --for linux/ubuntu/22.04/amd64

# On the host with no network
owatch data import /media/usb/owatch-datasets
```

Copy the Target line as it is printed, and quote it when it holds a space, as a
Windows host's and a container's do.

### Elevated runs

Run as root, with sudo or doas, or from an elevated terminal, owatch reads the
protected store, which only the system and its administrators can change, and first
installs there what the account behind the run holds newer. `owatch data refresh`
never runs elevated: refresh as an ordinary account, then run the elevated command.
Some results need privilege: `owatch listeners` names the process holding another
user's socket only when elevated, and a check that cannot read what it judges reports
`error` with the reason. A report of `owatch audit`, `owatch listeners`, or an `owatch
all` that runs either says at its top when it was made without that privilege, and how to
make a complete one. `owatch listeners` reads the sockets of Linux, Windows, FreeBSD,
and OpenBSD hosts; on macOS and NetBSD it reads none, and says so.

### Narrowing the audit

```bash
owatch audit --ssh --users
owatch audit --fperms /etc
owatch audit --skip-checks permissions
owatch all --skip-modules listeners --skip-checks firewall
```

The permissions check with no path reads the entire filesystem, and on a terminal
owatch asks before starting it; `--yes` skips the question.

On Windows that is every local volume, not `C:` alone: each fixed drive, a volume mounted
in a folder, and a volume with no drive letter, such as a recovery partition, which any
account can still reach. Removable drives, CD and DVD drives, and network drives aren't
scanned, and the report names each with the reason. A drive whose filesystem keeps no
permissions, as FAT32 and exFAT, is reported once as open to every account. To scan one
drive, name it: `owatch audit --fperms D:\`.

### Saving and reopening a report

```bash
owatch all --report-file /path/to/reports
cd /path/to/reports
owatch browse
```

`--report-file` writes the report as JSON unless `-o` names another format, prints
only the line naming the file, and does not open the results browser. `owatch browse`
opens the file named or, with none, the most recently modified `owatch-*.json` or
`owatch-*.yaml` in the current directory. It reads JSON and YAML, the formats that
hold the whole report, and needs a terminal.

### Scripts and scheduled runs

Where standard input or standard output is not a terminal, nothing asks a question:
the run prints its report in the format `-o` names, the full-filesystem permissions
check starts without asking, and a dataset not held is named in one line on standard
error. `owatch data refresh` fetches the datasets that need no question and names
each one that needs `--yes` as not fetched; `owatch data remove` refuses without
`--yes`; and `owatch browse` refuses, since it needs a terminal.

owatch exits 0 when a command completes, whatever it found, and 1, with the error on
standard error, when it does not. Declining the full-filesystem question ("Scan
canceled.") or `owatch data remove`'s question ("Nothing was deleted.") ends with 0;
declining the datasets question ends with 1. `owatch all` exits 0 when one of its
modules fails, and states the failure in its report; it exits 1 when interrupted or
timed out. Every command exits 1 when its report or other output cannot be written,
as on a full disk, and says why; only `--help` does not. Other commands also exit 1
for a refused flag or argument, a failed module or audit, an interruption or timeout,
a dataset `owatch data refresh` did not refresh or `owatch data import` refused or
failed to install, `owatch data remove` with no terminal and no `--yes`, and `owatch
browse` with no terminal. `owatch` and `owatch data` with no command print their help
and exit 0.

On Linux, FreeBSD, OpenBSD, and NetBSD, a mounted filesystem that stops answering can keep
a process that read it from ending. Where one of those kinds is mounted, as NFS on the BSDs
or FUSE on Linux, owatch runs as two processes, so that it still ends with its report and its
usual status. A second process that is stuck stays behind and is named on standard error:

```
owatch: process 1109 is held by a filesystem that does not answer; it ends once the filesystem answers or is unmounted
```

It holds neither the report nor the terminal, and there is nothing to do about it but what
the message says. Ctrl+C gives a read that is stuck up to 30 seconds, and a second one ends
owatch at once.

## What each audit check evaluates

Each check judges the rules below, and each rule is reported as a condition with its
result. The severity shown is the registry's rating; a finding's severity on a host
can differ, as [References](reference/citations.md#references) describes.

Linux hosts are judged by the generic Linux rules, with a Debian, Red Hat, or Arch
family's own wording of some of them where os-release names the family. FreeBSD and
Windows have rules of their own. OpenBSD has rules for its firewall alone and macOS for
its users alone, and the other checks are reported there as not checked. NetBSD has no
audit rules, so `owatch audit` fails there, after its questions, with "audit failed: no
finding definitions for NetBSD; the audit cannot report findings on this platform". Under
`owatch all` the audit module reports that error as `error` while the other modules run.

### SSH

| Rule | Linux | FreeBSD | Windows | Rating |
|---|---|---|---|---|
| `ssh.config_not_found`: no sshd configuration file was found | yes | yes | yes | MEDIUM |
| `ssh.config_path_controlled`: the sshd configuration, a file it includes, or a path component (parent directory) of either is owned by an account other than root, or is writable by everyone or by a group with regular accounts in it; on Windows, an account other than SYSTEM, Administrators, and TrustedInstaller owns or can change one, or can create one that is missing | yes | yes | yes | HIGH |
| `ssh.config_path_on_network`: the sshd configuration, a file it includes, or a path component (parent directory) of either is on a network mount; on Windows, an Include or a link leads to a network share | yes | yes | yes | HIGH |
| `ssh.root_login_permitted`: PermitRootLogin is not disabled | yes | yes | yes | CRITICAL |
| `ssh.password_auth_enabled`: password authentication is enabled | yes | yes | yes | HIGH |
| `ssh.permit_root_login_not_set`: PermitRootLogin is absent | yes | | | HIGH |
| `ssh.password_auth_not_set`: PasswordAuthentication is absent | yes | | | HIGH |
| `ssh.empty_passwords_permitted`: PermitEmptyPasswords is enabled | | yes | | CRITICAL |
| `ssh.server_not_running`: OpenSSH Server is installed but not running | | | yes | MEDIUM |

### Firewall

| Rule | Platform | Rating |
|---|---|---|
| `firewall.no_active_manager`: no firewall blocks new connections to the host | Linux, FreeBSD, OpenBSD | CRITICAL |
| `firewall.accepts_by_default`: a firewall filters the host and still lets most ports be reached, as a ban list alone does, or over IPv6 alone | Linux, FreeBSD, OpenBSD | MEDIUM |
| `firewall.ufw_inactive`: UFW is installed but not enforcing | Linux | HIGH |
| `firewall.firewalld_not_running`: firewalld is installed but not running | Linux | HIGH |
| `firewall.iptables_default_accept`: the iptables INPUT chain accepts by default with no ingress rules | Linux | HIGH |
| `firewall.profile_inactive`: one or more Windows Firewall profiles are inactive | Windows | CRITICAL |
| `firewall.all_profiles_disabled`: Windows Firewall is disabled on every profile | Windows | CRITICAL |
| `firewall.profile_allows_inbound`: a profile that is on still lets most ports be reached | Windows | MEDIUM |

On Linux, FreeBSD, OpenBSD, and Windows, the report lists the ports your firewall leaves open, even
when every rule passes. For example:

```
- eth0  tcp_ipv4=22, 443  udp_ipv4=none  tcp_ipv6=22, 443  udp_ipv6=none
```

"Open" means the firewall lets a connection in. Something still has to be listening on the
port for anyone to use it; `owatch listeners` shows what is.

- **Linux:** any tool counts, `nft` included. `iptables` filters IPv4 alone, so a host set
  up with it can still be open over IPv6, and the finding says so. Where one firewall
  protects the host, the rules for UFW, firewalld, and iptables pass even if those are off.
- **FreeBSD:** pf, ipfw, and ipfilter are read.
- **Windows:** ports are listed for each profile. Those open to one program, network card,
  or address alone are listed apart.
- **OpenBSD:** pf is read. The rules OpenBSD comes with block only ports 6000 to 6010, so
  a new install is reported as letting most ports be reached.
- **macOS and NetBSD:** the firewall isn't checked yet.

Run the audit as root on Linux, FreeBSD, and OpenBSD, since the system shows its rules
only to root.

A finding's score is lowered where everything that listens does so on loopback, which only
the host itself can reach. A firewall can send connections from other hosts there, so where
yours does, or sends them to an address owatch can't tell, the score isn't lowered and the
report says `listening=loopback-redirected`.

Where owatch holds [vulnerability data](reference/datasets.md#vulnerability-datasets), the
finding also lists the known flaws in the firewall itself: the fix, who can use it, and on
Linux and FreeBSD whether this host has the affected part loaded. "Not loaded now" doesn't
mean safe, since it can often be loaded later. Install the fix either way.

A firewall that is on but protects nothing doesn't count. A Docker rule for a container is
one example.

If owatch meets a kind of rule it can't read, it names the rule and says "unknown" instead
of guessing. [Open an issue](https://github.com/papa0four/orkowatch/issues) with that line
to have it added, and take out any address in it first.

### Users

| Rule | Platform | Rating |
|---|---|---|
| `users.empty_password_hash`: an account has no password set | Linux, FreeBSD | CRITICAL |
| `users.no_password_login_shell`: an account with no password has a login shell | Linux, FreeBSD | CRITICAL |
| `users.pam_unix_nullok`: a PAM policy has `pam_unix` admit an account whose password is empty | Linux, FreeBSD | HIGH |
| `users.pam_unix_weak_hash`: a PAM policy has `pam_unix` store new passwords by DES, bigcrypt, or MD5 | Linux | MEDIUM |
| `users.pam_path_controlled`: a PAM policy file, a PAM module, or a path component (parent directory) of either is owned by an account other than root, or is writable by everyone or by a group with regular accounts in it | Linux, FreeBSD | HIGH |
| `users.pam_path_on_network`: a PAM policy file, a PAM module, or a path component (parent directory) of either is on a network mount | Linux, FreeBSD | HIGH |
| `users.passwd_no_shadow`: a password hash is kept in `/etc/passwd`, which every account can read | Linux | MEDIUM |
| `users.uid_zero_non_root`: an account other than root has UID 0 | Linux, FreeBSD, macOS | HIGH |
| `users.regular_user_admin_privileges`: a regular account may run a shell as root through sudo, or on macOS is in the admin group | Linux, FreeBSD, macOS | HIGH |
| `users.sudo_nopasswd`: a sudoers entry permits escalation without a password | Linux, FreeBSD | HIGH |
| `users.login_shell_present`: an account has an interactive login shell, judged by the file its path leads to and the name it is run under | Linux, FreeBSD, macOS | MEDIUM |
| `users.root_account_unlocked`: the root account is not locked | Linux | HIGH |
| `users.ldap_configured`: an OpenLDAP client configuration is present | Linux | informational |
| `users.ldap_cert_unchecked`: the OpenLDAP client does not check its server's certificate | Linux | CRITICAL |
| `users.nslcd_configured`: nslcd configuration or wiring is present | Linux | informational |
| `users.nslcd_lookups_unencrypted`: nslcd looks up accounts over unencrypted LDAP | Linux | HIGH |
| `users.nslcd_logins_unencrypted`: nslcd sends login passwords over unencrypted LDAP | Linux | CRITICAL |
| `users.nslcd_cert_unchecked`: nslcd does not check its LDAP server's certificate | Linux | CRITICAL |
| `users.nslcd_password_readable`: nslcd.conf holds a password other accounts can read | Linux | MEDIUM |
| `users.nslcd_config_path_controlled`: nslcd.conf or a path component (parent directory) of it is owned by an account other than root, or is writable by everyone or by a group with regular accounts in it | Linux | HIGH |
| `users.nslcd_config_path_on_network`: nslcd.conf or a path component (parent directory) of it is on a network mount; where there is no nslcd.conf, one other than the mount `/etc` is on | Linux | HIGH |
| `users.nslcd_ignorecase`: nslcd matches account names without regard to case | Linux | LOW |
| `users.kerberos_configured`: Kerberos configuration or wiring is present | Linux | informational |
| `users.krb5_weak_enctypes`: the Kerberos client uses a weak encryption type | Linux | CRITICAL |
| `users.krb5_deprecated_enctypes`: the Kerberos client uses a deprecated encryption type | Linux | HIGH |
| `users.sssd_configured`: SSSD configuration or wiring is present | Linux | informational |
| `users.sssd_config_readable`: SSSD's configuration can be read by other accounts | Linux | MEDIUM |
| `users.sssd_config_writable`: SSSD's configuration can be changed by other accounts | Linux | HIGH |
| `users.sssd_config_path_controlled`: a path component (parent directory) of SSSD's configuration is owned by an account other than root, or the `sssd` account under `/etc/sssd`, or is writable by everyone or by a group with regular accounts in it | Linux | MEDIUM |
| `users.sssd_config_path_on_network`: SSSD's configuration or a path component (parent directory) of it is on a network mount; where there is no configuration, one other than the mount `/etc` is on | Linux | HIGH |
| `users.sssd_ldap_id_unencrypted`: SSSD looks up identities over unencrypted LDAP | Linux | HIGH |
| `users.sssd_ldap_cert_unchecked`: SSSD does not check its LDAP server's certificate | Linux | CRITICAL |
| `users.sssd_credentials_cached`: SSSD caches password hashes on the host | Linux | MEDIUM |
| `users.sssd_krb5_tgt_unvalidated`: SSSD does not validate the Kerberos ticket it authenticates with | Linux | CRITICAL |
| `users.su_group_member`: a regular account is in the group su admits to root | FreeBSD | HIGH |
| `users.su_unrestricted`: su admits any account that presents root's password | FreeBSD | HIGH |
| `users.system_account_login_shell`: a system account has a shell other than nologin | FreeBSD | MEDIUM |
| `users.nologin_account_password_set`: an account with the nologin shell has a usable password | FreeBSD | MEDIUM |
| `users.no_password_required`: an active account may have a blank password | Windows | HIGH |
| `users.password_min_length_zero`: the password policy sets no minimum length | Windows | MEDIUM |
| `users.lockout_threshold_disabled`: account lockout is disabled | Windows | MEDIUM |
| `users.administrator_account_active`: an account has local Administrator privileges | Windows | HIGH |
| `users.uac_disabled`: User Account Control is disabled | Windows | HIGH |
| `users.microsoft_account_no_local_password`: a Microsoft-linked account has no local password hash | Windows | not applicable |

### Permissions

| Rule | Platform | Rating |
|---|---|---|
| `permissions.critical_path_not_root_owned`: a critical system path is not owned by root | Linux, FreeBSD | HIGH |
| `permissions.path_controlled`: a path component (parent directory) of a critical system path, the root directory and a link among them, is owned by an account other than root, or is writable by everyone or by a group with regular accounts in it | Linux, FreeBSD | HIGH |
| `permissions.path_on_network`: a critical system path or a path component (parent directory) of it is on a network mount | Linux, FreeBSD | HIGH |
| `permissions.path_exceeds_expected_mode`: a critical file or directory gives other accounts, or a group with regular accounts in it, more access than expected | Linux, FreeBSD | MEDIUM |
| `permissions.world_writable_file`: every account can write to a file, or to a directory without the sticky bit | Linux, FreeBSD | HIGH |
| `permissions.suid_sgid_binary`: a SUID or SGID binary was found | Linux, FreeBSD | HIGH |
| `permissions.unowned_file`: a file has no valid owner or group | Linux, FreeBSD | MEDIUM |
| `permissions.selinux_disabled`: SELinux is off, or permissive | Red Hat family | HIGH |
| `permissions.hard_links_unprotected`: the kernel lets an account make a hard link to a file it does not own | Linux, FreeBSD | HIGH |
| `permissions.symlinks_unprotected`: the kernel follows another account's symbolic link in a sticky directory every account can write to | Linux | HIGH |
| `permissions.ssh_dir_permissions`: another account can read a private key in an account's `~/.ssh`, or change what sshd takes from it | Linux | HIGH |
| `permissions.everyone_full_control`: the Everyone group has full control of a system path | Windows | CRITICAL |
| `permissions.users_full_control`: the Users group has full control of a system path | Windows | HIGH |
| `permissions.broad_group_write_access`: a broad group can change a path | Windows | MEDIUM |
| `permissions.unresolved_sid_grant`: access is granted to an account that no longer exists | Windows | MEDIUM |
| `permissions.admin_share_present`: the default administrative shares are present | Windows | MEDIUM |

## Known limitations

The [README](../README.md#what-works-today) states what works on each platform, and
where the released beta was run.

- **Where it is run.** Every change runs the test suite on Windows 11, 64-bit
  and 32-bit, on Ubuntu 26.04.1, and on Ubuntu 22.04 under WSL 2, and its
  output is compared case by case with the version before it on those three
  and on FreeBSD 15.1. Matching is checked live in the official images of the
  distributions it covers. On OpenBSD 8.0, `owatch osinfo`, `owatch listeners`, and
  the firewall check of `owatch audit` were run and work, and the other commands say what
  they can't do there. On an Intel Mac with macOS 15.8.5, the install script, `owatch
  data refresh`, `owatch osinfo`, `owatch software`, `owatch all`, and the users check of
  `owatch audit` were run and work, and the system and its applications were matched with
  vulnerabilities; owatch has not been run on Apple silicon. On NetBSD 11.1, `owatch
  osinfo`, `owatch all`, and `owatch data status` were run and work, and the other
  commands say what they can't do there.
- **Network mounts.** The rules on network mounts go by the host's own mount
  table, on Linux and FreeBSD. They do not see that a disk image, a
  container's root, or a FUSE filesystem over other directories is itself
  kept on a network mount, and FreeBSD does not state how the connection to a
  server is protected, which the report says. Where an automount fails the
  file reads as missing and no mount is listed, so none is reported. On
  Windows the rule on the sshd configuration goes by the share a path names
  and opens nothing, and no other check there has such a rule. A drive letter
  belongs to a logon session, so a path on one is read as the share it is
  mapped to only where the sshd service runs as LocalSystem and has that
  letter; on any other drive letter it is reported as not determined.
- **What is matched.** Installed packages on AlmaLinux, Alpine, CentOS Stream,
  Debian, Fedora, FreeBSD, openSUSE Leap and Tumbleweed, Oracle Linux, Red Hat
  Enterprise Linux, Rocky Linux, SUSE Linux Enterprise Server, and Ubuntu; the
  kernels of those distributions, FreeBSD's base system, the Windows build, and
  the macOS release; applications on Windows and macOS; and the packages inside
  Ubuntu snaps on any Linux host. Each source is in
  [Vulnerability Datasets](reference/datasets.md#vulnerability-datasets). Arch Linux
  packages are inventoried and matched against no dataset.
- **What is not judged.**
  - The Windows users check reads the local account database, so accounts a
    domain supplies are not judged.
  - Windows states no hotpatch enrollment a program can read, and a hotpatch is
    not compared by build, so a hotpatched host can be shown missing a CVE its
    hotpatch fixed.
  - A running kernel no installed package holds, as a container's whose host
    kernel is not Ubuntu's, a custom kernel under WSL, and WSL 1, which runs no
    Linux kernel, is stated as not judged, as are a FreeBSD version that names
    no release and patch level, such as `-STABLE`, and a jail's kernel.
  - NetBSD has no audit rules, and its installed software is not read, so `owatch audit`
    and `owatch software` fail there and `owatch all` reports both modules as `error`.
    No dataset covers NetBSD, so nothing on it is matched with vulnerabilities.
  - macOS's SSH server, firewall, and file permissions are not judged, and its users
    check reads no password state, so an account with an empty password is not found
    there. An account disabled with `pwpolicy -disableuser` is marked in any run. One
    disabled by `DisabledUser` in its own record is marked only in a run as root,
    since any other account can read that of its own record alone. An account locked
    out by a password policy is not marked as disabled.
  - OpenBSD's users, SSH server, and file permissions are not judged, its installed
    software is not read, so `owatch software` fails there, and no dataset covers
    OpenBSD, so nothing on it is matched with vulnerabilities.

## Getting help

Open a [GitHub issue](https://github.com/papa0four/orkowatch/issues) for a bug or a
question. To report a vulnerability in owatch itself, follow the [security
policy](../SECURITY.md).
