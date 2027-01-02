# The audit

[README](../../README.md) · [Contributing](../CONTRIBUTING.md) · [All developer guides](../CONTRIBUTING.md#developer-guides)

The audit runs four checks on a host: firewall, file permissions, SSH configuration,
and user accounts. Each check observes the host and concludes rules, a rule being a
key the finding registry defines. The audit runs the checks a run selected, puts
their results in one fixed order, counts them, and projects them into the one shape
every output is rendered from.

Four packages make it up. `internal/security/finding` is the vocabulary: what a
check's result, a condition, a finding, and evidence are. `internal/security/checker`
holds the checks. `internal/security/audit` runs them and owns the projection and its
text. `cmd/commands/security` is the `owatch audit` command: its flags, its progress,
and the report it hands to delivery and the results browser.

The subsystem decides which checks run, what each observes, how a rule and a check
are concluded, what a report shows of them, and which findings a severity threshold
leaves out. It does not hold what a rule means: a rule's title, severity, weakness,
and text are the finding registry's, described in `finding_registry.md`, and a
checker names a rule only by its key. It does not read the host's software or match
vulnerabilities: the command asks `cmd/commands/matching` for that, and
`internal/association` ties a match to the conditions. It does not write a report
file or draw the browser: `cmd/commands/delivery` and `internal/tui` do.

## The packages

### `internal/security/finding`

| File | Owns |
|---|---|
| `finding.go` | The display symbols, the severity scale and its helpers, `Result` and its precedence, `AuditResult` and `Conclude`, `Condition`, `RestsOn` and `Inside`, `Finding`, `Weakness`, `CVSSScore`, `HostScore`, `Technique`, `Mitigation`, `Evidence`, `Fact`, `Reference`, `ResultMark`, and `SeverityFormat` |
| `fact.go` | `EvidenceKind` and `FactName`, every kind and fact name a checker records, the facts whose values are a closed set, and `Known` and `Takes` |
| `cwe.go` | `CWE`, `ParseCWE`, and `ErrInvalidCWEID` |

### `internal/security/audit`

| File | Owns |
|---|---|
| `audit.go` | `SecurityAuditor`, `Options`, `Result`, `Summary`, `Observer`, `ClassCounts`, `NewSecurityAuditor`, `RunAudit`, the one read of the host's sockets (`listenerSource`), and the counting (`summarize`, `failedCWEs`) |
| `view.go` | `View`, `Rules`, `CheckView`, `ConditionView`, `FindingView`, `Result.View`, `SnapFiles`, and `View.Recounted` |
| `text.go` | `WriteViewText` and the functions every view of a finding words a part of it with: `RestsOnText`, `WeaknessLines`, `CVSSText`, `ScoreLines`, `HostScoreLines`, `SeverityBasis`, `TechniqueText`, `MitigationText`, `MitigationsText`, `ReferenceText`, and `ClassExploitedText` |

### `internal/security/checker`

The files every check shares:

| File | Build | Owns |
|---|---|---|
| `doc.go` | every | The package comment |
| `finding.go` | every | `report`, the one path by which a checker records a result, with `fact` and `evidence` |
| `identity.go` | every | `checkIdentity`, which gives a checker its `Name` and `Description` |
| `listening.go` | every | `Listeners`, `ListenersFunc`, and `listeningEvidence` |
| `rests_unix.go` | Unix | `restsOnInstalled`, a rule resting on a program found by name |
| `setting.go`, `includes.go`, `fileaccess.go`, `filemode.go` | every | Evidence of a setting (`settingEvidence`, `unsetEvidence`), how a reader follows includes (`includeChain`), a file's owner and excess mode (`ownedFileOf`, `fileExcess`), and `formatMode` |

Unix here is `linux || darwin || freebsd || openbsd || netbsd`. The files of each
check are listed under the check below.

### `cmd/commands/security`

| File | Owns |
|---|---|
| `security.go` | `AuditFlags` and `BindAudit`, `EveryCheck`, `NewCmd`, the command's flags and validation, `runE`, the run under its deadline, the match of the host, `auditReport`, `WriteAuditText`, `AuditReads`, `StateSupport`, and `ExploitedClasses` |
| `progress.go` | `CheckTasks`, `Observe`, `ConfirmFullScan`, and `ErrScanDeclined` |
| `findings.go` | The Findings tab: `findingsTab`, `conditionRecord`, `checkRecord` |
| `browse.go` | `BrowserSource`, `AuditSource`, `ModuleNote`, `BrowserReport`, the order of the tabs (`sourceTabs`), the ATT&CK tab (`attackTab`), the System, Sockets, and Datasets tabs, and the summary (`summaryLines`) |
| `software.go`, `vulnerabilities.go` | The Software and Vulnerabilities tabs |

The package builds the browser's report for every command that shows one, so the
tabs that are not the audit's are here too. [Rendering and the results
browser](rendering_and_the_results_browser.md) describes them.

## The result types

A check returns a `finding.AuditResult`: its `Name` and `Description`, its
`Conditions`, its `Details`, and the `Result` and `Reason` that `Conclude` derives
from the conditions. `Key` is the check's canonical name, which the audit sets,
since a checker does not know where it sits in a run. The times are the audit's too.

A `finding.Condition` is one rule a check evaluated: the rule's `Key`, its `Result`,
a `Reason` for any result other than pass or fail, the `Evidence` the result was
concluded on, what the rule's control `RestsOn`, and a `Finding` when the rule was
observed. A `finding.Finding` is the registry's description of the condition, built
by `FindingDefinition.Finding`, with the score on this host in `Host`.

`finding.Evidence` is one subject and what was observed of it: a `Kind`, a
`Subject`, and `Facts` in the order recorded. The kinds and the fact names are
declared in `fact.go` and nowhere else, because the registry declares what a
condition's evidence holds and the checkers produce it. Three facts take values from
a closed set: `FactListening`, `FactReach`, and `FactLocation`.

A `finding.RestsOn` is one thing a rule's control rests on: a package, named as its
manager names it with the file the check judged; a program no package is known to
install; or a component of the registry. `Inside` names the package inside a snap that
installs a file, which a match states after the audit.

### Results and their precedence

`Result` takes the values of XCCDF 1.2. `resultPrecedence` orders them from the one
that most demands attention:

| Result | Means |
|---|---|
| `ResultFail` | The rule was evaluated and does not hold |
| `ResultError` | The evaluation could not complete |
| `ResultUnknown` | The evaluation ran and its outcome could not be interpreted, or what was read does not decide it |
| `ResultPass` | The rule was evaluated and holds |
| `ResultInformational` | The condition records a fact and judges nothing |
| `ResultNotApplicable` | The rule does not apply to what it was evaluated against |
| `ResultNotChecked` | Nothing evaluated the rule |
| `ResultNotSelected` | The operator left the check out of the run |

`Result.Outranks` compares two by that order. It decides both merges: a rule
concluded twice keeps the higher (`report.record`), and a check reports the highest
any of its conditions holds, with that condition's reason (`AuditResult.Conclude`).
A check with no conditions concludes `ResultNotChecked`. `Result.NeedsReason` is true
of every result but pass and fail.

### Severity

The scale is `SeverityNone`, `SeverityLow`, `SeverityMedium`, `SeverityHigh`, and
`SeverityCritical`, held once in `severityRank`. `EffectiveSeverity` is the severity
a finding is filtered, counted, and shown by: the host score's when the host's
evidence modified the score, and the registry's otherwise. Every caller goes through
it. `MeetsMinSeverity` passes a severity it does not know, so a finding is not
dropped for a value outside the scale.

## The run

`audit.NewSecurityAuditor` calls `registry.DetectOS`, keeps the context, and builds
the four checkers with it: `checker.NewSSHChecker` and `checker.NewFirewallChecker`
with the function that gives the host's sockets, `checker.NewUserChecker`, and
`checker.NewPermissionChecker` with `Options.FilePermsPath` and a function that
forwards the scan's count to `Observer.CheckProgress`. The sockets are the ones
`Options.Sockets` supplied, or are read once by `sockets.Read` when a check first
asks (`listenerSource.get`); a read that fails gives the checks the reason. With them goes
`checker.LoopbackRedirect`, asked at most once, and only where nothing a check judges
listens beyond loopback.

`RunAudit` then:

1. Fails when `registry.HasDefinitions` is false for the host. NetBSD has no file of
   definitions, so the audit ends there on NetBSD.
2. Resolves `Options.Checks` against the checks it runs (`enabledSet`). A name it
   does not know is an error, and so is an empty set.
3. Takes the host's identity from `Options.HostInfo`, or reads it with
   `osfingerprint.GetOSFingerprint`. A read that fails does not stop the audit: the
   error is kept in `Result.FingerprintError` and the report says why it names no
   system.
4. Walks `checkRunners`, whose order is the order of the report: firewall,
   permissions, ssh, users. A check outside the set is given a row with
   `ResultNotSelected` and the reason `Options.Unselected` gives for it, or "not
   selected". A selected check for which `registry.Defines` is false is given a row
   with `ResultNotChecked` and is not run. Neither row has a duration.
5. Starts each remaining check on a goroutine, after telling the observer it
   started. At most `maxConcurrentChecks` run at once, which is `GOMAXPROCS`.
   `timeCheck` times the check, and when the context has ended by the time the check
   returns, replaces its result with `ResultError` and "check did not complete",
   whatever its conditions concluded, and the check is named in
   `Result.IncompleteChecks`.
6. Writes each result at its check's index, so the order does not depend on which
   check finished first.
7. Counts (`finalize`): `summarize` counts checks by result, conditions by result,
   and findings by effective severity; `failedCWEs` lists the weaknesses of the
   failed conditions once each.
8. Reads the counts of known-exploited vulnerabilities by weakness class, when
   `Options.KnownExploited` is set, and keeps them with the data they were read from
   (`MarkExploited`).

A finding, in every count and every view, is a condition whose result is
`ResultFail` and that carries a `Finding`.

The deadline is not an option. It is the context `RunAudit` is given, which the
command owns, and the checkers pass it to every program they run and every tree they
walk.

## A checker

Each check is an interface in `internal/security/checker` with `Name`,
`Description`, and `Check(ctx)`: `FirewallChecker`, `PermissionChecker`,
`SSHChecker`, and `UserChecker`. Each platform supplies the constructor of each
under its build constraint, so the audit names no platform. A checker embeds
`checkIdentity`, which builds its display name from `OSContext.DisplayLabel`.

`Check` makes a `report` with `newReport`, records through it, and returns
`report.finish`. A checker never builds a `finding.Finding` or a `finding.Condition`:
the methods of `report` build both.

| Method | Records |
|---|---|
| `observed(key, evidence...)` | The condition the key defines was seen on these subjects. The result is the definition's: fail for most, `notapplicable` or `informational` for a definition that declares it. The finding is built once however many subjects trip the rule |
| `pass(keys...)` | Each rule was evaluated and holds |
| `inconclusive(result, reason, keys...)` | Each rule produced no judgment, and why. A result that needs no reason, or an empty reason, panics |
| `inconclusiveOn(result, reason, evidence, keys...)` | The same, with what the checker did see that bears on the rules. `concludePrivilege` in `users_unix.go` records the privilege rules a reader could not judge with it |
| `restsOnProgram(key, path)`, `restsOnComponent(key, name)` | What the rule's control rests on, whatever the rule concludes |
| `note`, `section`, `lines` | Narration that belongs to no rule, which the report shows as the check's diagnostic output |

Every conclusion ends in `report.record`. It looks the key up, and a key with no
definition for the host panics (`report.definition`). It checks each subject against
what the definition declares (`CheckEvidence`). It merges by precedence: a higher
result replaces the standing one, an equal one adds its evidence. So a checker may
record a pass after its observations, and the observation stands.

The empty key is ignored by `observed`, `pass`, `record`, and `restsOn`. That is how
a platform leaves out a rule it has no definition for: its table holds no key for the
rule, and the shared code that concludes the rule runs unchanged. `platformRules` in
`users_linux.go` leaves `systemShell`, `nologinPassword`, and `suMember` empty, and
the FreeBSD entries of `firewallTools` set no `disabledKey`.

`report.finish` does three things in order. `resolve` asks the host's package managers
once, through `softwarelist.Owners`, which packages install the programs the rules rest
on: a program a package installs is stated as that package with the file its path leads
to as its file, the one the managers were asked about, and one none of them names as
itself, as every program is on a system whose managers `Owners` does not ask. When the
managers cannot be asked, the programs are left unstated and the check says why. Each
condition with a finding is then scored on the host (`FindingDefinition.Environmental`),
which waits until here so that every subject is counted. `Conclude` derives the check's
result.

`evidence(kind, subject, facts...)` leaves out a fact with an empty value, so a
checker passes an observation that may not apply without branching.

### Firewall

| File | Build | Owns |
|---|---|---|
| `firewall.go` | every | `FirewallChecker`, `hostListening` |
| `firewall_unix.go` | Unix | `UnixFirewallChecker`, `firewallTool`, `firewallState`, `kernelFilter`, `filtering`, `ask`, `judge`, `concludeStopped`, `concludeDefault`, `enforcing`, `reportTool`, `queryTool`, `listRules` |
| `firewall_linux.go` | linux | `readKernelFilter`, which asks `internal/netfilter`, and `firewallTools` for iptables, ufw, and firewalld, and their parsers |
| `firewall_bsd.go` | freebsd, openbsd | `pfTool` and its parsers, `hostDevices`, the interfaces packets arrive on, and `LoopbackRedirect` |
| `firewall_freebsd.go` | freebsd | `firewallTools` for pf, ipfw, and ipfilter, the parsers of the last two, how each is told loaded, and `inUse` |
| `firewall_openbsd.go` | openbsd | `firewallTools` for pf |
| `firewall_unjudged.go` | linux, darwin, netbsd | `hostDevices` giving none |
| `firewall_unsupported.go` | darwin, netbsd | `firewallTools` returning none, and `LoopbackRedirect` giving `errFilterNotRead` |
| `firewall_open.go` | every | `openings`, the ports each interface is reached at, and `reportUnread`, the rules that were not read |
| `firewall_rules.go` | linux, freebsd, openbsd, windows | `after` |
| `firewall_listing.go` | linux, freebsd, openbsd | `filterLines` |
| `firewall_windows.go` | windows | `WindowsFirewallChecker`, the netsh parser, `readFirewallRules`, `judgeInbound`, and `LoopbackRedirect` giving false |

On Unix a `firewallTool` is one manager: the backend it programs, the command that
reports its state and the parser for it, the status the state command exits with to
say the manager is not running (`stoppedStatus`), whether that command runs others by
their names (`runsOthers`, as `ufw status` runs `sysctl`), how to list its rules, how those are
judged where the kernel does not state its own (`judge`), the rule it is judged by
(`disabledKey`), and for a kernel module how to tell it is loaded.
`queryTool` concludes the manager's rule:

| What was found | Conclusion |
|---|---|
| The state command's program is not installed, or the module is not loaded | `notapplicable` |
| The program could not be looked for, or the command failed | `error` |
| The command exited with `stoppedStatus`, or the parser reports `firewallDisabled` | Left to `judge`, below |
| The parser reports `firewallEnforcing` | Pass, and the rules are listed in the narration; left to `judge` where the kernel holds nothing that protects the host; `error` when the rules are judged (`judge`) and cannot be listed, since such a manager enforces only by what they do |
| The parser reports `firewallEnabled`, a filter that filters only by its rules | Pass with rules that can block; left to `judge` with none, or none that can; `error` when they cannot be listed |
| The parser does not recognize the output | `unknown` |

The rule of a manager that filters nothing says the host is open, so `concludeStopped`
concludes it once every filter was asked: it passes where another filters the host, which
the narration names, is `error` where the kernel's rules could not be read, and is
otherwise observed, with the manager's state and where the host listens.

`judge` concludes the host's rule, `firewall.no_active_manager`, by the distinct
backends found enforcing and not by how many managers answered: iptables and ufw both
program netfilter and are one enforcement point. One enforcing backend passes the rule,
which then rests on the managers found enforcing and their backends. With none enforcing
and a manager undetermined, the rule takes the first such manager's result and its
reason. The reason ends in advice to rerun elevated only when a command of that manager
failed (`toolOutcome.failed`, set by `failedTool`) and the run is not elevated
(`UnixFirewallChecker.elevated`): output no parser knows reads the same to an elevated
run. Otherwise the rule is observed with where the host listens.

Linux lists iptables (`iptables -S`), ufw (`ufw status verbose`), and firewalld
(`firewall-cmd --state`, whose stopped status is `firewalldNotRunning`), each with a
rule of its own. Where the kernel gives its rules, its word is taken over theirs: a
manager can run with rules that protect nothing, and rules written with `nft` belong to
none of them. `readKernelFilter` asks `internal/netfilter`, below, for the chains that
can block a new connection to the host and for the fate of each kind of packet. FreeBSD lists
pf, ipfw, and ipfilter, and OpenBSD pf, with no rule of their own, so each is narrated. Their
kernels are not asked: `internal/bsdfilter`, below, judges the rules each prints.

`concludeDefault` concludes `firewall.accepts_by_default` on Linux and the two BSDs: whether a
host that is filtered lets new connections in at more than half the ports there are. It
judges the interfaces a default route leaves by, or every one on a host with no such
route.

| What the rules do | Conclusion |
|---|---|
| None can block a new connection to the host | `notapplicable` |
| They could not be read, or a filter that did not answer may block what the others let in | `error`, or that filter's own result |
| Any kind of packet is let in at most ports | Observed, with each kind that is and where the host listens |
| None is, and for one the rules do not show it | `unknown`, naming it |
| Most ports are blocked for every kind | Pass |

Whatever it concludes where the rules were read, its evidence states what each interface is
reached at (`openings`), as a `network-interface` with the ranges of ports open for each
protocol and version of IP (`tcp_ipv4`, `tcp_ipv6`, `udp_ipv4`, `udp_ipv6`), those sent
elsewhere (`redirected`), and those the rules do not show (`unclear`). An interface that is
not judged says so as its `scope`.

A part of a rule that no reader knows is named in the narration, with where to ask for it
(`reportUnread`). What it decides is `unclear`, never blocked.

A score is lowered where all that listens does so on loopback, and a firewall can send
other hosts there. `LoopbackRedirect` asks the reader's `ToLoopback` whether a rule can
send a new connection to loopback, or to an address that is not known. Where one can,
`listeningEvidence` records `finding.ListeningRedirected`, and where the rules could not be
read `ListeningUndetermined`; no environmental rule names either. On Linux an address a
rule gives a packet leads to loopback only over IPv4 and where `route_localnet` is set,
which any account can read, and one handed to a proxy (`tproxy`) always does. Windows'
port proxy is a service that listens on the network, so it needs no such question. macOS
and NetBSD, whose packet filters are not read, answer with an error (`errFilterNotRead`),
which leaves a service that listens on loopback alone `ListeningUndetermined`; their sockets
are not read either, so today only a caller that supplies them reaches it.

#### What a filter does with a packet

`internal/arrival` holds what every reader of rules shares: the fates of a packet, whether
a rule applies to one (`Applies`), the interfaces packets arrive on (`Devices`), and two
questions asked of a reader.

- `Fates` asks what becomes of each kind of packet at every port. A sample is the first
  packet of a new connection, TCP and UDP, over IPv4 and IPv6 where the interface has an
  address of each, from an address no rule names. A reader asks each condition on a port
  through `Packet.PortWithin`, which notes the next port at which the answer changes, so
  the packet is followed once for each range of ports that share a fate and no port is
  left out.
- `Any` asks whether the rules can do something, as block, to any new connection to the
  host. Its packet stands for every address and port. Rules for another address, or for
  packets that open no connection, are not taken for a firewall.

A connection whose first packet is let in, and which a later rule ends, is stated as let
in.

`internal/netfilter` is Linux's reader. It runs the sample through the rules as the kernel
does. It judges no rule by its form, since two rule sets that look unlike can do the
same.

| File | Owns |
|---|---|
| `rules.go` | `Read`, `Rules.Filters`, `Rules.Arrivals`, and `Rules.ToLoopback`, which are all a caller of the rules uses |
| `packet.go` | What the kernel's rules can ask of an interface, and the headers of a sample |
| `follow.go` | `walk`, which follows a packet through chains, hooks, jumps, and policies |
| `nftables.go`, `expressions.go` | The chains and sets of nf_tables, and `machine`, which runs a rule's expressions over the kernel's registers |
| `xtables.go` | The conditions and targets of iptables, which both of its forms hold |
| `legacy.go` | The older tables of iptables, read with `getsockopt` |
| `netlink.go` | The requests to nf_tables and the form of their answers |

A packet passes the ingress, prerouting, and input hooks in the order of their
priorities. Of chains of one priority the kernel runs the one added last first. A packet on
a bridge passes the ingress chains of the port it came by, whose names the kernel links to
from the bridge's own.

A step whose outcome cannot be known, as a rate, a payload, or a program the packet is
handed to, is followed both ways. The fate is `arrival.Unclear` unless both end alike. A bit of a
header that differs from packet to packet is marked as not known, and so is anything
computed from it. So a kind of expression this package does not know can cost an answer
and never make a wrong one.

What filters outside netfilter, as an XDP or tc program does, is not read. Neither are the
rules a packet for a container meets on the way through the host.

`internal/bsdfilter` is the reader of FreeBSD and OpenBSD, of the rules as `pfctl`, `ipfw`,
and `ipfstat` print them. In pf and ipfilter the last rule that applies decides (`lastMatch`), and in
ipfw the first (`firstMatch`). A word it does not know leaves a rule that may or may not
apply. What the filters do on a packet's way out, and with an answer, is not judged.
`host_bsd.go` adds what the host holds beside pf's rules: the addresses of a table, which pf
is asked for, the interfaces it passes over, and the groups and routing domain they are in.
`host_freebsd.go` adds the release, since pf ends its search in more places from FreeBSD 15
on, the rules that translate, and what ipfw and ipfilter hold.

A rule of pf can send a packet to another address or port (`sending`), and the rules after
it then see that one. On FreeBSD such rules come first and the first that applies decides
(`PFHost.Translations`); from FreeBSD 15 on, and on OpenBSD, a rule that filters can do it
too. A `match` rule does so at once, and one that passes only once it is the one that
decided. OpenBSD's pf differs in more:

- A quick anchor ends the search only where the rule that decides so far is the anchor's
  own, and not one of an anchor within it (`endsAt`). `pf.conf(5)` says otherwise.
- It changes an address only for a connection it remembers, so not under `no state`.
- `pfctl` prints the rules of an anchor called as `name/*` in place of those of the anchors
  under it, where it has any, and pf follows only the latter. What they do is then unclear.

`internal/winfilter` is Windows' reader, of the rules as the registry holds them. It runs
on every system.

`TestKernel` of the first two holds each to its kernel. Both send packets and listen through
`internal/arrival/arrivaltest`, which tests alone may import, at the first and last port of
the ranges the rules name and at ports between and beside them. On Linux, as root, it makes
two networks joined by a cable, loads rule sets in one, sends packets from the other, and
compares what arrives with what the package says: each script of `testdata/rulesets`, then
rule sets made at random (`OWATCH_KERNEL_RULESETS`, `OWATCH_KERNEL_SEED`). CI runs it on
every change with `OWATCH_KERNEL_REQUIRED` set, so a host that cannot run it fails. A form
of rule found to be judged wrongly is added to `testdata/rulesets` or to `randomRuleset`.

On FreeBSD it makes two jails, each with a network of its own, and on OpenBSD two routing
domains. It is run by hand in a guest, since it loads the modules of FreeBSD's filters and
replaces the rules of OpenBSD's. With `OWATCH_KERNEL_RECORD` set to a file it writes there
each rule set as the system printed it and which packets arrived.
`TestRecorded` holds the reader to those recordings, a file a release in
`testdata/recorded`, on every system. A new form of rule, or a new release, is recorded
again; a change to the reader is not.

#### Windows

On Windows, `Check` reads `netsh.exe advfirewall show allprofiles`, and
`parseWindowsFirewallStatus` reads the Domain, Private, and Public profiles from it, each
with whether it is on and its policy for incoming connections. Each rule rests on the
component `windows-firewall`. No inactive profile passes the first two.
Every profile inactive observes `firewall.all_profiles_disabled` with where the host
listens, and `firewall.profile_inactive` is `notchecked` as superseded. Some inactive
observes `firewall.profile_inactive` and passes the other. A command that fails is
`error` on each rule, and output with no profile is `unknown` on each.

`judgeInbound` concludes `firewall.profile_allows_inbound` for the profiles that are on: one
that lets new connections in at more than half the ports there are, by its policy
(`AllowInbound`) or by a rule for any program. `readFirewallRules` reads the rules from the
registry as Windows keeps them, since netsh leaves out the app a rule is for: the host's
own, those a device manager gives it, and Group Policy's, which is heeded over the host's
rule of the same name, and alone in a profile where it sets `AllowLocalPolicyMerge` to 0. A
policy of `BlockInboundAlways` blocks whatever a rule allows.

A rule that blocks is heeded before one that allows. The evidence states what each profile
has open to any program from other networks, and as `own_network` what more it has from the
network the host is on. The narration lists what is open to one program, interface, or
address alone. It also lists what is closed to one though open to others. A port a rule states by a word, as `RPC`, stands for whichever is in use and
is listed as the word.

### Permissions

| File | Build | Owns |
|---|---|---|
| `permissions.go` | every | `PermissionChecker`, `scanWorkers`, `progressStep`, `ScanProgress`, `scanCounter` |
| `permissions_unix.go` | Unix | `UnixPermissionChecker`, the six rule keys, `checkCriticalPaths`, `ScanRootAccessible`, `scanFilesystem`, the walk (`fsWalk`), `classify`, `reportScan` |
| `pathcontrol.go` | every | `controlledPaths`, which gathers each component of the paths a check reads once with what is looked for in it (`fspath.Sought`), `componentControl`, a platform's judgment of one, `networkJudge`, a platform's judgment of which of them another machine serves, `controlJudgment`, what they came to, and `pathRules`, the rules on them |
| `mounts_network.go` | every | `mountTable`, whose `judge` says which of the components lie on a filesystem another machine serves, and `mountReach`, which follows an overlay or an alias to what is beneath it |
| `shares_network_windows.go` | windows | `shareJudge`, which makes the mounts of that judgment from the volume each path names, `smbClient`, the SMB client's settings in effect, and `hardenedPaths` with `hardenedFor`, the Hardened UNC Paths policy and the entries of it that name a share, `ownShares` with `hostNames`, which read a share of this host as the directory it exports, and `sessionLetters` with `globalDevice`, which read a drive letter of the sshd service as the share it is mapped to |
| `pathcontrol_unix.go`, `pathcontrol_windows.go` | Unix; windows | `pathControl`, which judges a component by its owner and mode, with `hostOwner`; `aclControl`, which judges it by its access control list |
| `permissions_common.go` | darwin, openbsd, netbsd | `commonCriticalPaths` |
| `hostgroups.go` | Unix | `hostGroups`, the host's groups and who is in each, and `heldGroup` |
| `permissions_linux.go`, `permissions_freebsd.go`, `permissions_darwin.go`, `permissions_otherbsd.go` | linux; freebsd; darwin; openbsd, netbsd | `criticalPaths`, with what each family installs on Linux and FreeBSD, and `platformLocations`, and on darwin its `nameServiceKnows` and `readHostGroups` |
| `scan_mounts.go` | every | `mount`, one mount as its platform judged it, `mountAt` and `mountOver`, the mount a path lies on, `planScan`, `scanPlan`, and what a scan left and why (`leftMount`, `reportLeft`) |
| `mounts_linux.go`, `mounts_freebsd.go` | linux, freebsd | `readMounts` and the kind of each mount, what was mounted, which machine serves it, and the layers of an overlay or an alias, on Linux with `fuseKind` and the table `fuseServers` for FUSE mounts |
| `permissions_ssh_linux.go`, `permissions_selinux_linux.go`, `permissions_plain.go` | linux; linux; darwin, openbsd, netbsd | `checkSSHDirs`; `checkSELinux`; and `platformPermissionRules` with `checkPlatformPermissions`, which are empty there and which `permissions_linux.go` and `permissions_freebsd.go` hold for their platforms |
| `kernelsetting.go`, `sysctlconf.go` | linux, freebsd | `judgesKernel`, which keeps a rule on a setting of the kernel to a scan of the whole host with a kernel of its own, and `kernelValueEvidence`; `readSysctlFiles`, the lines of a platform's `sysctlPlaces` that set a value |
| `permissions_links_linux.go`, `permissions_links_freebsd.go` | linux; freebsd | `checkLinkProtections` with `linkProtection` and `sysctlDAssignment`; `checkHardLinks` with `hardLinkChecks` and `sysctlConfAssignment` |
| `mounts_unjudged.go` | darwin, openbsd, netbsd | `readMounts` reporting that mounts are not judged |
| `reach_judge.go` | linux, freebsd | `deniedJudge`, `posixReach`, `rootGroupReach` |
| `reach_linux.go`, `reach_freebsd.go` | linux, freebsd | How a directory's ACL is read and whether an account other than root is in root's group |
| `reach_unsupported.go` | darwin, openbsd, netbsd | A `deniedJudge` that reports `reachUnsupported` |
| `accountdb.go` | linux, freebsd, openbsd, netbsd | `nameServiceKnows`, which asks the name service for an identifier no local file holds, and `readHostGroups` and `fileGroups`, which read the group file |
| `permissions_windows.go` | windows | `WindowsPermissionChecker`, its five rule keys, `plan`, `scanACLs`, `judgeGrants`, `checkNetworkShares` |
| `volumes_windows.go` | windows | `readVolumes`, the kind of each volume, and `planVolumes`, which makes a `volumeScan` of them |
| `acl_windows.go` | windows | `aclReader` and the broad principals a grant is judged by, and `aclRightsOf`, what a descriptor lets each account do |
| `netapi_windows.go` | windows | The Network Management API calls, shared with the users check: `localShares`, `sharesWithPaths`, and `shareFlags` here |

The path the check scans is `Options.FilePermsPath`, empty for the whole system.
`effectiveRoot` resolves it. A root that cannot be resolved is `error` on every rule
on Unix, and on the four access control rules on Windows, where the share rule is
still concluded. The audit command asks `audit.ScanRootAccessible` of a root an operator
named before any check runs, and refuses one that is not there or does not answer; a run
that ended first is told so and not that the path did not answer.

On Unix the check has two parts. `checkCriticalPaths` judges the paths
`criticalPaths` lists for the platform that lie within the root: a mode beyond the
expected one is `ruleExcessMode`, and an owner other than root is `ruleNotRootOwned`.
Each path is walked through one `fspath.HostPaths`, and each component above the file
it leads to, the root directory first, is given to `controlledPaths`: one that an
account other than root controls is `rulePathControlled`, with the paths read through it
as `source`. `pathControl.of` counts an owner that is not trusted (root, and for a check that names one the service account in its own directory), write given to a group
that holds a regular account, and write given to everyone. The write bits of a directory
with the sticky bit are not counted, since an account there removes and replaces only
what it owns, unless something is looked for in it (`Walked.Sought`) or a name is missing
from it (`Trail.Absent`), which any account can then add. A link is judged by its owner alone. A
file met where the path needs a directory is no component there, since its owner can put
nothing in its place (`fileCanLeadOn`), and neither is a directory met where a reader
wanted a file. A component whose owner cannot be
read leaves the rule `error`, and so does a path whose walk was cut short
(`fspath.Unfinished`), named with why: under a directory this run cannot enter there are
components it did not see. The rules on the SSH, PAM, nslcd, and SSSD paths are concluded
the same way (`controlJudgment.conclude`).

Who controls a file says nothing of one another machine serves, since its owner and mode
are what that machine says they are. So each of those rules has a second beside it
(`pathRules`, on Linux and FreeBSD, and for the SSH paths on Windows):
`controlledPaths.judgments` concludes both, the second by the platform's `networkJudge`
(`hostNetwork`). On Unix that is the mount table, whose
`judge` finds the mount each component lies on. The mount table is all it reads, and
it reads it after the walks, since a walk is what has an automounter make a mount. Three
things are judged by their mount and not for who controls them (`controlledPaths.place`):
the element a walk was stopped at (`Trail.Stopped`), so a mount whose server does not
answer is still named, and a critical path's own file. A mount is one piece of evidence,
with every path read through it as `source`, its server without the account it was mounted
as (`withoutAccount`), and what the table states of the connection (`protection`). One that
states nothing is said to state nothing. An overlay, a nullfs, and a unionfs are followed to
the mounts their layers lie on, among those the table lists before them (`mountBefore`).
A mount whose server cannot be told, a filesystem type not known, and a table that cannot
be read leave the rule `error`. What the host's own table does not show is not reported: a
disk image kept on a network mount is a local filesystem to the host, the layers of a
container's root are mounts of its host, and a FUSE filesystem over other directories
does not say which. Linux answers "no such file" where an automount fails, and lists no
mount, so neither is that reported.

Windows has no mount table to go by, and a path says where it is. `shareJudge.mounts`
makes the table from the paths themselves, and the same `judge` goes by it. A path that
`fspath.Share` reads a server and a share from is on a mount another machine serves, at
the share, told by its text alone: nothing is resolved or opened. The volume of a
component that was walked is this host's. Any other, as a drive letter a check did not
walk, is one that is not known (`volumeUnknown`) and leaves the rule `error`, since a
letter can be mapped to a share. The paths
off the walked volume come from `sshdParser.leaves` by `controlledPaths.place`. The
`protection` of a share is what `smbClient` states of the host's SMB client and each
entry of the Hardened UNC Paths policy that names the share (`hardenedFor`), as stored,
since Windows takes each property from the most specific of them. The settings are asked
of `MSFT_SmbClientConfiguration.GetConfiguration` through COM (`withWMI`), which gives
them as they are in effect, a policy or the default of the edition among them, and a
release of Windows without a setting has no such property (`stateSMBClient`). Settings
or a policy that cannot be read are said not to have been, and the share is still a
finding. Evidence calls the mount a network share there (`servedMount`).

A share of this host is no other machine's. `hostLeads` gives the parser `ownShares.local`,
which reads a path that names one as the path under the directory the share exports, and
the parser takes every `Include` through it (`sshdParser.within`) and every link through
`fspath.HostLeading`, so the file is walked, read, and judged where it lies, and sshd is
asked as for any local file. A server is this host by `hostNames`: `localhost`,
`127.0.0.1`, `--1.ipv6-literal.net`, the computer's NetBIOS and DNS host names, and its
IPv4 addresses, each of which was seen to reach the host's own SMB server on Windows 10.
Any other name is another machine's, which is the side that reports. A path stays as it
is, and its share is a mount that is not known (`shareUnresolved`), where the listing
that carries the directories is refused, which it is to a run that is neither an
administrator's nor of an account logged on at the host (`shareDirs`, which reads
`sharesWithPaths` once for a check and within `treewalk.ReadBound`), where the share
exports no directory, where its
flags say it is in a DFS tree (`shareFlags`, `shareInDFS`), which can lead to another
server, and where the path holds two periods, which Windows takes before the share sees
them. Nothing of a path is reduced.

A drive letter belongs to a logon session, so the audit's own letters are not those of
sshd. `hostSession` gives the parser `sessionLetters.share`, which the parser applies
before `hostLeads` (`sshdParser.sessionLeads`). Where the sshd service runs as
`LocalSystem` (`serviceAccount`), whose letters are those of the global namespace alone,
and the device the letter names there (`globalDevice`, by `QueryDosDevice` of
`Global\X:`) is an SMB share's, `\Device\LanmanRedirector\;X:<logon session>\server\share`,
the path is read as the path on that share, and is then another machine's share or this
host's own as any other. The form of the device is not documented: it was seen on
Windows 10 and Windows 11, and any other leaves the path as written. So does a service
under another account, an account that cannot be read, which it is to an administrator
and to an account logged on at the host, and a letter the service does not have, since
the service can have had it when it read its configuration. A path left as written is
off the configuration's volume and leaves the rules `error`. sshd is not asked of a
configuration that holds a path read this way (`sshdParser.sessioned`), since the audit
would run it in a logon session that has another letter there or none. Evidence names
the path as the configuration wrote it.

A critical path that is a link to nothing, or to itself, is
not an absent path: the mode and owner rules are `error` and name the link
(`Trail.Dead`).

A `criticalPath` holds two things apart. `expected` is the most access that is accepted,
whatever the distribution. `ships` is the mode and group each family installs the path
with, read on a system of that family; nothing is judged by it, since a family can install
more than is accepted, and a finding states it as `shipped` beside `expected`. A path that
passes and is not as its family installs it is noted. Linux lists every family that was read
in `permissions_linux.go`, where `TestLinuxShippedStates` holds the list to what was read,
and FreeBSD its own.

What a mode gives the group is judged by who is in the group (`pathJudge.check`,
`accepted`). `readHostGroups` reads the host's groups with the accounts in each, by its list
or as their primary group, and `heldGroup.trusted` is a group that holds no regular account.
A group that holds one, lists an account the host does not know, or is not in the host's
files is given no more than every account is, and the evidence names it as `group`.
Linux and the BSDs read `/etc/group` and the local accounts; macOS reads both from Directory
Services (`account.AllGroups`, `account.All`), which holds members the group file does not.
Where the groups or the accounts cannot be read no group is trusted, and the evidence says
why (`hostGroups.unread`). `getent` answers not found for a database whose file it could
not read, so `nameServiceKnows` takes that answer for an absence only where this run can
open the file (`databaseUnread`); otherwise the identifier was not looked up, and the
unowned rule is `error`.
With no listed path in scope both rules are `notapplicable`. `scanFilesystem` then
walks the root with `treewalk.RunBounded` on `scanWorkers` workers and `classify` sorts each
entry: a regular file with a set-ID bit (`ruleSetID`), a regular file, or a directory
without the sticky bit, that every account can write to (`changeableByAll`,
`ruleWorldWritable`), and an entry whose owner or group no account database knows
(`ruleUnowned`).

On Linux `checkSSHDirs` judges the `~/.ssh` of each local account whose home lies within
the root: the directory, `authorized_keys`, and `rc` by whether another account can change
them, and each file that begins as a private key by whether one can read it. `exposedTo`
takes the directories above into account, so a loose mode behind a shut directory is not
reported, and `sharedBeyond` leaves out a group with no other member. A directory that keeps
others out and lets its own group in gives that group what the file's mode gives others,
and the evidence names the directory. A link is not followed, and
a home on a filesystem the scan keeps off is not entered; both are named. Each read goes
through `fspath.Host`, so a home whose filesystem does not answer leaves its account open
and the next is judged.

`checkSELinux` judges a scan of the whole host of a family that defines its rule, by the
mode the kernel states. A container is `notapplicable`, since its host's kernel confines it,
and one that shows only that SELinux is on is `unknown`.

`judgesKernel` is the gate every rule on a setting of the kernel goes through: a scan of one
tree, a container on Linux (`guestKernel`), and a jail on FreeBSD are `notapplicable`, each
with its reason. `checkLinkProtections` then concludes `permissions.hard_links_unprotected`
and `permissions.symlinks_unprotected` by what `/proc/sys/fs/protected_hardlinks` and
`protected_symlinks` state: 1 passes, 0 is the finding, and a value the kernel does not state
or does not document is `unknown`. `checkHardLinks` concludes the first of the two rules on
FreeBSD by `security.bsd.hardlink_check_uid`, the check that refuses every file of another
account; `security.bsd.hardlink_check_gid` is stated and does not pass the rule alone.

The evidence is the kernel's value, then each line that sets it in the files
`readSysctlFiles` reads: `/etc/sysctl.conf` and the `sysctl.d` directories on Linux,
`/etc/sysctl.conf` and `/etc/sysctl.conf.local` on FreeBSD, each file once however many
names lead to it. No line is chosen as the one that holds at the next start: systemd-sysctl,
procps, and Alpine's start script order the files differently, and where no file sets a
value the kernel's built-in default applies, which a running host does not show. A line
that sets 0 while the kernel has 1 is a warning. Each platform reads a line as its own
programs do (`sysctlDAssignment`, `sysctlConfAssignment`), and only Linux takes a name as
a pattern.

What the scan enters is planned first (`planFor`, `planScan`). Each local filesystem
is walked once; pseudo and network filesystems and mounts hidden under another
are left, and the report names each one left with why. Linux judges a mount from
its line of the mount table and `/proc/filesystems`, FreeBSD from its entry and the
kernel's table of filesystem types, where sshfs, which that table does not hold, is known by
the name of its type where root mounted it. `internal/mounttable` reads the table on both.
Elsewhere mounts are not judged and the scan says
so.

A FUSE mount on Linux is judged by what the kernel writes in its options (`fuseKind`):
the account that mounted it (`user_id=`) and whether other accounts are let in
(`allow_other`). Its subtype is text the mounting program chose, so it is believed only
of a mount root made, where `fuseServers` says what each program that was mounted and
read serves: files held on the host (walked), a pseudo-filesystem, or a network one. A
mount on a block device (`fuseblk`) that root made is local. A mount another account
made and keeps to itself is `leftPrivate`, which is not a gap, since the kernel refuses
it to every other account, root among them. Every other FUSE mount is `leftFUSE`, which
is a gap.

No read of a filesystem can be interrupted, so each is held to `treewalk.ReadBound`
with nothing heard: the mount table, resolving the root, entering a mount point, and
every directory, which `listDir` lists `listBatch` entries at a time so that a large
directory is not taken for a quiet one. A filesystem that goes quiet is given up on
once (`giveUp`, `givenUp`), named `leftStalled` with where it stopped, and passed over
from then on, and the rest of the scan goes on.

A read given up on is still in the kernel, and on some filesystems it cannot be ended even
by ending the process that made it. The scan does not deal with that: where the mount table
names such a filesystem, the whole of owatch runs in a process that can be left behind
([Host access](host_access.md#internalworker)).

A file recorded under a directory chain whose mode bits deny everyone but root is
recorded with `FactReach`. A directory an account other than root owns denies no one,
whatever its bits, since its owner can set the one it lacks (`traversableByNonRoot`). `deniedJudge.reach` decides it from the directory's ACL
and from whether an account other than root is in root's group, on Linux and FreeBSD;
on the other platforms it records `ReachUnsupported`. `FactLocation` marks a path in
a temporary directory or a home.

`reportScan` concludes each scan rule: observed when the scan found entries, `error`
when it found none and the scan was incomplete, and pass otherwise. An incomplete scan
is one that was canceled, could not read a directory, had no mount table, left a
filesystem it could not judge, or gave up on one that stopped answering. `ruleUnowned` is also `error` when it found none and an
owner or group could not be looked up. `ruleSetID` rests on each set-ID file found. The
count goes to the observer every `progressStep` entries and once at the end.

On Windows a scan with no root covers every local volume. `readVolumes` lists the volumes
with the drive letters and folders each is mounted at, `volume.kind` judges each by what
Windows calls its drive and whether its filesystem keeps access control lists, and
`planVolumes` makes the plan with `planScan`, the one the Unix scan uses. A local volume is
walked once: from its drive letter, from a folder where it has no letter, and from its
volume path, `\\?\Volume{...}\`, where it has neither, since any process reaches it
there. With a root, the root and each local volume mounted beneath it are walked. A
removable, optical, or network drive is left and named, and so is a mount point the plan
does not hold. A volume without access control lists is not walked: one a path leads to
is `ruleEveryoneFull` once, at its first drive letter where it has several, and one with only its volume path, as the EFI system partition,
is named, since Windows was seen to deny it to a process that was not elevated.

A root that cannot be examined is counted unreadable and named, and the other roots are
still walked. `scanACLs` walks the roots the same
way and `judgeGrants` judges each entry's grants to Everyone, Authenticated Users,
and Users: full control by Everyone (`ruleEveryoneFull`) or Users (`ruleUsersFull`),
any other full, modify, or write grant to a broad group (`ruleBroadWrite`), and such
a grant to an account SID that resolves to no account (`ruleUnresolvedSID`). An entry
with no access control list is `ruleEveryoneFull`. The root and the system's own folders
are judged on inherited grants too, and every other entry only on grants set on it. `aclReader.grants`
reads a list with `GetNamedSecurityInfo`, which states an entry as inherited wherever `icacls`
does. `GetFileSecurity` was seen to leave the inherited entries of a descriptor without
`SE_DACL_AUTO_INHERITED` unmarked, which reported each as set on the path, and
`TestGrantsOfADescriptorNotAutoInherited` makes such a file and folder.
Reparse points are not followed. `checkNetworkShares` always runs, whatever the root:
an administrative share is `ruleAdminShare`, which rests on the component
`windows-smb-server`.

### SSH

| File | Build | Owns |
|---|---|---|
| `ssh.go` | every | `SSHChecker`, the parser (`openSSHDConfig`, `sshdParser` and its `parse`, `splitSSHDLine`), `sshdHost`, `sshdAt`, `sshdVerdictOf`, `sshdRelease`, `sshdPlatform` and `sshdPlatformFor`, `checkSSHDConfig`, `sshJudge`, `sshdListening`, and the seven rule keys the configuration decides, three on every platform and four a platform names in its `sshdPlatform` |
| `ssh_unix.go` | Unix | `UnixSSHChecker`, `sshdConfigPath`, `hostSSHD` |
| `ssh_windows.go` | windows | `WindowsSSHChecker`, `ruleSSHDNotRunning`, `reportSSHDPresence`, `serviceState`, `serviceAccount`, `withService`, `sshdBinary`, `hostSSHD`, `checkPuTTY` |

The configuration is read and judged by the same code on every platform.
`openSSHDConfig` walks the path once through `fspath.Files` and reads the file the walk
met, so the main file is read as each included file is: within the bound on a read,
and refused where it was replaced between the two. `sshdParser.parse` reads it the way
sshd does: the first value of a keyword is the one
in force, an `Include` is expanded in order, a `Match` block's settings are kept with
its criteria, an `Include` that leads back to a file being read is refused, and so is
one more than 16 deep (`sshdIncludeLimit`). A file is read once for each block it is
included from, and a `Match` line begins one block however often it is read
(`sshdParser.matched`), since a value set again in a block changes nothing. An
`Include` is expanded by `Files.Glob` on the volume the configuration is on, as glob(3)
expands it for sshd: a name that begins with a period is included only where the
pattern names the period, what is between brackets is read as OpenSSH reads it
(`wildcard.OpenSSH`), and a directory that could not be searched ends the read,
since sshd as root may find a file there. An included file is found through
`fspath.Files`, so one reached by a link is the file the link leads to, and a link
that leads to no file ends the read, as sshd refuses the configuration for it. A
directory an `Include` matches sets nothing where the platform's sshd takes one for an
empty file (`sshdPlatform.emptyDirectory`: Linux and FreeBSD), and ends the read on
Windows, as sshd ends on one there. A link that leads back to itself, or more links than
the system crosses, is nothing where a name is looked for past it, and leaves the read
unfinished where it is the file. Where a wildcard has to list it, the release decides
(`sshdLoops`): up to 10.6 sshd passes over it, and OpenSSH 10.7, which gives glob(3) an
error function, refuses the configuration. From 10.7, and where the release is not known,
such an `Include` ends the read and says which. `sshd -t` is asked before any setting is
read, so a refusal it gives is stated in its own words and the release decides only where
it gave none.
`includePath` resolves a pattern as sshd does and reduces nothing of it. On Windows a
drive after the leading slash (`/C:/...`) is that drive, and two slashes begin a network
path: the configuration's own volume is the only one read, so an `Include` on another
drive or on a share is stated and ends the read. So is one that begins with a tilde,
which sshd takes from the directory it was started in. `Match all` is met by every
connection, so the first one that sets a keyword replaces the value outside the blocks
and hides what any block sets after it (`sshConfig.inEffect`, by the order the
settings were read in, since a block begun in an included file sets its own before the
block around it goes on), and `Port` and `ListenAddress`
are taken in such a block and refused in any other. A file included from a `Match` block
is read for the connections the block matches and no other, which `sshd_config(5)` calls
conditional inclusion: a `Match` line in it adds its criteria to the block's, and
`Match all` in it adds none (`sshdParser.match`).

How a line is split into words is the release's (`splitSSHDLine`, `sshdQuoting`).
OpenSSH 8.7 changed it. Before it only double quotes are read, a `#` anywhere ends the
line, and reading stops at an empty word; from it single and double quotes are dropped
wherever they sit in a word, a backslash escapes a quote, a backslash, or a space, and
a `#` ends the line only where a word begins. Both readings were compared with `sshd
-T` line by line, on 8.0 and 8.2 for the first and on 8.9, 9.2, 9.6, and 9.9 for the
second. The release is read from `sshd -V` (`sshdRelease`, `readingOf`). With no
release, a line both readings split alike is read and any other ends the read.

`checkSSHDConfig` asks the host's sshd two things through `sshdHost`, which
`hostSSHD` makes for the platform: its release, and whether it accepts the file
(`sshd -t -f`, read by `sshdVerdictOf`). On Unix the program is the `sshd` that
`hostcmd.Find` finds, run with no environment. On Windows it is the one Windows
installs (`sshdBinary`), run with `PATH` and `ProgramData`, without which it does not
answer. Neither the exit status nor a message that names a line is a refusal alone:
an accepted file ends on the status of a fault where the run can read no host key, and
a deprecated keyword is named with its line in a file sshd accepts. A refusal is a
failed run that names a line for anything but a deprecation, or that says one of
`sshdRefusals`, which name no file (`refusesConfig`), and then every directive
rule is `unknown` with what sshd printed, because the server does not start with the
file. A run that ended on the host keys accepted the file. Any other failure is no
answer: it is narrated as a warning and the file is judged as read. A release that
was not read and an acceptance that was not determined are each narrated, so a host
whose sshd cannot be run states both.

`checkSSHDConfig` observes `ruleSSHDNoConfig` when there is no file and marks the
directive rules `notchecked`. On Linux, FreeBSD, and Windows (`sshdPlatform.paths`)
`sshdParser.judgePaths` judges every path the parser's `fspath.Files` walked (`Files.Walks`,
`controlledPaths.addWalked`): the configuration, each file it includes, and the
places each `Include` pattern is looked for in, whether or not anything is there: every
directory a wildcard is matched in, and every path the rest of the name is asked for by.
What is looked for in a directory, files or directories, is recorded with it, since
Windows gives the right to add each apart. A component another account controls is
`ruleSSHPathControlled`, the file itself included. A reader never hands a path to the
judgment itself, so no file it found is left out. `sshdParser.walkIncludes` follows the
`Include` lines of the configuration before sshd is asked anything, past a line that is
refused: who controls a file does not turn on what is in it now, and sshd takes the
configuration again once the line is gone. A configuration that was not read to the end,
or that sshd refuses, may still include files that were not seen, so the rule is not
passed on it.

sshd opens every file a configuration includes to say whether it accepts it, as the account
the audit runs as. On Windows an `Include` can name a share on another machine, a drive
letter, or a link to either, and opening a share sends that account's credentials to the
server named. So `sshdParser.accepted` does not ask sshd where `sshdParser.leaves` holds a
path off the configuration's volume: each one `within` refused, and each an `fspath.Outside`
among the walks says a link leads to. The report says sshd was not asked and names the
paths. None of them is opened, and `judgePaths` places them for the rule on the network,
each with the path that leads to it. Otherwise `checkSSHDConfig` judges `PermitRootLogin` and
`PasswordAuthentication` (`sshJudge.directive`), and what `sshdPlatformFor` says the
platform judges beyond them. Linux has rules for the two directives being unset
(`rootLoginUnset`, `passwordAuthUnset`). FreeBSD states sshd's defaults there, judges
`PermitEmptyPasswords`, and judges keyboard-interactive passwords. Every other
platform has the zero `sshdPlatform`. A configuration that was not read to the end is
`error` on every directive rule that did not fail (`sshJudge.unread`): what was not
read may set a directive, so a pass on the part that was read would not hold.

On Windows `aclControl.of` judges each component by its owner and by what its access
control list gives an account other than SYSTEM, Administrators, and TrustedInstaller.
`aclRightsOf` reads the list as Windows decides it: in order, the first entry to grant
or deny a right being the one that holds, with an owner able to change the permissions
unless an entry for OWNER RIGHTS says otherwise. A test compares it with `AccessCheck`.
The rights to delete the component, change its permissions, or take ownership of it
count on any (`rightsOnAny`), writing or appending data on a file, and deleting what is
in it on a directory. On a link or a junction the rights that write what it holds count
as well (`rightsToRedirect`): a standard account on Windows 10 used each of them to have
one lead to its own directory. Windows gives every account the right to add a directory
to the root of the volume and to `C:\ProgramData`, and neither replaces what is there,
so adding counts only where what is added would be found (`controlRights`): a file in a
directory an `Include` lists, and the file or directory a path lacks. Where such a
directory is empty it can be made a junction itself, so the rights that do that count
too. An entry that holds under a condition is not evaluated and leaves the rule `error`.

Each directive finding carries how far the server can be reached: `sshdListening`
keeps the listening TCP sockets on the ports the configuration names and records
`FactListening` and `FactAddresses`.

On Unix the rules rest on the installed `sshd` (`restsOnInstalled`) and the file is
`sshdConfigPath`. On Windows, `reportSSHDPresence` asks the service manager for the
`sshd` service first. A stopped service is `ruleSSHDNotRunning`. A host with no
OpenSSH Server concludes the rules `notapplicable`. With one present the rules rest
on the component `openssh-for-windows` and the configuration under ProgramData is
judged. `checkPuTTY` narrates an installed PuTTY and its saved sessions and concludes
no rule.

### Users

| File | Build | Owns |
|---|---|---|
| `users.go` | every | `UserChecker` |
| `users_unix.go` | Unix | `UnixUserChecker`, `hostAccounts`, `userAccount`, `platformRuleSet`, the rule keys declared for every Unix, `analyzeUsers`, `judgeAccount`, `hostRules`, `concludePrivilege` |
| `shell_unix.go` | Unix | `shellVerdict`, `shellVerdicts`, `judgeShells`, `judgeShell`, `manyNamed`, `uutilsBin` |
| `users_linux.go`, `users_freebsd.go` | linux, freebsd | `readHostAccounts`, `hostPAM`, `newHostPAM`, `platformRules`, `privilegeRules`, `privilegePrograms`, the credential store, and the UID range |
| `users_darwin.go`, `users_otherbsd.go`, `pam_none.go` | darwin; openbsd, netbsd; all three | `readHostAccounts`, `regularAccount`, and a `hostPAM` that reads nothing; on darwin `membersOf`, `markedStates`, `statesIn`, and `stateOf` |
| `pamunix.go`, `pamunix_linux.go` | linux, freebsd; linux | `checkPAMPaths`, `rulePAMPaths`, `readPAMUnix`, `applyNullok`, `nullokShips`; `applyHashMethod`, `installedPAMUnix`, `readEncryptMethods`, `pamUnixHashes` |
| `users_group.go` | darwin, openbsd, netbsd | `privilegeRules`, `privilegePrograms`, and `platformRules` for platforms that judge privilege by a group, and `passwordsUnread`, the warning of a reader that takes no password state |
| `credentials.go`, `pwconf.go` | linux, freebsd | `readStoredAccounts`, `readCredentials`, `credentialState` |
| `privilege.go`, `sudo.go` | linux, freebsd; every | `readPrivilege`, `privilegedGroups`, `askSudo`, `parseSudoList` |
| `suaccess.go`, `sugate.go` | linux, freebsd; every | `ruleSUOpen`, `applySUGate`, `readSUGate` |
| `directory.go`, `directory_linux.go`, `directory_unsupported.go` | every; linux; the other Unix | `checkDirectoryClients`, `directoryClients`, `pamLayoutFor`, `recordDirectoryClients` |
| `nsswitch.go`, `pamstack.go`, `openpam.go` | every | `readNSSwitch`, `pamLibrary`, `readPAMStack`, `newLinuxPAM`, `newOpenPAM` |
| `ldap.go`, `ldapconf.go`, `sssd.go`, `sssdconf.go`, `krb5.go`, `krb5conf.go` | every | The rules and the configuration readers of OpenLDAP and nslcd, SSSD, and Kerberos |
| `users_windows.go` | windows | `WindowsUserChecker`, its six rule keys, `analyzeAccounts`, `checkPasswordPolicy`, `checkUAC`, `judgeUAC` |
| `uac_windows.go` | windows | `uacPolicy` |
| `netapi_windows.go` | windows | `localAccounts`, `administratorSIDs`, `passwordPolicy`, `lockoutPolicy` |

On Unix, `Check` reads the host's PAM configuration once (`newHostPAM`), runs
`checkDirectoryClients`, states the programs the privilege rules rest on, reads the
accounts with `readHostAccounts`, walks each distinct shell path once with `judgeShells`,
and judges the accounts in `analyzeUsers`. `judgeAccount` judges one account against the
shared rules and the platform's `platformRuleSet`.

`judgeShell` judges a shell by the file its path leads to and by its last element as
written, the name `su`, `login`, and sshd run that file under. A path that leads to one of
`refusingShells` in one of `systemBins`, or in `uutilsBin`, where Ubuntu 26.04 keeps
`false` and `sync`, refuses a session under any name. A path named as a refusing shell
that leads to one of `manyNamed` in a system directory refuses as well: `busybox`,
`coreutils`, and `systemctl` act by the name they are run under, so the same file is a
shell under another name. A path named as a refusing shell that leads to any other file
gives a session, and the finding states the file as `leads_to`. A path that leads to no
file gives none, since the system cannot run it, and `analyzeUsers` notes each such path
once with the number of accounts that name it. A walk that did not finish, a shell that
is not an absolute path, and an empty field give a session. The list of suspicious names matches a word anywhere in a
name, and leaves out a system account the platform ships under such a name
(`shippedNames`). Accounts that cannot be read are `error` on the account
and privilege rules, and a credential store that cannot be read is `error` on
`credentialRules` alone.

How the accounts are read differs by platform. Linux and FreeBSD read the local account
files and the credential store (`readStoredAccounts`) and then who holds privilege
(`readPrivilege`). With sudo installed and the run elevated, sudo is asked what each
account may run (`askSudo`). With sudo installed and the run not elevated, the sudo
rules are `error` and the members of the administrative groups are recorded as evidence.
FreeBSD also reads the PAM policy of `su` (`readSUGate`, `applySUGate`): a policy that
requires no group of an account asking for root is `ruleSUOpen`, as is one whose
`pam_group` rule has `fail_safe` and names a group that does not exist; without
`fail_safe` such a rule admits no account but root, which is a warning. A policy OpenPAM
refuses, with which `su` admits no one, leaves both `su` rules `unknown` with the line
and the reason. OpenBSD and NetBSD read the local files and ask `id` for each
account's groups. A regular account there is one from UID 1000, where `useradd` starts,
but `nobody`, whose identifier is 32767 (`unprivilegedUID`): both systems ship it as
"Unprivileged user", and their `usermgmt.conf(5)` default range of "1000..60000" holds
that identifier, so no range sets it apart. Read on OpenBSD 8.0 and NetBSD 11.1, where
it is the only shipped account at or above 1000.

macOS reads every account `dscl . list /Users` names, those under an underscore name
among them, and resolves all of them with one `dscacheutil` (`account.All`), which took
0.06 s for the 133 accounts of a Mac where a process for each took 4.7 s. A listed name
that resolves to no account is named in a warning. `nobody`, whose identifier is
4294967294 (`unprivilegedUID`), is a system account though it is not below
`minRegularUID`.

macOS keeps an account from authenticating in two ways, and the reader takes both. The
first is the group `com.apple.access_disabled` (`disabledGroup`), where `pwpolicy
-disableuser` puts an account and which any account may read (`membersOf`, which also
reads the admin group). The second is `DisabledUser` in the record's
`AuthenticationAuthority`, read with one `dscl . list /Users AuthenticationAuthority`
(`markedStates`). The directory gives that attribute of every record to root and to any
other account that of its own record alone, so a run that is not root's leaves an
account that is not in the group without a state (`stateOf`) and warns `statesUnseen`.
An account an account policy keeps out, as after failed attempts, is not disabled:
`pwpolicy -authentication-allowed` answers "account is disabled" for it as for the
other two, which is why the reader does not ask it. A disabled account is judged for
UID 0 and for nothing else, so a state anyone can cause with wrong passwords must not
be read as one. Each of these was produced on an Intel Mac with macOS 15.8.5.

None of the three reads password state. The two rules on an empty password,
`platformRules.emptyPassword` and `emptyPasswordShell`, are named by Linux and FreeBSD
alone, and the readers of the three warn `passwordsUnread` in their place.

A PAM configuration is read through `pamLibrary`, which returns the rules a service
runs for a facility, in order and with included policies in place. Linux-PAM
(`newLinuxPAM`) and OpenPAM (`newOpenPAM`) each implement it once, because they differ
in how a rule is split into words, how its names are matched, what an include names,
where a service's policy is found, and what a rule they cannot use does: Linux-PAM
passes over such a rule, and OpenPAM uses none of the policy. Both find a policy
through `fspath.Files` and read and split each file once (`splitPolicies`), so a rule
in a file reached under two names, a link or a hard link, is one rule, reported where
the file is with each name among its services. A policy that is a link to no file is
stated and is no policy to either; one that leads back to itself is the same to
Linux-PAM, and to OpenPAM a policy it refuses. `readPAMStack` asks
either which services reach a module, and `readSUGate` asks OpenPAM for the `auth`
chain of `su`. Each falls back to the `other` service for a facility a service has
no rule of. A file a Linux family ships only for other policies to include
(`pamIncluded`, measured on each family's images) is left out of the services of a rule
that a service reaches, and is named where no service does, so the rule is still reported. OpenPAM's reading follows its policy path (`/etc/pam.d`,
`/etc/pam.conf`, then the same two under `/usr/local/etc`), splits words by the shell's quoting
rules, and refuses a policy or module file that is not root's or that its group or
every account can write (`refusal`). A file this run could not examine, or whose owner
it could not determine, is said to be unexamined and never said to be refused. A new reader of either library's configuration uses these
and does not follow includes itself. Each library also says whether a rule names a
module (`namesModule`: Linux-PAM by the file's name, OpenPAM with or without its
`.so` and the version a path may end in), and keeps what this run could not open (`unseen`) apart from what the library
itself cannot use, so a rule that found nothing is `error` only where a file was not
read.

Every reader that follows includes, sshd's, both PAM libraries', and Kerberos's, enters
each file through `includeChain`. A file is read once for each place it is included
from, as far as the place decides what reading it sets: the block for sshd, the facility
for PAM, and nothing for Kerberos. Files that each include the next one more than once
would otherwise be read a number of times that multiplies with each. The chain also
knows how deep the includes go. sshd and Linux-PAM have a limit, stated in their source
and in no manual, and OpenPAM and MIT Kerberos have none. Linux-PAM's covers substacks
in every release and includes from 1.6.0 (`pamIncludeLimit`), and its release is not
read, so what is deeper is followed and stated. OpenPAM's chain is of services and not
of files, since a rule there includes a service and one `pam.conf` holds many.

On Linux and FreeBSD `checkPAMPaths` records `users.pam_path_controlled` and
`users.pam_path_on_network`: it reads every
chain and judges each path the library's `fspath.Files` walked, as the SSH check does
its own. Each library therefore walks what its PAM opens and nothing else. Linux-PAM's
reader walks each service directory that is there, each module directory the host has
(`pamLayout.modules`, the one list `installedPAMUnix` also finds `pam_unix` by), a
module named by a path as written, and any other module in each module directory
whether or not it is there (`walkModule`). What libpam puts in place of `$ISA` is not
read, so such a path is stated (`unjudged`) and leaves the rule in `error`. OpenPAM's
reader judges a policy or a module by the file its walk met (`distrust`, `examine`) and
asks for it no second time, and reads a `pam.conf` once through the same files. A part
of the configuration that could not be opened or examined leaves the rule in `error`,
and a host with no policy, nothing found, and every path walked is `notapplicable`.

Linux and FreeBSD judge what the policies ask of `pam_unix` (`readPAMUnix`). An `auth`
rule that gives it `nullok` trips `users.pam_unix_nullok`, with its control and
arguments, the services that reach it, and whether the family's base system ships its
file with the option (`nullokShips`); the same services are stated on each account
with an empty password. How the word is matched is the platform's: Linux-PAM takes an
argument that begins with it, and OpenPAM the whole word. On Linux a `password` rule
that stores by
DES, bigcrypt, or MD5 trips `users.pam_unix_weak_hash` (`applyHashMethod`). The method
is the rule's last hash argument, then `ENCRYPT_METHOD` of `login.defs`, then the one
built into the module, and three things of the installed module can change it
(`installedPAMUnix`): the release decides which words it reads and what is built in,
before 1.4.0 a module built without libcrypt's salt generator stores MD5 for bcrypt,
and a libpam built with libeconf reads `login.defs` by other rules. The release comes
from the package that installs the module and is asked for only where the method
depends on it, so a rule naming `md5` or `sha512` is judged without it. The salt
generator and libeconf are read from what the module and the libpam beside it import
(`linked`, `readsThroughEconf`). A build without libeconf reads `/etc/login.defs`
alone, matches the key whatever its case, and ends it at a blank or an equals sign.
One with it matches the key as written, ends it at a blank, takes a quoted value
without its quotes, and finds no key under a group header (`loginDefsKey`). Such a
build may also read drop-in files and, with `/etc/login.defs` absent, a vendor file,
and which of them it reads differs between distributions (`readEncryptMethods`): the
rule is `error`, naming both, only where the files such a build may read would give
a weak method and one that is not. A drop-in file that is a link to no file fails
libeconf's whole reading, so such a build stores by its built-in method, and the link
is warned of whether the rule passes or not. A host with no PAM policy has neither rule to
judge (`notapplicable`).

Directory clients are judged on Linux only. `checkDirectoryClients` reads
`nsswitch.conf` and the PAM stack to see which clients the host is wired to, and
judges the configuration of OpenLDAP, nslcd, SSSD, and Kerberos. Where a file lives
and how PAM includes are written differ by family, and that choice is code and not a
definition: `pamLayoutFor`, `openLDAPConfig`, and `krb5VendorConfig` in
`directory.go`, and `krb5ConfigFiles` in `krb5conf.go`.

Every reader takes the host's files through `fspath.Host`, so what is no regular file
is refused and never waited on, a file is read whole only up to a bound, and each read
is held to `treewalk.ReadBound` and ends with the run. The
Kerberos and SSSD readers find each file through `fspath.Files`, so a setting in a
file reached under two names is recorded at the file that holds it, and the file is
named once among those read. An SSSD snippet that is a link to no file is passed over
and noted, as SSSD passes over it. The nslcd reader finds and reads its file the same
way, and the rules on a file's owner and mode judge it as its walk met it
(`ownedFileOf`), so no file is asked for a second time.

`recordClientPaths` records `users.nslcd_config_path_controlled`,
`users.sssd_config_path_controlled`, and the rule on network mounts beside each
(`nslcdPathRules`, `sssdPathRules`) from each path the reader of that client walked
(`nslcdConfig.walked`, `sssdConfig.walked`), as the SSH and PAM checks judge theirs.
Where there is no configuration the mounts `/etc` is on are passed over
(`controlledPaths.passOver`), since without one nslcd exits and SSSD has no directory
server to ask, and the other rules name that mount; a link to nothing on another mount, and an empty `conf.d` on one, are
still named.
The SSSD reader walks `conf.d` whether or not it holds a snippet, and states an
`sssd.conf` or a snippet that is a link to nothing, which SSSD passes over. A host with no
configuration and nothing an account controls is `notchecked`, and a configuration
that could not be read, or a path not walked to its end, is `error` where nothing is
found. For SSSD's rule
`pathControl.service` is the `sssd` account of the host's own account files
(`sssdOwner`), which `serviceOwner.owns` accepts as the owner of `/etc/sssd` and what
is under it and of nothing else: AlmaLinux 9 ships the directory and `conf.d` as that
account's. The two rules are scored apart because the two daemons differ: nslcd was
seen to start with a configuration a regular account owns, and SSSD to refuse one.
A directory server on the host itself (`ldapOnHost`) is not reached over the network, but
it can refer the client to another server, and nslcd and SSSD were each seen to follow a
referral to an ldap:// server in clear. SSSD was seen to do so from an ldaps:// server as
well, with StartTLS on or off. Whether a server gives one is not in the configuration, so
the rule on lookups is `unknown` there unless the client is set not to follow
(`nslcdConfig.follows`, `sssdJudge.referred`). It is `unknown` too where SSSD discovers
its servers, with none named or `_srv_` among them. nslcd's rule on logins is `unknown` only where
`pam_authc_search` is a filter (`searchesAfterLogin`), the one setting seen to take the
login password along.
`readNSSwitch` reads every line whatever its length. The Kerberos reader keeps two
things apart (`krb5Config`): `refused` is what the library does not start with, and
`unread` is what the library takes its settings from and owatch did not read, which is
a `module` line and an included file that is no regular file or is too large. Both
leave the encryption rules `unknown`, each with its own reason, since with the second
the settings in force are not known and nothing was seen to be refused. The rules
apply only where the host is seen to use Kerberos, and a keytab that could not be
examined is not an absent one (`krb5Use`): with nothing else showing the use, the
rules are `error`. A reason that names a file states why it could not be read through
`fspath.Cause`, so the path is printed once.

On Windows, `Check` reads the local accounts through the Network Management API
(`localAccounts`), judges each enabled account (`judgeWindowsAccount`), reads the
password policy (`checkPasswordPolicy`: a minimum length of zero and a lockout threshold
of zero are each a rule, and each half is read and judged apart; a time the policy calls report as having no end is kept as `noEnd`, apart from one not set, and `policyAge` says what that means for the setting), and reads the User Account Control policy. `uacPolicy` returns
the `EnableLUA` value and `judgeUAC` passes the enabling value and records any other as
the value read. `ruleMicrosoftAccount` records a state and is never passed, since a pass
outranks `notapplicable` and would replace an account that was seen: `analyzeAccounts`
concludes it `notapplicable` with a reason where no enabled account is connected to a
Microsoft identity, and it is an `error` beside the other account rules where the
accounts or an account's identity could not be read. The account and password policy
rules rest on the components `windows-sam`, `windows-lsa`, and `winlogon`.

## The view

`Result.View(minSeverity)` projects a result into `audit.View`, the one shape JSON,
YAML, the text, and the browser render from. A saved report holds it, so a report
reopened by `owatch browse` shows what the run showed.

A failed condition whose finding's effective severity is below the threshold is left
out whole, evidence included, and counted in `FindingsSuppressed`. Every other
condition is projected whatever the threshold, since severity is a property of
findings (`conditionView`). `Summary` is the result's and counts every finding,
suppressed or not. `MinSeverity` names the threshold in every view, and
`MinSeverityApplied` only where something was suppressed.

A `CheckView` has no `Duration` for a check that did not run. A `FindingView` carries
the definition's text, the effective severity, the weakness, the baseline score, the
host score, the techniques, and `KnownExploitedInClass`, the count of known-exploited
vulnerabilities in the finding's weakness class.

Three fields are not the audit's to set. `View.Operator` is what the run did with the
operator's datasets, and `View.Unelevated` the notice of a run that was not elevated; the
command sets both on its own report, and under `all` the run states them once.
`View.Associated` and
each condition's `Vulnerabilities` are set by `association.Associate`.
`View.Recounted` gives a copy of a view with the class counts taken from another
read of the catalog, and `Result.MarkExploited` does the same for a result; neither
runs a check.

`WriteViewText` writes the security section: why the host was not identified, what the
run installed from the operator's store, the rules applied, the data behind the class
counts and the associated vulnerabilities, each check, the suppression notice, and the
summary. A check is written as its header, then `Findings`, `Other Conditions`, and `Raw
Diagnostic Output` (`writeCheck`); a check with no duration ends after its header. A
check with no findings to list says "No findings at or above" the threshold only where
its result is pass or fail; under any other result `Findings` is left out, since the
check judged nothing and its reason says why. A
condition under `Other Conditions` carries the mark `finding.ResultMark` gives its
result (`writeCondition`), the mark the results browser and the progress display give
it. Text read from the host passes through `render.HostText`. The system block is not
written here: `WriteAuditText` in the command package writes it with
`osfingerprint.WriteViewText` and then calls `WriteViewText`.

## The command

`owatch audit` is built by `newAuditCmd`. `cmd/commands/all.go` attaches the same
`AuditFlags` through `BindAudit`, so the two commands share the flags and cannot
drift.

| Flag | Effect |
|---|---|
| `--ssh`, `--fwall`, `--users` | Select a check. With no selection flag every check is selected (`EveryCheck`) |
| `--fperms` | Selects the permissions check. A path follows as the next argument or after `=`; with none the whole system is scanned |
| `--skip-checks` | Leaves the named checks out. A name the selection flags already left out is refused (`buildMask`) |
| `--min-severity` | The threshold of the view. `AuditFlags.Resolve` normalizes it and refuses a value outside the scale |
| `--yes` | Does not ask before a scan of the whole filesystem |
| `--timeout` | The deadline of the run, bound by `cliargs.Timeout`, `defaultTimeout` when not given |
| `--verbose` | The live findings feed on the display, progress lines where the live display is not used, and the run's configuration, both written to standard error and withheld when the report goes to a file |

The delivery flags are bound by `delivery.Bind`. `--fperms` is a `BoolFunc` flag, so
pflag gives `selectFilePerms` the value `true` for a bare flag (`bareFlag`), and
`--fperms=true` is read as the bare flag. `validateArgs` admits one argument, the
path after a bare `--fperms`.

`runE` validates the flags, builds the mask, asks about datasets the run reads and
does not hold (`held.Run.Ask`), and asks before a whole-system scan
(`ConfirmFullScan`, only when both input and output are a terminal). A declined scan
ends the command without an error.

`runAuditWithTimeout` puts the run under the deadline and inside `tui.Run`, which
shows progress. In order, the work:

1. Matches the host (`matchHost`): reads the inventory once and matches the system
   and the packages against the datasets held.
2. Runs the audit, with `selection.EnabledChecks(mask)` as its checks,
   `AuditFlags.Unselected(mask)` as why each other check is left out, the matched
   host as its identity, `Observe(reporter)` as its observer, and `ExploitedClasses`
   as its read of the catalog.
3. States the support of the host's release where nothing has (`StateSupport`).
4. Names the package inside a snap for each file inside a snap a condition rests on
   (`nameSnapFiles`).

Whatever finished is delivered before the error that says a run was interrupted or
timed out, and that error names the incomplete checks with the flag that would skip
them.

`progressObserver` forwards the audit's `Observer` calls to the display under the
task identifiers `CheckTasks` assigned: one task per check in canonical order, a
check outside the mask kept as a skipped row.

`auditReport` is the `delivery.Report` of the run. Its `view` is
`Result.View(MinSeverity())` with `Operator` set and the match associated, and
`View`, `WriteText`, and `Browse` all render that one projection. `Browse` builds
the browser's report with `BrowserReport(AuditSource(...))`. The browser's refresh
is offered when the host was identified and it, or the packages inside its snaps,
was matched against a dataset (`refreshFor`); `auditRun.rematch`, through
`Matched.Again`, states the host's support again, matches the inventory the run read
again, recounts the class counts, and associates again, and runs no check.

## Imports

`finding` imports only the standard library. `checker` imports `finding`,
`registry`, and the host packages it reads through, among them `hostcmd`,
`softwarelist`, `sockets`, `treewalk`, `account`, and `fspath`. `audit` imports
`checker`, `finding`, `registry`, `selection`, `sockets`, `osfingerprint`, `dataset`,
`vulnmatch`, and `render`. None of the three imports anything under `cmd`, and
`checker` does not import `audit`.

`cmd/commands/security` imports `audit` and `finding` and never `checker`: a
command reaches a check only through the audit, and the linter refuses `checker`
anywhere under `cmd`. It is imported by
`cmd/commands/all.go`, `cmd/commands/browse.go`, and `cmd/commands/root.go`.

## How data flows through it

The command resolves its flags into a `selection.CheckMask` and gives the audit the
names of the checks in it. The audit builds the checkers for the host and runs each
selected check that has definitions. A checker reads the host, records conditions by
key through its `report`, and returns an `AuditResult` whose findings are built from
the registry's definitions and scored on the evidence recorded. The audit puts the
results in order, counts them, and returns a `Result`. The command projects it with
`Result.View` at the threshold, the association adds the vulnerabilities in what each
condition rests on, and delivery renders the view as text, JSON, YAML, a report file,
or the browser.

## Extending it

To add a rule to a check:

1. Define its key in the registry, as `finding_registry.md` describes, with the
   `records` its evidence will carry and what it rests on.
2. Declare the key as a constant beside the check's other keys and conclude it on
   every path: `observed` where the condition is seen, `pass` where it is evaluated
   and holds, and `inconclusive` with the reason where it cannot be judged. A rule
   concluded on only some paths is missing from the report on the others.
3. A rule only some platforms define goes into the platform's table as a field that
   is empty elsewhere, as `platformRuleSet` and `sshdPlatform` hold theirs.
4. A new evidence kind or fact name is added to `fact.go`, in the constants and in
   `evidenceKinds` or `factValues`, before a definition can declare it.

To add a platform to a check, supply the constructor and the platform's readers under
its build constraint, and leave the shared code that judges alone: `firewallTools`
for the firewall, `criticalPaths`, `platformLocations`, `readMounts`, and a
`deniedJudge` for permissions, an entry in `sshdPlatformFor` for SSH, and
`readHostAccounts`, `platformRules`, `privilegeRules`, and `privilegePrograms` for
users. The platform's definitions are the registry's to add, and until it has some
the audit does not run there.

To add a check:

1. Declare its name, mask bit, and flag in `internal/selection`. A definition's key
   loads only for a check declared there.
2. Add its interface and its constructor for every platform in `checker`, and its
   field, its construction, and its entry in `checkRunners` in `audit.go`. The
   position in `checkRunners` is its place in every report.
3. Add its selection flag to `newAuditCmd` and `buildMask`, and its bit to
   `EveryCheck`.
4. Define its rules in the registry. `TestCheckNamesAreKeyPrefixes` holds that the
   checks the audit runs are the checks a run selects.

## Invariants

- A checker records only through `report`, and builds no finding. Every conclusion names
  a key the host's definitions hold, and its evidence and rests are what the definition
  declares; a break of either panics.
- A rule is concluded once however often it is recorded, by precedence, so the order in
  which a checker reaches its conclusions does not change the report.
- A check's result is derived from its conditions and never set by the checker. A check
  is not counted as passed for having no findings.
- A result other than pass or fail states its reason.
- The checks are reported in one fixed order, and a check that did not run keeps its row
  with why.
- A check interrupted by the deadline is an error whatever it had concluded.
- A check with no definitions for the host is not run, and a host with none fails the
  audit.
- Severity is read through `EffectiveSeverity` everywhere: a finding is filtered,
  counted, and shown at one severity.
- The threshold leaves out only failed conditions with a finding, and the view counts
  what it left out.
- Text, JSON, YAML, and the browser render one projection.
- The audit names no platform and runs no program. The command names no checker.

## Tests

`internal/security/finding` has `fact_test.go`, which holds the vocabulary of kinds
and facts.

`internal/security/audit`:

| File | Holds |
|---|---|
| `undefined_test.go` | A check with no definitions is not run and its row says so; the checks the audit runs are the checks a run selects |
| `run_test.go` | `RunAudit` with stand-in checks set on the auditor's checker fields: checks that finish last to first reported in the order of a report, a check that returns after the context ended an error named in `IncompleteChecks`, an unknown or empty set refused before any check starts, and `timeCheck` |
| `listeners_test.go` | The sockets are supplied or read once, and a failed read gives the reason |
| `severity_test.go` | The host's severity governs counting, filtering, and display |
| `view_test.go` | What a condition's view carries of what it rests on, and the files inside snaps |
| `rules_test.go` | The rules applied and a host not identified, in the report |
| `text_test.go` | The text of techniques, scores, lineage, rests, and associated vulnerabilities; no findings stated only under a check that concluded |
| `exploited_test.go` | The class counts in a result, a view, the text, and a recount |

`cmd/commands/security`:

| File | Holds |
|---|---|
| `security_test.go` | The selection of `--fperms`, the scan question, why a check is unselected, what the report states of the run, the match of the host, and the help |
| `refresh_test.go` | When the browser's refresh is offered, what a rematch does, and how it fails |
| `snapfiles_test.go` | The package inside a snap named on a condition |
| `findings_test.go`, `browse_test.go` | The Findings and ATT&CK tabs, the summary, and the other tabs of the browser |
| `software_test.go`, `vulnerabilities_test.go`, `snaps_test.go` | The Software and Vulnerabilities tabs |

The checkers' tests sit beside what they test, under the same build constraint, so a
platform's readers are tested on that platform. Two run a whole check and are held to
the platforms with definitions, linux and freebsd: `ssh_unix_test.go` and
`users_privilege_test.go`. Tests with no constraint cover the shared code:
`finding_test.go` for `report`, `ssh_test.go` for the parser and the judgment of a
configuration, the directory client tests (`directory_test.go`, `sssd_test.go`,
`ldap_test.go`, `krb5_test.go`, `pamstack_test.go`, `openpam_test.go`), the
`pam_unix` tests (`pamunix_test.go`, and `pamunix_linux_test.go`, whose cases are the
settings a password was changed under on each release from 1.1.8 to 1.7.4), and the sudo
and su policy tests (`sudo_test.go`, `sugate_test.go`, whose cases are the policies
`su` was run with on FreeBSD 15.1). A parser is tested on what the tool printed on a
host, kept as a constant or under `testdata`, and a platform's table is tested against
the registry, as `TestLinuxFirewallToolKeysAreDefined` does.