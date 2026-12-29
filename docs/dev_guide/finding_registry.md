# The finding registry

[README](../../README.md) · [Contributing](../CONTRIBUTING.md) · [All developer guides](../CONTRIBUTING.md#developer-guides)

An audit check observes conditions on a host. What a condition is called, how severe
it is, what weakness it is, what it lets an adversary do, and what to do about it
are not in the check's code: they are definitions, written as YAML and compiled into
the binary. `internal/security/registry` holds the definitions and the catalogs they
cite, refuses at startup any that break a rule, and gives a checker the definition
of a condition for the host the run is on.

The subsystem decides which definition files apply to a host, what a definition must
state to load, what a finding carries from its definition, and how a condition is
scored for the host from the evidence recorded on it. It does not observe anything:
the checkers in `internal/security/checker` do, and name what they saw by a key. It
does not decide a check's result, order the report, or render it. The types a
finding is made of, `finding.Finding` and those around it, are
`internal/security/finding`'s, and the CVSS arithmetic is `internal/cvss/v4`'s.

## The package

`internal/security/registry` is one package. Each file owns one part of a
definition:

| File | Owns |
|---|---|
| `registry.go` | `FindingDefinition`, the platform and family indexes, `Lookup`, `Defines`, `HasDefinitions`, `DetectOS` and `OSContext`, the loader `mustLoad`, `validated`, and the baseline check `validateCVSS` |
| `reference.go` | `ReferenceSpec`, the rules of a citation, and what a finding shows of its citations: `ToReferences`, `ToCategories`, `WeaknessTitle` |
| `nist.go` | The bundled NIST SP 800-53 catalog |
| `cwe.go` | The bundled CWE catalog, `validateWeakness`, a weakness's lineage, and the labeled CVSS score a finding carries |
| `attack.go` | The bundled ATT&CK techniques and mitigations, `AttackLink`, and `validateTechniques` |
| `components.go` | The bundled components, `Rests`, `validateRests`, and `CheckRest` |
| `environment.go` | `Records`, `EnvironmentRule`, the bundled passages of FIRST's guide, `CheckEvidence`, and the host score, `Environmental` |

The data is under `internal/security/registry/data`, each file embedded with
`//go:embed`:

| File | Holds |
|---|---|
| `windows.yaml`, `darwin.yaml` | The definitions of a platform whose rules are not chosen by family |
| `linux_common.yaml` | The definitions every Linux host is audited by |
| `linux_debian.yaml`, `linux_rhel.yaml`, `linux_arch.yaml`, `linux_fedora.yaml`, `linux_suse.yaml`, `linux_alpine.yaml` | The definitions of one Linux family |
| `unix_freebsd.yaml`, `unix_openbsd.yaml` | The definitions of one BSD |
| `nist.yaml` | NIST SP 800-53 control identifiers and titles |
| `cwe.yaml` | MITRE's CWE weaknesses: name, abstraction, mapping usage, primary parent, and a description for those a definition maps to |
| `attack.yaml` | The ATT&CK techniques definitions cite, and the mitigations those techniques list |
| `components.yaml` | Parts of a system no package of its own provides, which a rule's control can rest on |
| `cvss_guide.yaml` | Passages of FIRST's CVSS v4.0 Consumer Implementation Guide that environmental rules cite |

`linux_fedora.yaml`, `linux_suse.yaml`, and `linux_alpine.yaml` hold no definitions yet,
`unix_openbsd.yaml` holds the firewall's alone, and `darwin.yaml` those of the users
check alone. There is no file for NetBSD. `TestEveryDefinitionIsEmitted` fails where no checker names a definition, but for
the three of Windows that say why.

## Which definitions apply to a host

`DetectOS` returns the host's `OSContext`. The platform comes from `runtime.GOOS`
(`detectPlatform`): `PlatformWindows`, `PlatformDarwin`, `PlatformLinux`,
`PlatformUnix` for FreeBSD, OpenBSD, and NetBSD, and `PlatformUnknown` for anything
else. No file is read to decide the platform.

Windows and macOS have one set of definitions each, in the `registry` index. Linux
and the BSDs are indexed by family, in `linuxRegistry` and `unixRegistry`
(`familyIndex`).

On Linux, `linuxFamilies` reads the family chain from the host's os-release, which
`osfingerprint.OSRelease` reads. `familiesOf` resolves `ID` and then each name of
`ID_LIKE` through `osfingerprint.LinuxFamily`, keeps each family once in that order,
and ends the chain with `DistroGeneric`. `OSContext.Fallback` says why a host is
audited by the generic rules alone: no os-release was found or it could not be read,
it names no distribution, or it names none of a family that has definitions.
`familyRegistry.hasRules` decides that, and a family whose file holds no definitions
yet has none: a host of the Fedora, SUSE, or Alpine family is told the generic rules
alone apply and why, and its family is not listed among its rules. The chain in
`OSContext.Families` still names the family. On a BSD the one family is the system
Go was built for.

`OSContext.Rules` gives the families whose definitions apply, most specific first:
each family of the chain that `hasRules` says has definitions, once, and on Linux
the generic rules last. On NetBSD it is empty. `definitionsFor` returns
their definition sets in that order. `Lookup` returns the first definition of a key
it finds, so a family's definition of a key replaces the common one.

Three questions are asked of the sets:

| Function | Answers | Asked by |
|---|---|---|
| `HasDefinitions(ctx)` | Whether any definition applies to the host | `RunAudit` in `internal/security/audit`, which fails the audit when none does |
| `Defines(ctx, check)` | Whether any key that applies begins with `check` and a dot | The audit, which reports a check with none as not checked and does not run it |
| `Lookup(ctx, key)` | The definition of a key | `report.definition` in `internal/security/checker/finding.go`, which panics on a key with none. Every conclusion a checker records passes through it, a rule that held included |

A key with no definition is a defect in a checker or a data file and never a host
condition, which is why it panics and is not reported.

## A definition

A definition file is a YAML map from a finding key to a `FindingDefinition`. The key
is `<check>.<id>`, where the check is the canonical name `internal/selection`
declares for it (`NameFirewall`, `NamePermissions`, `NameSSH`, `NameUsers`), which
the audit runs its checks by. `FindingKey.validate` refuses a key with no dot, with
nothing after it, or whose check `selection.IsCheck` does not know; a check's flag
name, such as `fwall`, is not its name. Decoding is strict: a field the type does
not declare stops the load, and so does a key written twice in one file.

| Field | Meaning | Rule at load |
|---|---|---|
| `title`, `description`, `impact`, `resolution` | The text a finding shows | Each present; one that is empty or only spaces is refused |
| `severity` | `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, or `NONE` | One `finding.NormalizeSeverity` accepts, in any case and kept in capitals, and the band of `cvss_score` |
| `cvss_vector` | The CVSS v4.0 baseline of the condition | Parses, and states the Base metrics and no other (`Vector.BaseOnly`) |
| `cvss_score` | The score of the vector | Within `scoreTolerance` of the score the vector computes |
| `result` | What the condition reports when observed: `fail`, `notapplicable`, or `informational` | One of the three; `fail` when left out |
| `cwe` | The weakness the condition is | In `cwe.yaml`, with a usage MITRE allows for mapping, and with a description |
| `no_weakness` | Why no weakness fits | A definition that can fail states `cwe` or this, never both. One of only spaces counts as left out, as for `no_technique` and `rests_on_nothing` |
| `attack_techniques` | The ATT&CK techniques the condition makes available, each an `id` and a `basis` | Each in `attack.yaml`, listed once, with at least one basis and none empty |
| `no_technique` | Why no technique applies | A definition that can fail states techniques or this, never both |
| `references` | The citations, each a `ReferenceSpec` | See References below |
| `records` | For each kind of evidence the condition carries, the facts recorded on it | Present, `{}` for none; each kind and fact name known to `internal/security/finding`, a fact once |
| `environment` | The rules that derive Modified Base metrics from recorded facts | See The host score below |
| `rests_on` | What the condition's control rests on: `packages`, `components`, or both | States at least one; each component in `components.yaml`, once |
| `rests_on_nothing` | Why the control rests on nothing a vulnerability can be in | Every definition states `rests_on` or this, never both |

`validated` applies the rules in this order and returns the first that fails: the
text, references, severity, the baseline, records, environment rules, what it rests
on, the result, techniques, the weakness. `mustLoad` then checks the key, and
panics with the file and the key,
so a definition that breaks a rule stops every run and every test as the program
starts.

A definition that cannot fail needs no weakness and no technique: one that declares
`notapplicable` describes a state the rule does not apply to, and one that declares
`informational` records a fact about the host without judging it.

`FindingDefinition.Finding` builds the `finding.Finding` a condition carries: the
text, the severity, the weakness with its lineage (`weakness`, `lineage`), the
reason there is no weakness or no technique, the baseline score labeled as the
registry's (`cvssScore`), the NIST control families (`ToCategories`), the citations
(`ToReferences`), and the techniques with their mitigations and each link's basis
(`ToTechniques`).

## Severity and the baseline

A definition states its severity three ways, and they must agree (`validateCVSS`):
the vector gives the score, and the score gives the severity band, through
`v4.Severity`. The vector is a CVSS v4.0 vector of Base metrics only, which
`Vector.BaseOnly` reports. A vector that states a Threat, an Environmental, or a
Supplemental metric is refused, one written as Not Defined included, since the
baseline describes the condition in general and what a host changes is computed for
the host.

The score a finding shows is built by `labeledScore`, for the baseline and for the
host score alike: the version, the vector, the score, its band, FIRST's nomenclature
label, whose score it is, what it is a statement about, and the link that opens
FIRST's calculator on the vector. The baseline's source is `registry`.

## The host score

A condition is the same wherever it is found, and how exposed it is differs by host.
`records` and `environment` let a definition say how.

`records` declares what a checker records. `CheckEvidence` is called by
`report.record` on every subject of every condition, and a kind or a fact name the
definition does not declare panics; a fact's value is not checked there. Every
conclusion a checker reaches passes through `record`, so a rule can read only a fact
a definition declares, and a condition carries only what is declared, whether its
rule was observed or, as in `concludePrivilege` in
`internal/security/checker/users_unix.go`, could not be judged.

An `EnvironmentRule` names a Modified Base metric, the kind of evidence and the fact
it reads, and its cases. A `RuleCase` gives a value of the fact, the metric value it
sets, the passage of FIRST's guide that supports it, and why the fact meets that
passage. `validateEnvironment` and `validateRule` refuse a rule unless:

- its metric is a Modified Base metric, and no other rule of the definition has it;
- the fact it reads is declared in `records` for that kind;
- it has at least one case, and no value twice;
- each case's value is one the fact can record (`FactName.Takes`);
- each case states its reason in `because`;
- each case sets a value the specification gives the metric, other than Not Defined
  and other than the value the baseline already has;
- each case cites a passage in `cvss_guide.yaml` that supports that metric and that
  value.

`Environmental` scores the condition on the host, and is called by `report.finish`
once the checker has stopped recording, so every subject is counted. For each rule,
`yield` collects the value each subject of its kind supports, which `Modified`
derives: the value its matching case sets, or Not Defined when no case matches. A
rule with no subject of its kind supports Not Defined alone. The specification does not say how
one score follows from subjects that support different values. `highest` takes the
combination of supported values that scores highest, and among combinations that
score the same the one that modifies fewer metrics, and among those the first
found, so the host score never falls below what any one subject supports and a tie
keeps the baseline. A metric left
unmodified is reported with the reason (`unmodifiedReason`). The result is nil for a
definition with no rules, and carries no score when no metric was modified. A host
score's source is `host evidence`.

## References

A finding's citations come from two places: the `cwe` field, whose reference
`ToReferences` builds, and the `references` list. `ToReferences` orders them by type
(`referenceOrder`): the weakness, NIST controls, CIS, then URLs, keeping the data's
order within a type.

A `ReferenceSpec` has a `source`, and `referenceFields` declares the fields a
reference of each source carries. `ReferenceSpec.validate` refuses one that leaves a
carried field empty and one that states any other of `id`, `title`, `benchmark`,
`version`, and `url`, which would be dropped:

| Source | States | Further rules |
|---|---|---|
| `NIST` | `id` | The control is in `nist.yaml`, and it states no `verified` date: the title and the release are the catalog's |
| `CIS` | `benchmark`, `version`, `id` | May state `verified` |
| `URL` | `title`, `url`, `version` | The URL begins `https://`. May state `verified` |

Any other source is refused. A `verified` date, where given, is `YYYY-MM-DD`. A CIS
identifier and a URL are checked against nothing: only a person comparing the entry
with its source says they are right, which is what `verified` records.

`verified` is the date someone compared the entry with its source. An entry without
one stays in the data and `ReferenceSpec.report` withholds it from every finding, so
a citation reaches a reader only after it has been checked. A NIST entry is shown
without a date of its own because the catalog it resolves against carries one.
`CWE` is not a source a reference may name: the weakness is cited through the `cwe`
field alone.

### The catalogs

Each catalog is decoded strictly and checked as it loads, before the definitions,
which are validated against it.

| Catalog | Loader | Refuses |
|---|---|---|
| `nist.yaml` | `mustLoadNIST` | No release or verification date; an identifier that is not a control identifier; a control with no title |
| `cwe.yaml` | `mustLoadWeaknesses`, `checkHierarchy` | No version or verification date; an identifier or a parent `finding.ParseCWE` refuses; no name; a usage or an abstraction outside MITRE's vocabulary; a parent the catalog lacks; a cycle |
| `attack.yaml` | `mustLoadTechniques` | No version; a malformed technique or mitigation identifier; no name; a technique with no tactic; a mitigation the file does not hold, or listed twice by a technique; a mitigation no technique lists |
| `components.yaml` | `mustLoadComponents`, `Component.check`, `Component.checkModules` | No verification date; no title; a source path or an excluded path that is not a clean relative path; an excluded path under none of its own directories; an empty vendor name; a path or name claimed twice, by two components or by one; a module with no name or no files; a module's file that is not a bare name, or that is listed twice |
| `cvss_guide.yaml` | `mustLoadGuide` | No source, title, or verification date; a passage with no section or text; a metric or value the specification does not give, or the value Not Defined |

Two rules run across the definitions and a catalog. `checkTechniqueUse` panics when
`attack.yaml` holds a technique no definition cites, so the file cannot keep an
entry nothing reads. A definition that names a technique, a control, a weakness, a
component, or a passage a catalog does not hold does not load. Only techniques and
mitigations are checked the other way: a control, a weakness's description, a
component, or a passage no definition uses is not refused. A catalog's `verified`
must be present and is not read as a date. A component may state no source path and
no vendor name, as `pf`, `ipfw`, and `ipfilter` do; a rule can rest on it, and
nothing identifies a vulnerability as being in it.

### What supports a technique

An `AttackLink` must say what supports it. The loader requires a basis and does not
read it. The tests do: `checkBasis` in `reference_test.go` accepts a line of a basis
only when it names a NIST control the definition cites, a CIS Controls safeguard the
definition cites, or the weakness the definition's `cwe` field names, and
`TestAttackLinksStateTheirBasis` holds every shipped link to it. The line's opening
words are fixed by the patterns `nistBasis`, `cisBasis`, and `cweBasis` there:
`NIST <control> maps to`, `NIST <enhancement> enhances <control>, which maps to`,
`CIS Safeguard <n.n> maps to`, and `<CWE> relates to CAPEC-`. A safeguard counts
only when the definition cites it under the benchmark `CIS Controls`.

## What a control rests on

A condition's control rests on something a vulnerability can be in, or on nothing.
`rests_on.packages` says it rests on the packages of the programs its check names;
`rests_on.components` names bundled components. A `Component` has a title and what
identifies a vulnerability as being in it: source paths, excluded paths under them,
and the names its vendor gives it (`HasFile`, `HasName`).

A checker states what a rule rests on through `report.restsOnProgram` and
`report.restsOnComponent`, and `CheckRest` panics on a statement the definition does
not declare. `internal/association` reads a component through `ComponentOf` to tie a
condition to the vulnerabilities matched on the host.

## Imports

The package imports `internal/security/finding`, `internal/cvss/v4`,
`internal/osfingerprint`, `internal/render`, and `internal/selection`, with
`gopkg.in/yaml.v3` and the standard library. It imports nothing under `cmd`, and
neither the checkers nor the audit.

It is imported by:

| Package | Uses |
|---|---|
| `internal/security/checker` | `FindingKey`, `FindingDefinition`, `OSContext` with its `Families` and `DisplayLabel`, the type `Distro`, the platform and family constants, `Lookup`, `ComponentOf`, and of a definition its `Result` and `Title`, `Finding`, `CheckEvidence`, `CheckRest`, and `Environmental` |
| `internal/security/audit` | `DetectOS`, `OSContext` with its `Rules`, `Fallback`, and `DisplayLabel`, the type `Distro`, `HasDefinitions`, and `Defines` |
| `internal/association` | `ComponentOf`, and a component's `HasFile` and `HasName` |
| `internal/vulnmatch` | `WeaknessTitle` |

Tests of the checkers and the audit, and one under `cmd/commands/security`, import it
as well.

## How data flows through it

At startup the package variables are initialized in dependency order: every catalog
(`nist`, `weaknesses`, `techniques`, `components`, `guide`) before
`loadRegistries`, which decodes and validates each definition file and then runs
`checkTechniqueUse`. A defect in a catalog panics in its loader, and one in a
definition in `mustLoad`. A file that holds only comments loads as an empty set.

At the start of an audit, `audit.NewSecurityAuditor` calls `DetectOS` and keeps the
context. `RunAudit` fails when `HasDefinitions` is false, and for each selected
check asks `Defines` before running it.

A checker reports through `report` in `internal/security/checker/finding.go`.
`report.observed(key, evidence...)` looks the key up and records a condition with
the definition's `result` and `Finding`; for a definition that declares `notapplicable` or `informational`,
the condition's reason is the definition's title. A key observed again adds its
evidence to the condition. `report.pass` and `report.inconclusive` record a rule
that held or produced no judgment: the key must still have a definition, and the
condition carries no `Finding`. `report.record`, which all three end in, checks each subject
against the definition's `records` and keeps the result higher in precedence when a
rule is concluded twice. Each ignores the empty
key, which is how a checker leaves out a rule its platform does not define. When the
check ends, `report.finish` asks each observed condition's definition for its host
score.

## Extending it

To add a definition:

1. Add its key and fields to the file of the platform or family it applies to. A key
   every Linux host is judged by goes in `linux_common.yaml`; a family's file holds
   what differs for that family, and a key there replaces the common one.
2. Write the vector first. The score is what the vector computes and the severity is
   the band of the score; the loader states the computed value when they disagree.
3. State `cwe` or `no_weakness`, `attack_techniques` or `no_technique`, `records`,
   and `rests_on` or `rests_on_nothing`.
4. A key defined in more than one file declares the same `records` in each, since
   one checker observes it (`TestSharedKeysDeclareTheSameRecords`).
5. Have the checker report the key. A key no checker reports is never shown, and no
   rule refuses it. A key of a new check loads only once `internal/selection`
   declares the check.
6. Bring the tests that name shipped definitions in line with it where it is one
   they name. `TestEveryFailingDefinitionStatesItsTechniques` lists the definitions
   that state `no_technique`; `TestRulesRestAsJudged`,
   `TestClientConfigDefinitionsRecordAFact`, and the FreeBSD tests in
   `defines_test.go` name keys.

To cite something a catalog does not hold, add it to the catalog first, from its
source: a control to `nist.yaml`, a technique with its mitigations to `attack.yaml`,
a description to the weakness's entry in `cwe.yaml`, a component to
`components.yaml`, a quoted passage to `cvss_guide.yaml`. A technique added to
`attack.yaml` must be cited by a definition in the same change.

To add a URL or CIS reference, state the edition in `version`, and set `verified`
only after comparing the entry with its source. Leave `verified` out for an entry
that has not been compared; it is kept and not shown. No CIS Benchmark
recommendation has been verified, and `TestUnverifiedReferencesAreWithheld` fails
when a CIS reference other than a CIS Controls safeguard is shown: verifying the
first one changes that test in the same change. The tests in `reference_test.go`
also state the NIST catalog's release, so a new release of `nist.yaml` changes them.

To add a Linux family: in `internal/osfingerprint/linuxrelease.go`, declare its
family constant, as `FamilyDebian` is declared, and resolve its distributions to it
in the `linuxFamilies` map that `LinuxFamily` reads. In the registry, add its data file, its `//go:embed`
variable, its `Distro` constant, and its entry in `loadRegistries`, and its
distributions to `TestFamiliesOf`. The checkers also choose by family what is not a
definition, such as PAM layout and directory client files, in
`internal/security/checker` (`directory.go`, `krb5.go`, `krb5conf.go`); those are
the audit document's. Six families have a constant and a file today.
`LinuxFamily` names others, such as `gentoo`, that have neither.

To give a BSD its definitions, add its file, its `//go:embed` variable, and its
entry to the `unix` index in `loadRegistries`. The constants and the `DisplayLabel`
cases of the three BSDs exist.

To add a platform whose rules are not chosen by family, add its `Platform` constant,
its file and `//go:embed` variable, its entry to the `platform` index in
`loadRegistries`, and its case in `detectPlatform` and in `DisplayLabel`, which
otherwise calls it `Host`. Its checkers are the audit document's.

## Invariants

- A definition, a catalog, or a citation that breaks a rule stops the program as it
  starts. None is reported, skipped, or repaired at run time.
- Decoding is strict in every file: a field no type declares is refused.
- The severity, the score, and the vector of a definition agree, and the vector
  states Base metrics only.
- Every definition states its title, description, impact, and resolution, under a
  key that is `<check>.<id>` for an audit check.
- A reference states the fields its source carries and no other.
- A definition that can fail states its weakness or why it has none, and its
  techniques or why it has none. Every definition states what its control rests on
  or why it rests on nothing.
- Every control, weakness, technique, component, and passage a definition cites is
  in a bundled catalog, and every technique in `attack.yaml` is cited by a
  definition. A CIS identifier and a URL are checked against no catalog.
- A CIS or URL reference with no `verified` date is never shown. A NIST reference's
  title and release are the catalog's, and the weakness's reference is built from
  the `cwe` field; neither carries a date of its own.
- The evidence of every condition a checker records and every rest it states are
  what a definition declares, and a rule reads only a fact the definition records.
- No definition maps to a weakness MITRE marks Discouraged or Prohibited, whatever
  its result.
- A host score is never lower than what any one recorded subject supports.
- A key with no definition for the host panics; a check with no definitions for the
  host is not run; a host with no definitions at all fails the audit.
- The platform is what Go was built for. Only the Linux family is read from the
  host.

Two conventions are held by a test and not by the loader: what a basis may name
(`TestAttackLinksStateTheirBasis`, `TestSafeguardBasisRestsOnACitedSafeguard`), and
that a shared key declares the same records in every file
(`TestSharedKeysDeclareTheSameRecords`).

## Tests

The tests are in the package, one file per part, and run on every platform. Most
come in pairs: one gives the loader a definition or a catalog broken one way at a
time and expects it refused, and one walks every shipped definition and expects a
property of it.

| File | Holds |
|---|---|
| `cvss_test.go` | The baseline's three statements must agree and its vector states Base metrics only; every shipped baseline carries a calculator link and its definition's severity |
| `cwe_test.go` | How a definition states its weakness; every unusable weakness refused; the catalog loader's refusals; every shipped finding's weakness and its score labeled `CVSS-B`; the lineage from a Pillar; `WeaknessTitle` |
| `attack_test.go` | How a definition states its techniques; an uncited technique refused; no field marks a technique as kept for later |
| `reference_test.go` | The rules of a `ReferenceSpec`; unverified references withheld; NIST references resolved against the catalog; the order of a finding's citations; what a basis may name |
| `components_test.go` | The components loader's refusals; `HasFile` and `HasName`; how a definition states what it rests on; what thirteen named rules rest on |
| `environment_test.go` | The refusals of `records` and rules; `CheckEvidence`; every shipped rule and case deriving its metric; the host score across subjects that agree and disagree; the tie that keeps the baseline; shared keys' records |
| `families_test.go` | `linuxFamilies` and its fallback reason, `OSContext.Rules`, and `familiesOf` on the os-release each distribution ships |
| `defines_test.go` | The shape of a key, and a file with a key of no check refused; `Defines` per platform; which keys the FreeBSD file holds |
| `result_test.go` | The results a definition may declare, the text every definition states, and the definitions that record a fact |

`allDefinitions` in `reference_test.go` gives a test every shipped definition under
a label naming its platform, its family where the platform has families, and its
key, such as `linux/generic/ssh.config_not_found` and
`windows/firewall.profile_inactive`, which is how a test reaches the files of
platforms the machine running it is not.
