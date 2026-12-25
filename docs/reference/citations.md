# Citations and notices

[README](../../README.md) · [User guide](../user_guide.md) · Reference: [Commands](commands.md) · [Terminal display](results_browser.md) · [Reports](reports.md) · [Datasets](datasets.md) · Citations

The sources findings cite, how a severity is reached, and the terms of what owatch carries.

- [References](#references)
- [MITRE ATT&CK](#mitre-attck)
- [Third-Party Notices](#third-party-notices)

## References

Each finding cites its sources: the weakness it maps to (CWE), the NIST SP 800-53
controls it bears on, the CIS Controls v8.1 safeguards, and, where one applies, a CIS
Benchmark recommendation or a vendor or distribution document.
A citation is shown only after it has been checked against its source. NIST
controls are checked when owatch starts against the bundled SP 800-53 Rev 5.2.0
catalog, which supplies the title shown, so a citation cannot name a control that
does not exist. Every other citation records in the data the date it was checked;
one with none is kept in the data and withheld from every report, JSON and YAML
output and the results browser. The CIS Benchmark
citations are withheld in this way until each is checked against the benchmark.

A finding also states its weakness and its CVSS score. The weakness is a CWE entry
from the bundled MITRE catalog, shown with its name and MITRE's guidance on mapping
to it, its mapping usage, and in the results browser with MITRE's description
(`weakness` in JSON and YAML). Beneath it is the entry's
lineage, the path from its Pillar down to it through the parent MITRE marks primary
in the Research Concepts view, so CWE-521 Weak Password Requirements is shown under
CWE-284 Improper Access Control, CWE-287 Improper Authentication, CWE-1390 Weak
Authentication and CWE-1391 Use of Weak Credentials (`weakness.lineage`, broadest
first). The registry refuses to load a definition that maps to an entry MITRE marks
Discouraged or Prohibited; the entries above it in its lineage may be either. Where
no entry describes a finding, the finding
says so and gives the reason (`no_weakness`) rather than naming a weakness that does
not fit.

Beside its weakness, a finding gives how many vulnerabilities in CISA's Known
Exploited Vulnerabilities catalog are of that CWE entry (`known_exploited_in_class`),
counted from the catalog the store holds, each catalog entry once and the entries
beneath it in its lineage not included. It is a count of the weakness class, how
often that class is exploited in practice, and says nothing of this host's
exposure. It is absent where the catalog holds none of that class. The audit names
the catalog it counted from once, in a line ahead of its checks in the text report,
in the browser's summary, and as `known_exploited_data` in JSON and YAML (under
`security` in a report of `owatch all`), or says it was not read and why.

On Linux and the BSDs the audit names the rules it applied, most specific first, in
a line ahead of its checks in the text report (`Rules: debian, generic`), in the
browser's summary, and as `rules` in JSON and YAML, with the families under
`families`. A Linux host's families are those its os-release names in `ID` and
`ID_LIKE`. Where none of them has rules, the host is audited by the generic Linux
rules alone, and the audit says why under `fallback`: os-release is at neither
`/etc/os-release` nor `/usr/lib/os-release`, could not be read, or names no
distribution of a family with rules. Where the audit identified the host itself and
could not, it says why in place of the system block (`System: not identified`, and
`system_info_error` in JSON and YAML).

Every finding shows two CVSS v4.0 scores, each labeled with FIRST's nomenclature.
The baseline (`cvss`) is CVSS-B, a base score for the condition in general, and its
label says it is not measured on the host. The score on this host (`host_score`) is
CVSS-BE: where the evidence a checker recorded meets one of the registry's rules,
the rule sets a Modified Base metric, for example Modified Attack Vector Local for an
SSH server that listens only on loopback, where the host's firewall sends no other host
there, and the finding shows each metric set with
the fact behind it, how many of the subjects carried that fact, and the passage of
FIRST's Implementation Guide the rule rests on. Every metric a rule left at the
baseline is shown with the reason. Where the evidence modified nothing, or the
finding has no rule, the finding says the baseline is its score. When several
subjects support different values, owatch takes the combination that scores highest,
so the score never falls below what any one subject supports. Each score carries a
link that opens FIRST's calculator on its vector, so it can be reproduced there;
owatch computes both itself and never requests the link.

A finding's severity is the CVSS-BE severity when the host's evidence modified the
score, and otherwise the registry's rating, which is the severity band of the
baseline.

## MITRE ATT&CK

Findings that make a known MITRE ATT&CK® technique available carry it: the technique's
identifier, name and tactics, and the mitigations the ATT&CK site lists for it,
appear under the finding in the text report, in the finding's detail in the
browser, as an `attack` list on the finding in JSON and YAML, and as the MITRE
ATT&CK tab. The mapping is static data bundled in the binary, read from the ATT&CK
site and from MITRE's STIX data of ATT&CK v20.2, against which every entry was
checked, so it needs no flag and no network. It says what an adversary can do
because of the condition, not that anyone has done it. A technique is attached to a
finding where its ATT&CK page, or the finding's own impact text, names the host
condition the finding reports. Each technique on a finding states its basis, so the
association can be checked: the NIST control the finding cites that the Center for
Threat-Informed Defense's mapping of SP 800-53 Rev 5 to ATT&CK 16.1 links to the
technique, directly, through the control an enhancement enhances, or through the
technique's parent; the CIS Controls safeguard it cites that the Center's mapping of
CIS Controls 8.1.2 to ATT&CK 19.1 links to it; or the finding's weakness through a
CAPEC attack pattern that CAPEC maps to it. The registry refuses to load a technique
that is not in the bundled data or has no basis. A finding
no technique applies to says so and gives the reason (`no_technique`) rather than
carrying one that does not fit, and the registry refuses to load a definition that
can fail and states neither.

## Third-Party Notices

owatch carries MITRE ATT&CK® data, references the Common Weakness Enumeration
(CWE™), and cites identifiers from the Common Attack Pattern Enumeration and
Classification (CAPEC™). MITRE's terms for each grant a royalty-free license for
commercial use on the condition that any copy reproduces MITRE's copyright
designation and the license. owatch also names the Center for Threat-Informed
Defense's mappings of NIST SP 800-53 and of CIS Controls to ATT&CK (Apache License
2.0, copyright MITRE) as the basis for technique links, cites CIS Controls
safeguards by number, bundles NIST SP 800-53 control titles
(public domain), and carries a port of FIRST's CVSS v4.0 scoring code (BSD
2-Clause, copyright FIRST.ORG, Inc., Red Hat, and contributors). It is built with the
Go standard library and with Go modules of other projects, each under an MIT, BSD, or
Apache 2.0 license, and one of them holds the Public Suffix List (Mozilla Public
License 2.0). `owatch notices` prints every notice and license, and the terms of each
dataset `owatch data refresh` fetches, which owatch does not carry; the text is
embedded in the binary, so a bare copy of owatch carries it, and it is kept in
[`internal/notices/THIRD_PARTY_NOTICES.md`](../../internal/notices/THIRD_PARTY_NOTICES.md).
MITRE ATT&CK and ATT&CK are registered trademarks, and CWE and CAPEC are trademarks,
of The MITRE Corporation.
