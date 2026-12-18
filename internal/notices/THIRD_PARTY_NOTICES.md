# Third-party notices

owatch carries content from MITRE: MITRE ATT&CK® data inside the binary, references to the Common Weakness Enumeration (CWE™), and identifiers from the Common Attack Pattern Enumeration and Classification (CAPEC™). MITRE's terms of use for each grant a royalty-free license to use it for research, development and commercial purposes, on the condition that any copy reproduces MITRE's copyright designation and the license. It also names the Center for Threat-Informed Defense's mappings of NIST controls and of CIS Controls safeguards to ATT&CK and carries NIST SP 800-53 control titles; their notices follow. It reads the CVE Program's list of CVE Records, FIRST's EPSS scores, CISA's Known Exploited Vulnerabilities catalog, endoflife.date's records of releases, the distributions' own records of their releases, and the FreeBSD project's VuXML, which it does not carry: `owatch data refresh` fetches them into the operator's dataset store, and their terms follow too. This file is that reproduction. It is embedded in the owatch binary, so every copy carries it, and `owatch notices` prints it.

The text inside each fenced block below is the publisher's, reproduced as published.

## MITRE ATT&CK®

What owatch carries: for each ATT&CK technique that a finding definition cites, its identifier, name and tactics, and the mitigations the technique's page lists, in `internal/security/registry/data/attack.yaml`. They were read from attack.mitre.org on 2026-11-15, where the current release is ATT&CK v20.1, and on 2026-12-15 from that release's STIX data at https://github.com/mitre-attack/attack-stix-data, which every entry was checked against.

Terms of use, from https://attack.mitre.org/resources/legal-and-branding/terms-of-use/

```text
Terms of Use
LICENSE
The MITRE Corporation (MITRE) hereby grants you a non-exclusive, royalty-free license to use ATT&CK® for research, development, and commercial purposes. Any copy you make for such purposes is authorized provided that you reproduce MITRE's copyright designation and this license in any such copy.

"© 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation."

DISCLAIMERS
MITRE does not claim ATT&CK enumerates all possibilities for the types of actions and behaviors documented as part of its adversary model and framework of techniques. Using the information contained within ATT&CK to address or cover full categories of techniques will not guarantee full defensive coverage as there may be undisclosed techniques or variations on existing techniques not documented by ATT&CK.

ALL DOCUMENTS AND THE INFORMATION CONTAINED THEREIN ARE PROVIDED ON AN "AS IS" BASIS AND THE CONTRIBUTOR, THE ORGANIZATION HE/SHE REPRESENTS OR IS SPONSORED BY (IF ANY), THE MITRE CORPORATION, ITS BOARD OF TRUSTEES, OFFICERS, AGENTS, AND EMPLOYEES, DISCLAIM ALL WARRANTIES, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO ANY WARRANTY THAT THE USE OF THE INFORMATION THEREIN WILL NOT INFRINGE ANY RIGHTS OR ANY IMPLIED WARRANTIES OF MERCHANTABILITY OR FITNESS FOR A PARTICULAR PURPOSE.

See our FAQ for more information on how to use and represent the ATT&CK name.

© 2015 - 2026, The MITRE Corporation. MITRE ATT&CK and ATT&CK are registered trademarks of The MITRE Corporation.
```

## Common Weakness Enumeration (CWE™)

What owatch carries: the identifier, name, abstraction, mapping usage and parent relations of every weakness in the CWE catalog (CWE 5.0), and the description of each weakness a finding maps to, in the binary and in reports, with links to the catalog at cwe.mitre.org. The license below applies to it.

Terms of use, from https://cwe.mitre.org/about/termsofuse.html

```text
Terms of Use

CWE™ is free to use by any organization or individual for any research, development, and/or commercial purposes, per these CWE Terms of Use. Accordingly, The MITRE Corporation hereby grants you a non-exclusive, royalty-free license to use CWE for research, development, and commercial purposes. Any copy you make for such purposes is authorized on the condition that you reproduce MITRE’s copyright designation and this license in any such copy. CWE is a trademark of The MITRE Corporation. Please contact cwe@mitre.org if you require further clarification on this issue.

DISCLAIMERS
By accessing information through this site you (as “the user”) hereby agrees the site and the information is provided on an “as is” basis only without warranty of any kind, express or implied, including but not limited to implied warranties of merchantability, availability, accuracy, noninfringement, or fitness for a particular purpose. Use of this site and the information is at the user’s own risk. The user shall comply with all applicable laws, rules, and regulations, and the data source’s restrictions, when using the site.

By contributing information to this site you (as “the contributor”) hereby represents and warrants the contributor has obtained all necessary permissions from copyright holders and other third parties to allow the contributor to contribute, and this site to host and display, the information and any such contribution, hosting, and displaying will not violate any law, rule, or regulation. Additionally, the contributor hereby grants all users of such information a perpetual, worldwide, non-exclusive, no-charge, royalty-free, irrevocable license to reproduce, prepare derivative works of, publicly display, publicly perform, sublicense, and distribute such information and all derivative works.

The MITRE Corporation expressly disclaims any liability for any damages arising from the contributor’s contribution of such information, the user’s use of the site or such information, and The MITRE Corporation’s hosting the tool and displaying the information. The foregoing disclaimer specifically includes but is not limited to general, consequential, indirect, incidental, exemplary, or special or punitive damages (including but not limited to loss of income, program interruption, loss of information, or other pecuniary loss) arising out of use of this information, no matter the cause of action, even if The MITRE Corporation has been advised of the possibility of such damages.
```

Notice at the foot of the same page:

```text
Use of the Common Weakness Enumeration (CWE™) and the associated references from this website are subject to the Terms of Use. CWE is sponsored by the U.S. Department of Homeland Security (DHS) Cybersecurity and Infrastructure Security Agency (CISA) and managed by the Homeland Security Systems Engineering and Development Institute (HSSEDI) which is operated by The MITRE Corporation (MITRE). Copyright © 2006–2026, The MITRE Corporation. CWE, CWSS, CWRAF, and the CWE logo are trademarks of The MITRE Corporation
```

## Common Attack Pattern Enumeration and Classification (CAPEC™)

What owatch carries: CAPEC identifiers, for example CAPEC-69, in the basis it states for an ATT&CK technique on a finding, read from CAPEC 3.9. The CAPEC catalog itself is not bundled.

Terms of use, from https://capec.mitre.org/about/termsofuse.html

```text
LICENSE

The MITRE Corporation (MITRE) hereby grants you a non-exclusive, royalty-free license to use Common Attack Pattern Enumeration and Classification (CAPEC™) for research, development, and commercial purposes. Any copy you make for such purposes is authorized provided that you reproduce MITRE’s copyright designation and this license in any such copy.

DISCLAIMERS

ALL DOCUMENTS AND THE INFORMATION CONTAINED THEREIN ARE PROVIDED ON AN "AS IS" BASIS AND THE CONTRIBUTOR, THE ORGANIZATION HE/SHE REPRESENTS OR IS SPONSORED BY (IF ANY), THE MITRE CORPORATION, ITS BOARD OF TRUSTEES, OFFICERS, AGENTS, AND EMPLOYEES, DISCLAIM ALL WARRANTIES, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO ANY WARRANTY THAT THE USE OF THE INFORMATION THEREIN WILL NOT INFRINGE ANY RIGHTS OR ANY IMPLIED WARRANTIES OF MERCHANTABILITY OR FITNESS FOR A PARTICULAR PURPOSE.
```

Notice at the foot of the same page:

```text
Use of the Common Attack Pattern Enumeration and Classification (CAPEC), and the associated references from this website are subject to the Terms of Use. Copyright © 2007–2026, The MITRE Corporation. CAPEC and the CAPEC logo are trademarks of The MITRE Corporation.
```

## Center for Threat-Informed Defense, Mappings Explorer

What owatch carries: the basis it states for an ATT&CK technique on a finding names the NIST control that the Center for Threat-Informed Defense's mapping of NIST SP 800-53 Rev 5 to ATT&CK links to the technique (the mapping read was for ATT&CK 16.1, updated 2025-04-16, from https://github.com/center-for-threat-informed-defense/mappings-explorer), or the CIS Controls safeguard that the Center's mapping of CIS Controls 8.1.2 to ATT&CK links to it (the mapping read was for ATT&CK 19.1, updated 2026-09-25, from the same repository). The mapping data itself is not bundled. A safeguard is cited by its number in CIS Controls v8.1, checked on 2026-12-15 against the Center for Internet Security's CIS Controls Navigator at https://www.cisecurity.org/controls/cis-controls-navigator, and owatch carries no text of the Center for Internet Security's. The Mappings Explorer's notice and license follow, as published in its repository.

Notice, from the repository's README:

```text
© 2024 MITRE. Approved for public release. Document number(s) CT0104.

Licensed under the Apache License, Version 2.0 (the "License"); you may not use this
file except in compliance with the License. You may obtain a copy of the License at

http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software distributed under
the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
KIND, either express or implied. See the License for the specific language governing
permissions and limitations under the License.
```

License, from the repository's LICENSE.txt:

```text

                                 Apache License
                           Version 2.0, January 2004
                        http://www.apache.org/licenses/

   TERMS AND CONDITIONS FOR USE, REPRODUCTION, AND DISTRIBUTION

   1. Definitions.

      "License" shall mean the terms and conditions for use, reproduction,
      and distribution as defined by Sections 1 through 9 of this document.

      "Licensor" shall mean the copyright owner or entity authorized by
      the copyright owner that is granting the License.

      "Legal Entity" shall mean the union of the acting entity and all
      other entities that control, are controlled by, or are under common
      control with that entity. For the purposes of this definition,
      "control" means (i) the power, direct or indirect, to cause the
      direction or management of such entity, whether by contract or
      otherwise, or (ii) ownership of fifty percent (50%) or more of the
      outstanding shares, or (iii) beneficial ownership of such entity.

      "You" (or "Your") shall mean an individual or Legal Entity
      exercising permissions granted by this License.

      "Source" form shall mean the preferred form for making modifications,
      including but not limited to software source code, documentation
      source, and configuration files.

      "Object" form shall mean any form resulting from mechanical
      transformation or translation of a Source form, including but
      not limited to compiled object code, generated documentation,
      and conversions to other media types.

      "Work" shall mean the work of authorship, whether in Source or
      Object form, made available under the License, as indicated by a
      copyright notice that is included in or attached to the work
      (an example is provided in the Appendix below).

      "Derivative Works" shall mean any work, whether in Source or Object
      form, that is based on (or derived from) the Work and for which the
      editorial revisions, annotations, elaborations, or other modifications
      represent, as a whole, an original work of authorship. For the purposes
      of this License, Derivative Works shall not include works that remain
      separable from, or merely link (or bind by name) to the interfaces of,
      the Work and Derivative Works thereof.

      "Contribution" shall mean any work of authorship, including
      the original version of the Work and any modifications or additions
      to that Work or Derivative Works thereof, that is intentionally
      submitted to Licensor for inclusion in the Work by the copyright owner
      or by an individual or Legal Entity authorized to submit on behalf of
      the copyright owner. For the purposes of this definition, "submitted"
      means any form of electronic, verbal, or written communication sent
      to the Licensor or its representatives, including but not limited to
      communication on electronic mailing lists, source code control systems,
      and issue tracking systems that are managed by, or on behalf of, the
      Licensor for the purpose of discussing and improving the Work, but
      excluding communication that is conspicuously marked or otherwise
      designated in writing by the copyright owner as "Not a Contribution."

      "Contributor" shall mean Licensor and any individual or Legal Entity
      on behalf of whom a Contribution has been received by Licensor and
      subsequently incorporated within the Work.

   2. Grant of Copyright License. Subject to the terms and conditions of
      this License, each Contributor hereby grants to You a perpetual,
      worldwide, non-exclusive, no-charge, royalty-free, irrevocable
      copyright license to reproduce, prepare Derivative Works of,
      publicly display, publicly perform, sublicense, and distribute the
      Work and such Derivative Works in Source or Object form.

   3. Grant of Patent License. Subject to the terms and conditions of
      this License, each Contributor hereby grants to You a perpetual,
      worldwide, non-exclusive, no-charge, royalty-free, irrevocable
      (except as stated in this section) patent license to make, have made,
      use, offer to sell, sell, import, and otherwise transfer the Work,
      where such license applies only to those patent claims licensable
      by such Contributor that are necessarily infringed by their
      Contribution(s) alone or by combination of their Contribution(s)
      with the Work to which such Contribution(s) was submitted. If You
      institute patent litigation against any entity (including a
      cross-claim or counterclaim in a lawsuit) alleging that the Work
      or a Contribution incorporated within the Work constitutes direct
      or contributory patent infringement, then any patent licenses
      granted to You under this License for that Work shall terminate
      as of the date such litigation is filed.

   4. Redistribution. You may reproduce and distribute copies of the
      Work or Derivative Works thereof in any medium, with or without
      modifications, and in Source or Object form, provided that You
      meet the following conditions:

      (a) You must give any other recipients of the Work or
          Derivative Works a copy of this License; and

      (b) You must cause any modified files to carry prominent notices
          stating that You changed the files; and

      (c) You must retain, in the Source form of any Derivative Works
          that You distribute, all copyright, patent, trademark, and
          attribution notices from the Source form of the Work,
          excluding those notices that do not pertain to any part of
          the Derivative Works; and

      (d) If the Work includes a "NOTICE" text file as part of its
          distribution, then any Derivative Works that You distribute must
          include a readable copy of the attribution notices contained
          within such NOTICE file, excluding those notices that do not
          pertain to any part of the Derivative Works, in at least one
          of the following places: within a NOTICE text file distributed
          as part of the Derivative Works; within the Source form or
          documentation, if provided along with the Derivative Works; or,
          within a display generated by the Derivative Works, if and
          wherever such third-party notices normally appear. The contents
          of the NOTICE file are for informational purposes only and
          do not modify the License. You may add Your own attribution
          notices within Derivative Works that You distribute, alongside
          or as an addendum to the NOTICE text from the Work, provided
          that such additional attribution notices cannot be construed
          as modifying the License.

      You may add Your own copyright statement to Your modifications and
      may provide additional or different license terms and conditions
      for use, reproduction, or distribution of Your modifications, or
      for any such Derivative Works as a whole, provided Your use,
      reproduction, and distribution of the Work otherwise complies with
      the conditions stated in this License.

   5. Submission of Contributions. Unless You explicitly state otherwise,
      any Contribution intentionally submitted for inclusion in the Work
      by You to the Licensor shall be under the terms and conditions of
      this License, without any additional terms or conditions.
      Notwithstanding the above, nothing herein shall supersede or modify
      the terms of any separate license agreement you may have executed
      with Licensor regarding such Contributions.

   6. Trademarks. This License does not grant permission to use the trade
      names, trademarks, service marks, or product names of the Licensor,
      except as required for reasonable and customary use in describing the
      origin of the Work and reproducing the content of the NOTICE file.

   7. Disclaimer of Warranty. Unless required by applicable law or
      agreed to in writing, Licensor provides the Work (and each
      Contributor provides its Contributions) on an "AS IS" BASIS,
      WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or
      implied, including, without limitation, any warranties or conditions
      of TITLE, NON-INFRINGEMENT, MERCHANTABILITY, or FITNESS FOR A
      PARTICULAR PURPOSE. You are solely responsible for determining the
      appropriateness of using or redistributing the Work and assume any
      risks associated with Your exercise of permissions under this License.

   8. Limitation of Liability. In no event and under no legal theory,
      whether in tort (including negligence), contract, or otherwise,
      unless required by applicable law (such as deliberate and grossly
      negligent acts) or agreed to in writing, shall any Contributor be
      liable to You for damages, including any direct, indirect, special,
      incidental, or consequential damages of any character arising as a
      result of this License or out of the use or inability to use the
      Work (including but not limited to damages for loss of goodwill,
      work stoppage, computer failure or malfunction, or any and all
      other commercial damages or losses), even if such Contributor
      has been advised of the possibility of such damages.

   9. Accepting Warranty or Additional Liability. While redistributing
      the Work or Derivative Works thereof, You may choose to offer,
      and charge a fee for, acceptance of support, warranty, indemnity,
      or other liability obligations and/or rights consistent with this
      License. However, in accepting such obligations, You may act only
      on Your own behalf and on Your sole responsibility, not on behalf
      of any other Contributor, and only if You agree to indemnify,
      defend, and hold each Contributor harmless for any liability
      incurred by, or claims asserted against, such Contributor by reason
      of your accepting any such warranty or additional liability.

   END OF TERMS AND CONDITIONS
```

## FIRST CVSS v4.0 calculator

What owatch carries: a Go port of the scoring algorithm and the MacroVector lookup table of FIRST's reference CVSS v4.0 calculator (cvss_score.js, cvss_lookup.js, max_composed.js and max_severity.js, from https://github.com/FIRSTdotorg/cvss-v4-calculator, the code FIRST serves at https://www.first.org/cvss/calculator/4.0). It is in `internal/cvss/v4`. The calculator's license, which requires that its copyright notice and conditions be reproduced with binary distributions, follows as published in the repository.

```text
Copyright (c) 2023 FIRST.ORG, Inc., Red Hat, and contributors

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

1. Redistributions of source code must retain the above copyright notice, this
   list of conditions and the following disclaimer.

2. Redistributions in binary form must reproduce the above copyright notice,
   this list of conditions and the following disclaimer in the documentation
   and/or other materials provided with the distribution.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE
FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```

## NIST SP 800-53 Rev 5

owatch bundles the control identifiers and titles of NIST Special Publication
800-53 Revision 5, release 5.2.0, read from the OSCAL catalog NIST publishes at
https://github.com/usnistgov/oscal-content. The catalog is a work of the United
States government, in the public domain in the United States, and NIST dedicates
it worldwide under the CC0 1.0 Universal public domain dedication. No condition
attaches to its use; it is credited here because owatch ships it.

## FIRST Exploit Prediction Scoring System (EPSS)

What owatch reads: the daily EPSS scores file FIRST publishes at https://epss.empiricalsecurity.com/epss_scores-current.csv.gz, which `owatch data refresh` fetches into the dataset store. owatch does not carry the scores. FIRST publishes them free of charge and states no license; its EPSS FAQ, https://www.first.org/epss/faq, asks for attribution:

```text
Yes. EPSS scores are published freely via CSV download and API with no registration required. Attribution is requested when EPSS data is used in publications or products.
```

FIRST's EPSS pages credit the scores as follows:

```text
EPSS is maintained by the EPSS Special Interest Group at FIRST. Scores are generated by Empirical Security and published freely to the community.
```

Every report that reads the scores states owatch's own attribution of them: "EPSS scores from FIRST, https://www.first.org/epss, generated by Empirical Security".

## CVE List

What owatch reads: the CVE Program's list of CVE Records, published as releases of https://github.com/CVEProject/cvelistV5. `owatch data refresh` asks https://github.com/CVEProject/cvelistV5/releases/latest, which redirects to the newest release, for that release's name, reads the release's notes, and then fetches no more than the copy held calls for, at most four requests at a time. Where the copy held is current to that release, nothing more. Where it is current to an earlier release of the same day, the newest release's zip of the records that changed since that day's midnight UTC, under 11 MB; each CVE it gives is kept in place of the one held. Where no copy is held, or the one held is of an earlier day or in an earlier form, the zip of every record as of that midnight, 697 MB on 2026-12-11, and the release's zip of what changed since: the list's files of what changed in a day state nothing of what changed between the last of one day and the whole list of the next, as owatch measured on 2026-12-12, so a copy of an earlier day is not kept current from them. Where a file the newest release should hold answers that it is gone, the same address is read again for the release before the newest, the one made the hour before or the one that closed the day before, at most four requests at a time: that release's notes and files are fetched as the newest's are, the copy kept is current to that release, and `owatch data status` and the copy's manifest say so. Downloads are redirected to release-assets.githubusercontent.com. owatch keeps, of each published CVE whose record states any of them: its CVE identifier; the program files, modules, and program routines the record names of the affected products; the CWE and CAPEC identifiers it classes the CVE by; and the configurations it states the software is vulnerable in, what it states of exploits, and its workarounds and solutions, in English, each with its line breaks and cut at a word past 16,384 bytes, read whole at the record's page in the repository, https://github.com/CVEProject/cvelistV5/blob/main/cves/. A workaround that opens with the sentence Red Hat states no mitigation by, "Mitigation for this issue is either not available or the currently available options" to its first period, is kept without that sentence, and one that states nothing more is left out and counted. A rejected record is not kept. owatch does not carry the list; its tests carry records written for them in the list's form. The CVE Program's terms of use, https://www.cve.org/Legal/TermsOfUse, grant this license:

```text
CVE Usage: MITRE hereby grants you a perpetual, worldwide, non-exclusive, no-charge, royalty-free, irrevocable copyright license to reproduce, prepare derivative works of, publicly display, publicly perform, sublicense, and distribute Common Vulnerabilities and Exposures (CVE™). Any copy you make for such purposes is authorized provided that you reproduce MITRE's copyright designation and this license in any such copy.
```

```text
ALL DOCUMENTS AND THE INFORMATION CONTAINED THEREIN PROVIDED BY MITRE ARE PROVIDED ON AN "AS IS" BASIS AND THE CONTRIBUTOR, THE ORGANIZATION HE/SHE REPRESENTS OR IS SPONSORED BY (IF ANY), THE MITRE CORPORATION, ITS BOARD OF TRUSTEES, OFFICERS, AGENTS, AND EMPLOYEES, DISCLAIM ALL WARRANTIES, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO ANY WARRANTY THAT THE USE OF THE INFORMATION THEREIN WILL NOT INFRINGE ANY RIGHTS OR ANY IMPLIED WARRANTIES OF MERCHANTABILITY OR FITNESS FOR A PARTICULAR PURPOSE.
```

The program's site states MITRE's copyright designation as follows:

```text
Copyright © 1999-2026, The MITRE Corporation. CVE is a trademark and the CVE logo is a registered trademark of The MITRE Corporation.
```

Every report that reads the list states owatch's own attribution of it: "CVE Records from the CVE Program, https://www.cve.org. Copyright © 1999-2026, The MITRE Corporation. CVE is a trademark and the CVE logo is a registered trademark of The MITRE Corporation."

## CISA Known Exploited Vulnerabilities Catalog

What owatch reads: the catalog CISA publishes at https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json, which `owatch data refresh` fetches into the dataset store. owatch does not carry the catalog. CISA's license file for it, https://github.com/cisagov/kev-data/blob/develop/LICENSE, opens with the notice below, followed by the CC0 1.0 Universal legal code, which attaches no condition to use.

```text
The KEV database is distributed under the Creative Commons 0 1.0 License. You may use this data in any legal manner but note that information provided at any 3rd party links included in the KEV database are bound by the policies and licenses of those 3rd party websites. Use of the information does not authorize you to use the CISA Logo or DHS Seal, nor should such use be interpreted as an endorsement by CISA or DHS.
```

Every report that reads the catalog states owatch's own attribution of it: "CISA Known Exploited Vulnerabilities Catalog. Use of this information does not authorize use of the CISA Logo or DHS Seal, and is not an endorsement by CISA or DHS."

## endoflife.date

What owatch reads: the record of the releases of the host's product that endoflife.date publishes at https://endoflife.date/api/v1/products/, one file a product, as https://endoflife.date/api/v1/products/debian/ for a Debian host, which `owatch data refresh` fetches into the dataset store and keeps as it was fetched. owatch does not carry the records; its tests carry the fifteen it reads, Oracle Linux's, CentOS's, and CentOS Stream's as published on 2026-12-17 and each other as published on 2026-12-02. The description of the API, https://endoflife.date/docs/api/v1/openapi.yml, states its license as the MIT License and names https://github.com/endoflife-date/endoflife.date/blob/master/LICENSE, reproduced here in full.

```text
Copyright 2020 endoflife.date contributors

Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the "Software"), to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
```

Every listing of the dataset states owatch's own attribution of it: "endoflife.date, https://endoflife.date. Copyright 2020 endoflife.date contributors."

## The distributions' own records of their releases

What owatch reads: the record a distribution publishes of its own releases, which `owatch data refresh` fetches into the dataset store on a host of that distribution and keeps as it was fetched: on Debian and Ubuntu the lists of distro-info-data, https://salsa.debian.org/debian/distro-info-data/-/raw/main/debian.csv and https://salsa.debian.org/debian/distro-info-data/-/raw/main/ubuntu.csv; on Alpine its list of releases, https://alpinelinux.org/releases.json; on Fedora Bodhi's record of the host's release, as https://bodhi.fedoraproject.org/releases/F44; and on Red Hat Enterprise Linux Red Hat's product life cycle data, https://access.redhat.com/product-life-cycles/api/v1/products?name=Red%20Hat%20Enterprise%20Linux. owatch does not carry the records; its tests carry each as published on 2026-12-02.

The copyright file of distro-info-data, https://salsa.debian.org/debian/distro-info-data/-/raw/main/debian/copyright, states its copyright and license for every file, reproduced here as it states them.

```text
Copyright: 2009-2024, Benjamin Drung <bdrung@debian.org>
           2009-2021, Stefano Rivera <stefanor@debian.org>
License: ISC
 Permission to use, copy, modify, and/or distribute this software for any
 purpose with or without fee is hereby granted, provided that the above
 copyright notice and this permission notice appear in all copies.
 .
 THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES WITH
 REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF MERCHANTABILITY
 AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY SPECIAL, DIRECT,
 INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES WHATSOEVER RESULTING FROM
 LOSS OF USE, DATA OR PROFITS, WHETHER IN AN ACTION OF CONTRACT, NEGLIGENCE OR
 OTHER TORTIOUS ACTION, ARISING OUT OF OR IN CONNECTION WITH THE USE OR
 PERFORMANCE OF THIS SOFTWARE.
```

Alpine Linux states no license with its list of releases, Fedora none with Bodhi's record of a release, and Red Hat none with its product life cycle data.

Every listing of the dataset states owatch's own attribution of the record it holds: "distro-info-data, https://salsa.debian.org/debian/distro-info-data. Copyright 2009-2024 Benjamin Drung, 2009-2021 Stefano Rivera."; "Alpine Linux's list of releases, https://alpinelinux.org/releases/"; "Fedora's Bodhi, https://bodhi.fedoraproject.org"; or "Red Hat's product life cycles, https://access.redhat.com/product-life-cycles".

## VuXML

What owatch reads: the VuXML document of the FreeBSD Ports Collection that vuxml.freebsd.org publishes at https://vuxml.freebsd.org/freebsd/vuln.xml.bz2, the document `pkg audit` reads, which `owatch data refresh` fetches into the dataset store on a FreeBSD host and keeps as it was fetched. owatch does not carry the document; its tests carry an excerpt of it, which keeps the notice below where the document has it, unmodified. The document opens with the license below, and owatch's reports show matches drawn from it, so the license is reproduced here in full.

```text
Copyright 2003-2026 Jacques Vidrine and contributors

Redistribution and use in source (VuXML) and 'compiled' forms (SGML,
HTML, PDF, PostScript, RTF and so forth) with or without modification,
are permitted provided that the following conditions are met:
1. Redistributions of source code (VuXML) must retain the above
   copyright notice, this list of conditions and the following
   disclaimer as the first lines of this file unmodified.
2. Redistributions in compiled form (transformed to other DTDs,
   published online in any format, converted to PDF, PostScript,
   RTF and other formats) must reproduce the above copyright
   notice, this list of conditions and the following disclaimer
   in the documentation and/or other materials provided with the
   distribution.

THIS DOCUMENTATION IS PROVIDED BY THE AUTHOR AND CONTRIBUTORS "AS IS"
AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO,
THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR
PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE AUTHOR OR CONTRIBUTORS
BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY,
OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT
OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR
BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY,
WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE
OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS DOCUMENTATION,
EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```

Every report that reads the document states owatch's own attribution of it: "VuXML, the FreeBSD Ports Collection's vulnerability document, https://vuxml.freebsd.org, copyright Jacques Vidrine and contributors".

## Fedora's updateinfo

What owatch reads: the updateinfo of a Fedora release's updates repository, the file dnf reads, which `owatch data refresh` fetches on a Fedora host. It is found through the repository's index at https://dl.fedoraproject.org/pub/fedora/linux/updates/<release>/Everything/x86_64/repodata/repomd.xml, or for a release Fedora has archived at https://dl.fedoraproject.org/pub/archive/fedora/linux/updates/<release>/Everything/x86_64/repodata/repomd.xml, and checked against the SHA-256 the index states. owatch keeps the release's security updates from it in the dataset store, each update as the file holds it. owatch does not carry the file; its tests carry an excerpt of Fedora 44's updateinfo and that release's index, each with a notice of these terms.

Each update states "Copyright (C) 2026 Red Hat, Inc. and others." and names no license. Fedora's License Approval policy, https://docs.fedoraproject.org/en-US/legal/license-approval/, states that "all software and other content made available by Fedora must be under licenses determined to be allowed in Fedora". The Fedora Project Contributor Agreement, https://docs.fedoraproject.org/en-US/legal/fpca/, defines "Content" to include "non-functional data sets" and licenses content a contributor gives without a license under its default for content, "CC-BY-SA", the Creative Commons Attribution-ShareAlike 4.0 International license, https://creativecommons.org/licenses/by-sa/4.0/legalcode. owatch reads the updateinfo under CC BY-SA 4.0, and the excerpt its tests carry is shared under the same license. Fedora Legal, asked in November 2026, answered that this reading is correct, to the extent a license is needed.

Every report that reads the updateinfo states owatch's own attribution of it: "Fedora's updateinfo, https://fedoraproject.org, copyright Red Hat, Inc. and others".

## Fedora's security tracking bugs

What owatch reads: the open security tracking bugs of a Fedora release, and those filed on rawhide for every release, in Red Hat Bugzilla at https://bugzilla.redhat.com/rest/bug, which `owatch data refresh` asks for anonymously on a Fedora host, at most four requests at a time and with only the fields it needs. owatch keeps, of each public bug, its number, component, status, last change, the CVEs its summary names, and that summary, the one line Bugzilla shows as the bug's title, which a report shows as what the bug states of those CVEs; it asks for no field that names a person. owatch does not carry the bugs; its tests carry data written for them in Bugzilla's form, and no copy of a real bug.

Red Hat Bugzilla's software is licensed under the Mozilla Public License 2.0 and its documentation under CC BY-SA 4.0; neither license covers the bugs filed in it, and no license states the terms of the bug data. Red Hat Product Security files the tracking bugs, which, as each bug states, are "created by Red Hat Product Security team on a best effort basis", and "Package maintainers are required to ascertain if the flaw indeed affects their package". Fedora Legal, asked about this use in November 2026, stated no terms for it and named no one who could.

Every report that reads the bugs states owatch's own attribution of them: "Fedora's security tracking bugs, Red Hat Bugzilla, https://bugzilla.redhat.com".

## Oracle Linux security advisories

What owatch reads: Oracle's OVAL definitions of an Oracle Linux release, https://linux.oracle.com/security/oval/com.oracle.elsa-ol<release>.xml.bz2, which `owatch data refresh` fetches on an Oracle Linux host. owatch keeps from them, in the dataset store, the advisories of the host's release and architecture: each advisory's identifier, the day it was issued, its severity, its CVEs with the CVSS vectors Oracle states of each, and the packages it fixes with what its criteria state of each; it does not keep an advisory's changelog. owatch does not carry the definitions; its tests carry a document written in their form, and no copy of a real advisory.

Each definition states "Copyright 2026 Oracle, Inc." and the file names no license.

Every report that reads the advisories states owatch's own attribution of them: "Oracle Linux security advisories, https://linux.oracle.com/security/, copyright Oracle".

## Microsoft Security Update Guide

What owatch reads: the rows of Microsoft's Security Update Guide for each Windows product a host's build, architecture, and installation type name, at https://api.msrc.microsoft.com/sug/v2.0/en-US/affectedProduct, which `owatch data refresh` asks for on a Windows host, or for one named with `--for`, after one request for each of those products and one more, at most four requests at a time and for that host's products alone, and then the guide's rows of the vulnerabilities those rows name, at https://api.msrc.microsoft.com/sug/v2.0/en-US/vulnerability, 300 vulnerabilities a request, for the title of each and what else the guide states of it. When that address answers that it is gone, `owatch data refresh` reads Microsoft's monthly CVRF documents in its place: the listing at https://api.msrc.microsoft.com/cvrf/v3.0/updates and every document it names, at most four requests at a time, and keeps the same facts of the host's product from them, each vulnerability's title among them, and nothing else of what a vulnerability's row in the guide states. owatch keeps facts of each vulnerability, its title, and what Microsoft states of it in a sentence, a mitigation, or a workaround: its CVE or advisory identifier, its title, its dates, severity, impact, and CVSS vector, each update that fixes it by its KB, its article's address, and its fixed build, and, from the guide's row of the vulnerability, each sentence Microsoft writes of what it is, as Microsoft writes it, the component it is in, the identifiers of the weaknesses it is classed by, each mitigation and each workaround as text without its markup, and whether Microsoft states it is exploited, each text with its line breaks and cut at a word past 16,384 bytes. owatch does not keep the row's questions and answers, whether the vulnerability was publicly disclosed, or its exploitability assessment. A report shows the title and each sentence as the vulnerability's description, and each mitigation and workaround, read at its page in the guide, https://msrc.microsoft.com/update-guide/, and names Microsoft as who states that it is exploited, apart from what a catalog of exploited vulnerabilities lists. owatch does not carry the guide's data; its tests carry rows and documents written for them in the guide's and the documents' forms, and no copy of Microsoft's.

On a Linux host under the Windows Subsystem for Linux, or for one named with `--for`, `owatch data refresh` asks the same address for the rows of the products Microsoft names the Windows Subsystem for Linux by, after one request for their count, and then for the guide's row of each vulnerability they name as it does for a Windows host, at most four requests at a time. owatch keeps facts of each vulnerability, its title, and what Microsoft states of it in a sentence, a mitigation, or a workaround: its CVE or advisory identifier, its title, its dates, severity, impact, and CVSS vector, each version of the WSL package or of Microsoft's WSL 2 kernel that fixes it, with its article's address, and what it keeps of a Windows vulnerability's row in the guide: each sentence, the component, the weaknesses, each mitigation and workaround, and whether Microsoft states it is exploited.

When the guide's address answers that it is gone, `owatch data refresh` reads in its place the CVEs the National Vulnerability Database lists of the Windows Subsystem for Linux, at https://services.nvd.nist.gov/rest/json/cves/2.0, after one request for their count, at most four requests at a time, and keeps the same facts of each, with NVD's description of it in English, cut at a word past 16,384 bytes, in place of a title: its CVE identifier, its dates, each CVSS vector NVD gives of it, and each version of the WSL package the CVE's own source states it is affected below, with the address of its first reference. A refresh asks NVD two or three times, each request starting six seconds after the one before, so no 30 seconds hold more than the five requests in a rolling 30 seconds NVD allows without an API key, as https://nvd.nist.gov/developers/start-here states. owatch does not carry NVD's data; its tests carry answers written for them in NVD's form. NVD's terms of use, https://nvd.nist.gov/developers/terms-of-use, state that NVD "is being made available as a public service". NIST, which created NVD, states at https://www.nist.gov/open/license that works of its employees "are not subject to copyright protection in the United States" and "may be subject to foreign copyright", that its data may be modified and distributed, and asks to be named as the source of the data; what owatch keeps of each CVE is the part of NVD's record of it stated above.

Every report that reads data fetched from NVD states the notice those terms ask a service that uses the API to display: "This product uses the NVD API but is not endorsed or certified by the NVD."

No license states the terms of the guide's data or the documents'.

Every report that reads the data states owatch's own attribution of it: "Microsoft Security Update Guide, https://msrc.microsoft.com/update-guide".

Every report that reads data fetched from the documents states instead: "Microsoft Security Response Center, monthly CVRF documents, https://api.msrc.microsoft.com/cvrf/v3.0/updates".

## Apple security releases

What owatch reads: Apple's security releases page, https://support.apple.com/en-us/100100, which `owatch data refresh` asks for on a macOS host, or for one named with `--for`, and the advisory of each release of macOS it links to, as CSAF at https://support.apple.com/content/dam/edam/applecare/images/en_US/otherassets/security/, or as its page at https://support.apple.com/en-us/ where Apple publishes no CSAF of it, at most four requests at a time. When the releases page answers that it is gone, `owatch data refresh` reads in its place the CVEs Apple assigned as the National Vulnerability Database lists them, at https://services.nvd.nist.gov/rest/json/cves/2.0, after one request for their count, at most four requests at a time and each starting six seconds after the one before, so no 30 seconds hold more than the five requests NVD allows without an API key. owatch keeps facts of each vulnerability, its CVE identifier, its dates, each CVSS vector NVD gives of it, and each release of macOS that fixes it, with its advisory's number, and what its source states of it: from Apple, the impact that release's advisory states, as `Impact:` on its page or the note titled `Impact` in its CSAF, each differing one once; from NVD, its description in English. Each keeps its line breaks and is cut at a word past 16,384 bytes, and one that holds a character a terminal would act on is not kept. owatch does not carry Apple's data; its tests carry advisories and pages written for them in Apple's forms, and no copy of Apple's.

No license states the terms of Apple's data. Apple's support site links Apple's Website Terms of Use, https://www.apple.com/legal/internet-services/terms/site.html, read on 2026-12-11, which state that the site's content "is owned, controlled or licensed by or to Apple", and that information "purposely made available by Apple for downloading from the Site" may be used for a "personal, non-commercial informational purpose". owatch reads only what Apple publishes for download, on the host of the one who asks for it, and carries none of it.

Every report that reads the data states owatch's own attribution of it: "Apple security releases, https://support.apple.com/en-us/100100".

Every report that reads data fetched from NVD states NVD's notice: "This product uses the NVD API but is not endorsed or certified by the NVD."

## National Vulnerability Database CVE feeds

What owatch reads: the META file of NVD's feed of the CVEs it lately published or changed, https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-modified.meta, which `owatch data refresh` asks for on a Windows or macOS host, or for one named with `--for`, and which states when that feed was written and the SHA-256 of what it expands to; then that file again and the META file of the feed of the year it was written in, to learn whether NVD has written that year's feed; and then, as NVD asks of those who keep its data, no more than the copy held calls for. Where the copy held is current to the feed the META file states, nothing more. Where it is current to a feed written no more than 7 days before, that feed alone, https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-modified.json.gz, about 5 MB, which NVD states holds the CVEs changed within the previous eight days: each CVE it gives is kept in place of the one held. Where no copy is held, or the one held is older or in an earlier form, NVD's feed of each year from 2002 to the newest it has written, at https://nvd.nist.gov/feeds/json/cve/2.0/, at most four requests at a time, and then the feed of modified CVEs: 25 yearly feeds, 250 MB, on 2026-12-10. A CVE the modified feed gives as changed since its year's feed was written is kept as the modified feed gives it, and one no yearly feed holds yet is kept from it. A modified feed that does not expand to what has the SHA-256 its META file states is refused. owatch keeps facts of each CVE that names an application and NVD's description of it in English, cut at a word past 16,384 bytes, with the address of the CVE's page at NVD, https://nvd.nist.gov/vuln/detail/, where it is read: its CVE identifier, its dates, each CVSS vector NVD gives of it, of versions 2.0, 3.0, 3.1, and 4.0, and each application NVD's configurations of the CVE mark vulnerable, by the vendor, product, version, update, edition, software edition, and target software of its CPE name and the bounds of the versions it covers, or, where NVD states no configuration of the CVE, each vendor, product, and version the CVE's own source states it affects. A CVE NVD marks rejected, and one whose configurations name no application, are not kept. owatch does not carry NVD's data; its tests carry feeds written for them in NVD's form. NVD's terms of use, https://nvd.nist.gov/developers/terms-of-use, state that NVD "is being made available as a public service". NIST, which created NVD, states at https://www.nist.gov/open/license that works of its employees "are not subject to copyright protection in the United States" and "may be subject to foreign copyright", that its data may be modified and distributed, and asks to be named as the source of the data; what owatch keeps of each CVE is the part of NVD's record of it stated above.

Every report that reads data fetched from NVD states NVD's notice: "This product uses the NVD API but is not endorsed or certified by the NVD."

## Red Hat VEX files

What owatch reads: Red Hat's VEX files, one CSAF document for each CVE, published as a daily archive at https://security.access.redhat.com/data/csaf/v2/vex/. On a host of Red Hat Enterprise Linux, AlmaLinux, Rocky Linux, Oracle Linux, or CentOS Stream, `owatch data refresh` asks https://security.access.redhat.com/data/csaf/v2/vex/archive_latest.txt for the name of the newest archive, reads the file that states that archive's SHA-256 checksum, and fetches the archive, 473 MB on 2026-12-13, only where the copy held is not of it, at most four requests at a time. Nothing is read from an archive whose bytes are not those the checksum is of. owatch keeps, of each CVE whose file states a remediation of the category `workaround` for a product that is a stream of Red Hat Enterprise Linux: its CVE identifier, the statement's text with its line breaks, cut at a word past 16,384 bytes, and the major releases of Red Hat Enterprise Linux the statement names. This is a changed copy: a statement that opens with the sentence Red Hat states no mitigation by, "Mitigation for this issue is either not available or the currently available options" to its first period, is kept without that sentence; one that states nothing more, and one stated only of other products, is left out and counted. A report shows a statement only on a host of the release it names or built from it, named as Red Hat's of that release, with the address of the original, Red Hat's page of the CVE under https://access.redhat.com/security/cve/. owatch does not carry the files; its tests carry files written for them in Red Hat's form.

Each file states its terms in its legal note:

```text
This content is licensed under the Creative Commons Attribution 4.0 International License (https://creativecommons.org/licenses/by/4.0/). If you distribute this content, or a modified version of it, you must provide attribution to Red Hat Inc. and provide a link to the original.
```

Every report that reads the statements states owatch's attribution of them: "Red Hat VEX data by Red Hat Inc., https://security.access.redhat.com/data/csaf/v2/vex/, under CC BY 4.0, changed by leaving out the sentence that states no mitigation; each statement is shown with the address of its original"

## OSV's data for Debian

What owatch reads: OSV's records for Debian at https://storage.googleapis.com/osv-vulnerabilities/Debian/all.zip, which `owatch data refresh` fetches on a Debian host, or for one named with `--for`. OSV converts them from Debian's security tracker, https://security-tracker.debian.org/tracker/data/json, and Debian's advisories, and owatch keeps the records of the host's release alone, as facts of each vulnerability.

OSV's list of its data sources, https://google.github.io/osv.dev/data/, read on 2026-12-11, states the license of the advisories it converts: "Debian Security Advisories (CC-BY 4.0)". It names no license for the records it converts from Debian's security tracker, and the tracker's own page states none. The license is at https://creativecommons.org/licenses/by/4.0/. What owatch keeps of each record is the part stated above, not the record as OSV published it.

Every report that reads the records states owatch's own attribution of them: "Vulnerability data from OSV, https://osv.dev, as converted from the distribution's own security data".

## SUSE's data for openSUSE

What owatch reads: SUSE's update advisories as OSV records, in SUSE's own archive of them at https://ftp.suse.com/pub/projects/security/osv.tar.bz2, which `owatch data refresh` fetches on an openSUSE Leap or Tumbleweed host, or for one named with `--for`. owatch keeps the records the archive's index lists for the host's release alone, each binary package with its fixed version, as facts of each vulnerability, with the advisory's title and, on openSUSE Leap, for each CVE the advisory names, the items of its details that name that CVE.

OSV's list of its data sources, https://google.github.io/osv.dev/data/, read on 2026-12-11, states the license of SUSE's records, linked to SUSE's directory of them: "SUSE / openSUSE (CC-BY 4.0)". None is stated in the archive, in its records, or in the directory that serves it, https://ftp.suse.com/pub/projects/security/. SUSE states the same license with the CSAF form of the same advisories, in each: "CSAF 2.0 data is provided by SUSE under the Creative Commons License 4.0 with Attribution (CC-BY-4.0)." The license is at https://creativecommons.org/licenses/by/4.0/. What owatch keeps of each record is the part stated above, not the record as SUSE published it.

Every report that reads the records states owatch's own attribution of them: "Vulnerability data from SUSE, https://ftp.suse.com/pub/projects/security/osv/, its update advisories as OSV records".

## SUSE's data for SUSE Linux Enterprise

What owatch reads: SUSE's update advisories as OSV records, in SUSE's own archive of them at https://ftp.suse.com/pub/projects/security/osv.tar.bz2, which `owatch data refresh` fetches on a SUSE Linux Enterprise Server host, or for one named with `--for`. owatch keeps the records the archive's index lists for the host's release alone, each binary package with its fixed version and the product it is published for, as facts of each vulnerability, with the advisory's title and, for each CVE the advisory names, the items of its details that name that CVE.

OSV's list of its data sources, https://google.github.io/osv.dev/data/, read on 2026-12-11, states the license of SUSE's records, linked to SUSE's directory of them: "SUSE / openSUSE (CC-BY 4.0)". None is stated in the archive, in its records, or in the directory that serves it, https://ftp.suse.com/pub/projects/security/. SUSE states the same license with the CSAF form of the same advisories, in each: "CSAF 2.0 data is provided by SUSE under the Creative Commons License 4.0 with Attribution (CC-BY-4.0)." The license is at https://creativecommons.org/licenses/by/4.0/. What owatch keeps of each record is the part stated above, not the record as SUSE published it.

Every report that reads the records states owatch's own attribution of them: "Vulnerability data from SUSE, https://ftp.suse.com/pub/projects/security/osv/, its update advisories as OSV records".

## Ubuntu's archive indexes

What owatch reads: the Contents index of an Ubuntu release, the list of every file the release's packages install with the packages that install it, at https://archive.ubuntu.com/ubuntu/dists/<release>/Contents-amd64.gz, with i386 in place of amd64 on a 32-bit x86 host, and at https://ports.ubuntu.com/ubuntu-ports/dists/<release>/Contents-arm64.gz, or armhf, on an ARM host, where <release> is the name of the release's directory, as jammy for 22.04. `owatch data refresh` fetches the index of each Ubuntu release the host's snaps list packages of, on a Linux host of any distribution, or for one named with `--for`. owatch keeps of each index the path of each file outside usr/include, usr/share, and usr/src, with the names of the packages that install it, as facts of the release. owatch does not carry the indexes; its tests carry lines written for them in the index's form.

Ubuntu states no license with the indexes: none is stated in an index or in the Release file of its directory, read on 2026-12-16.

Every report that reads the indexes states owatch's own attribution of them: "Ubuntu's archive, https://archive.ubuntu.com/ubuntu/, the Contents index of each release".
