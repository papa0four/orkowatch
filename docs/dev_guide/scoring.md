# Scoring

[README](../../README.md) · [Contributing](../CONTRIBUTING.md) · [All developer guides](../CONTRIBUTING.md#developer-guides)

Scoring turns a CVSS vector into a score and a score into a severity band. Three
packages do it, one for each version of CVSS owatch reads. `internal/cvss` reads a v3.1
or v3.0 base vector, computes its base score, and holds the bounds and the severity
bands v3 and v4.0 share. `internal/cvss/v2` reads a v2.0 base vector and computes its
base score and its band on the v2.0 scale. `internal/cvss/v4` reads a v4.0 vector, any
of its metrics stated, and scores it by FIRST's reference calculator, ported to Go.

Scoring decides which vectors are read and which are refused, the score each version's
metrics give and how it is rounded, and the band a score falls in. For v4.0 it also
rebuilds a vector with one metric changed, says whether a vector states its Base
metrics alone, labels a score with FIRST's nomenclature, and gives the address that
opens FIRST's calculator on a vector.

Scoring does not decide which vector a finding or a vulnerability is scored by. The
registry's definitions state a v4.0 baseline, and the registry derives a host's
vector from the evidence a run recorded; [The finding registry](finding_registry.md)
describes both. Matching places a vulnerability by the scores of its records' vectors;
[Matching](matching.md) describes the scales. Scoring fetches nothing and sends
nothing: a score is computed inside owatch, and the calculator's address is a link
for a reader, never requested.

## The packages

| Package | Files | Owns |
|---|---|---|
| `internal/cvss` | `cvss.go` | `Vector`, `Parse`, `Version`, `BaseScore`, the specification's Roundup as `roundUp`, `Band`, and the shared `MaxScore` and `Tenths` |
| `internal/cvss/v2` | `v2.go` | `Vector`, `Parse`, `BaseScore`, `Band`, and `Version` |
| `internal/cvss/v4` | `vector.go` | `Vector`, `Parse`, `With`, `Value`, `String`, `ModifiedBase`, `BaseOnly`, `Nomenclature`, `CalculatorURL`, and the metrics in the specification's order |
| | `score.go` | `Score`, the MacroVector, the severity distance, and `Severity`, ported from FIRST's `cvss_score.js`, `max_composed.js`, and `max_severity.js` |
| | `lookup.go` | `lookup`, FIRST's table of MacroVector scores, from `cvss_lookup.js` |
| | `testdata/` | The scores FIRST's Examples page prints, those its reference calculator gave, and those NVD publishes, each with its origin in an `about` key |

The v4.0 code is FIRST's, under the BSD 2-Clause license; `vector.go`, `score.go`, and
`lookup.go` state it, and its text is in `internal/notices/THIRD_PARTY_NOTICES.md`.

## A CVSS v3 vector

`cvss.Parse` reads a vector such as `CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N`. The
first part must be `CVSS:3.1` or `CVSS:3.0`, and `Version` returns `3.1` or `3.0`. Every
other part is a metric written `KEY:V`, one letter of value. The eight base metrics,
`AV`, `AC`, `PR`, `UI`, `S`, `C`, `I`, and `A`, must each be stated once, in any order,
with a value the metric allows; names and values are case sensitive. A temporal or
environmental metric is refused as not a base metric, so a vector is never scored as
though it stated less than it does. Each refusal names its reason: a vector that does
not begin with either label, a part not written `KEY:V`, a metric not of the base set,
one stated twice, a value the metric does not allow (with the values it does), and a
metric not stated.

A v3.0 vector is scored by the v3.1 equations. The `Parse` comment quotes FIRST's v3.1
User Guide: v3.1 added no metrics or values, its restructuring of the formulas does not
alter the scoring, its Roundup is defined more precisely, and the scores it names as
changed are the temporal and environmental ones.

`BaseScore` follows section 7.1 of the v3.1 specification, whose constants and weights
`cvss.go` holds. The impact sub-score is one less the product of one less each of the
three impacts' weights. With the scope unchanged the impact is 6.42 times it; with the
scope changed it is 7.52 times its excess over 0.029, less 3.25 times its excess over
0.02 to the fifteenth power, and privileges Low and High weigh more. An impact of zero
or less scores 0.0. Exploitability is 8.22 times the weights of the attack vector,
complexity, privileges, and user interaction. The score is the sum, times 1.08 with the
scope changed, at most 10.0, and rounded up to one decimal by `roundUp`, the
specification's Roundup. `roundUp` works in integers, a hundred-thousandth at a time, so
a sum that is a tenth exactly is not pushed a tenth higher by floating-point error.

## A CVSS v2.0 vector

`v2.Parse` reads a vector such as `AV:N/AC:L/Au:N/C:P/I:P/A:P`. A v2.0 vector states no
version, so every part is a metric: the six base metrics `AV`, `AC`, `Au`, `C`, `I`,
and `A`, each once, in any order. The refusals are those of v3 but the version, and a
v3 vector's opening is refused as a part not written `KEY:V`. Because a v2.0 vector
says nothing of its version, a caller knows one only by where its source gave it.

`BaseScore` follows section 3.2.1 of FIRST's v2.0 guide. The impact is 10.41 times one
less the product of one less each impact's weight; an impact of zero scores 0.0.
Exploitability is 20 times the weights of the access vector, complexity, and
authentication. The score is 0.6 times the impact plus 0.4 times the exploitability,
less 1.5, times 1.176, rounded to the nearest tenth with `math.Round`. `Version` is
the package's constant `2.0`.

## A CVSS v4.0 vector

`v4.Parse` applies the rules the v4.0 specification gives a vector string. It must begin
`CVSS:4.0`, state all eleven Base metrics, and state every metric in the order of the
specification's Table 23 and none twice, each with a value from its own set, case
sensitive. `metrics` in `vector.go` lists the 32 metrics in that order with their
values: eleven Base, the Threat metric `E`, the Security Requirements `CR`, `IR`, and
`AR`, the eleven Modified Base metrics, and six Supplemental ones. An omitted Threat,
Environmental, or Supplemental metric is Not Defined, `X`, and every parsed `Vector`
holds a value for all 32. A metric that is unknown, repeated, or out of order is refused
with one message, since the parser looks for each name only after the last one it
matched, except that a metric found ahead of a Base metric not yet stated is refused as
that Base metric's absence. A value outside the metric's set is refused naming the
metric, and a part that is not a `metric:value` pair quoting the part.

`String` returns the vector as given, and `Value` the value of a metric, Not Defined
for an optional one omitted. `With` returns a copy with one metric set and its string
rebuilt in the specification's order, stating every Base metric and each other metric
not Not Defined, so a caller deriving a vector never has to know the order; it refuses
a metric or a value the specification does not give. `ModifiedBase` names, for a
Modified Base metric, the Base metric it replaces and its values, Not Defined first,
so the registry checks its rules against the values declared once in `metrics`.

`BaseOnly` reports whether a vector states its Base metrics and no other, by the
number of parts its string has: a metric stated as `X` is stated, though it scores as
one omitted. `Nomenclature` is the label FIRST requires on a displayed score:
`CVSS-B`, with `T` added when `E` is defined, and `E` added when a Security
Requirement or a Modified Base metric is. Supplemental metrics never change a score
or its label. `CalculatorURL` is FIRST's calculator's address with the vector as its
fragment, which the calculator reads.

## The v4.0 score

A v4.0 score is not the value of an equation. FIRST's method places a vector in a
MacroVector, takes the score FIRST's table gives the MacroVector's highest severity
vector, and subtracts the distance the vector sits below it. `Score` does what the
reference calculator does, in the reference's order of operations, down to which
highest severity vector it tries first and how a missing lower MacroVector is
skipped, so that a score is the one the calculator gives for the same vector.

`metric` gives the value a metric scores as. A defined Modified Base metric replaces
its Base metric. A Not Defined Exploit Maturity scores as Attacked, and a Not
Defined Security Requirement as High, the worst cases, as the specification says.

`raw` computes the score before rounding:

1. A vector with no impact on the vulnerable or any subsequent system, all six of
   `VC`, `VI`, `VA`, `SC`, `SI`, and `SA` at `N`, scores 0.0.
2. `macroVector` writes the six equivalence classes as six digits, 0 the most severe.
   EQ1 reads `AV`, `PR`, and `UI`; EQ2 `AC` and `AT`; EQ3 `VC`, `VI`, and `VA`; EQ4
   the subsequent system's impacts, at 0 when `MSI` or `MSA` is Safety; EQ5 the
   Exploit Maturity; and EQ6 whether a High Security Requirement meets a High impact
   of its kind. EQ3 at 2 has no High impact, so it never meets EQ6 at 0, and of the
   324 combinations 270 can occur.
3. `lookupScore` gives the MacroVector's score from `lookup`, FIRST's table of those
   270.
4. For each class, the score of the next lower MacroVector, a missing one being NaN.
   EQ3 and EQ6 are not independent, and `lowerEQ3EQ6` takes their next lower
   MacroVector as the reference does, the higher of two from `00`.
5. `severityDistance` measures each metric's distance below the MacroVector's highest
   severity vector, the difference of the two values' positions in `levels`. The
   highest severity vectors are composed from each class's fragments, from
   `max_composed.js`, by `composeMaxVectors`; the first that no metric of the vector
   exceeds is used, and, as in the reference, the last tried when none qualifies.
6. For each class with a lower MacroVector, the share of the score difference to it
   that the vector's distance is of the class's depth, `max_severity.js`'s figure in
   tenths. EQ5 has no depth: a lower one counts toward the mean and adds nothing.
7. The MacroVector's score less the mean of those shares, between 0.0 and 10.0.

`Score` rounds `raw` to one decimal, half up, as the calculator's `Math.round` does.
`raw` is kept apart so a test can tell a score on a rounding tie from a wrong one.

### Where a published figure differs

Two kinds of published v4.0 figure differ from owatch's score, and in both owatch
gives what FIRST's calculator gives.

Where the unrounded score is a tie such as 5.65, the calculator's floating-point
arithmetic can land a hair under it, 5.6499999999999995, and round down to 5.6, and NVD
publishes 5.7 for the same vector. owatch scores every vector it shows, NVD's
included, and follows the calculator, because that is where a reader can reproduce a
score from its vector; such a vector reads a tenth below NVD's figure. In the NVD
sample of 372 vectors, two are of this kind, CVE-2025-20005's and CVE-2026-28457's,
both in MacroVector 111200. `TestScoresMatchNVD` accepts a difference from NVD only
on a tie that NVD rounds up and requires the ties to be exactly those two.

FIRST's User Guide prints CVSS-B 5.1 and CVSS-BE 4.9 for its MySQL example,
CVE-2013-0375, `CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:N/VI:N/VA:N/SC:L/SI:L/SA:N` and
that vector with `MAV:A`. FIRST's reference calculator scores them 5.3 and 5.1, and so
does the port, which gives every other figure FIRST prints, so the guide is the outlier.
`TestScoresMatchFIRSTGuides` holds the calculator's 5.3 and 5.1.

Neither difference is a fault in the port. The calculator's figures, the 5.3 and 5.1
`TestScoresMatchFIRSTGuides` holds and the 5.6 `TestScoresMatchNVD`'s comment names for
the two ties, were scored by its own `macroVector` and `cvss_score` functions, at the
commit `testdata/first_calculator.json` names, on 2026-12-20.

## Bands

`cvss.Band` places a score on the qualitative scale of the v3.1 specification, which
v4.0 keeps as its Table 22: `NONE` at 0.0, `LOW` below 4.0, `MEDIUM` below 7.0,
`HIGH` below 9.0, and `CRITICAL` from 9.0. The names are the constants of
`internal/security/finding`. `v4.Severity` is `cvss.Band`, so a v4.0 caller needs no
second import.

`v2.Band` places a v2.0 score as NVD ranks v2.0 base scores: `LOW` below 4.0,
`MEDIUM` below 7.0, and `HIGH` from 7.0. That scale has no other level; 0.0 is `LOW`.

## Who reads a score

The registry reads v4.0 alone, through `internal/security/registry`:

- `validateCVSS` refuses a definition whose `cvss_vector` does not parse or is not
  `BaseOnly`, whose `cvss_score` is half a tenth or more from the vector's `Score`, or
  whose severity is not the `v4.Severity` of its score.
- `labeledScore` builds the score a finding shows from a vector: its version, `Score`,
  `v4.Severity`, `Nomenclature`, and `CalculatorURL`. The baseline and the host's
  score are both built there, so they cannot be labeled differently.
- `Environmental` derives the host's vector from the baseline with `With`, one
  Modified Base metric for each rule the evidence supports, and keeps the combination
  that scores highest, the one modifying fewer metrics on a tie. `ModifiedBase` and
  `Value` check a rule's values and say what a metric left unmodified stands at.

Matching reads every version, through `internal/vulnmatch`:

- `scoreOf` scores a vector a record gives, typed by its opening by `vulnrecord.CVSS`. A
  v3 vector's score is its base score, named `CVSS v3.1 base` or `CVSS v3.0 base`. A
  v4.0 vector is scored with every metric it states, as NVD and the calculator score it,
  and named by its nomenclature, such as `CVSS v4.0 CVSS-BT` for one that states an
  Exploit Maturity. A vector that does not parse is not scored. Where the records state
  no Ubuntu priority or advisory rating, `generalOf` bands the highest of these with
  `cvss.Band`, placing `NONE` at the general scale's least level.
- `cvss2Of` scores the v2.0 vectors, which a record types as `CVSS_V2`, with
  `v2.BaseScore` and bands the highest with `v2.Band`, on a scale of its own.

## Imports

- `internal/cvss` imports `internal/security/finding`, for the band names. `v2`, `v4`,
  and `internal/vulnmatch` import it.
- `internal/cvss/v2` imports `internal/cvss`, for `Tenths`, and
  `internal/security/finding`. Only `internal/vulnmatch` imports it.
- `internal/cvss/v4` imports `internal/cvss`, for `Tenths`, `MaxScore`, and `Band`.
  `internal/vulnmatch` and `internal/security/registry` import it.
- Nothing under `cmd` imports a scoring package; a command shows the scores the
  registry and matching built.

## How data flows through it

A vector string comes in and a number and a band go out. The registry parses each
definition's v4.0 baseline at load and refuses one whose score or severity disagrees
with it; when a finding is raised, the baseline is scored and labeled; where the
definition has rules, the host's vector is derived with `With` once the check finishes,
from every subject the checker recorded, and scored and labeled the same way when the
evidence modifies at least one metric. Matching hands each v2.0 vector of a
vulnerability's records to `v2`, and each v3 and v4.0 vector to its package where the
records state no distribution label, keeps the highest score of each scale apart, and
bands each. Nothing is cached: a vector is parsed and scored where it is read.

## Extending it

A new version of CVSS is a package of its own under `internal/cvss`, with a `Parse` that
refuses what the version's specification refuses and a score its specification or
reference computes. A version on the scale v3 and v4.0 share bands its scores with
`cvss.Band`. Matching reaches it through a case in `scoreOf`, for a version
`vulnrecord.CVSS` types by its opening. The registry reads v4.0 alone: it calls
`v4.Parse` on every definition's `cvss_vector`, so a definition in another version needs
the registry changed to choose a package.

A change FIRST makes to its v4.0 calculator is ported into `score.go` and `lookup.go`
in the reference's order of operations, and the samples in `testdata/` are scored
again: those FIRST prints, those NVD publishes, and those the reference calculator
gives at the new commit. A sample's `about` key states where and when it was read.

## Invariants

- A `Vector` from a `Parse` that returned no error holds a value for every metric of
  its version, each one the metric allows.
- v3 and v2.0 vectors state their base metrics alone; a vector with any other metric
  is refused, never scored without it.
- A v4.0 vector's metrics are in the specification's order, none repeated, every Base
  metric stated; an optional metric omitted is Not Defined.
- Every score is between 0.0 and 10.0, to one decimal.
- A v4.0 score is the one FIRST's reference calculator gives for the same vector,
  ties included.
- The v3 and v4.0 bands are one scale, `cvss.Band`; v2.0 has its own, `v2.Band`.
- The v4.0 metrics and their values are declared once, in `metrics`, and the registry
  checks its rules against them through `ModifiedBase`.
- Scoring makes no request: `CalculatorURL` is only a link.

## Tests

| Tests | Show |
|---|---|
| `cvss/cvss_test.go` | Base scores as their publishers state them, Ubuntu's and NVD's, which together hold every weight, NVD's giving the adjacent and physical attack vectors, low and high privileges with the scope changed, high with it unchanged, and high complexity; a vector with no impact scoring 0.0; v3.0 scored as v3.1 and naming its version; each refusal for its reason; and the band at each edge |
| `cvss/v2/v2_test.go` | The guide's worked vectors and a vector of each weight, in any order; each refusal for its reason, with the values a metric allows; and the band at each edge |
| `cvss/v4/v4_test.go` | The specification's valid and invalid vectors and more refusals; the scores FIRST's Implementation Guide and User Guide print, the calculator's for the MySQL example; every vector of FIRST's Examples page, of the reference calculator's sample, and of NVD's, but the two ties; no impact scoring 0.0; every Base vector in the table; the table holding every MacroVector that can occur and no other; the nomenclature; `BaseOnly`; `ModifiedBase`; `With`; and the bands |
| `cvss/v4/testdata/first_examples.json` | 54 vectors and the scores FIRST's Examples page prints |
| `cvss/v4/testdata/first_calculator.json` | 10 vectors FIRST's reference calculator scored, each reaching the step that lowers EQ3 for the pair EQ3 and EQ6 |
| `cvss/v4/testdata/nvd_scores.json` | 372 vectors with the score NVD publishes for each as its `baseScore` and NVD's severity |
