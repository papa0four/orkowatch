# Security policy

owatch runs with high privilege on the machines it audits, so a vulnerability in it is
worth reporting even where you are not sure of it.

## Reporting a vulnerability

Report it privately, through
[a private vulnerability report](https://github.com/papa0four/orkowatch/security/advisories/new)
on GitHub. It needs a GitHub account, and only the maintainer and the people added to
the report can read it. Please do not open a public issue for it.

Say, as far as you can:

- The version, as `owatch --version` prints it, and the operating system
- What an attacker can do, and what the attack needs first
- The steps, or a file, that show it

Leave out what identifies your own machine. A report owatch made of it names its
accounts, software, and weaknesses.

One person maintains owatch, so no time for an answer is promised. You will be told when
the report has been read, whether it is confirmed, and when a fix is released, and you
are credited in the advisory if you wish.

## Supported versions

The newest release is supported, and a fix is made in the next one. During the beta,
that is the newest pre-release.

## What to report elsewhere

- A finding or a vulnerability owatch reports wrongly about a machine, or misses, is a
  [bug](https://github.com/papa0four/orkowatch/issues).
- A vulnerability owatch finds in your software is for whoever makes that software.
