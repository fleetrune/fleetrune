# Security policy

To judge whether FleetRune may run on your servers, read the
[security overview](docs/security/_index.md). This page is about reporting
problems.

## Reporting a vulnerability

Email **security@fleetrune.com**. Do not open a public issue, pull request
or discussion for a security problem.

Please include:

- the FleetRune version (`fleetrune --version`, `fleetrune-advisories
  --version`) and operating system;
- what you did, what happened and what you expected;
- a **synthetic** reproduction: a minimal directory tree, dataset or
  inventory you created yourself (copying a fixture from `testdata/` and
  changing the one file that matters is usually enough), and the exact
  command.

**Never send** real credentials, API keys (including `WORDFENCE_API_KEY`),
`wp-config.php` or `.env` contents, customer site archives, database
dumps, real inventories or customer domain names. If a problem only shows
on a real site, describe the structure (names, sizes, symlinks, file
types) and we will build a synthetic case together.

## What happens next

- We acknowledge your report within **5 business days**.
- We investigate, keep you informed, and agree a disclosure date with you.
  We credit reporters who want to be credited.
- There is **no bug bounty**.

## Supported versions

FleetRune is pre-release. Only the **latest** version (the current source
in this repository, and once published, the latest release) receives
security fixes.

## Scope

In scope, for example:

- the scanner reading a file outside the scan directory, following a
  symlink, or opening a path outside the documented policy
  ([data collection](docs/security/data-collection.md));
- the scanner writing anything, executing anything, or making a network
  connection;
- secrets or other data outside the documented output fields reaching the
  output;
- crashes, hangs or unbounded resource use on hostile site content, a
  hostile advisory dataset or a hostile inventory;
- terminal, Markdown or CSV injection in any output;
- the fetcher leaking the API key, sending site data, or accepting a
  tampered feed in a way not documented as a residual risk;
- flaws in the build, image or release tooling of this repository.

Out of scope:

- vulnerabilities in WordPress, plugins or themes themselves (report those
  to their authors or to Wordfence);
- wrong or missing advisory data (report to the data source);
- the residual risks already documented in the
  [threat model](docs/security/threat-model.md), unless you show they are
  worse than described;
- attacks that need the ability to modify the FleetRune binary, its
  toolchain or your operating system;
- results from running FleetRune on systems you are not authorised to
  access.

The [threat model](docs/security/threat-model.md) has the project's own analysis;
[isolation](docs/security/isolation.md) has the checks you can run yourself.
