# Changelog

## v1.3.0 - 2026-12-24

### Added

- `pr-comment: true` posts the scan summary on the pull request, as one
  comment edited on each run (needs `pull-requests: write`).
- Requests to mlab hosts identify the Action: `User-Agent: mlab-scan-action/<version>`.
- **Usage stats**, on by default: requests to vuln.mlab.sh carry an
  `X-Mlab-Client` header with the runner OS, `public` or `private` repository,
  and the names of the options turned on. No name, no identifier. Turn it off
  with `telemetry: false` (input or `.mlab/vuln.yml`) or `MLAB_TELEMETRY=0`.

### Docs

- README reorganised: gate rules, every input and output, a permissions table,
  one section per integration.
- `examples/`: ready-to-copy workflows (basic, report-only, monorepo, Code
  Scanning, badge, monitoring, attestation, complete) and `.mlab/vuln.yml`
  policies (severity gate, exploit-first, strict, notify, disabled).

## v1.2.0 - 2026-11-02

Gate rules, exploitation data, and what to do with a scan beyond the job log.

### Added

- **Gate rules** in `.mlab/vuln.yml`: `block:` and `warn:` lists of rules
  (`severity>=high`, `unscanned`, `incomplete`), and `mode: notify` to never
  fail. Fired rules are listed in the job summary. Without lists, `fail-on`
  and `fail-on-incomplete` behave as before.
- **Exploitation gate rules**: `kev` (CISA or EU KEV), `epss>=<0..1>` and
  `actor` (a threat actor exploits the CVE), from the public vuln.mlab.sh and
  actors.mlab.sh APIs, looked up only when a rule needs them. The job summary
  gets an Exploitation column.
- **Continuous SBOM monitoring**: `monitor: true` registers the scanned
  lockfiles on vuln.mlab.sh (Pro plan) on a push to the default branch, or asks
  for a rescan when already monitored. `monitor-source-token` for private repos.
- **Score and README badge**: output `score` (0 to 100), a `score<N` gate
  rule, and `badge-file` to write an SVG badge with the score.
- **Scan attestation**: `attestation-predicate` writes the scan as an in-toto
  `vulns/v0.1` predicate for `actions/attest` (Sigstore, GitHub Artifact
  Attestations) to sign and bind to an artifact and commit.
- **SARIF and GitHub Code Scanning**: `sarif-file` writes the findings as SARIF
  2.1.0, `upload-sarif: true` uploads them to the Security tab (needs
  `security-events: write`). Output `sarif-file`.

## v1.1.0 - 2026-10-11

Follows the vuln.mlab.sh scan API changes, and fixes what they exposed.

### Fixed

- **Several lockfiles no longer fail the job.** Requests were spaced 1 s apart;
  the server now spaces scans by a cooldown (10 s anonymous, 5 s free account),
  so the second lockfile got a 429 that aborted the run. The Action now waits
  out the cooldown the server announces, and on a 429 waits and retries.
- **CVSS vectors are scored.** An advisory carrying only a vector
  (`CVSS:3.1/AV:N/...`) was read as `unknown` severity, so a `fail-on: high`
  gate let it through.
- **One finding per package and CVE.** The same CVE published as several
  advisories (GHSA + RUSTSEC …) was counted once per advisory, inflating `total`.
- Debian and Ubuntu advisories show their CVE (read from `upstream` and from ids
  like `DEBIAN-CVE-…`), so ignore lists by CVE id work on them.
- A file over the size limit (413) is reported with the server's message.

### Added

- Auto-detection of `yarn.lock`, `pnpm-lock.yaml`, `poetry.lock`, `uv.lock`,
  `pdm.lock`, `Pipfile.lock`, `pom.xml`, `gradle.lockfile`, `packages.lock.json`,
  `pubspec.lock`, `mix.lock`, `bom.json` and `bom.xml`.
- Annotations on the lockfile line that declares the package, with the fixed
  version and the advisory summary.
- `fail-on-incomplete` input: fail when some package was not scanned (manifest
  over the package limit, git or path dependency, outage). Reported either way.
- Outputs `critical`, `high`, `medium`, `low`, `unknown`, `incomplete`,
  `not-scanned`.
- Job summary: coverage per lockfile, a "Not fully scanned" section with the
  server's explanation, a "Fixed in" column, the limits of your tier and what the
  next one unlocks.
- Unit tests (`npm test`).

### Changed

- Runs on `node24` (GitHub retires the Node 20 runtime).
- A lockfile that cannot be scanned no longer stops the others: the run scans
  and reports everything, then fails.
- `failed` is also `true` when a lockfile could not be scanned, or when
  `fail-on-incomplete` is set and the scan was incomplete.
