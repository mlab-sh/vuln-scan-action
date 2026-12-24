// node --test test/*.test.ts (Node 24+ runs TypeScript by stripping types)
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { clientHeaders, clientStats, cveOf, errorFor, evaluateGate, findingsOf, gateRules, isIgnored, isOff, locateLine, intelNeeded, intelOf, monitorBranch, parseRule, rawUrl, scoreBadge, scoreFor, vulnPredicate, scoreOf, severityOf, toSarif, KNOWN, REPORTED_OPTIONS, THRESHOLDS } from '../src/core.ts'
import type { Finding } from '../src/core.ts'
import { mkdirSync, mkdtempSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { loadVulnYml, parseFlatYaml } from '../src/vulnYml.ts'

test('a CVSS vector is scored, not read as "unknown"', () => {
  // The bug this fixes: parseFloat("A:H") on the vector tail gave NaN.
  assert.equal(scoreOf('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'), 9.8)
  assert.equal(severityOf({ severity: [{ score: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' }] }), 'critical')
  assert.equal(severityOf({ severity: [{ score: 'CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H' }] }), 'medium')
  // database_specific wins, GitHub's "moderate" is "medium"; v2 and v4 vectors are not guessed.
  assert.equal(severityOf({ database_specific: { severity: 'MODERATE' }, severity: [{ score: '9.8' }] }), 'medium')
  assert.equal(severityOf({ severity: [{ score: 'AV:N/AC:L/Au:N/C:P/I:P/A:P' }] }), 'unknown')
  assert.equal(scoreOf('7.5'), 7.5)
})

test('cveOf reads aliases, upstream and the id itself, as the server does', () => {
  assert.equal(cveOf({ id: 'GHSA-x', aliases: ['RUSTSEC-1', 'CVE-2020-26235'] }), 'CVE-2020-26235')
  assert.equal(cveOf({ id: 'DSA-5000-1', upstream: ['CVE-2023-0001'] }), 'CVE-2023-0001')
  assert.equal(cveOf({ id: 'DEBIAN-CVE-2023-5363', aliases: [] }), 'CVE-2023-5363')
  assert.equal(cveOf({ id: 'GHSA-only' }), 'GHSA-only')
})

test('one finding per package and CVE, worst severity kept, every id kept for the ignore list', () => {
  const { findings, unresolved } = findingsOf({
    hash: 'h', count: 3,
    packages: [{ name: 'time', version: '0.1.43' }, { name: 'serde', version: '1.0.100' }, { name: 'mystery', version: '2' }],
    results: [
      { ok: true, vulns: [
        { id: 'GHSA-wcg3', aliases: ['CVE-2020-26235'], severity: [{ score: 'CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H' }] },
        { id: 'RUSTSEC-2020-0071', aliases: ['CVE-2020-26235'], database_specific: { severity: 'HIGH' },
          affected: [{ ranges: [{ events: [{ introduced: '0' }, { fixed: '0.2.23' }] }] }] },
      ] },
      { ok: true, vulns: [] },
      { ok: false },
    ],
  }, 'Cargo.lock')
  assert.equal(findings.length, 1)
  assert.equal(findings[0].severity, 'high')
  assert.equal(findings[0].fixed, '0.2.23')
  assert.deepEqual(findings[0].ids.sort(), ['CVE-2020-26235', 'GHSA-wcg3', 'RUSTSEC-2020-0071'])
  assert.deepEqual(unresolved, ['mystery@2'])
  assert.ok(isIgnored(findings[0], new Set(['RUSTSEC-2020-0071'])))
  assert.ok(!isIgnored(findings[0], new Set(['CVE-2099-0001'])))
})

const upgrade = {
  tier: 'free', max_packages: 1024, cooldown_secs: 5, url: 'https://vuln.mlab.sh/sso/login?next=/scan',
  message: 'Create a free account to scan up to 1024 packages per scan (8 MiB per request), with a 5 second cooldown.',
}

test('refusals keep the server wording and say what the next tier unlocks', () => {
  const cooldown = errorFor(429, { error: 'cooldown', retry_after_secs: 7, upgrade, message: 'Anonymous scans are limited to one every 10 seconds. Retry in 7 seconds.' }, '7', 'Cargo.lock')
  assert.equal(cooldown.kind, 'cooldown')
  assert.equal(cooldown.retryAfter, 7)
  assert.equal(cooldown.message, `Anonymous scans are limited to one every 10 seconds. Retry in 7 seconds. ${upgrade.message}`)
  assert.equal(errorFor(429, undefined, '10', 'Cargo.lock').retryAfter, 10)

  const big = errorFor(413, { error: 'payload_too_large', message: 'The request body is larger than 4 MiB, the anonymous limit.', upgrade }, null, 'bom.json')
  assert.equal(big.kind, 'too-large')
  assert.equal(big.upgrade?.tier, 'free')

  assert.equal(errorFor(401, undefined, null, 'x').kind, 'auth')
  assert.equal(errorFor(422, { error: 'no_dependencies' }, null, 'x').kind, 'unparseable')
  assert.equal(errorFor(400, { message: 'fetching the manifest returned HTTP 404' }, null, 'x').message,
    'Scan failed for x: HTTP 400: fetching the manifest returned HTTP 404')
})

test('annotations land on the declaring line', () => {
  const cargo = '# time 0.1.40 is mentioned in a comment\n[[package]]\nname = "time"\nversion = "0.1.43"\n'
  assert.equal(locateLine(cargo, 'time', '0.1.43'), 3)
  const pom = '<project>\n  <dependency>\n    <groupId>org.apache.logging.log4j</groupId>\n    <artifactId>log4j-core</artifactId>\n    <version>2.14.1</version>\n  </dependency>\n</project>'
  assert.equal(locateLine(pom, 'org.apache.logging.log4j:log4j-core', '2.14.1'), 4)
  assert.equal(locateLine('nothing here', 'left-pad', '1.0.0'), 1)
})

test('formats and thresholds', () => {
  assert.equal(KNOWN['pom.xml'], 'maven')
  assert.equal(KNOWN['pubspec.lock'], 'pub')
  assert.equal(KNOWN['bom.xml'], 'cyclonedx')
  assert.equal(THRESHOLDS.none, Infinity)
  assert.equal(THRESHOLDS.high, 3)
})

const finding = (severity: string, cve = 'CVE-2024-0001'): Finding =>
  ({ file: 'Cargo.lock', pkg: 'time@0.1.43', name: 'time', version: '0.1.43', cve, severity, ids: [cve] })

test('gate rules: block fails, warn reports, unscanned blocks unless listed', () => {
  const yml = parseFlatYaml('block:\n  - severity>=high\nwarn:\n  - severity >= medium\n  - incomplete\n')
  const rules = gateRules({ block: yml.block as string[], warn: yml.warn as string[] }, 'any', false)
  assert.deepEqual(rules.block.map(r => r.raw), ['severity>=high', 'unscanned'])
  const hits = evaluateGate(rules, { findings: [finding('medium')], unscannedFiles: 0, partial: true })
  assert.deepEqual(hits.map(h => [h.action, h.rule]), [['warn', 'severity >= medium'], ['warn', 'incomplete']])
  assert.equal(evaluateGate(rules, { findings: [finding('critical')], unscannedFiles: 1, partial: false }).filter(h => h.action === 'block').length, 2)

  // No list in the yml: the fail-on inputs, as before.
  assert.deepEqual(gateRules({}, 'none', true).block.map(r => r.raw), ['incomplete', 'unscanned'])
  assert.equal(evaluateGate(gateRules({}, 'any', false), { findings: [finding('unknown')], unscannedFiles: 0, partial: false }).length, 1)
  // Listing unscanned as warn keeps it out of block.
  assert.deepEqual(gateRules({ warn: ['unscanned'] }, 'any', false).block, [])
  assert.throws(() => parseRule('severity>=hihg'), /Unknown gate rule/)
  assert.throws(() => parseRule('kev-typo'), /Unknown gate rule/)
})

test('SARIF: one rule per advisory, a result per finding on its line', () => {
  const log = toSarif([finding('high'), { ...finding('low', 'GHSA-abcd'), pkg: 'serde@1.0.0' }, { ...finding('high'), file: 'sub\\Cargo.lock' }], () => 3) as any
  const run = log.runs[0]
  assert.equal(log.version, '2.1.0')
  assert.deepEqual(run.tool.driver.rules.map((r: any) => r.id), ['CVE-2024-0001', 'GHSA-abcd'])
  assert.equal(run.tool.driver.rules[0].properties['security-severity'], '8.0')
  assert.equal(run.tool.driver.rules[1].helpUri, 'https://osv.dev/vulnerability/GHSA-abcd')
  assert.deepEqual(run.results.map((r: any) => r.level), ['error', 'note', 'error'])
  assert.equal(run.results[2].locations[0].physicalLocation.artifactLocation.uri, 'sub/Cargo.lock')
  assert.equal(run.results[0].locations[0].physicalLocation.region.startLine, 3)
})

test('exploitation rules: kev, epss and actor read the intel, missing intel never matches', () => {
  const intel = intelOf({ id: 'CVE-2024-0001', in_kev: false, in_eu_kev: true, epss_score: 0.42 }, { actors: [{ primary_name: 'APT28' }] })
  assert.deepEqual(intel, { kev: true, epss: 0.42, actors: ['APT28'] })
  assert.equal(intelOf({ error: 'not found' }), undefined)
  assert.equal(intelOf({ id: 'CVE-1', epss_score: null })?.epss, undefined)

  const rules = gateRules({ block: ['kev', 'epss>=0.5', 'actor'] }, 'any', false)
  assert.deepEqual(intelNeeded(rules), { cve: true, actors: true })
  assert.deepEqual(intelNeeded(gateRules({}, 'high', false)), { cve: false, actors: false })
  const fired = (f: Finding) => evaluateGate(rules, { findings: [f], unscannedFiles: 0, partial: false }).map(h => h.rule)
  assert.deepEqual(fired({ ...finding('low'), intel }), ['kev', 'actor'])
  assert.deepEqual(fired({ ...finding('low'), intel: { kev: false, epss: 0.5, actors: [] } }), ['epss>=0.5'])
  assert.deepEqual(fired(finding('critical')), [])
  assert.throws(() => parseRule('epss>=12'), /Unknown gate rule/)
})

test('monitoring: only a push to the default branch, from the branch tip', () => {
  const event = { repository: { default_branch: 'main' } }
  assert.deepEqual(monitorBranch({ GITHUB_EVENT_NAME: 'push', GITHUB_REF: 'refs/heads/main' }, event), { branch: 'main' })
  assert.match(monitorBranch({ GITHUB_EVENT_NAME: 'push', GITHUB_REF: 'refs/heads/feat' }, event).skip!, /not the default branch/)
  assert.match(monitorBranch({ GITHUB_EVENT_NAME: 'pull_request', GITHUB_REF: 'refs/pull/1/merge' }, event).skip!, /not a push/)
  assert.match(monitorBranch({ GITHUB_EVENT_NAME: 'push', GITHUB_REF: 'refs/heads/main' }, undefined).skip!, /unknown/)
  assert.equal(rawUrl('mlab-sh/app', 'release/1', 'sub dir\\Cargo.lock'),
    'https://raw.githubusercontent.com/mlab-sh/app/release%2F1/sub%20dir/Cargo.lock')
})

test('score, score rule and badge', () => {
  assert.equal(scoreFor([]), 100)
  assert.equal(scoreFor([finding('high'), finding('low'), { ...finding('medium'), intel: { kev: true } }]), 100 - 10 - 1 - 4 - 20)
  assert.equal(scoreFor(Array(10).fill(finding('critical'))), 0)
  const rules = gateRules({ block: ['score<80'] }, 'any', false)
  assert.equal(evaluateGate(rules, { findings: [finding('critical')], unscannedFiles: 0, partial: false }).length, 0) // exactly 80
  assert.equal(evaluateGate(rules, { findings: [finding('critical'), finding('low')], unscannedFiles: 0, partial: false })[0].reason, 'the score is 79/100')
  assert.throws(() => parseRule('score<101'), /Unknown gate rule/)
  const svg = scoreBadge([finding('high')], false)
  assert.match(svg, /^<svg[^>]+aria-label="mlab vulns: 90\/100"/)
  assert.match(svg, /fill="#4c1"/)
  assert.match(scoreBadge([], true), /incomplete/)
})

test('attestation predicate follows in-toto vulns/v0.1', () => {
  const p = vulnPredicate([{ ...finding('high'), fixed: '0.2.23', intel: { kev: true } }], new Date(0), new Date(1000)) as any
  assert.equal(p.scanner.uri, 'https://vuln.mlab.sh')
  assert.deepEqual(p.scanner.result[0], {
    id: 'CVE-2024-0001',
    severity: [{ method: 'mlab', score: 'high' }],
    annotations: [{ package: 'time@0.1.43', lockfile: 'Cargo.lock', fixed: '0.2.23', kev: true }],
  })
  assert.deepEqual(p.metadata, { scanStartedOn: '1970-01-01T00:00:00.000Z', scanFinishedOn: '1970-01-01T00:00:01.000Z' })
})

test('usage stats: known fields only, sanitised, within the server limits', () => {
  assert.equal(clientStats('linux', true, ['monitor', 'pr-comment']), 'v=1; host=github-actions; os=linux; trigger=ci; repo=private; opts=monitor,pr-comment')
  assert.equal(clientStats('win32', false, []), 'v=1; host=github-actions; os=windows; trigger=ci; repo=public')
  assert.equal(clientStats('aix', undefined, []), 'v=1; host=github-actions; trigger=ci')
  // Nothing can add a field, a header line or a character the server drops.
  assert.ok(clientStats('linux', undefined, ['a; iid=x\r\né']).endsWith('opts=a--iid-x---'))
  const full = clientStats('linux', true, REPORTED_OPTIONS)
  assert.ok(full.endsWith(`opts=${REPORTED_OPTIONS.join(',')}`), 'every option fits')
  assert.ok(full.length <= 512)
  for (const pair of full.split('; ')) assert.match(pair, /^(opts=[A-Za-z0-9._/+,-]{1,160}|[a-z_]{1,16}=[A-Za-z0-9._/+,-]{1,64})$/)
})

test('client headers: User-Agent on mlab hosts, stats on vuln.mlab.sh only', () => {
  const ua = { 'User-Agent': 'mlab-scan-action/1.2.0' }
  assert.deepEqual(clientHeaders('https://vuln.mlab.sh/api/v2/scan', '1.2.0', 'v=1'), { ...ua, 'X-Mlab-Client': 'v=1' })
  assert.deepEqual(clientHeaders('https://actors.mlab.sh/api/v1/cves/x/actors', '1.2.0', 'v=1'), ua)
  for (const url of ['https://api.github.com/x', 'http://localhost:3000/scan', 'https://evilmlab.sh/', 'https://vuln.mlab.sh.example.com/']) {
    assert.deepEqual(clientHeaders(url, '1.2.0', 'v=1'), {})
  }
  // Opted out: the User-Agent stays.
  assert.deepEqual(clientHeaders('https://vuln.mlab.sh/api/v2/scan', '1.2.0', undefined), ua)
})

test('opt-out values', () => {
  for (const v of ['0', 'false', 'OFF', 'No', ' false ']) assert.ok(isOff(v), v)
  for (const v of [undefined, '', '1', 'true']) assert.ok(!isOff(v), v)
})

test('telemetry: false in .mlab/vuln.yml turns the usage stats off, nothing else does', () => {
  const root = mkdtempSync(join(tmpdir(), 'vulnyml-'))
  assert.equal(loadVulnYml(root).telemetryOff, false)
  mkdirSync(join(root, '.mlab'))
  for (const [text, off] of [['telemetry: false # no stats', true], ['telemetry: off', true], ['telemetry: true', false], ['autoScan: false', false]] as const) {
    writeFileSync(join(root, '.mlab', 'vuln.yml'), text)
    assert.equal(loadVulnYml(root).telemetryOff, off, text)
  }
})
