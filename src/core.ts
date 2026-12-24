// Pure logic of the Action: no `@actions/*` import and no local import, so
// `node --test` runs it directly. index.ts does the I/O around it.
//
// The normalisation (severity, CVE, dedupe) matches the VS Code extension and
// the JetBrains plugin, so all three report the same thing for one lockfile.

// ── Lockfiles ────────────────────────────────────────────────────────────────

/** Lowercased basename to the `format` hint the API expects (vuln.mlab.sh `sbom::pick_format`). */
export const KNOWN: Record<string, string> = {
  'cargo.lock': 'cargo',
  'package-lock.json': 'npm',
  'npm-shrinkwrap.json': 'npm',
  'yarn.lock': 'yarn',
  'pnpm-lock.yaml': 'pnpm',
  'composer.lock': 'composer',
  'gemfile.lock': 'gem',
  'go.sum': 'go',
  'requirements.txt': 'pip',
  'poetry.lock': 'poetry',
  'uv.lock': 'uv',
  'pdm.lock': 'pdm',
  'pipfile.lock': 'pipfile',
  'pom.xml': 'maven',
  'gradle.lockfile': 'maven',
  'packages.lock.json': 'nuget',
  'pubspec.lock': 'pub',
  'mix.lock': 'hex',
  'mise.lock': 'mise',
  // CycloneDX SBOMs under the spec's recommended names.
  'bom.json': 'cyclonedx',
  'bom.xml': 'cyclonedx',
}

// ── API shapes ───────────────────────────────────────────────────────────────

export interface OsvVuln {
  id?: string
  aliases?: string[]
  /** CVEs a distro record (Debian, Ubuntu) is about, when `aliases` is empty. */
  upstream?: string[]
  summary?: string
  database_specific?: { severity?: string }
  severity?: Array<{ score?: string }>
  affected?: Array<{ ranges?: Array<{ events?: Array<{ fixed?: string }> }> }>
}

export interface Upgrade {
  tier: string
  max_packages: number
  cooldown_secs: number
  message: string
  url: string
}

export interface ScanResponse {
  hash: string
  count: number
  truncated?: boolean
  truncation?: { total_packages: number; scanned: number; not_scanned: number; message: string; upgrade?: Upgrade }
  tier?: string
  limits?: { max_packages: number; cooldown_secs: number; max_body_bytes: number }
  unscanned?: string[]
  outage?: boolean
  packages?: Array<{ ecosystem?: string; name?: string; version?: string; cpe?: string }>
  results: Array<{ ok: boolean; unqueryable?: boolean; vulns?: OsvVuln[] }>
}

/** Body of a refused scan: 429 (cooldown), 413 (too large), 422, 400, 401. */
export interface Refusal {
  error?: string
  message?: string
  retry_after_secs?: number
  upgrade?: Upgrade
}

// ── Severity ─────────────────────────────────────────────────────────────────

export const SEV_RANK: Record<string, number> = { critical: 4, high: 3, medium: 2, low: 1, unknown: 0 }
export const SEVERITIES = ['critical', 'high', 'medium', 'low', 'unknown'] as const
export const THRESHOLDS: Record<string, number> = {
  any: 0, low: 1, medium: 2, high: 3, critical: 4, none: Infinity, never: Infinity,
}

function bandFromCvss(score: number): string {
  if (score >= 9) return 'critical'
  if (score >= 7) return 'high'
  if (score >= 4) return 'medium'
  if (score > 0) return 'low'
  return 'unknown'
}

// CVSS v3.1 base score (specification, section 8). OSV advisories very often
// carry their severity only as a vector; without scoring it they would read as
// `unknown` and slip under a `fail-on: high` gate.
const AV: Record<string, number> = { N: 0.85, A: 0.62, L: 0.55, P: 0.2 }
const AC: Record<string, number> = { L: 0.77, H: 0.44 }
const UI: Record<string, number> = { N: 0.85, R: 0.62 }
const CIA: Record<string, number> = { H: 0.56, L: 0.22, N: 0 }
const PR_UNCHANGED: Record<string, number> = { N: 0.85, L: 0.62, H: 0.27 }
const PR_CHANGED: Record<string, number> = { N: 0.85, L: 0.68, H: 0.5 }

/** The spec's Roundup: integer arithmetic, not `Math.ceil` on one decimal. */
export function roundUp(input: number): number {
  const i = Math.round(input * 100000)
  if (i % 10000 === 0) return i / 100000
  return (Math.floor(i / 10000) + 1) / 10
}

/** CVSS v3.x base score from a vector, or undefined when it is not a complete v3 vector. */
export function baseScoreV3(vector: string): number | undefined {
  if (!/^CVSS:3\.[01]\//i.test(vector)) return undefined
  const m: Record<string, string> = {}
  for (const part of vector.split('/').slice(1)) {
    const [k, v] = part.split(':')
    if (k && v) m[k.toUpperCase()] = v.toUpperCase()
  }
  const changed = m.S === 'C'
  const [av, ac, pr, ui, c, i, a] = [AV[m.AV], AC[m.AC], (changed ? PR_CHANGED : PR_UNCHANGED)[m.PR], UI[m.UI], CIA[m.C], CIA[m.I], CIA[m.A]]
  if ([av, ac, pr, ui, c, i, a].some((x) => x === undefined) || m.S === undefined) return undefined
  const iss = 1 - (1 - c) * (1 - i) * (1 - a)
  const impact = changed ? 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15) : 6.42 * iss
  if (impact <= 0) return 0
  const exploitability = 8.22 * av * ac * pr * ui
  return roundUp(Math.min(changed ? 1.08 * (impact + exploitability) : impact + exploitability, 10))
}

/** A numeric score out of `severity[].score`: a bare number, a v3 vector, or a "vector/score" tail. */
export function scoreOf(raw: string): number | undefined {
  const text = raw.trim()
  if (text === '') return undefined
  const direct = Number(text)
  if (Number.isFinite(direct)) return direct
  const vector = baseScoreV3(text)
  if (vector !== undefined) return vector
  const tail = Number(text.split('/').pop())
  return Number.isFinite(tail) ? tail : undefined
}

/** `database_specific.severity` wins (GitHub advisories); otherwise the first scoreable CVSS entry. */
export function severityOf(v: OsvVuln): string {
  const ds = v.database_specific?.severity?.toLowerCase()
  if (ds) return ds === 'moderate' ? 'medium' : SEV_RANK[ds] !== undefined ? ds : 'unknown'
  for (const s of v.severity ?? []) {
    const num = scoreOf(s.score ?? '')
    if (num !== undefined) return bandFromCvss(num)
  }
  return 'unknown'
}

/**
 * The CVE an advisory is about, the way the server picks it: an alias first,
 * then `upstream` (Debian and Ubuntu records), then one embedded in the id
 * (`DEBIAN-CVE-2024-1234`). Falls back to the advisory id.
 */
export function cveOf(v: OsvVuln): string {
  for (const s of [...(v.aliases ?? []), ...(v.upstream ?? []), v.id ?? '']) {
    const m = /CVE-\d{4}-\d{4,}/i.exec(s)
    if (m) return m[0].toUpperCase()
  }
  return v.id ?? 'UNKNOWN'
}

/** Last `fixed` event across all affected ranges. */
export function fixedVersionOf(v: OsvVuln): string | undefined {
  let fixed: string | undefined
  for (const a of v.affected ?? []) for (const r of a.ranges ?? []) for (const e of r.events ?? []) if (e.fixed) fixed = e.fixed
  return fixed
}

// ── Findings ─────────────────────────────────────────────────────────────────

export interface Finding {
  file: string
  pkg: string
  name: string
  version: string
  cve: string
  severity: string
  /** Every advisory id merged into this finding (GHSA, RUSTSEC, ...), for the ignore list. */
  ids: string[]
  fixed?: string
  summary?: string
  /** Exploitation data, fetched only when a gate rule needs it. */
  intel?: Intel
}

/** What is known of a CVE's exploitation in the wild. */
export interface Intel {
  /** Listed in CISA KEV or the EU equivalent. */
  kev: boolean
  /** Probability of exploitation in the next 30 days, 0 to 1. */
  epss?: number
  /** Threat actors documented exploiting it; undefined when not looked up. */
  actors?: string[]
}

/** Intel out of a vuln.mlab.sh `/api/v1/cve/{id}` record and an actors.mlab.sh `/api/v1/cves/{id}/actors` body. */
export function intelOf(cve: unknown, actors?: unknown): Intel | undefined {
  if (!cve || typeof cve !== 'object' || typeof (cve as { id?: unknown }).id !== 'string') return undefined
  const c = cve as { in_kev?: unknown; in_eu_kev?: unknown; epss_score?: unknown }
  const list = (actors as { actors?: Array<{ primary_name?: unknown }> } | undefined)?.actors
  return {
    kev: c.in_kev === true || c.in_eu_kev === true,
    epss: typeof c.epss_score === 'number' && Number.isFinite(c.epss_score) ? c.epss_score : undefined,
    actors: Array.isArray(list) ? list.map(a => a.primary_name).filter((n): n is string => typeof n === 'string') : undefined,
  }
}

/**
 * Findings of one scanned file, one per (package, CVE): the same CVE often
 * arrives as several advisories (GHSA + RUSTSEC ...), which are merged keeping
 * the worst severity. Packages the server could not scan go to `unresolved`.
 */
export function findingsOf(data: ScanResponse, file: string): { findings: Finding[]; unresolved: string[] } {
  const findings: Finding[] = []
  const unresolved: string[] = []
  data.results.forEach((r, i) => {
    const p = data.packages?.[i]
    const name = p?.name ?? `#${i}`
    const version = p?.version ?? ''
    const pkg = p?.name ? `${p.name}@${version}` : `#${i}`
    if (!r.ok) { unresolved.push(pkg); return }
    const byCve = new Map<string, Finding>()
    for (const v of r.vulns ?? []) {
      const cve = cveOf(v)
      const severity = severityOf(v)
      const ids = [v.id ?? '', ...(v.aliases ?? []), ...(v.upstream ?? [])].filter(Boolean)
      const f = byCve.get(cve)
      if (!f) {
        byCve.set(cve, { file, pkg, name, version, cve, severity, ids, fixed: fixedVersionOf(v), summary: v.summary })
        continue
      }
      if (SEV_RANK[severity] > SEV_RANK[f.severity]) f.severity = severity
      f.fixed ??= fixedVersionOf(v)
      f.summary ??= v.summary
      for (const id of ids) if (!f.ids.includes(id)) f.ids.push(id)
    }
    findings.push(...byCve.values())
  })
  return { findings, unresolved }
}

/** True when the finding (or any of its aliases) is in the ignore set (uppercased ids). */
export function isIgnored(f: Finding, ignored: Set<string>): boolean {
  return [f.cve, ...f.ids].some((id) => ignored.has(id.toUpperCase()))
}

// ── Gate ─────────────────────────────────────────────────────────────────────
// A rule is a string from `.mlab/vuln.yml` (`block:` / `warn:` lists) or built
// from the `fail-on` inputs. A `block` rule that fires fails the check, a
// `warn` rule only reports.

export type GateAction = 'block' | 'warn'

export interface Rule {
  raw: string
  kind: 'severity' | 'unscanned' | 'incomplete' | 'kev' | 'epss' | 'actor' | 'score'
  value?: number
}

export interface GateInput {
  findings: Finding[]
  /** Lockfiles that could not be scanned at all. */
  unscannedFiles: number
  /** Some package of a scanned lockfile was not checked (limit, unscannable entry, outage). */
  partial: boolean
}

export interface GateHit {
  rule: string
  action: GateAction
  reason: string
}

/** Parse one rule, or throw on a typo: a rule silently ignored is a gate silently open. */
export function parseRule(raw: string): Rule {
  const s = raw.trim().toLowerCase().replace(/\s+/g, '')
  const sev = /^severity>=(\w+)$/.exec(s)
  if (sev && THRESHOLDS[sev[1]] !== undefined && THRESHOLDS[sev[1]] !== Infinity) return { raw, kind: 'severity', value: THRESHOLDS[sev[1]] }
  const epss = /^epss>=(\d*\.?\d+)$/.exec(s)
  if (epss && Number(epss[1]) <= 1) return { raw, kind: 'epss', value: Number(epss[1]) }
  const score = /^score<(\d+)$/.exec(s)
  if (score && Number(score[1]) <= 100) return { raw, kind: 'score', value: Number(score[1]) }
  if (s === 'unscanned' || s === 'incomplete' || s === 'kev' || s === 'actor') return { raw, kind: s }
  throw new Error(`Unknown gate rule '${raw}'. Expected severity>=<any|low|medium|high|critical>, kev, epss>=<0..1>, actor, score<<0..100>, unscanned or incomplete.`)
}

/** Which lookups the rules need: CVE intel (KEV, EPSS) and threat actors. */
export function intelNeeded(rules: Record<GateAction, Rule[]>): { cve: boolean; actors: boolean } {
  const kinds = new Set([...rules.block, ...rules.warn].map(r => r.kind))
  return { cve: kinds.has('kev') || kinds.has('epss') || kinds.has('actor'), actors: kinds.has('actor') }
}

const FINDING_TEST: Partial<Record<Rule['kind'], (f: Finding, r: Rule) => boolean>> = {
  severity: (f, r) => SEV_RANK[f.severity] >= r.value!,
  kev: f => f.intel?.kev === true,
  epss: (f, r) => (f.intel?.epss ?? -1) >= r.value!,
  actor: f => (f.intel?.actors?.length ?? 0) > 0,
}

function reasonFor(r: Rule, input: GateInput): string | undefined {
  const test = FINDING_TEST[r.kind]
  if (test) {
    const matched = input.findings.filter(f => test(f, r))
    return matched.length ? `${matched.length} finding(s) match ${r.raw}: ${[...new Set(matched.map(f => f.cve))].slice(0, 5).join(', ')}` : undefined
  }
  switch (r.kind) {
    case 'unscanned':
      return input.unscannedFiles ? `${input.unscannedFiles} lockfile(s) could not be scanned` : undefined
    case 'incomplete':
      return input.partial ? 'the scan did not cover every package' : undefined
    case 'score': {
      const score = scoreFor(input.findings)
      return score < r.value! ? `the score is ${score}/100` : undefined
    }
    default:
      return undefined
  }
}

/** Every rule that fires, block rules first. */
export function evaluateGate(rules: Record<GateAction, Rule[]>, input: GateInput): GateHit[] {
  const hits: GateHit[] = []
  for (const action of ['block', 'warn'] as const) {
    for (const r of rules[action]) {
      const reason = reasonFor(r, input)
      if (reason) hits.push({ rule: r.raw, action, reason })
    }
  }
  return hits
}

/**
 * The rules of a run: the lists of `.mlab/vuln.yml` when it has any, else the
 * `fail-on` inputs. A lockfile that could not be scanned blocks unless a list
 * names `unscanned` itself.
 */
export function gateRules(
  yml: { block?: string[]; warn?: string[] },
  failOn: string,
  failOnIncomplete: boolean,
): Record<GateAction, Rule[]> {
  let block: string[]
  let warn: string[]
  if (yml.block || yml.warn) {
    block = yml.block ?? []
    warn = yml.warn ?? []
  } else {
    block = [...(THRESHOLDS[failOn] === Infinity ? [] : [`severity>=${failOn}`]), ...(failOnIncomplete ? ['incomplete'] : [])]
    warn = []
  }
  const rules = { block: block.map(parseRule), warn: warn.map(parseRule) }
  if (![...rules.block, ...rules.warn].some(r => r.kind === 'unscanned')) rules.block.push(parseRule('unscanned'))
  return rules
}

// ── Score and badge ──────────────────────────────────────────────────────────

// ponytail: a flat penalty per finding, worst bands and KEV weigh most. Upgrade
// to the inkdex score once it covers lockfiles.
const PENALTY: Record<string, number> = { critical: 20, high: 10, medium: 4, low: 1, unknown: 2 }
const KEV_PENALTY = 20

/** 100 with no finding, down to 0. */
export function scoreFor(findings: Finding[]): number {
  const penalty = findings.reduce((n, f) => n + PENALTY[f.severity] + (f.intel?.kev ? KEV_PENALTY : 0), 0)
  return Math.max(0, 100 - penalty)
}

function badgeColor(score: number): string {
  if (score >= 90) return '#4c1'
  if (score >= 70) return '#97ca00'
  if (score >= 50) return '#dfb317'
  if (score >= 30) return '#fe7d37'
  return '#e05d44'
}

const xmlEscape = (s: string) => s.replace(/[<>&"]/g, c => ({ '<': '&lt;', '>': '&gt;', '&': '&amp;', '"': '&quot;' })[c]!)

/** A shields.io "flat" badge. Text width is estimated (7 px a character at 11 px Verdana), close enough for short labels. */
export function badgeSvg(label: string, message: string, color: string): string {
  const lw = label.length * 7 + 10
  const mw = message.length * 7 + 10
  const w = lw + mw
  const [l, m] = [xmlEscape(label), xmlEscape(message)]
  return `<svg xmlns="http://www.w3.org/2000/svg" width="${w}" height="20" role="img" aria-label="${l}: ${m}"><title>${l}: ${m}</title>`
    + `<linearGradient id="s" x2="0" y2="100%"><stop offset="0" stop-color="#bbb" stop-opacity=".1"/><stop offset="1" stop-opacity=".1"/></linearGradient>`
    + `<clipPath id="r"><rect width="${w}" height="20" rx="3" fill="#fff"/></clipPath>`
    + `<g clip-path="url(#r)"><rect width="${lw}" height="20" fill="#555"/><rect x="${lw}" width="${mw}" height="20" fill="${color}"/><rect width="${w}" height="20" fill="url(#s)"/></g>`
    + `<g fill="#fff" text-anchor="middle" font-family="Verdana,Geneva,DejaVu Sans,sans-serif" font-size="11">`
    + `<text x="${lw / 2}" y="14">${l}</text><text x="${lw + mw / 2}" y="14">${m}</text></g></svg>\n`
}

/** The badge of a run: the score, or `incomplete` in grey when the scan did not cover everything. */
export function scoreBadge(findings: Finding[], incomplete: boolean, label = 'mlab vulns'): string {
  if (incomplete) return badgeSvg(label, 'incomplete', '#9f9f9f')
  const score = scoreFor(findings)
  return badgeSvg(label, `${score}/100`, badgeColor(score))
}

// ── Attestation ──────────────────────────────────────────────────────────────

export const VULN_PREDICATE_TYPE = 'https://in-toto.io/attestation/vulns/v0.1'

/**
 * The scan as an in-toto vulnerability predicate, for `actions/attest` to sign
 * (Sigstore) and bind to an artifact and commit. Signing stays with GitHub:
 * this only states what was found.
 */
export function vulnPredicate(findings: Finding[], startedOn: Date, finishedOn: Date): object {
  return {
    scanner: {
      uri: 'https://vuln.mlab.sh',
      result: findings.map(f => ({
        id: f.cve,
        severity: [{ method: 'mlab', score: f.severity }],
        annotations: [{ package: f.pkg, lockfile: f.file, ...(f.fixed ? { fixed: f.fixed } : {}), ...(f.intel?.kev ? { kev: true } : {}) }],
      })),
    },
    metadata: { scanStartedOn: startedOn.toISOString(), scanFinishedOn: finishedOn.toISOString() },
  }
}

// ── SARIF ────────────────────────────────────────────────────────────────────

/** `security-severity` GitHub sorts alerts by: the middle of each CVSS band. */
const SECURITY_SEVERITY: Record<string, string> = { critical: '9.5', high: '8.0', medium: '5.5', low: '2.0' }
const SARIF_LEVEL: Record<string, string> = { critical: 'error', high: 'error', medium: 'warning', low: 'note', unknown: 'note' }

export function advisoryUrl(id: string): string {
  return /^CVE-/.test(id) ? `https://vuln.mlab.sh/cve/${id}` : `https://osv.dev/vulnerability/${encodeURIComponent(id)}`
}

/**
 * A SARIF 2.1.0 log for GitHub Code Scanning: one rule per advisory, one result
 * per finding on the line that declares the package. The fingerprint is the
 * package and advisory, so an alert survives the lockfile moving lines.
 */
export function toSarif(findings: Finding[], lineOf: (f: Finding) => number): object {
  const rules = new Map<string, object>()
  for (const f of findings) {
    if (rules.has(f.cve)) continue
    rules.set(f.cve, {
      id: f.cve,
      shortDescription: { text: f.summary ?? f.cve },
      helpUri: advisoryUrl(f.cve),
      properties: { tags: ['security', 'dependency'], ...(SECURITY_SEVERITY[f.severity] ? { 'security-severity': SECURITY_SEVERITY[f.severity] } : {}) },
    })
  }
  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [{
      tool: { driver: { name: 'vuln.mlab.sh', informationUri: 'https://vuln.mlab.sh', rules: [...rules.values()] } },
      results: findings.map(f => ({
        ruleId: f.cve,
        level: SARIF_LEVEL[f.severity],
        message: { text: `${f.pkg} is affected by ${f.cve} (${f.severity})${f.fixed ? `, fixed in ${f.fixed}` : ''}.` },
        locations: [{ physicalLocation: { artifactLocation: { uri: f.file.replace(/\\/g, '/') }, region: { startLine: lineOf(f) } } }],
        partialFingerprints: { 'mlabFinding/v1': `${f.file}|${f.pkg}|${f.cve}` },
      })),
    }],
  }
}

// ── SBOM monitoring ──────────────────────────────────────────────────────────

/**
 * The branch to monitor when this run is a push to the repository's default
 * branch, else why not: monitoring follows what ships, not every PR.
 */
export function monitorBranch(
  env: { GITHUB_EVENT_NAME?: string; GITHUB_REF?: string },
  event: { repository?: { default_branch?: string } } | undefined,
): { branch?: string; skip?: string } {
  const def = event?.repository?.default_branch
  if (env.GITHUB_EVENT_NAME !== 'push') return { skip: `the event is '${env.GITHUB_EVENT_NAME ?? 'unknown'}', not a push` }
  if (!def) return { skip: 'the default branch is unknown' }
  if (env.GITHUB_REF !== `refs/heads/${def}`) return { skip: `${env.GITHUB_REF} is not the default branch (${def})` }
  return { branch: def }
}

/** Where mlab fetches the lockfile from on each rescan: the tip of the branch, not this commit. */
export function rawUrl(repo: string, branch: string, repoPath: string): string {
  const p = repoPath.replace(/\\/g, '/').split('/').map(encodeURIComponent).join('/')
  return `https://raw.githubusercontent.com/${repo}/${encodeURIComponent(branch)}/${p}`
}

// ── Client identification ────────────────────────────────────────────────────
// The format is shared by every mlab client: vuln.mlab.sh, docs/client-telemetry.md.

/** Inputs reported in `opts` when set, in the order of action.yml. Joined, they must fit the 160 characters of `opts`. */
export const REPORTED_OPTIONS = [
  'fail-on-incomplete', 'soft-fail', 'sarif-file', 'upload-sarif', 'monitor', 'badge-file', 'attestation-predicate', 'pr-comment',
]
const OS: Record<string, string> = { darwin: 'darwin', linux: 'linux', win32: 'windows' }

/** True for the `MLAB_TELEMETRY` and `telemetry` values that turn the usage stats off. */
export function isOff(value: string | undefined): boolean {
  return /^(0|false|off|no)$/i.test(value?.trim() ?? '')
}

/** The `X-Mlab-Client` value. An unknown field is left out. */
export function clientStats(platform: string, repoPrivate: unknown, options: string[]): string {
  const fields: Record<string, string | undefined> = {
    v: '1',
    host: 'github-actions',
    os: OS[platform],
    trigger: 'ci',
    repo: typeof repoPrivate === 'boolean' ? (repoPrivate ? 'private' : 'public') : undefined,
    opts: options.join(','),
  }
  return Object.entries(fields)
    .filter(([, v]) => v)
    .map(([k, v]) => `${k}=${v!.replace(/[^A-Za-z0-9._/+,-]/g, '-').slice(0, k === 'opts' ? 160 : 64)}`)
    .join('; ')
}

/** What identifies the Action to `url`: a User-Agent on mlab hosts, the usage stats on vuln.mlab.sh only. */
export function clientHeaders(url: string | URL, version: string, stats: string | undefined): Record<string, string> {
  const host = new URL(url).hostname
  if (host !== 'mlab.sh' && !host.endsWith('.mlab.sh')) return {}
  return { 'User-Agent': `mlab-scan-action/${version}`, ...(stats && host === 'vuln.mlab.sh' ? { 'X-Mlab-Client': stats } : {}) }
}

// ── Refusals ─────────────────────────────────────────────────────────────────

export type RefusalKind = 'cooldown' | 'too-large' | 'auth' | 'unparseable' | 'http'

// Plain fields, not constructor parameter properties: Node's type stripping
// (which runs the tests) does not support those.
export class ScanRefused extends Error {
  readonly kind: RefusalKind
  /** Seconds to wait, for a cooldown. */
  readonly retryAfter?: number
  readonly upgrade?: Upgrade

  constructor(message: string, kind: RefusalKind, retryAfter?: number, upgrade?: Upgrade) {
    super(message)
    this.name = 'ScanRefused'
    this.kind = kind
    this.retryAfter = retryAfter
    this.upgrade = upgrade
  }
}

/** The error for a refused scan, in the server's own words plus what the next tier unlocks. */
export function errorFor(status: number, body: Refusal | undefined, retryHeader: string | null, file: string): ScanRefused {
  const b = body ?? {}
  const withUpgrade = (msg: string) => (b.upgrade ? `${msg} ${b.upgrade.message}` : msg)
  switch (status) {
    case 401:
      return new ScanRefused('Invalid or revoked API token (401). Check the `token` input.', 'auth')
    case 429: {
      const retry = b.retry_after_secs ?? (retryHeader !== null && Number.isFinite(Number(retryHeader)) ? Number(retryHeader) : undefined)
      return new ScanRefused(
        withUpgrade(b.message ?? `Too many scans (429).${retry !== undefined ? ` Retry in ${retry} s.` : ''}`),
        'cooldown', retry, b.upgrade,
      )
    }
    case 413:
      return new ScanRefused(withUpgrade(b.message ?? `${file} is too large to scan (413).`), 'too-large', undefined, b.upgrade)
    case 422:
      return new ScanRefused(`No dependencies parsed from ${file} (422): try the \`format\` input.`, 'unparseable')
    default:
      return new ScanRefused(`Scan failed for ${file}: HTTP ${status}${b.message ? `: ${b.message}` : '.'}`, 'http')
  }
}

// ── Where a package is declared ──────────────────────────────────────────────

function escapeRe(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
}

/**
 * 1-based line where `name` is declared in a lockfile, for annotations that
 * land on the diff. Formats differ too much for a parser each, so this uses
 * what they share: the name on a line, near its version. A line with the
 * version close by wins, then the first whole-token mention outside comments,
 * then line 1. A Maven `group:artifact` is looked up by its artifact, which is
 * how a pom.xml spells it.
 */
export function locateLine(text: string, name: string, version: string): number {
  const lines = text.split(/\r?\n/)
  const token = new RegExp(`(?:^|[^A-Za-z0-9_.\\-/@])${escapeRe(name)}(?:[^A-Za-z0-9_.\\-]|$)`)
  let fallback = -1
  for (let i = 0; i < lines.length; i++) {
    const t = lines[i].trimStart()
    if (t.startsWith('#') || t.startsWith('//') || !token.test(lines[i])) continue
    if (version && lines.slice(i, i + 3).join('\n').includes(version)) return i + 1
    if (fallback === -1) fallback = i
  }
  if (fallback !== -1) return fallback + 1
  const colon = name.lastIndexOf(':')
  if (colon > 0) return locateLine(text, name.slice(colon + 1), version)
  return 1
}
