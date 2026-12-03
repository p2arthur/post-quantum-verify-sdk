import { readFile } from 'node:fs/promises'
import { resolve } from 'node:path'
import { classifySshGroup } from './algorithms.js'
import { planMigration } from './migrations.js'
import { scanProject } from './scan-project.js'
import { assessTlsKeyAgreement, verifyTls } from './tls.js'

const cryptoStatuses = ['classical', 'review', 'hybrid', 'legacy-hybrid', 'post-quantum', 'symmetric']
const probeStatuses = ['verified', 'timed-out', 'certificate-error', 'client-error', 'failed']
const algorithmStatuses = ['classical', 'hybrid', 'post-quantum', 'unknown']
const count = (value) => Number.isSafeInteger(value) && value >= 0
const optionalString = (value) => value == null || typeof value === 'string'
const cryptoUses = ['signature', 'mac', 'encryption', 'key-establishment', 'public-key', 'hash-or-mac', 'wallet', 'authentication']
const priorities = ['high', 'medium', 'review', 'info']

function nonEmpty(value, label) {
  if (typeof value !== 'string' || !value.trim()) throw new TypeError(`${label} must be a non-empty string`)
  return value.trim()
}

function select(entry, keys) {
  const supplied = keys.filter((key) => entry[key] !== undefined)
  if (supplied.length !== 1) throw new TypeError(`provide exactly one of ${keys.join(', ')}`)
  return supplied[0]
}

function records(values = [], label) {
  if (!Array.isArray(values)) throw new TypeError(`${label} must be an array`)
  return values
}

function toText(value, label) {
  return value == null ? undefined : nonEmpty(value, label)
}

async function loadJson(base, path) {
  const name = nonEmpty(path, 'evidence file')
  return JSON.parse(await readFile(resolve(base, name), 'utf8'))
}

function isFinding(finding) {
  return typeof finding?.id === 'string' && cryptoStatuses.includes(finding.status)
    && cryptoUses.includes(finding.use) && priorities.includes(finding.priority)
    && typeof finding.algorithm === 'string' && optionalString(finding.migration)
    && typeof finding.location?.path === 'string' && count(finding.location.line) && finding.location.line > 0
}

function checkInventory(input) {
  const valid = input?.schemaVersion === 1 && count(input.filesScanned) && count(input.filesSkipped)
    && cryptoStatuses.every((status) => count(input.counts?.[status]))
    && Array.isArray(input.findings) && input.findings.every(isFinding)
  if (!valid) throw new TypeError('invalid v1 inventory evidence')
  const actualCounts = Object.fromEntries(cryptoStatuses.map((status) => [status, 0]))
  for (const finding of input.findings) actualCounts[finding.status] += 1
  if (cryptoStatuses.some((status) => actualCounts[status] !== input.counts[status])) {
    throw new TypeError('inventory counts do not match the findings')
  }
  if (input.coverage !== undefined && (!count(input.coverage?.symlinksSkipped)
      || !Array.isArray(input.coverage.unreadableFiles) || input.coverage.unreadableFiles.some((path) => typeof path !== 'string'))) {
    throw new TypeError('invalid project scan coverage')
  }
  return {
    schemaVersion: 1, filesScanned: input.filesScanned, filesSkipped: input.filesSkipped, counts: actualCounts,
    findings: input.findings.map(({ id, use, status, priority, algorithm, migration, location }) =>
      ({ id, use, status, priority, algorithm, migration, location: { path: location.path, line: location.line } })),
    ...(input.coverage && { coverage: {
      symlinksSkipped: input.coverage.symlinksSkipped, unreadableFiles: [...input.coverage.unreadableFiles],
    } }),
  }
}

function checkTls(input) {
  const valid = input?.schemaVersion === 1 && typeof input.endpoint?.host === 'string'
    && typeof input.endpoint.peerName === 'string' && count(input.endpoint.port) && input.endpoint.port > 0
    && input.endpoint.port <= 65535 && typeof input.openssl === 'string'
    && [input.preferred, input.hybridOnly, input.classicalOnly].every((probe) => probeStatuses.includes(probe?.status)
      && optionalString(probe.protocol) && optionalString(probe.cipher) && optionalString(probe.group) && optionalString(probe.signature)
      && (algorithmStatuses.includes(probe.groupStatus) || probe.groupStatus === 'legacy-hybrid')
      && algorithmStatuses.includes(probe.signatureStatus))
  if (!valid) throw new TypeError('invalid v1 TLS evidence')
  const { endpoint, openssl, keyAgreement, preferred, hybridOnly, classicalOnly } = input
  if (keyAgreement !== assessTlsKeyAgreement(preferred, hybridOnly, classicalOnly)) throw new TypeError('TLS assessment does not match probe evidence')
  const record = ({ status, protocol, cipher, group, groupStatus, signature, signatureStatus }) =>
    ({ status, protocol, cipher, group, groupStatus, signature, signatureStatus })
  return {
    schemaVersion: 1, endpoint: { host: endpoint.host, port: endpoint.port, peerName: endpoint.peerName }, openssl, keyAgreement,
    preferred: record(preferred), hybridOnly: record(hybridOnly), classicalOnly: record(classicalOnly),
  }
}

async function collect(entries, label, collectOne) {
  const results = []
  for (const [index, entry] of records(entries, label).entries()) {
    let name = `${label} ${index + 1}`
    try {
      name = nonEmpty(entry?.name, `${label} name`)
      const note = toText(entry.note, 'note')
      const observedAt = toText(entry.observedAt, 'observedAt')
      results.push({ name, note, observedAt, status: 'complete', ...await collectOne(entry) })
    } catch (error) {
      results.push({ name, status: 'error', error: error.message })
    }
  }
  return results
}

async function getProject(entry, base) {
  const revision = toText(entry.revision, 'revision')
  const kind = select(entry, ['directory', 'inventoryFile', 'inventory'])
  const input = kind === 'directory' ? await scanProject(resolve(base, nonEmpty(entry.directory, 'directory')), entry.options)
    : kind === 'inventoryFile' ? await loadJson(base, entry.inventoryFile) : entry.inventory
  const inventory = checkInventory(input)
  return { evidence: kind === 'directory' ? 'source scan' : 'saved inventory', revision, inventory, migrations: planMigration(inventory) }
}

async function getTls(entry, base) {
  const kind = select(entry, ['host', 'resultFile', 'result'])
  let input
  if (kind === 'host') {
    const options = { ...entry.options }
    if (options.caFile !== undefined) options.caFile = resolve(base, nonEmpty(options.caFile, 'caFile'))
    if (typeof options.opensslPath === 'string' && /[/\\]/.test(options.opensslPath)) options.opensslPath = resolve(base, options.opensslPath)
    input = await verifyTls(nonEmpty(entry.host, 'TLS host'), options)
  } else {
    input = kind === 'resultFile' ? await loadJson(base, entry.resultFile) : entry.result
  }
  return { evidence: kind === 'host' ? 'live TLS probe' : 'saved TLS result', result: checkTls(input) }
}

function getSsh(entry) {
  const host = nonEmpty(entry.host, 'SSH host')
  const defaultKex = toText(entry.defaultKex, 'defaultKex')
  const hybridOnlyKex = toText(entry.hybridOnlyKex, 'hybridOnlyKex')
  return {
    evidence: 'supplied SSH observation', host,
    defaultKex, hybridOnlyKex,
    hostKey: toText(entry.hostKey, 'hostKey'),
    defaultKexStatus: classifySshGroup(defaultKex),
    hybridOnlyKexStatus: classifySshGroup(hybridOnlyKex),
  }
}

function actionsFor(projects, tls, ssh) {
  const actions = []
  for (const item of tls) {
    if (item.status === 'error' || item.result.keyAgreement === 'inconclusive') continue
    const { keyAgreement, preferred, classicalOnly } = item.result
    if (['classical-observed', 'hybrid-available'].includes(keyAgreement)) {
      actions.push({ title: 'Enable or prefer hybrid TLS key exchange', target: item.name,
        evidence: preferred.group ? `The default handshake negotiated ${preferred.group}.`
          : classicalOnly.group ? `The classical-only check negotiated ${classicalOnly.group}.` : 'The probe recorded classical key exchange.',
        verify: 'Stage an ML-KEM-capable TLS stack, then repeat the default and hybrid-only probes on this connection. Test the classical fallback if required.' })
    }
  }
  const widths = new Map()
  for (const item of projects) {
    if (item.status === 'error') continue
    const width = item.inventory.findings.find((finding) => finding.id === 'signature-size-assumption')
    if (!width) continue
    const location = `${width.location.path}:${width.location.line}`
    const targets = widths.get(location) ?? []
    targets.push(item.name)
    widths.set(location, targets)
  }
  for (const [evidence, targets] of widths) {
    actions.push({ title: 'Version the signature format and test larger signatures', target: targets.join(', '),
      evidence: `Fixed signature width at ${evidence}.`,
      verify: 'Stage verifiers before changing the signer. Exercise old and new envelopes, tampering, expiry where applicable, and transport size limits.' })
  }
  const sshPolicies = new Map()
  for (const item of ssh) {
    if (item.status === 'error' || item.defaultKexStatus !== 'classical' || item.hybridOnlyKexStatus !== 'hybrid') continue
    const evidence = `Default KEX used ${item.defaultKex}. A hybrid-only offer negotiated ${item.hybridOnlyKex}.`
    const targets = sshPolicies.get(evidence) ?? []
    targets.push(item.name)
    sshPolicies.set(evidence, targets)
  }
  for (const [evidence, targets] of sshPolicies) {
    actions.push({ title: 'Review SSH client key exchange order', target: targets.join(', '), evidence,
      verify: 'Repeat the authorized connection with the effective client policy. Check the negotiated key exchange and the separate host key algorithm.' })
  }
  const classicalAuth = tls.filter((item) => item.status === 'complete' && item.result.preferred.signatureStatus === 'classical')
  if (classicalAuth.length) {
    actions.push({ title: 'Plan post-quantum TLS authentication', target: classicalAuth.map((item) => item.name).join(', '),
      evidence: 'The default TLS handshake used a classical signature.',
      verify: 'Confirm certificate authority and client support. Test server authentication and certificate trust independently from key exchange.' })
  }
  return actions
}

export async function createReport(manifest, { baseDirectory = '.' } = {}) {
  if (!manifest || typeof manifest !== 'object' || Array.isArray(manifest)) throw new TypeError('report manifest must be an object')
  const title = nonEmpty(manifest.title ?? 'Post-quantum cryptography report', 'title')
  const { timeZone = 'UTC' } = manifest
  const displayTimeZone = nonEmpty(timeZone, 'timeZone')
  new Intl.DateTimeFormat('en', { timeZone: displayTimeZone })
  const notes = records(manifest.notes, 'notes').map((note) => nonEmpty(note, 'note'))
  const base = resolve(baseDirectory)
  const [projects, tls, ssh] = await Promise.all([
    collect(manifest.projects, 'Project', (entry) => getProject(entry, base)),
    collect(manifest.tls, 'TLS target', (entry) => getTls(entry, base)),
    collect(manifest.ssh, 'SSH target', getSsh),
  ])
  if (!projects.length && !tls.length && !ssh.length) throw new TypeError('provide at least one project or connection')
  const checks = [...projects, ...tls, ...ssh]
  const errors = checks.filter((item) => item.status === 'error').length
  const inconclusiveTls = tls.filter((item) => item.status === 'complete' && item.result.keyAgreement === 'inconclusive').length
  const unreadableFiles = projects.reduce((total, item) => total + (item.inventory?.coverage?.unreadableFiles.length ?? 0), 0)
  return {
    schemaVersion: 1, title, generatedAt: new Date().toISOString(), timeZone: displayTimeZone,
    projects, tls, ssh, actions: actionsFor(projects, tls, ssh), notes,
    coverage: { errors, inconclusiveTls, unreadableFiles },
  }
}
