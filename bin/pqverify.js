#!/usr/bin/env node
import { link, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { basename, dirname, join, resolve } from 'node:path'
import { parseArgs } from 'node:util'
import { planMigration, planNginxTlsUpgrade } from '../src/index.js'
import { createReport, formatMarkdownReport, scanProject, verifyTls } from '../src/node.js'

const help = `Usage
  pqverify run [directory] [--tls host] [--output file] [--json]
  pqverify run --manifest audit-manifest.json [--output file] [--json]
  pqverify audit [directory] [--json] [--fail-on-classical]
  pqverify report [directory] [--tls host] [--json]
  pqverify tls <host> [--port 443] [--server-name name] [--ca-file file]
                     [--openssl path] [--timeout-ms 5000] [--require-pqc] [--json]
  pqverify nginx <config> [--output new-config] [--json]
`

const common = { json: { type: 'boolean' }, help: { type: 'boolean', short: 'h' } }
const reportOptions = { ...common, manifest: { type: 'string' }, tls: { type: 'string', multiple: true }, output: { type: 'string' } }
const options = {
  run: reportOptions,
  audit: { ...common, 'fail-on-classical': { type: 'boolean' } },
  report: reportOptions,
  tls: {
    ...common, port: { type: 'string' }, 'server-name': { type: 'string' }, 'ca-file': { type: 'string' },
    openssl: { type: 'string' }, 'timeout-ms': { type: 'string' }, 'require-pqc': { type: 'boolean' },
  },
  nginx: { ...common, output: { type: 'string' } },
}

function showJson(data) {
  process.stdout.write(`${JSON.stringify(data, null, 2)}\n`)
}

function integer(value, option) {
  if (value === undefined) return undefined
  if (!/^\d+$/.test(value)) throw new Error(`${option} must be a positive integer`)
  return Number(value)
}

async function writeNewFile(path, source) {
  const destination = resolve(path)
  const temporary = await mkdtemp(join(dirname(destination), '.pqverify-'))
  try {
    const draft = join(temporary, 'output')
    await writeFile(draft, source, { mode: 0o600 })
    await link(draft, destination)
  } finally {
    await rm(temporary, { recursive: true, force: true })
  }
}

async function readManifest(path, optional = false) {
  let source
  try {
    source = await readFile(path, 'utf8')
  } catch (error) {
    if (optional && error.code === 'ENOENT') return undefined
    throw error
  }
  const manifest = JSON.parse(source)
  if (!manifest || typeof manifest !== 'object' || Array.isArray(manifest)) throw new TypeError('report manifest must be an object')
  return manifest
}

async function reportInput(command, values, input) {
  if (values.manifest !== undefined) {
    if (input !== undefined || values.tls?.length) throw new Error('--manifest cannot be combined with a directory or --tls')
    const path = resolve(values.manifest)
    return { manifest: await readManifest(path), baseDirectory: dirname(path) }
  }
  const baseDirectory = resolve(input ?? '.')
  const project = { name: basename(baseDirectory) || baseDirectory, directory: '.' }
  const tls = (values.tls ?? []).map((host) => ({ name: host, host }))
  const manifest = command === 'run' ? await readManifest(join(baseDirectory, 'pqverify.json'), true) : undefined
  if (!manifest) return { manifest: { projects: [project], tls }, baseDirectory }
  if (manifest.tls !== undefined && !Array.isArray(manifest.tls)) throw new TypeError('tls must be an array')
  if (manifest.tls?.some((entry) => entry?.options?.opensslPath !== undefined)) {
    throw new Error('Use --manifest pqverify.json to run a configuration with a custom OpenSSL executable')
  }
  return {
    manifest: { ...manifest, projects: manifest.projects === undefined ? [project] : manifest.projects, tls: [...(manifest.tls ?? []), ...tls] },
    baseDirectory,
  }
}

async function runReport(command, values, input) {
  const { manifest, baseDirectory } = await reportInput(command, values, input)
  const report = await createReport(manifest, { baseDirectory })
  const content = values.json ? `${JSON.stringify(report, null, 2)}\n` : formatMarkdownReport(report)
  if (values.output === undefined) process.stdout.write(content)
  else {
    await writeNewFile(values.output, content)
    console.error(`Wrote ${JSON.stringify(resolve(values.output))}`)
  }
  const { errors, inconclusiveTls, unreadableFiles } = report.coverage
  return errors || inconclusiveTls || unreadableFiles ? 2 : 0
}

async function main([command, ...args]) {
  if (!command || command === '--help' || command === '-h') {
    console.log(help)
    return 0
  }
  if (!Object.hasOwn(options, command)) throw new Error(`Unknown command ${JSON.stringify(command)}`)
  const { values, positionals } = parseArgs({ args, options: options[command], allowPositionals: true })
  if (values.help) {
    console.log(help)
    return 0
  }
  if (positionals.length > 1 || (!['audit', 'report', 'run'].includes(command) && !positionals.length)) throw new Error(help.trimEnd())
  const [input] = positionals
  if (command === 'audit') {
    const report = await scanProject(input)
    const migrationPlan = planMigration(report)
    if (values.json) showJson({ ...report, migrationPlan })
    else {
      console.log(`Scanned ${report.filesScanned} files. ${report.filesSkipped} eligible files skipped. ${report.coverage.symlinksSkipped} symlinks skipped.`)
      console.log(Object.entries(report.counts).map(([status, count]) => `${count} ${status}`).join(' · '))
      for (const item of report.findings) console.log(`${JSON.stringify(item.location.path)}:${item.location.line} ${item.status} ${item.algorithm} (${item.id})`)
      for (const path of report.coverage.unreadableFiles) console.error(`Could not read ${JSON.stringify(path)}`)
      for (const item of migrationPlan) console.log(`\n${item.title}\n${item.steps.map(step => `  - ${step}`).join('\n')}\n  Verify: ${item.verify}\n  Rollback: ${item.rollback}`)
    }
    if (values['fail-on-classical'] && report.coverage.unreadableFiles.length) return 2
    return values['fail-on-classical'] && (report.counts.classical || report.counts['legacy-hybrid']) ? 1 : 0
  }
  if (command === 'run' || command === 'report') return runReport(command, values, input)
  if (command === 'tls') {
    const report = await verifyTls(input, {
      port: integer(values.port, '--port'), serverName: values['server-name'], caFile: values['ca-file'],
      opensslPath: values.openssl, timeoutMs: integer(values['timeout-ms'], '--timeout-ms'),
    })
    if (values.json) showJson(report)
    else {
      console.log(`${report.endpoint.peerName} (${report.endpoint.host} port ${report.endpoint.port}) · ${report.keyAgreement}`)
      for (const [name, probe] of [['Default', report.preferred], ['Hybrid only', report.hybridOnly], ['Classical only', report.classicalOnly]]) {
        const details = probe.status === 'verified'
          ? `${probe.protocol ?? 'Unknown protocol'}, group ${probe.group ?? 'unknown'}, handshake signature ${probe.signature ?? 'unknown'} (${probe.signatureStatus})`
          : probe.status
        console.log(`${name}: ${details}`)
      }
    }
    if ([report.preferred, report.hybridOnly, report.classicalOnly].every(({ status }) => status !== 'verified')) return 2
    return values['require-pqc'] && !report.keyAgreement.endsWith('-preferred') ? 1 : 0
  }
  const source = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(await readFile(input))
  const { updatedText, ...plan } = planNginxTlsUpgrade(source)
  const output = values.output && updatedText ? resolve(values.output) : undefined
  if (output) await writeNewFile(output, updatedText)
  if (values.json) showJson({ ...plan, output })
  else {
    if (plan.status === 'update') console.log(`Line ${plan.line}\n- ${plan.before}\n+ ${plan.after}`)
    else if (plan.status === 'already-configured') console.log(`Line ${plan.line} already prefers a hybrid group: ${plan.groups}`)
    else console.log(plan.reason)
    if (output) console.log(`Wrote ${JSON.stringify(output)}`)
    for (const item of plan.prerequisites) console.log(`  - ${item}`)
  }
  return plan.status === 'manual' ? 1 : 0
}

try {
  process.exitCode = await main(process.argv.slice(2))
} catch (error) {
  console.error(`pqverify: ${error.message}`)
  process.exitCode = 2
}
