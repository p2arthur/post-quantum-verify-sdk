import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { promisify } from 'node:util'
import { inspectSources } from '../src/index.js'
import { createReport, formatMarkdownReport } from '../src/node.js'

const run = promisify(execFile)

const legacy = {
  status: 'verified', protocol: 'TLSv1.3', cipher: 'TLS_AES_256_GCM_SHA384', group: 'X25519', groupStatus: 'classical',
  signature: 'ecdsa_secp256r1_sha256', signatureStatus: 'classical',
}
const failed = {
  status: 'failed', protocol: null, cipher: null, group: null, groupStatus: 'unknown', signature: null, signatureStatus: 'unknown',
}
const tls = {
  schemaVersion: 1, endpoint: { host: 'proxy.example', port: 443, peerName: 'proxy.example' }, openssl: 'OpenSSL 3.5.0',
  keyAgreement: 'classical-observed', preferred: legacy, hybridOnly: failed, classicalOnly: legacy,
}
const inventory = inspectSources([{ path: 'src/signature|format.js', text: 'const envelope = /^v1\\.([A-Za-z0-9_-]{86})$/\nconst alg = "ES256"\nconst secret = "never-include-source-text"' }])

test('report generates Markdown with project evidence and separately identifies TLS and SSH provenance', async () => {
  const report = await createReport({
    title: 'Crypto <report>', timeZone: 'America/Vancouver',
    projects: [{ name: 'Signer', revision: 'abc123', inventory: { ...inventory, notes: 'unexpected metadata' } }],
    tls: [{ name: 'Proxy', result: { ...tls, rawOutput: 'ignored raw output' } }],
    ssh: [{ name: 'Origin', host: 'origin.example', defaultKex: 'ecdh-sha2-nistp256', hybridOnlyKex: ' sntrup761x25519-sha512@openssh.com ', hostKey: 'ssh-ed25519' }],
  })
  assert.deepEqual(report.coverage, { errors: 0, inconclusiveTls: 0, unreadableFiles: 0 })
  assert.deepEqual(report.actions.map(({ target }) => target), ['Proxy', 'Signer', 'Origin', 'Proxy'])
  const markdown = formatMarkdownReport(report)
  assert.match(markdown, /^# Crypto \\<report\\>/)
  assert.ok(markdown.includes('src/signature\\|format.js:1'))
  assert.match(markdown, /\| Proxy \| saved TLS result \| Classical observed \| X25519 \| Failed \| X25519 \|/)
  for (const text of ['## Priority updates', '## TLS connections', 'saved TLS result', '## SSH connections', 'supplied SSH observation', '## Source inventory', 'Version the signature format']) {
    assert.ok(markdown.includes(text), text)
  }
  assert.doesNotMatch(JSON.stringify(report), /never-include-source-text|unexpected metadata|ignored raw output/)
})

test('report CLI resolves manifest-relative evidence and keeps completed checks when another input fails', async (t) => {
  const root = await mkdtemp(join(tmpdir(), 'pqverify-report-'))
  t.after(() => rm(root, { recursive: true, force: true }))
  await writeFile(join(root, 'inventory.json'), JSON.stringify(inventory))
  await writeFile(join(root, 'invalid.json'), JSON.stringify({ ...inventory, counts: { ...inventory.counts, classical: 999 } }))
  await writeFile(join(root, 'manifest.json'), JSON.stringify({
    projects: [{ name: 'Saved project', inventoryFile: 'inventory.json' }, { name: 'Other project', inventoryFile: 'invalid.json' }],
  }))
  const cli = (...args) => run(process.execPath, ['bin/pqverify.js', 'report', ...args])
  await assert.rejects(cli('--manifest', join(root, 'manifest.json'), '--json'), (error) => {
    const report = JSON.parse(error.stdout)
    assert.equal(error.code, 2)
    assert.equal(report.projects[0].status, 'complete')
    assert.equal(report.projects[1].status, 'error')
    assert.equal(report.coverage.errors, 1)
    return true
  })
  await writeFile(join(root, 'manifest.json'), JSON.stringify({ projects: [{ name: 'Saved project', inventoryFile: 'inventory.json' }] }))
  const result = await cli('--manifest', join(root, 'manifest.json'))
  assert.match(result.stdout, /Saved project/)
  const live = await cli(root, '--json')
  assert.equal(JSON.parse(live.stdout).projects[0].evidence, 'source scan')
})


test('run uses the current project and picks up its pqverify.json on repeat runs', async (t) => {
  const root = await mkdtemp(join(tmpdir(), 'pqverify-run-'))
  t.after(() => rm(root, { recursive: true, force: true }))
  const entry = fileURLToPath(new URL('../bin/pqverify.js', import.meta.url))
  const cli = (...args) => run(process.execPath, [entry, 'run', ...args], { cwd: root })
  await writeFile(join(root, 'auth.js'), 'const alg = "RS256"\n')
  const plain = JSON.parse((await cli('--json')).stdout)
  assert.equal(plain.projects[0].evidence, 'source scan')
  assert.equal(plain.projects[0].inventory.counts.classical, 1)
  assert.equal(plain.tls.length, 0)

  await writeFile(join(root, 'peer.json'), JSON.stringify(tls))
  const manifest = join(root, 'pqverify.json')
  await writeFile(manifest, JSON.stringify({ title: 'Team report', tls: [{ name: 'Saved proxy', resultFile: 'peer.json' }] }))
  const configured = await cli('--output', 'assessment.md')
  assert.equal(configured.stdout, '')
  assert.match(configured.stderr, /Wrote/)
  const destination = join(root, 'assessment.md')
  const markdown = await readFile(destination, 'utf8')
  assert.match(markdown, /^# Team report/)
  assert.match(markdown, /RS256 at auth\.js:1/)
  assert.match(markdown, /Saved proxy/)
  await assert.rejects(cli('--output', 'assessment.md'), (error) => error.code === 2 && error.stderr.includes('EEXIST'))
  assert.equal(await readFile(destination, 'utf8'), markdown)

  await writeFile(manifest, JSON.stringify({ tls: [{ name: 'Custom TLS', host: 'example.com', options: { opensslPath: './local-client' } }] }))
  await assert.rejects(cli(), (error) => error.code === 2 && error.stderr.includes('Use --manifest pqverify.json'))
})
