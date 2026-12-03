import assert from 'node:assert/strict'
import { execFile, execFileSync } from 'node:child_process'
import { generateKeyPairSync } from 'node:crypto'
import { mkdir, mkdtemp, readFile, rm, symlink, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { createServer } from 'node:tls'
import { promisify } from 'node:util'
import { test } from 'node:test'
import { inspectSources, planMigration, planNginxTlsUpgrade } from '../src/index.js'
import { scanProject, signArtifact, verifyArtifact, verifyTls } from '../src/node.js'

const run = promisify(execFile)

const source = [
  'const result = jwtVerify(token, keys, { algorithms: ["ES256"] })',
  'const token = await new SignJWT(payload).setProtectedHeader({ alg: "HS256" }).sign(key)',
  'const wrap = publicEncrypt(key, bytes)',
  'const digest = await crypto.subtle.digest("SHA-256", bytes)',
  'const encrypted = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, bytes)',
  'const envelope = /^v1\\.([A-Za-z0-9_-]{86})$/',
  'const signing = "ML-DSA-65"',
  'const secret = "keep-this-out-of-the-report"',
].join('\n')

test('inventory distinguishes classical, symmetric and post-quantum signals and plans migrations', () => {
  const report = inspectSources([
    { path: 'signing.js', text: source },
    { path: '.env.production', text: source },
    { path: 'node_modules/crypto/index.js', text: source },
    { path: 'graphify-out/cache/generated.json', text: source },
    { path: 'private.pem', text: `-----BEGIN PRIVATE KEY-----\n${source}` },
    { path: 'nginx.conf', text: 'ssl_ecdh_curve X25519MLKEM768:X25519;' },
    { path: 'sshd_config', text: 'KexAlgorithms ^mlkem768x25519-sha256,curve25519-sha256' },
  ])
  assert.equal(report.filesScanned, 3)
  assert.equal(report.filesSkipped, 4)
  assert.deepEqual(report.counts, { classical: 4, review: 4, hybrid: 2, 'legacy-hybrid': 0, 'post-quantum': 1, symmetric: 3 })
  assert.deepEqual(report.findings.find(item => item.id === 'jwt-public-key')?.location, { path: 'signing.js', line: 1 })
  assert.ok(report.findings.some(item => item.id === 'signature-size-assumption'))
  assert.doesNotMatch(JSON.stringify(report), /keep-this-out-of-the-report/)
  const plan = planMigration(report)
  assert.deepEqual(plan.map(item => item.migration), ['jwt', 'encryption', 'signature', 'tls', 'ssh'])
  assert.ok(plan.every(item => item.verify && item.rollback && item.sources.length))
})

test('Nginx update preserves formatting, quoted values, comments and classical group order', () => {
  const before = '# ssl_ecdh_curve comment;\r\nhttp {\r\n  set $example "ssl_ecdh_curve text;";\r\n  server { ssl_conf_command Groups "X25519:P-256"; }\r\n}\r\n'
  const plan = planNginxTlsUpgrade(before)
  assert.equal(plan.status, 'update')
  assert.equal(plan.line, 4)
  assert.equal(plan.updatedText, before.replace('X25519:P-256', 'X25519MLKEM768:X25519:P-256'))
  assert.equal(planNginxTlsUpgrade(plan.updatedText).status, 'already-configured')
  assert.equal(planNginxTlsUpgrade('ssl_ecdh_curve X25519:SecP256r1MLKEM768:P-256;').after, 'SecP256r1MLKEM768:X25519:P-256')
  for (const ambiguous of ['ssl_ecdh_curve auto;', 'ssl_ecdh_curve $variable;', 'ssl_ecdh_curve X25519; ssl_conf_command Groups P-256;', 'ssl_ecdh_curve "X25519:P-256;']) {
    assert.equal(planNginxTlsUpgrade(ambiguous).status, 'manual')
  }
})

test('project scan skips symlinks and limited files, and CLI never overwrites a config', async (t) => {
  const root = await mkdtemp(join(tmpdir(), 'pqverify-audit-'))
  t.after(() => rm(root, { recursive: true, force: true }))
  await mkdir(join(root, 'app'))
  await writeFile(join(root, 'app', 'index.js'), 'const result = publicEncrypt(key, bytes)')
  await writeFile(join(root, 'large.js'), 'x'.repeat(101))
  await writeFile(join(root, 'nginx.conf'), 'ssl_ecdh_curve X25519:P-256;\n')
  await symlink(join(root, 'app'), join(root, 'linked'))
  const report = await scanProject(root, { maxFileBytes: 100 })
  assert.equal(report.filesScanned, 2)
  assert.equal(report.filesSkipped, 1)
  assert.equal(report.coverage.symlinksSkipped, 1)
  const cli = (...args) => run(process.execPath, ['bin/pqverify.js', ...args])
  await assert.rejects(cli('audit', root, '--fail-on-classical'), (error) => error.code === 1)
  const input = join(root, 'nginx.conf')
  const output = join(root, 'next.conf')
  await cli('nginx', input, '--output', output)
  assert.equal(await readFile(output, 'utf8'), 'ssl_ecdh_curve X25519MLKEM768:X25519:P-256;\n')
  assert.equal(await readFile(input, 'utf8'), 'ssl_ecdh_curve X25519:P-256;\n')
  await assert.rejects(cli('nginx', input, '--output', output), (error) => error.code === 2 && error.stderr.includes('EEXIST'))
})

for (const [algorithm, size] of [['ed25519', 64], ['ml-dsa-65', 3309]]) {
  test(`native ${algorithm} signatures verify with an explicitly pinned key and algorithm`, (t) => {
    let keys
    try {
      keys = generateKeyPairSync(algorithm)
    } catch (error) {
      if (algorithm === 'ml-dsa-65' && ['ERR_INVALID_ARG_VALUE', 'ERR_OSSL_EVP_UNSUPPORTED'].includes(error.code)) {
        t.skip('This Node build lacks ML-DSA')
        return
      }
      throw error
    }
    const payload = Buffer.from('exact artifact bytes')
    const signature = signArtifact(payload, { algorithm, privateKey: keys.privateKey })
    const options = { algorithm, publicKey: keys.publicKey, signature }
    assert.equal(signature.length, size)
    assert.equal(verifyArtifact(payload, options), true)
    assert.equal(verifyArtifact(Buffer.from('changed bytes'), options), false)
    assert.equal(verifyArtifact(payload, { ...options, publicKey: generateKeyPairSync(algorithm).publicKey }), false)
    assert.equal(verifyArtifact(payload, { ...options, signature: signature.subarray(1) }), false)
    assert.equal(verifyArtifact(payload, { ...options, algorithm: 'none' }), false)
    assert.equal(verifyArtifact(payload, { ...options, publicKey: keys.privateKey }), false)
    assert.throws(() => signArtifact(payload, { algorithm, privateKey: keys.publicKey }), TypeError)
  })
}

function supportsHybridTLS() {
  try {
    const version = execFileSync('openssl', ['version'], { encoding: 'utf8' }).match(/^OpenSSL (\d+)\.(\d+)/)
    return version && (Number(version[1]) > 3 || Number(version[1]) === 3 && Number(version[2]) >= 5)
  } catch {
    return false
  }
}

test('TLS verifies the negotiated group and handshake signature and rejects invalid trust', { skip: !supportsHybridTLS() }, async (t) => {
  const root = await mkdtemp(join(tmpdir(), 'pqverify-tls-'))
  t.after(() => rm(root, { recursive: true, force: true }))
  const certificate = join(root, 'certificate.pem')
  const key = join(root, 'key.pem')
  await run('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1', '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost', '-keyout', key, '-out', certificate])
  const [cert, privateKey] = await Promise.all([readFile(certificate), readFile(key)])
  for (const [ecdhCurve, assessment] of [['X25519MLKEM768:X25519', 'hybrid-preferred'], ['X25519', 'classical-observed']]) {
    const server = createServer({ cert, key: privateKey, ecdhCurve, minVersion: 'TLSv1.3' }, socket => socket.end())
    await new Promise((resolve, reject) => {
      server.once('error', reject)
      server.listen(0, '127.0.0.1', resolve)
    })
    try {
      const options = { port: server.address().port, serverName: 'localhost', caFile: certificate, timeoutMs: 2000 }
      const report = await verifyTls('127.0.0.1', options)
      assert.equal(report.keyAgreement, assessment)
      assert.equal(report.preferred.signatureStatus, 'classical')
      assert.equal(report.classicalOnly.group, 'X25519')
      const wrongPeer = await verifyTls('127.0.0.1', { ...options, serverName: 'wrong.example' })
      assert.equal(wrongPeer.preferred.status, 'certificate-error')
      assert.equal(wrongPeer.keyAgreement, 'inconclusive')
    } finally {
      await new Promise(resolve => server.close(resolve))
    }
  }
})
