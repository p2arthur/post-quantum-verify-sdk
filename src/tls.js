import { execFile } from 'node:child_process'
import { isIP } from 'node:net'
import { classifySignature, classifyTlsGroup, hybridGroups } from './algorithms.js'

const dnsName = /^(?=.{1,253}$)(?:[a-z\d](?:[a-z\d-]{0,61}[a-z\d])?\.)*[a-z\d](?:[a-z\d-]{0,61}[a-z\d])?$/i

function openssl(executable, args, timeoutMs) {
  return new Promise((resolve) => {
    const child = execFile(executable, args, { timeout: timeoutMs, maxBuffer: 256 * 1024, windowsHide: true }, (error, stdout, stderr) => {
      resolve({ error, output: `${stdout}\n${stderr}` })
    })
    child.stdin.on('error', () => {})
    child.stdin.end()
  })
}

function field(output, pattern) {
  return output.match(pattern)?.[1] ?? null
}

function interpret({ error, output }) {
  if (error || !/^\s*Verification:\s*OK\s*$/m.test(output)) {
    let status = 'failed'
    if (error?.killed) status = 'timed-out'
    else if (/certificate verify failed|verify error:|hostname mismatch|IP address mismatch/i.test(output)) status = 'certificate-error'
    else if (typeof error?.code === 'string' || /cannot be set|unknown group|invalid command/i.test(output)) status = 'client-error'
    return { status, group: null, groupStatus: 'unknown', protocol: null, cipher: null, signature: null, signatureStatus: 'unknown' }
  }
  const protocol = field(output, /^\s*Protocol version:\s*([\w.]+)\s*$/m)
  const cipher = field(output, /^\s*Ciphersuite:\s*([\w-]+)\s*$/m)
  const group = field(output, /^\s*Negotiated TLS1\.3 group:\s*([\w-]+)\s*$/mi)
    ?? field(output, /^\s*(?:Peer|Server) Temp Key:\s*ECDH,\s*([\w-]+),/mi)
    ?? field(output, /^\s*(?:Peer|Server) Temp Key:\s*([\w-]+)(?:,|\s*$)/mi)
  const signature = field(output, /^\s*(?:Peer )?Signature type:\s*([\w-]+)\s*$/mi)
  return {
    status: 'verified', protocol, cipher, group,
    groupStatus: classifyTlsGroup(group ?? ''), signature, signatureStatus: classifySignature(signature ?? ''),
  }
}

export function assessTlsKeyAgreement(preferred, hybridOnly, classicalOnly) {
  const negotiated = (probe, group) => probe.status === 'verified' && probe.groupStatus === group
  if (negotiated(preferred, 'hybrid')) return 'hybrid-preferred'
  if (negotiated(preferred, 'post-quantum')) return 'post-quantum-preferred'
  if (negotiated(hybridOnly, 'hybrid')) return 'hybrid-available'
  if (negotiated(preferred, 'classical') || negotiated(classicalOnly, 'classical')) return 'classical-observed'
  return 'inconclusive'
}

export async function verifyTls(host, { port = 443, serverName, caFile, opensslPath = 'openssl', timeoutMs = 5000 } = {}) {
  if (typeof host !== 'string' || (!isIP(host) && !dnsName.test(host))) throw new TypeError('host must be a DNS name or IP address')
  if (serverName !== undefined && (typeof serverName !== 'string' || !dnsName.test(serverName) || isIP(serverName))) {
    throw new TypeError('serverName must be a DNS name')
  }
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new RangeError('port must be between 1 and 65535')
  if (!Number.isInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > 60000) throw new RangeError('timeoutMs must be between 1 and 60000')
  const peerName = serverName ?? host
  const address = isIP(host) === 6 ? `[${host}]:${port}` : `${host}:${port}`
  const client = await openssl(opensslPath, ['version'], timeoutMs)
  const version = client.output.match(/^OpenSSL (\d+)\.(\d+)\.(\d+)/)
  if (client.error || !version || Number(version[1]) < 3 || (Number(version[1]) === 3 && Number(version[2]) < 5)) {
    throw new Error('OpenSSL 3.5 or later is required. Set opensslPath or pass --openssl to select it.')
  }
  const args = ['s_client', '-connect', address, '-brief', '-verify_return_error']
  args.push(...(isIP(peerName) ? ['-noservername', '-verify_ip', peerName] : ['-servername', peerName, '-verify_hostname', peerName]))
  if (caFile) args.push('-CAfile', caFile)
  const probe = async (flags) => interpret(await openssl(opensslPath, [...args, ...flags], timeoutMs))
  const [preferred, hybridOnly, classicalOnly] = await Promise.all([
    probe([]),
    probe(['-tls1_3', '-groups', hybridGroups.join(':')]),
    probe(['-groups', 'X25519:X448:P-256:P-384:P-521:ffdhe2048:ffdhe3072']),
  ])
  const keyAgreement = assessTlsKeyAgreement(preferred, hybridOnly, classicalOnly)
  return { schemaVersion: 1, endpoint: { host, port, peerName }, openssl: version[0], keyAgreement, preferred, hybridOnly, classicalOnly }
}
