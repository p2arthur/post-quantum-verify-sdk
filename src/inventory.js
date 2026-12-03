import { classifySshGroup, classifyTlsGroup } from './algorithms.js'

const textFile = /\.(?:[cm]?[jt]sx?|py|go|rs|java|kt|cs|rb|php|swift|c|cc|cpp|h|sh|bash|zsh|json|ya?ml|toml|ini|conf|cfg|tf|tfvars|teal|pem|pub)$/i
const namedFile = /^(?:Dockerfile(?:\..+)?|Containerfile(?:\..+)?|Makefile|nginx|Caddyfile|Procfile|Gemfile|go\.mod|ssh_config|sshd_config|known_hosts|authorized_keys|id_(?:rsa|ecdsa|ed25519)\.pub)(?:\.example)?$/i
const skipDir = /^(?:\.git|\.hg|\.svn|\.next|\.nuxt|\.venv|\.cache|\.terraform|node_modules|bower_components|vendor|dist|build|coverage|target|venv|__pycache__|\.turbo|third-party-licenses|graphify-out)$/i
const skipFile = /^(?:\.env(?:\.|$)|\.npmrc$|.*(?:secret|credentials?).*\.(?:json|ya?ml|ini|toml)$|package-lock\.json$|bun\.lockb?$|npm-shrinkwrap\.json$|pnpm-lock\.yaml$|yarn\.lock$|.*\.min\.[cm]?js$|.*\.(?:map|snap)$)/i

export const defaultMaxFileBytes = 512 * 1024

export function shouldDescend(name) {
  return !skipDir.test(name)
}

export function isSourcePath(path) {
  const parts = path.split('/')
  const name = parts.pop()
  return parts.every(shouldDescend) && !skipFile.test(name) && (namedFile.test(name) || textFile.test(name))
}

const rules = [
  ['jwt-public-key', 'signature', 'classical', 'jwt', /\b(?:alg(?:orithm)?s?|JWT_ALGORITHM|JWT_ALG|SIGNING_ALGORITHM)\b[^#;\n]{0,35}?["']?(RS(?:256|384|512)|PS(?:256|384|512)|ES(?:256K?|384|512)|EdDSA|Ed25519|Ed448)\b/i],
  ['jwt-hmac', 'mac', 'symmetric', null, /\b(?:alg(?:orithm)?s?|JWT_ALGORITHM|JWT_ALG|SIGNING_ALGORITHM)\b[^#;\n]{0,35}?["']?(HS(?:256|384|512))\b/i],
  ['jwt-library', 'signature', 'review', 'jwt', /["'](?:jsonwebtoken|jose|fast-jwt|jwt-decode|@fastify\/jwt|jose-browser-runtime|python-jose|PyJWT|com\.auth0:java-jwt|github\.com\/golang-jwt\/jwt[^"']*)["']|^\s*(?:import jwt\b|from (?:jose|jwt) import\b)/i, 'JWT library'],
  ['jwt-operation', 'signature', 'review', 'jwt', /\b(jwtVerify|jwt\.sign|jwt\.verify|jwt\.encode|jwt\.decode|SignJWT|createRemoteJWKSet|createLocalJWKSet)\b/],
  ['rsa-encryption', 'encryption', 'classical', 'encryption', /\b(publicEncrypt|privateDecrypt|RSA-OAEP(?:-256|-384|-512)?|RSA_PKCS1_OAEP_PADDING|RSAES_OAEP_SHA_(?:1|256))\b/i],
  ['classical-signature', 'signature', 'classical', 'signature', /["'](RSASSA-PKCS1-v1_5|RSA-PSS|RSA-SHA(?:1|256|384|512)|ECDSA|Ed25519|Ed448|ecdsa-with-SHA(?:256|384|512))["']|\b(ed25519verify(?:_bare)?|ECDSASecp256k1|ECDSASecp256r1|ECDSA_SECP256K1|ECC_NIST_P(?:256|384|521)|RSA_(?:2048|3072|4096))\b/i],
  ['classical-key-agreement', 'key-establishment', 'classical', 'encryption', /["'](ECDH|X25519|X448|Diffie-Hellman)["']|\b(createECDH|createDiffieHellman|generate_dh_parameters)\s*\(/i],
  ['classical-key-generation', 'public-key', 'classical', 'key-inventory', /\bgenerateKeyPair(?:Sync)?\s*\(\s*["'](rsa|rsa-pss|ec|dsa|ed25519|ed448)["']|\b(rsa\.generate_private_key|ec\.generate_private_key|Ed25519PrivateKey\.generate|Ed448PrivateKey\.generate|openssl\s+genrsa)\b/i],
  ['signature-size-assumption', 'signature', 'review', 'signature', /\b(?:signature|sig|signatureBytes)\.\s*(?:byteLength|length)\s*[!=<>]=?=?\s*(?:64|65|70|71|72|86|88)\b|\b(?:signature(?:Envelope|Pattern|Regex)?|envelope)\s*=\s*\/[^\r\n]{0,250}\{(?:64|65|86|88)\}/i, 'Fixed signature width'],
  ['classical-library', 'public-key', 'review', 'signature', /["'](@noble\/curves(?:\/[^"']*)?|@noble\/ed25519|@noble\/secp256k1|tweetnacl(?:-util)?|elliptic|node-rsa|crypto\/(?:rsa|ecdsa|ed25519|ecdh)|libsodium(?:-wrappers)?)["']|\bfrom cryptography\.hazmat\.primitives\.asymmetric import (rsa|ec|ed25519|x25519|padding)\b/i],
  ['pqc-algorithm', 'public-key', 'post-quantum', null, /\b(ML-DSA-(?:44|65|87)|ML-KEM-(?:512|768|1024)|SLH-DSA(?:-[\w-]+)?|Falcon-1024|falcon_verify|falconVerify)\b/i],
  ['aes', 'encryption', 'symmetric', null, /\b(AES[-_](?:(?:128|192|256)[-_])?(?:GCM|CBC|CTR|CCM|KW|XTS|SIV)|AES256|XChaCha20[-_]?Poly1305|ChaCha20[-_]?Poly1305)\b/i],
  ['hash-or-mac', 'hash-or-mac', 'symmetric', null, /(?<![\w-])(sha-?(?:256|384|512)|sha3[-_](?:256|384|512)|SHAKE(?:128|256)|HMAC(?:[-_]SHA(?:256|384|512))?)(?![\w-])/i],
  ['gpg-signing', 'signature', 'review', 'signature', /\b(?:gpg(?:2)?\s+[^\n]{0,90}--(?:detach-sign|clearsign|sign)\b|cosign\s+(?:sign|attest)\b|codesign\s+[^\n]{0,70}--sign\b)/i, 'Artifact signer'],
  ['algorand-wallet', 'wallet', 'review', 'wallet', /["'](algosdk|@algorandfoundation\/(?:algokit-utils|algorand-typescript)|@perawallet\/connect|@txnlab\/use-wallet(?:-react|-vue)?|@blockshake\/defly-connect|@lute-wallet\/provider)["']|^\s*(?:import algosdk\b|from algosdk\b)/i, 'Algorand SDK or wallet'],
  ['algorand-authorization', 'wallet', 'review', 'wallet', /\b(signTransactions?|signTxn|signLogicSigTransactionObject|makeLogicSigAccountTransactionSigner|rekeyTo|rekey_to|auth-addr|pqsig|falcon_verify|falconVerify)\b/],
  ['chain-wallet', 'wallet', 'review', 'wallet', /["'](ethers|viem|wagmi|@solana\/web3\.js|@solana\/kit)["']|\b(recoverAddress|ecrecover|secp256k1Recover)\b/],
  ['ssh-public-key', 'authentication', 'classical', 'ssh', /(?:^|\s)(ssh-(?:rsa|ed25519)(?:-cert-v01@openssh\.com)?|ecdsa-sha2-nistp(?:256|384|521)(?:-cert-v01@openssh\.com)?)(?=\s|,|$)/i],
  ['ssh-usage', 'key-establishment', 'review', 'ssh', /\buses:\s*[^#\n]*\/(?:ssh-action|scp-action)@|(?:^|[;&|]\s*|\s)(?:ssh|scp)\s+(?:-[a-zA-Z46]+\s|[^\s]+@)/i, 'SSH connection'],
  ['tls-protocols', 'key-establishment', 'review', 'tls', /\b(ssl_protocols|proxy_ssl_protocols|ssl_conf_command|ssl_ecdh_curve|CF-Connecting-IP|X-Forwarded-Proto|ssl_certificate|tls_min_version|minVersion\s*:\s*["']TLSv1\.[23])\b/i, 'TLS configuration'],
  ['tls-verification-setting', 'authentication', 'review', 'tls', /\b(rejectUnauthorized|NODE_TLS_REJECT_UNAUTHORIZED|verify_peer|proxy_ssl_verify)\s*[:= ]\s*(?:false|["']?0["']?|off)\b/i],
]

const fixedPriority = { review: 'review', hybrid: 'info', 'post-quantum': 'info', symmetric: 'info', 'legacy-hybrid': 'high' }

function add(findings, path, line, [id, use, status, migration], algorithm) {
  const priority = fixedPriority[status] ?? (['encryption', 'key-establishment'].includes(use) ? 'high' : 'medium')
  findings.push({ id, use, status, priority, algorithm, migration, location: { path, line } })
}

function inspectGroups(path, line, source, findings) {
  const tls = source.match(/(?:^|[;{]\s*)\s*(?:ssl_ecdh_curve|(?:proxy_)?ssl_conf_command\s+Groups)\s+["']?([\w:*+?/-]+)["']?\s*;/i)
  if (tls) {
    for (const group of tls[1].split(/[:/]/)) {
      const name = group.replace(/^[?*+-]+/, '')
      if (group.startsWith('-')) continue
      const status = classifyTlsGroup(name)
      if (status !== 'unknown') add(findings, path, line, ['tls-group', 'key-establishment', status, 'tls'], name)
    }
  }
  const ssh = source.match(/^\s*KexAlgorithms\s*[= ]\s*([\w+,.@^-]+)/i)
  if (!ssh || ssh[1].startsWith('-')) return
  for (const name of ssh[1].replace(/^[+^]/, '').split(',')) {
    const status = classifySshGroup(name)
    if (status !== 'unknown') add(findings, path, line, ['ssh-kex', 'key-establishment', status, status === 'classical' ? 'ssh' : null], name)
  }
}

export function inspectSources(files) {
  const findings = []
  let filesScanned = 0
  let filesSkipped = 0
  for (const { path, text } of files) {
    if (!isSourcePath(path) || text.includes('\0') || /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/.test(text)) {
      filesSkipped += 1
      continue
    }
    filesScanned += 1
    const lines = text.split(/\r?\n/)
    for (let index = 0; index < lines.length; index += 1) {
      const source = lines[index]
      if (/^\s*(?:#|\/\/|\*|\/\*|<!--)/.test(source)) continue
      for (const rule of rules) {
        const match = source.match(rule[4])
        if (match) add(findings, path, index + 1, rule, rule[5] ?? match.slice(1).find(Boolean))
      }
      inspectGroups(path, index + 1, source, findings)
    }
  }
  const counts = { classical: 0, review: 0, hybrid: 0, 'legacy-hybrid': 0, 'post-quantum': 0, symmetric: 0 }
  for (const { status } of findings) counts[status] += 1
  return { schemaVersion: 1, filesScanned, filesSkipped, counts, findings }
}

export function mergeInventory(target, source) {
  target.filesScanned += source.filesScanned
  target.filesSkipped += source.filesSkipped
  for (const status of Object.keys(target.counts)) target.counts[status] += source.counts[status]
  for (const finding of source.findings) target.findings.push(finding)
}
