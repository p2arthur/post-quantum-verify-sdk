import { KeyObject, sign, verify } from 'node:crypto'

const signatureSizes = Object.freeze({ ed25519: 64, 'ml-dsa-65': 3309 })

function requireBytes(bytes) {
  if (!(bytes instanceof Uint8Array)) throw new TypeError('artifact must be a Uint8Array')
}

function keyMatches(key, type, algorithm) {
  return key instanceof KeyObject && key.type === type && key.asymmetricKeyType === algorithm
}

export function signArtifact(bytes, { algorithm, privateKey }) {
  requireBytes(bytes)
  if (!Object.hasOwn(signatureSizes, algorithm) || !keyMatches(privateKey, 'private', algorithm)) {
    throw new TypeError('signing requires a supported algorithm and matching private KeyObject')
  }
  return sign(null, bytes, privateKey)
}

export function verifyArtifact(bytes, { algorithm, publicKey, signature }) {
  requireBytes(bytes)
  if (!Object.hasOwn(signatureSizes, algorithm) || !keyMatches(publicKey, 'public', algorithm)) return false
  if (!(signature instanceof Uint8Array) || signature.byteLength !== signatureSizes[algorithm]) return false
  return verify(null, bytes, publicKey, signature)
}
