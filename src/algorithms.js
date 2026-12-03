export const hybridGroups = ['X25519MLKEM768', 'SecP256r1MLKEM768', 'SecP384r1MLKEM1024']
export const classicalGroups = [
  'X25519', 'X448', 'prime256v1', 'secp256r1', 'secp384r1', 'secp521r1', 'P-256', 'P-384', 'P-521',
  'ffdhe2048', 'ffdhe3072', 'ffdhe4096', 'ffdhe6144', 'ffdhe8192',
  'brainpoolP256r1tls13', 'brainpoolP384r1tls13', 'brainpoolP512r1tls13',
]

export function classifyTlsGroup(name = '') {
  const group = name.toLowerCase()
  if (hybridGroups.some(value => value.toLowerCase() === group)) return 'hybrid'
  if (/^ml-?kem-?(512|768|1024)$/.test(group)) return 'post-quantum'
  if (classicalGroups.some(value => value.toLowerCase() === group) || /^(ec)?dh( bits)?$/i.test(group)) return 'classical'
  if (group === 'x25519kyber768draft00') return 'legacy-hybrid'
  return 'unknown'
}

export function classifySignature(name = '') {
  if (/^(?:id-)?ML-?DSA[-_]?(?:44|65|87)[-_](?:RSA|RSA-PSS|PSS|PKCS15|ECDSA|Ed25519|Ed448|P256|P384|P521|brainpool)[\w-]*$/i.test(name)) return 'hybrid'
  if (/^(?:id-)?ML-?DSA[-_]?(?:44|65|87)$|^(?:id-)?SLH-?DSA(?:[-_][\w-]+)?$/i.test(name)) return 'post-quantum'
  if (/^(RSA(?:-?[\w-]*)?|ECDSA(?:[-_][\w-]+)?|Ed25519|Ed448|DSA)$/i.test(name)) return 'classical'
  return 'unknown'
}

export function classifySshGroup(name = '') {
  if (/^(?:mlkem(?:768x25519|768nistp256)-sha256|mlkem1024nistp384-sha384|sntrup761x25519-sha512(?:@openssh\.com)?)$/i.test(name)) return 'hybrid'
  if (/^(?:curve25519-sha256(?:@libssh\.org)?|(?:ecdh-sha2|diffie-hellman)-[\w-]+)$/i.test(name)) return 'classical'
  return 'unknown'
}
