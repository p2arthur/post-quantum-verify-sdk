export const sampleProject = {
  name: 'storefront-api',
  kind: 'sample',
  entries: [
    { path: 'src/auth/issuer.js', text: 'import { SignJWT } from "jose"\nexport const createToken = (claims, key) => new SignJWT(claims).setProtectedHeader({ alg: "RS256" }).sign(key)' },
    { path: 'src/auth/session.js', text: 'import { jwtVerify } from "jose"\nexport const verifySession = (token, jwks) => jwtVerify(token, jwks, { algorithms: ["RS256"] })' },
    { path: 'src/security/publication.js', text: 'const signingAlgorithm = "ed25519"\nconst envelope = /^v1\\.([A-Za-z0-9_-]{86})$/\nexport { signingAlgorithm, envelope }' },
    { path: 'src/security/vault.js', text: 'const wrappingAlgorithm = "RSA-OAEP"\nconst cipher = "AES-256-GCM"\nexport { wrappingAlgorithm, cipher }' },
    { path: 'src/security/artifacts.js', text: 'export const nextSignatureScheme = "ML-DSA-65"\nexport const artifactDigest = "SHA-256"' },
    { path: 'infra/nginx.conf', text: 'server {\n    ssl_protocols TLSv1.3;\n    ssl_ecdh_curve X25519:P-256;\n}' },
    { path: 'infra/sshd_config', text: 'KexAlgorithms curve25519-sha256,ecdh-sha2-nistp256\nPubkeyAuthentication yes' },
    { path: 'package.json', text: '{"name":"storefront-api","type":"module","dependencies":{"jose":"fixture"}}' },
  ],
}
