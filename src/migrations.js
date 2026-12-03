const migrations = {
  tls: {
    title: 'Enable hybrid TLS 1.3 on each connection',
    steps: [
      'Inventory public edge, reverse proxy and origin separately. Record the TLS library and enabled protocol versions for each hop.',
      'Stage RFC 10024 hybrid key agreement with an ML-KEM-capable TLS stack. Keep required classical fallback and enable TLS 1.3.',
      'Plan post-quantum certificate and handshake authentication as a separate migration with the issuing CA and relying clients.',
    ],
    verify: 'Run the TLS probe with the correct SNI and trust roots on each directly reachable hop. Check default, hybrid-only and classical-only handshakes.',
    rollback: 'Reinstate the previous group policy and retest the same hops and legacy clients.',
    sources: ['https://www.rfc-editor.org/rfc/rfc10024.html', 'https://developers.cloudflare.com/ssl/post-quantum-cryptography/pqc-to-origin/'],
  },
  ssh: {
    title: 'Stage hybrid SSH key exchange',
    steps: [
      'Inventory SSH clients, servers, CI jobs and jump hosts. Check the effective KexAlgorithms on each connection.',
      'Stage ML-KEM hybrid key exchange on supported clients and servers, retaining required compatibility. Track host and user authentication separately.',
    ],
    verify: 'Use ssh -Q kex for local capability and inspect the negotiated KEX and host-key algorithm in an authorized staging session.',
    rollback: 'Restore the previous KEX policy while keeping an existing administrative session available.',
    sources: ['https://www.openssh.org/pq.html', 'https://www.rfc-editor.org/rfc/rfc10042.html'],
  },
  jwt: {
    title: 'Migrate JWT signing across the issuer and verifiers',
    steps: [
      'Inventory the actual issuer, accepted algorithms, JWKS, token lifetime, and every relying service.',
      'Stage ML-DSA with RFC 9964-capable tooling and a new key ID. Deploy explicitly configured verification keys and issuer, audience, and algorithm policy before switching the issuer.',
      'Measure token and JWKS sizes through proxies and SDKs. Set an expiry for the classical key and retire it after the maximum token lifetime.',
    ],
    verify: 'Test old and new tokens during overlap, including expired tokens, unknown key IDs, wrong issuers or audiences, and algorithm mismatch.',
    rollback: 'Keep the previous issuer key available during the planned overlap window and restore the previous signing policy if needed.',
    sources: ['https://www.rfc-editor.org/rfc/rfc9964.html', 'https://www.rfc-editor.org/rfc/rfc8725.html'],
  },
  'key-inventory': {
    title: 'Map classical key generation to its consumers',
    steps: [
      'Identify what the generated keys do, which systems load or store them, and whether they are test fixtures or deployment keys.',
      'Use the signature migration for signing keys, and the key-establishment migration for encryption or key agreement.',
    ],
    verify: 'Trace each key identifier to an active signer, verifier, encryption path or test fixture.',
    rollback: 'Retain the current key and its consumers until the replacement protocol and overlap have been tested.',
    sources: ['https://csrc.nist.gov/pubs/ir/8547/final'],
  },
  signature: {
    title: 'Version signature formats and rotate verifiers first',
    steps: [
      'Inventory key custody, signature format, verifiers and fixed-size storage or transport assumptions.',
      'Choose a supported standard such as ML-DSA or SLH-DSA for the relevant protocol. Add versioned formats and provision new keys through the approved provider.',
      'Deploy verifiers before switching signing. Give any classical verification overlap an explicit sunset date.',
    ],
    verify: 'Test real consumers with old and new formats, corrupted signatures, revoked keys and maximum-size messages.',
    rollback: 'Restore the previous signer during the planned overlap while preserving read support for records already signed with the new key.',
    sources: ['https://csrc.nist.gov/pubs/fips/204/final', 'https://csrc.nist.gov/pubs/fips/205/final'],
  },
  encryption: {
    title: 'Migrate public-key encryption or key establishment',
    steps: [
      'Map data retention, recipient systems, key wrapping and any archived ciphertext before deciding what to migrate first.',
      'Use a protocol or KMS envelope that supports ML-KEM. Version the envelope, keep existing data-format support, and plan key rewrapping or re-encryption with the provider.',
    ],
    verify: 'Exercise old and new envelopes across recipients. Verify key rotation, rejected tampering, and recovery from interruption.',
    rollback: 'Retain previous decryption capability until the inventory confirms every required old record remains readable.',
    sources: ['https://csrc.nist.gov/pubs/fips/203/final', 'https://csrc.nist.gov/pubs/ir/8547/final'],
  },
  wallet: {
    title: 'Audit wallet signers before a chain-native migration',
    steps: [
      'Inventory user wallets, service signers, delegated keys and the current spending authority. Identify signers constrained by the chain and custody tooling.',
      'Exercise the chain-native post-quantum signing path on a test network. On Algorand, verify Falcon-1024 support for the target network, wallet and custody stack before planning any rekey.',
      'Review transaction formats, fee budgets, recovery procedures, and interactions with current counterparties.',
    ],
    verify: 'Confirm the actual signing envelope and authorization state on testnet and verify every required wallet operation.',
    rollback: 'Demonstrate recovery with the new authorizer on testnet before considering any mainnet change.',
    sources: ['https://dev.algorand.co/concepts/accounts/post-quantum/', 'https://specs.algorand.co/crypto/crypto-falcon'],
  },
}

export function planMigration(report) {
  const groups = new Map()
  for (const finding of report.findings) {
    const { migration, status, location, id } = finding
    if (!Object.hasOwn(migrations, migration) || !['classical', 'review', 'legacy-hybrid'].includes(status)) continue
    const entry = groups.get(migration) ?? { migration, ...migrations[migration], evidence: [] }
    entry.evidence.push({ id, ...location })
    groups.set(migration, entry)
  }
  return structuredClone([...groups.values()])
}
