# Standards and vendor references

## Discovery and migration

- [NIST IR 8547, Transition to Post-Quantum Cryptography Standards](https://csrc.nist.gov/pubs/ir/8547/final) describes the transition for quantum-vulnerable digital signature and key-establishment standards.
- [NIST NCCoE migration project](https://www.nccoe.nist.gov/applied-cryptography/migration-to-pqc) covers discovery, inventory and interoperability. [CycloneDX CBOM](https://cyclonedx.org/capabilities/cbom/) defines a standard inventory format for future report interchange. The SDK currently emits its own versioned JSON.
- [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) defines ML-KEM. [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) defines ML-DSA. [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final) defines SLH-DSA.
- [December 2026 joint industry statement](https://openai.com/index/joint-statement-post-quantum-cryptography/) supports moving to the NIST algorithms and accelerating migration.

## TLS and SSH

- [RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html) defines the three hybrid ECDHE and ML-KEM groups checked by the SDK in TLS 1.3.
- [OpenSSL group documentation](https://docs.openssl.org/3.5/man3/SSL_CTX_set1_groups/) and [s_client documentation](https://docs.openssl.org/3.5/man1/openssl-s_client/) cover group support and peer verification.
- [NGINX post-quantum configuration](https://docs.nginx.com/app-delivery/aws/quickstart/pqc/) covers explicit hybrid group ordering, TLS version and verification.
- [Cloudflare edge/origin guidance](https://developers.cloudflare.com/ssl/post-quantum-cryptography/pqc-to-origin/) covers key agreement and authentication on the origin connection. [Automatic key exchange](https://developers.cloudflare.com/ssl/origin-configuration/automatic-key-exchange/) describes current controls and says the legacy Origin Post-Quantum Encryption API is a no-op. This is why the SDK uses handshake evidence and stages Nginx changes locally.
- [OpenSSH post-quantum guidance](https://www.openssh.org/pq.html) and [RFC 10042](https://www.rfc-editor.org/rfc/rfc10042.html) cover hybrid key exchange. Effective SSH host and user authentication need their own inventory.

## Signatures and wallets

- [RFC 9964](https://www.rfc-editor.org/rfc/rfc9964.html) specifies ML-DSA in JOSE and COSE, including key and signature sizes. [RFC 8725](https://www.rfc-editor.org/rfc/rfc8725.html) covers JWT verification policy.
- [Node.js crypto](https://nodejs.org/api/crypto.html) documents native Ed25519 and ML-DSA key and signature support.
- [Algorand migration article](https://algorand.co/blog/quantum-migration-is-security-debt-accumulating-today) discusses size constraints and crypto agility. The [Algorand post-quantum account guide](https://dev.algorand.co/concepts/accounts/post-quantum/) documents native Falcon-1024 signing and wallet compatibility caveats. The [protocol specification](https://specs.algorand.co/crypto/crypto-falcon) specifies Algorand's Falcon variant. Use the chain implementation for wallet operations.
