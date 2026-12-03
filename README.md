# Post-Quantum Verify SDK

Find cryptography in source code, check what a TLS endpoint negotiates, and stage an upgrade with evidence you can rerun. The package has a browser-compatible ESM entry point, a Node entry point, TypeScript declarations, and a CLI. It has zero runtime npm dependencies.

## Quickstart

Requires Node.js 22 or later. TLS probes also require OpenSSL 3.5 or later. Link the CLI from this checkout once, then run it from a project directory.

```sh
npm link
cd /path/to/project
pqverify run
```

To run directly from the checkout, use `node bin/pqverify.js run /path/to/project`. To install it into another project before publication, use `npm install /path/to/post-quantum-verify-sdk` and `npx pqverify run` there.

## Run the browser UI

The browser build requires Node.js 22.12 or later.

```sh
npm --prefix web ci
npm --prefix web run dev
```

Open the address printed by Vite. Import a local folder or ZIP, run the assessment, and view searchable findings and migration playbooks. The report is available in the browser and as Markdown or JSON. For a static build, run `npm --prefix web run build` and serve `web/dist/`.

The browser runs the same source inventory and report logic without uploading project files. It reads supported source and configuration files up to 512 KiB per file, with a scan limit of 12,000 eligible files or 64 MiB of source. ZIP uploads are limited to 100 MiB. Use `pqverify tls` for live TLS evidence and collect SSH observations separately.

## Audit a project

The inventory covers common RSA and elliptic-curve calls, JWTs, TLS and SSH config, Algorand and other wallet integrations, detached signatures and fixed signature widths, and symmetric primitives such as AES and HMAC. Findings include file, line, algorithm or capability, and migration status. Suggested steps include verification, rollback, and references.

```js
import { planMigration } from '@p2arthur/post-quantum-verify-sdk'
import { scanProject } from '@p2arthur/post-quantum-verify-sdk/node'

const report = await scanProject('./service')
console.log(report.counts)
console.log(planMigration(report))
```

Browser tools can call `inspectSources([{ path: 'src/auth.ts', text }])` with files supplied by the user. Source reports contain matched identifiers and locations. The Node scanner reads UTF-8 files up to 512 KiB by default, including relevant configuration and tests. It skips common dependency and generated directories, symlinks, lockfiles, and known secret file patterns. Findings are heuristic and cover the files scanned. Runtime settings, transitive cryptography, managed services, and effective infrastructure configuration require separate verification. A zero result is therefore inconclusive.

`audit --fail-on-classical` exits `1` when a classical or legacy hybrid signal is found. This includes fixtures and deliberate compatibility fallbacks, so inspect the JSON before using this gate on an existing project. Read errors exit `2` in gating mode. The JSON includes coverage and uses `schemaVersion: 1`.

## Generate a report

`pqverify run [directory]` writes Markdown to stdout. Pass `--tls <host>` more than once to add live TLS checks, `--json` for full machine-readable evidence, or `--output <file>` to save a new file. Existing output files are kept intact. The report separates source indicators from observed handshakes and includes migration evidence, priorities, and verification steps. The `report` subcommand is also available for existing scripts.

```sh
pqverify run ./service --tls service.example.com --output service-pq.md
pqverify run --manifest assessment.json --json --output assessment-result.json
```

Put a `pqverify.json` in the project directory to reuse checks with `pqverify run`. When `projects` is omitted, `run` scans that directory. Use `--manifest <file>` to select a different manifest or a custom OpenSSL executable. `directory`, `inventoryFile`, `resultFile`, and TLS `caFile` paths resolve relative to the manifest directory. SSH entries are supplied observations.

```json
{
  "title": "Service post-quantum assessment",
  "timeZone": "America/Vancouver",
  "projects": [
    { "name": "Web service", "directory": "./service" },
    { "name": "Worker source snapshot", "inventoryFile": "./worker-inventory.json", "revision": "a1b2c3d" }
  ],
  "tls": [
    { "name": "Public edge", "host": "service.example.com" },
    { "name": "Private origin", "host": "192.0.2.10", "options": { "serverName": "origin.example.com", "caFile": "./origin-ca.pem" } }
  ],
  "ssh": [
    { "name": "Worker SSH", "host": "worker.example.com", "defaultKex": "ecdh-sha2-nistp256", "hybridOnlyKex": "sntrup761x25519-sha512@openssh.com", "hostKey": "ssh-ed25519" }
  ]
}
```

```js
import { createReport, formatMarkdownReport } from '@p2arthur/post-quantum-verify-sdk/node'

const report = await createReport({ projects: [{ name: 'Service', directory: './service' }] })
console.log(formatMarkdownReport(report))
```

The CLI exits `2` when a check could not run, TLS evidence is inconclusive, or a source file could not be read. It still writes the report with the completed checks. Markdown summarizes evidence. Use `--json` to retain all inventory locations and the individual TLS probes.

## Verify TLS on each hop

The probe performs a default, a hybrid-only, and a classical-only handshake with CA and hostname verification enabled. It reports the negotiated group, server handshake signature, and protocol for each verified connection. This verifies the peer against the configured trust roots and describes the observed handshake. It does not classify every certificate signature in the chain or establish what other clients negotiate.

```sh
npx pqverify tls 192.0.2.10 --server-name origin.example.com --ca-file staging-ca.pem --json
```

Use `--openssl /path/to/openssl` to select an installed binary. The Node API is `verifyTls(host, options)`. `--require-pqc` exits `1` when the default probe does not negotiate a current hybrid or post-quantum group, even if the hybrid-only probe succeeds. If all three handshakes fail, the command exits `2`.

## Prepare an Nginx update

`pqverify nginx` previews a change to a single explicit `ssl_ecdh_curve` or `ssl_conf_command Groups` list. It prefers an RFC 10024 hybrid group and retains the other configured groups. If there are multiple directives, an automatic policy, or a custom list, it reports that the configuration needs manual review. The `--output` flag writes a new candidate file and refuses an existing destination. The SDK function `planNginxTlsUpgrade(source)` returns the same plan and the complete candidate text when an update is available.

Check which TLS library Nginx loads with `nginx -V`, test the candidate with `nginx -t` in staging, and probe the exact staged endpoint with and without hybrid support. Includes and inherited groups affect the live configuration. A reload rereads the active configuration path, so give a candidate its own staging listener or install it at the staging path before reload. Keep the original config for rollback.

## Sign and verify a migration artifact

The Node entry point supports detached Ed25519 and ML-DSA-65 signatures through Node's native crypto provider. Use Node 24.6+ or a build with ML-DSA support. Supply trusted keys and the expected algorithm from local policy. This works with exact bytes and leaves the existing envelope, key storage, expiry, replay protection and signature-acceptance policy to the application.

```js
import { generateKeyPairSync } from 'node:crypto'
import { signArtifact, verifyArtifact } from '@p2arthur/post-quantum-verify-sdk/node'

const algorithm = 'ml-dsa-65'
const { privateKey, publicKey } = generateKeyPairSync(algorithm) // demo keys
const bytes = new TextEncoder().encode('artifact bytes')
const signature = signArtifact(bytes, { algorithm, privateKey })
console.log(verifyArtifact(bytes, { algorithm, publicKey, signature }))
```

For an overlap pilot, provision separate keys and sign the same canonical bytes with both algorithms. Bind both signature slots to an application-approved envelope version and key IDs. Once the new version requires both signatures, verify both explicitly. Budget 3,309 raw bytes for ML-DSA-65 and 64 for Ed25519, before transport encoding.

[Standards and vendor references](docs/references.md)
