function actionsFor(projects, tls, ssh) {
  const actions = []
  for (const item of tls) {
    if (item.status === 'error' || item.result.keyAgreement === 'inconclusive') continue
    const { keyAgreement, preferred, classicalOnly } = item.result
    if (['classical-observed', 'hybrid-available'].includes(keyAgreement)) {
      actions.push({ title: 'Enable or prefer hybrid TLS key exchange', target: item.name,
        evidence: preferred.group ? `The default handshake negotiated ${preferred.group}.`
          : classicalOnly.group ? `The classical-only check negotiated ${classicalOnly.group}.` : 'The probe recorded classical key exchange.',
        verify: 'Stage an ML-KEM-capable TLS stack, then repeat the default and hybrid-only probes on this connection. Test the classical fallback if required.' })
    }
  }
  const widths = new Map()
  for (const item of projects) {
    if (item.status === 'error') continue
    const width = item.inventory.findings.find((finding) => finding.id === 'signature-size-assumption')
    if (!width) continue
    const location = `${width.location.path}:${width.location.line}`
    const targets = widths.get(location) ?? []
    targets.push(item.name)
    widths.set(location, targets)
  }
  for (const [evidence, targets] of widths) {
    actions.push({ title: 'Version the signature format and test larger signatures', target: targets.join(', '),
      evidence: `Fixed signature width at ${evidence}.`,
      verify: 'Stage verifiers before changing the signer. Exercise old and new envelopes, tampering, expiry where applicable, and transport size limits.' })
  }
  const sshPolicies = new Map()
  for (const item of ssh) {
    if (item.status === 'error' || item.defaultKexStatus !== 'classical' || item.hybridOnlyKexStatus !== 'hybrid') continue
    const evidence = `Default KEX used ${item.defaultKex}. A hybrid-only offer negotiated ${item.hybridOnlyKex}.`
    const targets = sshPolicies.get(evidence) ?? []
    targets.push(item.name)
    sshPolicies.set(evidence, targets)
  }
  for (const [evidence, targets] of sshPolicies) {
    actions.push({ title: 'Review SSH client key exchange order', target: targets.join(', '), evidence,
      verify: 'Repeat the authorized connection with the effective client policy. Check the negotiated key exchange and the separate host key algorithm.' })
  }
  const classicalAuth = tls.filter((item) => item.status === 'complete' && item.result.preferred.signatureStatus === 'classical')
  if (classicalAuth.length) {
    actions.push({ title: 'Plan post-quantum TLS authentication', target: classicalAuth.map((item) => item.name).join(', '),
      evidence: 'The default TLS handshake used a classical signature.',
      verify: 'Confirm certificate authority and client support. Test server authentication and certificate trust independently from key exchange.' })
  }
  return actions
}

export function assembleReport({ title, timeZone = 'UTC', projects, tls = [], ssh = [], notes = [] }) {
  if (!projects.length && !tls.length && !ssh.length) throw new TypeError('provide at least one project or connection')
  const checks = [...projects, ...tls, ...ssh]
  const errors = checks.filter((item) => item.status === 'error').length
  const inconclusiveTls = tls.filter((item) => item.status === 'complete' && item.result.keyAgreement === 'inconclusive').length
  const unreadableFiles = projects.reduce((total, item) => total + (item.inventory?.coverage?.unreadableFiles.length ?? 0), 0)
  return {
    schemaVersion: 1, title, generatedAt: new Date().toISOString(), timeZone,
    projects, tls, ssh, actions: actionsFor(projects, tls, ssh), notes,
    coverage: { errors, inconclusiveTls, unreadableFiles },
  }
}
