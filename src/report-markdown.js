const humanStatus = {
  classical: 'Classical', review: 'Review', hybrid: 'Hybrid', 'legacy-hybrid': 'Legacy hybrid',
  'post-quantum': 'Post-quantum', symmetric: 'Symmetric',
  'hybrid-preferred': 'Hybrid preferred', 'post-quantum-preferred': 'Post-quantum preferred',
  'hybrid-available': 'Hybrid available', 'classical-observed': 'Classical observed', inconclusive: 'Inconclusive',
  'certificate-error': 'Certificate error', 'client-error': 'Client error', failed: 'Failed', 'timed-out': 'Timed out',
}

function clean(value) {
  return String(value ?? '—').replace(/\s+/g, ' ').replace(/[\p{Cc}\p{Cf}]/gu, '').replace(/[\\`*_[\]<>|#]/g, '\\$&')
}

function table(headers, rows) {
  const row = (cells) => `| ${cells.map(clean).join(' | ')} |`
  return [row(headers), row(headers.map(() => '---')), ...rows.map(row), '']
}

function formatDate(report) {
  return new Intl.DateTimeFormat('en-US', {
    dateStyle: 'long', timeStyle: 'short', timeZone: report.timeZone,
  }).format(new Date(report.generatedAt))
}

function evidencePriority(finding) {
  const fixture = /(?:^|\/)(?:test|tests|e2e|examples?|fixtures?|__mocks__|__tests__)(?:\/|$)|\.(?:test|spec)\.|(?:^|\/)(?:[^/]*demos?\.json|scripts\/(?:test|verify)[^/]*)$/i.test(finding.location.path)
  const score = finding.id === 'signature-size-assumption' ? 0
    : finding.status === 'legacy-hybrid' ? 1
      : finding.priority === 'high' ? 2
        : finding.status === 'classical' ? 3
          : finding.status === 'post-quantum' ? 4
            : finding.id.includes('operation') || finding.id.includes('authorization') ? 5 : 6
  return score + (fixture ? 10 : 0)
}

function projectEvidence(inventory, maxFindings) {
  const flags = inventory.findings.filter((finding) => finding.status !== 'symmetric')
  const records = []
  const seen = new Set()
  for (const finding of flags.sort((a, b) => evidencePriority(a) - evidencePriority(b))) {
    const key = `${finding.location.path}|${finding.id}|${finding.algorithm}`
    if (seen.has(key)) continue
    seen.add(key)
    records.push(finding)
    if (records.length >= maxFindings) break
  }
  return records
}

function probeLabel(probe) {
  if (probe.status !== 'verified') return humanStatus[probe.status]
  return probe.group ?? 'Verified, group unknown'
}

function evidenceNote(item) {
  return `${item.evidence}${item.observedAt ? ` (${item.observedAt})` : ''}`
}

function scopeDetails(item) {
  const lines = []
  if (item.note) lines.push(`- ${clean(item.name)} — ${clean(item.note)}`)
  return lines
}

export function formatMarkdownReport(report, { maxFindings = 5 } = {}) {
  if (!Number.isSafeInteger(maxFindings) || maxFindings < 1) throw new RangeError('maxFindings must be a positive integer')
  const lines = [`# ${clean(report.title)}`, '', `Generated ${clean(formatDate(report))} (${clean(report.timeZone)}).`, '']
  const projects = report.projects.filter((item) => item.status === 'complete')
  const tls = report.tls.filter((item) => item.status === 'complete')
  const ssh = report.ssh.filter((item) => item.status === 'complete')
  const preferred = tls.filter((item) => item.result.keyAgreement.endsWith('-preferred')).length
  const classical = tls.filter((item) => item.result.keyAgreement === 'classical-observed').length
  const coverage = report.coverage
  const quantity = (count, label) => `${count} ${label}${count === 1 ? '' : 's'}`
  lines.push(`${quantity(projects.length, 'project snapshot')}, ${quantity(tls.length, 'TLS result')}, ${quantity(ssh.length, 'SSH observation')}.`, '')
  if (tls.length) lines.push(`Hybrid or post-quantum key exchange preferred on ${quantity(preferred, 'endpoint')}. Classical key exchange observed on ${quantity(classical, 'endpoint')}.`, '')
  if (coverage.errors || coverage.inconclusiveTls || coverage.unreadableFiles) {
    lines.push(`Coverage requires review. ${coverage.errors} checks could not run, ${coverage.inconclusiveTls} TLS results were inconclusive, and ${coverage.unreadableFiles} source files were unreadable.`, '')
  }
  if (report.actions.length) {
    lines.push('## Priority updates', '')
    for (const action of report.actions) {
      lines.push(`- **${clean(action.title)}** · ${clean(action.target)}. ${clean(action.evidence)} ${clean(action.verify)}`)
    }
    lines.push('')
  }
  if (report.tls.length) {
    lines.push('## TLS connections', '')
    lines.push(...table(['Connection', 'Evidence', 'Assessment', 'Default KEX', 'Hybrid only', 'Classical only', 'Default handshake signature'],
      tls.map(({ name, result, ...item }) => [name, evidenceNote(item), humanStatus[result.keyAgreement],
        probeLabel(result.preferred), probeLabel(result.hybridOnly), probeLabel(result.classicalOnly), result.preferred.signature])))
    lines.push('TLS results describe the observed peer and server handshake signature. Certificate-chain algorithms and untested connections require separate evidence.', '')
  }
  if (report.ssh.length) {
    lines.push('## SSH connections', '')
    lines.push(...table(['Connection', 'Evidence', 'Default KEX', 'Hybrid only', 'Host key'],
      ssh.map((item) => [item.name, evidenceNote(item), item.defaultKex, item.hybridOnlyKex, item.hostKey])))
  }
  if (report.projects.length) {
    lines.push('## Source inventory', '')
    lines.push(...table(['Project', 'Revision', 'Evidence', 'Files', 'Classical', 'Review', 'Hybrid / PQ', 'Legacy hybrid', 'Symmetric'],
      projects.map(({ name, revision, inventory, ...item }) => [name, revision, evidenceNote(item), inventory.filesScanned,
        inventory.counts.classical, inventory.counts.review, inventory.counts.hybrid + inventory.counts['post-quantum'],
        inventory.counts['legacy-hybrid'], inventory.counts.symmetric])))
    lines.push('Counts are source indicators, including fixtures and compatibility paths. A zero count only describes the files and patterns scanned.', '')
    for (const { name, inventory, migrations } of projects) {
      const evidence = projectEvidence(inventory, maxFindings)
      const unreadable = inventory.coverage?.unreadableFiles ?? []
      if (!evidence.length && !inventory.filesSkipped && !inventory.coverage?.symlinksSkipped) continue
      lines.push(`### ${clean(name)}`, '')
      lines.push(...evidence.map((finding) => `- ${clean(humanStatus[finding.status])} · ${clean(finding.algorithm)} at ${clean(finding.location.path)}:${finding.location.line}`))
      if (inventory.filesSkipped || inventory.coverage?.symlinksSkipped) {
        lines.push(`- Coverage · ${inventory.filesSkipped} eligible files skipped, ${inventory.coverage?.symlinksSkipped ?? 0} symlinks skipped, ${unreadable.length} unreadable files.`)
      }
      lines.push('')
      if (migrations.length) lines.push(`Migration paths · ${migrations.map((item) => clean(item.title)).join(' · ')}.`, '')
    }
    const paths = new Map()
    for (const project of projects) for (const item of project.migrations) paths.set(item.migration, item)
    if (paths.size) {
      lines.push('## Migration playbooks', '')
      for (const item of paths.values()) {
        lines.push(`### ${clean(item.title)}`, '', ...item.steps.map((step) => `- ${clean(step)}`),
          `- **Verify** · ${clean(item.verify)}`, `- **Rollback** · ${clean(item.rollback)}`, '',
          item.sources.map((source, index) => `[Reference ${index + 1}](${source})`).join(' · '), '')
      }
    }
  }
  const problems = [...report.projects, ...report.tls, ...report.ssh].filter((item) => item.status === 'error')
  if (problems.length) {
    lines.push('## Checks that could not run', '', ...problems.map((item) => `- ${clean(item.name)} — ${clean(item.error)}`), '')
  }
  const scope = [...report.notes.map((note) => `- ${clean(note)}`), ...[...projects, ...tls, ...ssh].flatMap(scopeDetails)]
  if (scope.length) lines.push('## Scope notes', '', ...scope, '')
  return lines.join('\n')
}
