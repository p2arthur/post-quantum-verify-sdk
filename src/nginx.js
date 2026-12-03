import { classifyTlsGroup, hybridGroups } from './algorithms.js'

const prerequisites = [
  'Use Nginx linked with OpenSSL 3.5 or later or a compatible TLS provider. Confirm with nginx -V.',
  'Check effective TLS 1.3 configuration, included files and inherited group overrides in staging.',
  'Run nginx -t and check default, hybrid-only and classical-only TLS handshakes before rollout. Keep the original config for rollback.',
]

function groupDirectives(source) {
  const tokens = source.matchAll(/\s+|#[^\r\n]*|"(?:[^"\\]|\\[\s\S])*"|'(?:[^'\\]|\\[\s\S])*'|[;{}]|(?:\\[\s\S]|[^\s"'#;{}\\])+|\S/g)
  const groups = []
  let directive = []
  for (const token of tokens) {
    const [value] = token
    if (/^[\s#]/.test(value)) continue
    if (value === '"' || value === "'" || value === '\\') return null
    if (![';', '{', '}'].includes(value)) {
      directive.push(token)
      continue
    }
    const words = directive.map(([word]) => word.replace(/^(["'])(.*)\1$/, '$2'))
    if (words[0] === 'ssl_ecdh_curve') groups.push({ start: directive[0], argument: directive[1], valid: words.length === 2 && value === ';' })
    if (words[0] === 'ssl_conf_command' && words[1]?.toLowerCase() === 'groups') {
      groups.push({ start: directive[0], argument: directive[2], valid: words.length === 3 && value === ';' })
    }
    directive = []
  }
  return directive.length ? null : groups
}

export function planNginxTlsUpgrade(source) {
  const matches = groupDirectives(source)
  const manual = (reason) => ({ status: 'manual', reason, prerequisites: [...prerequisites] })
  if (!matches || matches.length > 1) return manual('The file is ambiguous. Select one TLS group directive and review its Nginx scope and overrides.')
  if (!matches.length) return manual('No explicit group list was found. Check the effective OpenSSL defaults and verify the deployed hop first.')
  const [match] = matches
  if (!match.valid) return manual('The group directive syntax needs manual review.')
  const [raw] = match.argument
  const quoted = /^(["'])(.*)\1$/.exec(raw)
  const before = quoted ? quoted[2] : raw
  const groups = before.split(':')
  const hybrid = groups.find((group) => classifyTlsGroup(group) === 'hybrid')
  const start = match.argument.index
  const line = source.slice(0, start).split('\n').length
  if (hybrid && groups[0] === hybrid && groups.every((group) => /^[\w-]+$/.test(group))) {
    return { status: 'already-configured', line, groups: before, prerequisites: [...prerequisites] }
  }
  if (!groups.every((group) => ['hybrid', 'classical', 'post-quantum'].includes(classifyTlsGroup(group))) || !groups.some((group) => classifyTlsGroup(group) === 'classical')) {
    return manual('The directive uses automatic, custom, or strict groups. Review the effective policy before editing it.')
  }
  const preferred = hybrid ?? hybridGroups[0]
  const after = [preferred, ...groups.filter((group) => group !== preferred)].join(':')
  const argument = quoted ? `${quoted[1]}${after}${quoted[1]}` : after
  const updatedText = source.slice(0, start) + argument + source.slice(start + raw.length)
  return { status: 'update', line, before, after, updatedText, prerequisites: [...prerequisites] }
}
