import { icon } from './icons.js'

export const pageSize = 18
export const statuses = {
  classical: ['Classical', 'classical'],
  review: ['Needs review', 'review'],
  hybrid: ['Hybrid', 'pq'],
  'legacy-hybrid': ['Legacy hybrid', 'classical'],
  'post-quantum': ['Post-quantum', 'pq'],
  symmetric: ['Symmetric', 'symmetric'],
}
const useNames = {
  signature: 'Signature', mac: 'MAC', encryption: 'Encryption', 'key-establishment': 'Key establishment',
  'public-key': 'Public key', 'hash-or-mac': 'Hash or MAC', wallet: 'Wallet', authentication: 'Authentication',
}
const statusOrder = ['classical', 'legacy-hybrid', 'review', 'post-quantum', 'hybrid', 'symmetric']
const metricGroups = [
  { id: 'classical', name: 'Classical', statuses: ['classical', 'legacy-hybrid'] },
  { id: 'review', name: 'Needs review', statuses: ['review'] },
  { id: 'pq', name: 'Hybrid / PQ', statuses: ['hybrid', 'post-quantum'] },
  { id: 'symmetric', name: 'Symmetric', statuses: ['symmetric'] },
]
const filters = [{ id: 'all', name: 'All findings' }, ...metricGroups]
const $ = (id) => document.getElementById(id)
const number = (value) => value.toLocaleString()

function element(tag, text, classes) {
  const node = document.createElement(tag)
  if (text !== undefined) node.textContent = text
  if (classes) node.className = classes
  return node
}

function statusBadge(key) {
  const [name, tone] = statuses[key]
  const wrapper = element('span', undefined, `status tone-${tone}`)
  wrapper.append(element('i'), element('span', name))
  return wrapper
}

function findingLocation(finding) {
  return `${finding.location.path}:${finding.location.line}`
}

function renderMetrics(id, summary) {
  $(id).replaceChildren(...metricGroups.map((group) => {
    const value = group.statuses.reduce((sum, status) => sum + summary.counts[status], 0)
    const metric = element('div', undefined, 'metric')
    const label = element('span', undefined, 'metric-label')
    label.append(element('i', undefined, `tone-${group.id}`), element('span', group.name))
    metric.append(label, element('strong', number(value)))
    return metric
  }))
}

export function initFilters() {
  $('finding-filters').append(...filters.map(({ id, name }) => {
    const button = element('button', name, 'filter')
    button.type = 'button'
    button.dataset.filter = id
    button.setAttribute('aria-pressed', String(id === 'all'))
    return button
  }))
}

export function sortFindings(findings) {
  return [...findings].sort((a, b) => statusOrder.indexOf(a.status) - statusOrder.indexOf(b.status))
}

export function renderFindings(findings, { filter, query, page, result }) {
  const matchStatuses = filters.find(({ id }) => id === filter)?.statuses
  const term = query.trim().toLowerCase()
  const matches = findings.filter((finding) => (!matchStatuses || matchStatuses.includes(finding.status)) && (!term
    || `${finding.algorithm} ${finding.location.path} ${finding.id} ${useNames[finding.use]}`.toLowerCase().includes(term)))
  const first = page * pageSize
  $('findings-rows').replaceChildren(...matches.slice(first, first + pageSize).map((finding) => {
    const row = element('tr')
    const algorithm = element('td', finding.algorithm)
    algorithm.append(element('small', useNames[finding.use], 'finding-use'))
    const status = element('td')
    status.append(statusBadge(finding.status))
    row.append(algorithm, status, element('td', findingLocation(finding)))
    return row
  }))
  for (const button of $('finding-filters').children) button.setAttribute('aria-pressed', String(button.dataset.filter === filter))
  $('findings-table-wrap').hidden = !matches.length
  $('empty-findings').hidden = !!matches.length
  const hasSource = result?.report.projects[0].inventory.filesScanned > 0
  $('empty-findings').textContent = findings.length ? 'No findings match these filters.'
    : hasSource ? 'No cryptography indicators matched in the scanned source.' : 'No supported source files were available to scan.'
  $('findings-pagination').hidden = matches.length <= pageSize
  $('findings-range').textContent = `${number(first + 1)}–${number(Math.min(first + pageSize, matches.length))} of ${number(matches.length)}`
  $('findings-prev').disabled = page === 0
  $('findings-next').disabled = first + pageSize >= matches.length
}

function renderPlaybooks(items) {
  if (!items.length) {
    $('report-playbooks').replaceChildren(element('p', 'No migration playbook matched the source findings.'))
    return
  }
  $('report-playbooks').replaceChildren(...items.map((item, index) => {
    const details = element('details', undefined, 'playbook')
    details.open = index === 0
    const steps = element('ol')
    steps.append(...item.steps.map((step) => element('li', step)))
    const links = element('div', undefined, 'playbook-links')
    links.append(...item.sources.map((source) => {
      const link = element('a', new URL(source).hostname.replace(/^www\./, ''))
      link.href = source
      link.target = '_blank'
      link.rel = 'noreferrer'
      return link
    }))
    const verify = element('p')
    const rollback = element('p')
    verify.append(element('strong', 'Verify '), item.verify)
    rollback.append(element('strong', 'Rollback '), item.rollback)
    details.append(element('summary', item.title), steps, verify, rollback, links)
    return details
  }))
}

export function renderAssessment(result, findings) {
  const project = result.report.projects[0]
  const { inventory } = project
  const coverage = `${number(inventory.filesScanned)} files scanned · ${number(inventory.filesSkipped)} eligible files skipped · ${number(result.ignored)} outside the scan scope`
  const reads = inventory.coverage.unreadableFiles.length
  const scope = `${coverage}${reads ? ` · ${number(reads)} unreadable` : ''}. Findings reflect supported source patterns.`
  $('findings-summary').textContent = `${project.name} · ${number(findings.length)} ${findings.length === 1 ? 'indicator' : 'indicators'}`
  $('findings-coverage').textContent = scope
  $('report-coverage').textContent = scope
  $('report-project').textContent = `${project.name} · Browser source scan`
  renderMetrics('findings-metrics', inventory)
  renderMetrics('report-metrics', inventory)
  $('report-actions').replaceChildren(...result.report.actions.map((action) => {
    const panel = element('section', undefined, 'report-action')
    panel.append(element('h2', action.title), element('p', action.evidence), element('p', action.verify))
    return panel
  }))
  renderPlaybooks(project.migrations)
  $('report-evidence-panel').hidden = !findings.length
  $('report-evidence').replaceChildren(...findings.slice(0, 5).map((finding) => {
    const item = element('li')
    item.append(statusBadge(finding.status), element('span', finding.algorithm), element('code', findingLocation(finding)))
    return item
  }))
}

export function previewFiles(list, paths) {
  list.replaceChildren(...paths.map((path) => {
    const item = element('li')
    item.append(icon('file'), element('span', path))
    return item
  }))
}
