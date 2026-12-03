import '@fontsource-variable/archivo/wdth.css'
import '@fontsource/ibm-plex-sans/latin-400.css'
import '@fontsource/ibm-plex-sans/latin-500.css'
import '@fontsource/ibm-plex-sans/latin-600.css'
import './studio.css'
import { isSourcePath } from '../../src/inventory.js'
import { formatMarkdownReport } from '../../src/report-markdown.js'
import { icon } from './icons.js'
import { archiveProject, droppedProject, folderProject } from './project.js'
import { initFilters, previewFiles, renderAssessment, renderFindings, sortFindings } from './results.js'
import { sampleProject } from './sample.js'

const $ = (id) => document.getElementById(id)
const buttons = [...document.querySelectorAll('[data-view]')]
const viewNames = { import: 'Import project', findings: 'Findings', report: 'Report' }
const state = { project: null, result: null, findings: [], worker: null, importToken: 0, filter: 'all', query: '', page: 0 }
let dropDepth = 0

for (const indicator of document.querySelectorAll('[data-icon]')) indicator.append(icon(indicator.dataset.icon))
initFilters()

function setView(view, focus = true) {
  if (view !== 'import' && !state.result) return
  for (const key of Object.keys(viewNames)) $(`view-${key}`).hidden = key !== view
  for (const button of buttons) {
    const active = button.dataset.view === view
    if (active) button.setAttribute('aria-current', 'page')
    else button.removeAttribute('aria-current')
    button.disabled = button.dataset.view !== 'import' && !state.result
  }
  $('view-label').textContent = viewNames[view]
  $('nav-count').hidden = !state.result
  $('nav-count').textContent = state.findings.length.toLocaleString()
  if (focus) {
    $(`${view}-heading`).focus({ preventScroll: true })
    window.scrollTo(0, 0)
  }
}

function errorMessage(message = '') {
  $('import-error').hidden = !message
  $('import-error').textContent = message
}

function choose(kind) {
  const input = $(`${kind}-input`)
  input.value = ''
  input.click()
}

function stopWorker() {
  state.worker?.terminate()
  state.worker = null
  $('scan-progress').hidden = true
  $('cancel-assessment').hidden = true
  $('run-assessment').disabled = false
  $('change-project').disabled = false
}

function setProject(project, focus = true) {
  state.importToken += 1
  stopWorker()
  state.project = project
  state.result = null
  state.findings = []
  state.filter = 'all'
  state.query = ''
  state.page = 0
  $('finding-search').value = ''
  errorMessage()
  $('drop-zone').hidden = !!project
  $('sample-options').hidden = !!project
  $('selected-project').hidden = !project
  $('rail-project').hidden = !project
  if (project) {
    $('rail-project-name').textContent = project.name
    $('selection-name').textContent = project.name
    const paths = project.entries?.map((entry) => entry.path).filter((path) => path && isSourcePath(path))
    const detail = project.kind === 'zip' ? `ZIP archive · ${(project.file.size / (1024 * 1024)).toLocaleString(undefined, { maximumFractionDigits: 2 })} MiB`
      : `${project.entries.length.toLocaleString()} selected · ${paths.length.toLocaleString()} eligible source files`
    $('selection-detail').textContent = detail
    $('file-preview').hidden = !paths?.length
    previewFiles($('file-preview'), paths?.slice(0, 4) ?? [])
  }
  setView('import', focus)
  if (project && focus) $('run-assessment').focus({ preventScroll: true })
}

function startAssessment() {
  if (!state.project || state.worker) return
  errorMessage()
  state.result = null
  state.findings = []
  setView('import', false)
  let worker
  try {
    worker = new Worker(new URL('./assessment.worker.js', import.meta.url), { type: 'module' })
  } catch {
    errorMessage('The assessment worker could not start in this browser.')
    return
  }
  state.worker = worker
  $('run-assessment').disabled = true
  $('change-project').disabled = true
  $('cancel-assessment').hidden = false
  $('scan-progress').hidden = false
  $('progress-meter').removeAttribute('value')
  $('progress-label').textContent = 'Preparing assessment'
  $('announcement').textContent = 'Assessment started.'

  const fail = (message) => {
    if (state.worker !== worker) return
    stopWorker()
    errorMessage(message)
    $('run-assessment').focus()
  }
  worker.onerror = () => fail('The assessment stopped unexpectedly. Try a smaller source folder or ZIP.')
  worker.onmessage = ({ data }) => {
    if (state.worker !== worker) return
    if (data.type === 'error') {
      fail(data.message)
      return
    }
    if (data.type === 'progress') {
      const { phase, completed, total } = data.progress
      $('progress-label').textContent = total ? `${phase} · ${completed.toLocaleString()} of ${total.toLocaleString()}` : phase
      if (total) {
        $('progress-meter').max = total
        $('progress-meter').value = completed
      } else {
        $('progress-meter').removeAttribute('value')
      }
      return
    }
    if (data.type === 'complete') {
      stopWorker()
      state.result = data
      state.findings = sortFindings(data.report.projects[0].inventory.findings)
      renderAssessment(state.result, state.findings)
      renderFindings(state.findings, state)
      setView('findings')
      $('announcement').textContent = `Assessment complete. ${state.findings.length} findings.`
    }
  }
  try {
    worker.postMessage(state.project)
  } catch {
    fail('The selected files could not be read. Reimport the project and try again.')
  }
}

function download(format) {
  if (!state.result) return
  const report = state.result.report
  const source = format === 'md' ? formatMarkdownReport(report) : `${JSON.stringify(report, null, 2)}\n`
  const filename = report.projects[0].name.normalize('NFKD').replace(/[^a-z\d._-]+/gi, '-').replace(/^[.-]+|[.-]+$/g, '').slice(0, 70) || 'project'
  const url = URL.createObjectURL(new Blob([source], { type: format === 'md' ? 'text/markdown;charset=utf-8' : 'application/json' }))
  const link = document.createElement('a')
  link.href = url
  link.download = `${filename}-pqverify.${format}`
  document.body.append(link)
  link.click()
  link.remove()
  setTimeout(() => URL.revokeObjectURL(url), 5000)
  $('announcement').textContent = `${format === 'md' ? 'Markdown' : 'JSON'} report downloaded.`
}

for (const button of buttons) button.addEventListener('click', () => setView(button.dataset.view))
for (const button of document.querySelectorAll('[data-pick]')) button.addEventListener('click', () => choose(button.dataset.pick))
$('new-assessment').addEventListener('click', () => setProject(null))
$('change-project').addEventListener('click', () => {
  setProject(null)
  choose('folder')
})
$('run-assessment').addEventListener('click', startAssessment)
$('cancel-assessment').addEventListener('click', () => {
  stopWorker()
  $('announcement').textContent = 'Assessment canceled.'
  $('run-assessment').focus()
})
$('sample-project').addEventListener('click', () => {
  setProject(sampleProject, false)
  startAssessment()
})
for (const kind of ['folder', 'zip']) {
  $(`${kind}-input`).addEventListener('change', ({ currentTarget }) => {
    if (!currentTarget.files.length) return
    try {
      setProject(kind === 'folder' ? folderProject([...currentTarget.files]) : archiveProject(currentTarget.files[0]))
    } catch (error) {
      errorMessage(error.message)
    }
  })
}
const dropZone = $('drop-zone')
dropZone.addEventListener('dragenter', (event) => {
  event.preventDefault()
  dropDepth += 1
  dropZone.classList.add('drag-over')
})
dropZone.addEventListener('dragover', (event) => {
  event.preventDefault()
  event.dataTransfer.dropEffect = 'copy'
})
dropZone.addEventListener('dragleave', () => {
  dropDepth = Math.max(0, dropDepth - 1)
  if (!dropDepth) dropZone.classList.remove('drag-over')
})
dropZone.addEventListener('drop', async (event) => {
  event.preventDefault()
  dropDepth = 0
  dropZone.classList.remove('drag-over')
  errorMessage()
  const token = ++state.importToken
  try {
    const project = await droppedProject(event.dataTransfer)
    if (token === state.importToken) setProject(project)
  } catch (error) {
    if (token === state.importToken) errorMessage(error.message)
  }
})
for (const event of ['dragover', 'drop']) document.addEventListener(event, (e) => {
  if (e.dataTransfer.types.includes('Files')) e.preventDefault()
})
$('finding-filters').addEventListener('click', ({ target }) => {
  const button = target.closest('[data-filter]')
  if (!button) return
  state.filter = button.dataset.filter
  state.page = 0
  renderFindings(state.findings, state)
})
$('finding-search').addEventListener('input', ({ currentTarget }) => {
  state.query = currentTarget.value
  state.page = 0
  renderFindings(state.findings, state)
})
for (const [direction, delta] of [['prev', -1], ['next', 1]]) {
  $(`findings-${direction}`).addEventListener('click', () => {
    state.page += delta
    renderFindings(state.findings, state)
  })
}
document.querySelector('[data-open-report]').addEventListener('click', () => setView('report'))
$('report-view-findings').addEventListener('click', () => setView('findings'))
$('download-markdown').addEventListener('click', () => download('md'))
$('download-json').addEventListener('click', () => download('json'))
