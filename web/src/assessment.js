import { unzipSync } from 'fflate'
import { defaultMaxFileBytes, inspectSources, isSourcePath, mergeInventory } from '../../src/inventory.js'
import { planMigration } from '../../src/migrations.js'
import { assembleReport } from '../../src/report-model.js'
import { maxArchiveBytes, projectPath } from './project.js'

const maxSourceBytes = 64 * 1024 * 1024
const maxSourceFiles = 12000
const decoder = new TextDecoder('utf-8', { fatal: true })

async function readArchive(file, tally) {
  if (file.size > maxArchiveBytes) throw new Error('This ZIP is over 100 MiB.')
  let bytesSelected = 0
  let filesSelected = 0
  let limitReached = false
  let archive
  try {
    archive = unzipSync(new Uint8Array(await file.arrayBuffer()), {
      filter: ({ name: path, size, originalSize, compression }) => {
        const clean = projectPath(path)
        if (path.endsWith('/')) return false
        if (!clean || !isSourcePath(clean)) {
          tally.ignored += 1
          return false
        }
        const sourceSize = compression === 0 ? Math.max(size, originalSize) : originalSize
        if (!Number.isSafeInteger(sourceSize) || sourceSize < 0 || sourceSize > defaultMaxFileBytes) {
          tally.skipped += 1
          return false
        }
        if (filesSelected >= maxSourceFiles || bytesSelected + sourceSize > maxSourceBytes) {
          limitReached = true
          return false
        }
        filesSelected += 1
        bytesSelected += sourceSize
        return true
      },
    })
  } catch {
    throw new Error('This ZIP could not be opened. Choose an unencrypted ZIP or import the project folder.')
  }
  if (limitReached) throw new Error('This project exceeds the browser scan limit of 12,000 eligible files or 64 MiB of source. Import a smaller folder.')
  return Object.entries(archive).map(([path, bytes]) => [projectPath(path), bytes])
}

export async function assessProject(project, onProgress = () => {}) {
  const inventory = { ...inspectSources([]), coverage: { unreadableFiles: [], symlinksSkipped: 0 } }
  const tally = { ignored: 0, skipped: 0 }
  const name = project.name
  let entries
  if (project.kind === 'zip') {
    onProgress({ phase: 'Opening ZIP', completed: 0, total: 0 })
    entries = await readArchive(project.file, tally)
  } else if (project.kind === 'folder') {
    entries = project.entries.filter(({ path }) => {
      if (path && isSourcePath(path)) return true
      tally.ignored += 1
      return false
    }).map(({ path, file }) => [path, file])
  } else {
    entries = project.entries.map(({ path, text }) => [path, text])
  }
  entries.sort(([a], [b]) => a < b ? -1 : Number(a > b))
  let inspectedBytes = 0
  let inspectedFiles = 0
  let completed = 0
  const total = entries.length
  onProgress({ phase: 'Scanning source', completed, total })
  for (const [path, input] of entries) {
    const size = typeof input === 'string' ? new TextEncoder().encode(input).length : (input.size ?? input.byteLength)
    if (size > defaultMaxFileBytes) {
      tally.skipped += 1
    } else {
      if (inspectedFiles >= maxSourceFiles || inspectedBytes + size > maxSourceBytes) {
        throw new Error('This project exceeds the browser scan limit of 12,000 eligible files or 64 MiB of source. Import a smaller folder.')
      }
      inspectedBytes += size
      inspectedFiles += 1
      let content
      try {
        content = typeof input === 'string' ? input : decoder.decode(input.arrayBuffer ? await input.arrayBuffer() : input)
      } catch {
        inventory.coverage.unreadableFiles.push(path)
        tally.skipped += 1
      }
      if (content !== undefined) mergeInventory(inventory, inspectSources([{ path, text: content }]))
    }
    completed += 1
    if (completed % 16 === 0 || completed === total) onProgress({ phase: 'Scanning source', completed, total })
  }
  inventory.filesSkipped += tally.skipped
  const projectReport = { name, status: 'complete', evidence: 'source scan', inventory, migrations: planMigration(inventory) }
  const report = assembleReport({
    title: `${name} · Post-quantum assessment`,
    timeZone: Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC',
    projects: [projectReport],
    notes: [
      `Browser source scan. ${tally.ignored} files were outside the supported source and configuration formats or in excluded paths.`,
      'Live TLS and SSH handshakes require separate evidence. Source indicators include fixtures and compatibility paths.',
      ...(project.kind === 'sample' ? ['Sample project with synthetic source files.'] : []),
    ],
  })
  return { report, ignored: tally.ignored }
}
