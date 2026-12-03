import { open, readdir, realpath } from 'node:fs/promises'
import { constants } from 'node:fs'
import { resolve, join } from 'node:path'
import { defaultMaxFileBytes, inspectSources, isSourcePath, mergeInventory, shouldDescend } from './inventory.js'

async function* walk(root, relative, coverage) {
  const entries = await readdir(join(root, relative), { withFileTypes: true })
  entries.sort((left, right) => left.name < right.name ? -1 : Number(left.name > right.name))
  for (const entry of entries) {
    const path = relative ? `${relative}/${entry.name}` : entry.name
    if (entry.isDirectory() && shouldDescend(entry.name)) yield* walk(root, path, coverage)
    if (entry.isFile() && isSourcePath(path)) yield path
    if (entry.isSymbolicLink()) coverage.symlinksSkipped += 1
  }
}

async function readSource(root, path, limit) {
  const absolute = join(root, path)
  if (await realpath(absolute) !== absolute) return null
  const file = await open(absolute, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0))
  try {
    const stat = await file.stat()
    if (!stat.isFile() || stat.size > limit) return null
    const buffer = Buffer.allocUnsafe(Math.min(limit + 1, stat.size + 1))
    let offset = 0
    while (offset < buffer.length) {
      const { bytesRead } = await file.read(buffer, offset, buffer.length - offset, offset)
      if (!bytesRead) return new TextDecoder('utf-8', { fatal: true }).decode(buffer.subarray(0, offset))
      offset += bytesRead
    }
    return null
  } finally {
    await file.close()
  }
}

export async function scanProject(directory = '.', { maxFileBytes = defaultMaxFileBytes } = {}) {
  if (!Number.isSafeInteger(maxFileBytes) || maxFileBytes < 1 || maxFileBytes > 16 * 1024 * 1024) {
    throw new RangeError('maxFileBytes must be between 1 and 16777216')
  }
  const root = await realpath(resolve(directory))
  const coverage = { unreadableFiles: [], symlinksSkipped: 0 }
  const report = inspectSources([])
  for await (const path of walk(root, '', coverage)) {
    let source
    try {
      source = await readSource(root, path, maxFileBytes)
    } catch {
      coverage.unreadableFiles.push(path)
    }
    if (source == null) {
      report.filesSkipped += 1
      continue
    }
    mergeInventory(report, inspectSources([{ path, text: source }]))
  }
  return { ...report, coverage }
}
