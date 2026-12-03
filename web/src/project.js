import { shouldDescend } from '../../src/inventory.js'

export const maxArchiveBytes = 100 * 1024 * 1024
export const maxSelectedFiles = 30000

export function projectPath(path) {
  const parts = path.replaceAll('\\', '/').split('/')
  if (parts.some((part) => !part || part === '.' || part === '..' || /[\u0000-\u001f]/.test(part)) || /^[a-z]:/i.test(parts[0])) return null
  return parts.join('/')
}

export function folderProject(files, folderName) {
  if (files.length > maxSelectedFiles) throw new Error('Choose a folder with fewer than 30,000 files, or select a ZIP of its source.')
  const name = folderName ?? files[0]?.webkitRelativePath.split('/')[0]
  if (!name || !files.length) throw new Error('This folder is empty or could not be read.')
  const entries = files.map((file) => ({ file, path: projectPath(file.webkitRelativePath.split('/').slice(1).join('/')) }))
  return { kind: 'folder', name, entries }
}

export function archiveProject(file) {
  if (!/\.zip$/i.test(file.name)) throw new Error('Choose a project folder or a .zip archive.')
  if (file.size > maxArchiveBytes) throw new Error('This ZIP is over 100 MiB. Choose a smaller source archive or import a folder.')
  return { kind: 'zip', name: file.name.slice(0, -4) || file.name, file }
}

async function readEntry(entry, path, entries) {
  if (entry.isFile) {
    if (entries.length >= maxSelectedFiles) throw new Error('Choose a folder with fewer than 30,000 files, or select a ZIP of its source.')
    const file = await new Promise((resolve, reject) => entry.file(resolve, reject))
    entries.push({ file, path: projectPath(path) })
  } else if (entry.isDirectory && (!path || shouldDescend(entry.name))) {
    const reader = entry.createReader()
    while (true) {
      const batch = await new Promise((resolve, reject) => reader.readEntries(resolve, reject))
      if (!batch.length) break
      for (const child of batch) await readEntry(child, `${path}${child.name}${child.isDirectory ? '/' : ''}`, entries)
    }
  }
}

export async function droppedProject(transfer) {
  const items = [...transfer.items].filter(({ kind }) => kind === 'file')
  const files = [...transfer.files]
  if (items.length > 1 || files.length > 1) throw new Error('Choose one project folder or ZIP at a time.')
  const entry = items[0]?.webkitGetAsEntry?.()
  if (!entry?.isDirectory) {
    if (!files.length) throw new Error('Choose a project folder or a .zip archive.')
    return archiveProject(files[0])
  }
  const entries = []
  await readEntry(entry, '', entries)
  if (!entries.length) throw new Error('No accessible files were found in this folder.')
  return { kind: 'folder', name: entry.name, entries }
}
