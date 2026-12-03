import { assessProject } from './assessment.js'

self.onmessage = async ({ data: project }) => {
  try {
    const result = await assessProject(project, (progress) => self.postMessage({ type: 'progress', progress }))
    self.postMessage({ type: 'complete', ...result })
  } catch (error) {
    self.postMessage({ type: 'error', message: error.message })
  }
}
