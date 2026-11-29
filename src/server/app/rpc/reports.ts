/** RPC handlers for report exports and remediation patch generation (`src/actions.ts`). */
import { exportReportMarkdown } from '../../report-export.ts'
import { exportReportSarif } from '../../sarif-export.ts'
import type { ActionContext } from '../action-context.ts'

function downloadReportMarkdown({ store }: ActionContext, data: { runId: string; reportId: string }) {
  return exportReportMarkdown(store(), data.runId, data.reportId)
}

function exportSarif({ store }: ActionContext, data: { runId: string; reportId?: string }) {
  const res = exportReportSarif(store(), data.runId, data.reportId)
  return { filename: res.filename, content: res.content }
}

async function generatePatch({ execution }: ActionContext, data: { runId: string; findingId: string; repo?: string }) {
  return execution().runPatchWorkflow(data.runId, data.findingId, data.repo)
}

/** Handler table backing the server functions; each entry is `(ctx: ActionContext, data)` (or a subset). */
export const reportsRpc = Object.freeze({
  downloadReportMarkdown,
  exportSarif,
  generatePatch,
})
