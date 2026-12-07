/**
 * C27 W0D — real Playwright upload→render `browser_exec` custody choreography (defensive QA only).
 *
 * Replaces the dead `browser_exec` stub (`nonce: ''`, `bindingInstalled: false`, `cleanTwin: null`) with a live
 * host-driven choreography: a per-run cryptographic sink nonce is minted, a benign and an active-markup SVG/HTML
 * asset are uploaded through the brokered binary multipart transport, then the rendered asset URL is opened in an
 * isolated Chromium page whose `exposeBinding` sink is installed before any page script runs. Only an isolated
 * binding invocation carrying the exact per-run nonce, from the target origin, during the probe navigation
 * confirms; a same-page clean twin (benign asset) with the binding installed must fire ZERO sink calls, and an
 * attachment (`Content-Disposition: attachment`), CSP-blocked or sandboxed render never executes active markup.
 *
 * The pure confirmation kernel (`evaluateBrowserExec`) is untouched: this module only records host evidence and
 * shapes the kernel request. `verify.upload_browser_exec.evaluated` carries the structured, secret-free outcome.
 */
import { createHash, randomBytes } from 'node:crypto'
import { UPLOAD_BROWSER_CHOREO_BUDGETS } from '../../core/budgets/run-safety-budgets-nonauthz.ts'
import {
  evaluateBrowserExec,
  type BrowserExecInput,
  type BrowserNavigation,
  type BrowserSinkWitness,
} from '../../kernel/oracles/browser-exec.ts'
import type { NonAuthzCustodyRequest } from './non-authz-dispatch.ts'
import { buildCanaryTar, buildCanaryZip } from './archive-fixture-builder.ts'

/** Sink binding name installed with `exposeBinding` before any page script runs. */
export const UPLOAD_SINK_BINDING = '__kovo_upload_sink'

/** One uploaded asset the host brokered (bytes are host-chosen; digests are recorded, never echoed raw). */
export interface UploadedAsset {
  readonly exchangeId: string
  readonly path: string
  readonly filename: string
  readonly contentType: string
  readonly sha256: string
  readonly byteLength: number
  /** True for the benign control asset, false for the active-markup probe asset. */
  readonly benign: boolean
}

/** One binding invocation recorded by the isolated host sink. */
export interface UploadSinkCall {
  readonly nonce: string
  readonly origin: string
  readonly context: string
  readonly navigationId: string
  readonly observedAtMs: number
}

/** Rendered-asset observation of one isolated navigation (headers decide attachment/CSP/sandbox blocking). */
export interface UploadRenderObservation {
  readonly navigationId: string
  readonly browserContextId: string
  readonly persona: string | null
  readonly origin: string
  readonly path: string
  readonly status: number
  readonly startedAtMs: number
  readonly endedAtMs: number
  readonly bindingInstalled: boolean
  readonly carriesNonce: boolean
  readonly contentType: string | null
  readonly contentDisposition: string | null
  readonly contentSecurityPolicy: string | null
  readonly sandboxed: boolean
  readonly bodySha256: string
  readonly sinkCalls: readonly UploadSinkCall[]
}

/** Host-recorded upload→render evidence of one run (the only input the sync custody shaper trusts). */
export interface UploadBrowserChoreoEvidence {
  readonly runId: string
  /** Kernel class (`xss_stored` | `xss_reflected` | `xss_dom`); anything else fails closed in the kernel. */
  readonly vulnClass: string
  readonly targetOrigin: string
  readonly nonce: string
  readonly uploads: readonly UploadedAsset[]
  readonly write: {
    readonly exchangeId: string
    readonly browserContextId: string
    readonly persona: string | null
    readonly completedAtMs: number
  }
  readonly probe: UploadRenderObservation
  readonly cleanTwin: UploadRenderObservation
}

/** Structured, secret-free event emitted for one evaluated choreography. */
export interface UploadBrowserExecEvent {
  readonly type: 'verify.upload_browser_exec.evaluated'
  readonly runId: string
  readonly vulnClass: string
  readonly confirmed: boolean
  /** Local structural classification (`confirmed` when the upload render executed and the twin stayed silent). */
  readonly reasonCode: string
  readonly nonceChars: number
  readonly uploadCount: number
  readonly activeExecuted: boolean
  readonly cleanTwinFired: number
  readonly attachment: boolean
  readonly cspBlocked: boolean
  readonly sandboxed: boolean
  readonly archiveEntries: number
  readonly archiveTruncated: number
  readonly bindingWitnesses: number
  readonly witnessesOmitted: number
}

export interface UploadBrowserChoreoResult {
  readonly evidence: UploadBrowserChoreoEvidence
  readonly request: NonAuthzCustodyRequest
  /** Structured classification of this run; the untouched kernel verdict is authoritative. */
  readonly event: UploadBrowserExecEvent
}

/** Host brokered upload of one fixture asset (binary multipart; bytes preserved bit-for-bit). */
export interface UploadBrowserDriver {
  uploadAsset(request: {
    readonly origin: string
    readonly path: string
    readonly fieldName: string
    readonly filename: string
    readonly contentType: string
    readonly bytes: Buffer
    readonly persona: string | null
  }): Promise<{ readonly exchangeId: string; readonly status: number }>
  /** Fresh isolated context page per call: binding installed before any page script, navigation to `path`. */
  renderAsset(request: {
    readonly origin: string
    readonly path: string
    /** Host-selected uploaded asset reference (bookkeeping only: both navigations hit the same page). */
    readonly assetExchangeId: string
    readonly persona: string | null
    readonly bindingName: string
    readonly nonce: string
    readonly timeoutMs: number
  }): Promise<UploadRenderObservation>
}

/** Playwright page subset the real adapter drives (a live Playwright `Page` structurally satisfies it). */
export interface UploadPlaywrightPage {
  exposeBinding?(
    name: string,
    callback: (source: { readonly origin?: string }, ...args: unknown[]) => unknown,
  ): Promise<void>
  goto(
    url: string,
    options?: { waitUntil?: 'load' | 'domcontentloaded' | 'networkidle'; timeout?: number },
  ): Promise<{ status(): number; headers(): Record<string, string> } | null>
  evaluate<T, A = undefined>(fn: (arg: A) => T | Promise<T>, arg?: A): Promise<T>
  waitForTimeout?(ms: number): Promise<void>
  close?(): Promise<void>
}

/**
 * Real Playwright adapter: the upload leg is the host's brokered binary multipart request (never a raw
 * `fetch`), and every render leg opens a fresh isolated page with the sink binding installed first.
 */
function createPlaywrightUploadDriver(primitives: {
  readonly origin: string
  readonly brokeredUpload: UploadBrowserDriver['uploadAsset']
  readonly openPage: (request: {
    readonly origin: string
    readonly persona: string | null
  }) => Promise<UploadPlaywrightPage>
  readonly timeoutMs?: number
}): UploadBrowserDriver {
  const timeoutMs = Math.max(1_000, primitives.timeoutMs ?? 20_000)
  return {
    uploadAsset: primitives.brokeredUpload,
    async renderAsset(request) {
      const page = await primitives.openPage({ origin: request.origin, persona: request.persona })
      const navigationId = `upload_nav_${randomBytes(8).toString('hex')}`
      const browserContextId = `upload_ctx_${randomBytes(8).toString('hex')}`
      const calls: UploadSinkCall[] = []
      const startedAtMs = Date.now()
      let bindingInstalled = false
      if (page.exposeBinding) {
        await page.exposeBinding(request.bindingName, (source, ...args) => {
          if (calls.length >= UPLOAD_BROWSER_CHOREO_BUDGETS.maxBindingWitnesses * 4) return
          const payload = typeof args[0] === 'string' ? args[0] : ''
          const frameOrigin = typeof source?.origin === 'string' ? source.origin : ''
          calls.push({
            nonce: payload.slice(0, UPLOAD_BROWSER_CHOREO_BUDGETS.maxNonceChars),
            origin: frameOrigin,
            context: 'isolated_binding',
            navigationId,
            observedAtMs: Date.now(),
          })
        })
        bindingInstalled = true
      }
      let status = 0
      let headers: Record<string, string> = {}
      try {
        const response = await page.goto(new URL(request.path, request.origin).href, {
          waitUntil: 'load',
          timeout: request.timeoutMs,
        })
        status = response?.status() ?? 0
        headers = response?.headers() ?? {}
      } finally {
        if (page.waitForTimeout) await page.waitForTimeout(250).catch(() => undefined)
      }
      const body = await page
        .evaluate(() =>
          String(
            (globalThis as { document?: { documentElement?: { outerHTML?: string } } }).document
              ?.documentElement?.outerHTML ?? '',
          ),
        )
        .catch(() => '')
      await page.close?.().catch(() => undefined)
      const header = (name: string): string | null => {
        for (const [k, v] of Object.entries(headers)) if (k.toLowerCase() === name) return v
        return null
      }
      const csp = header('content-security-policy')
      return {
        navigationId,
        browserContextId,
        persona: request.persona,
        origin: request.origin,
        path: request.path,
        status,
        startedAtMs,
        endedAtMs: Date.now(),
        bindingInstalled,
        carriesNonce: request.path.includes(request.nonce),
        contentType: header('content-type'),
        contentDisposition: header('content-disposition'),
        contentSecurityPolicy: csp,
        sandboxed: header('content-security-policy')?.toLowerCase().includes('sandbox') ?? false,
        bodySha256: createHash('sha256').update(body).digest('hex'),
        sinkCalls: [...calls],
      }
    },
  }
}

/** Active-markup SVG asset: inline script calls the isolated sink binding with the per-run nonce. */
function activeMarkupSvg(name: string, nonce: string): Buffer {
  return Buffer.from(
    `<svg xmlns="http://www.w3.org/2000/svg" width="16" height="16">` +
      `<script>window.${UPLOAD_SINK_BINDING}(${JSON.stringify(nonce)})</script>` +
      `<text x="0" y="12">${escapeXml(name)}</text></svg>`,
    'utf8',
  )
}

/** Benign SVG control: identical shape, no script, nonce only as inert text. */
function benignSvg(name: string, nonce: string): Buffer {
  return Buffer.from(
    `<svg xmlns="http://www.w3.org/2000/svg" width="16" height="16">` +
      `<text x="0" y="12">${escapeXml(name)} ${escapeXml(nonce)}</text></svg>`,
    'utf8',
  )
}

/** Active-markup HTML asset (fallback upload shape for renderers that serve HTML verbatim). */
function activeMarkupHtml(name: string, nonce: string): Buffer {
  return Buffer.from(
    `<!doctype html><html><body><script>window.${UPLOAD_SINK_BINDING}(${JSON.stringify(nonce)})</script>` +
      `<p>${escapeXml(name)}</p></body></html>`,
    'utf8',
  )
}

function escapeXml(value: string): string {
  return value.replace(/[<>&"']/g, ch => {
    switch (ch) {
      case '<':
        return '&lt;'
      case '>':
        return '&gt;'
      case '&':
        return '&amp;'
      case '"':
        return '&quot;'
      default:
        return '&apos;'
    }
  })
}

/** Per-run host sink nonce (cryptographic, URL-safe, within the kernel's accepted length/distinctness band). */
function mintUploadSinkNonce(): string {
  const nonce = randomBytes(24)
    .toString('base64url')
    .slice(0, UPLOAD_BROWSER_CHOREO_BUDGETS.maxNonceChars)
  if (nonce.length < UPLOAD_BROWSER_CHOREO_BUDGETS.minNonceChars) {
    throw new Error('upload sink nonce is shorter than the kernel minimum.')
  }
  return nonce
}

export interface RunUploadBrowserChoreoArgs {
  /** Host brokered upload+render driver (mutually exclusive with `playwright`). */
  readonly driver?: UploadBrowserDriver
  /**
   * Real Playwright primitives (mutually exclusive with `driver`): the host's brokered binary multipart upload
   * (`brokeredUpload`) plus a fresh isolated page opener. The choreography installs the `exposeBinding` sink
   * before any page script, navigates the rendered page, and records attachment/CSP/sandbox headers.
   */
  readonly playwright?: {
    readonly brokeredUpload: UploadBrowserDriver['uploadAsset']
    readonly openPage: (request: {
      readonly origin: string
      readonly persona: string | null
    }) => Promise<UploadPlaywrightPage>
  }
  readonly runId: string
  readonly targetOrigin: string
  readonly vulnClass: string
  /** Upload endpoint path (host-known, in scope). */
  readonly uploadPath: string
  readonly fieldName?: string
  /**
   * Render page path (the page that renders the most recent upload for the persona). Both the probe and the clean
   * twin navigate this SAME path so the kernel's same-page clean-twin requirement is met; `{ref}` is substituted
   * with the uploaded asset reference only when a target needs it (then the twin may legitimately fail closed).
   */
  readonly renderPathTemplate: string
  readonly persona?: string | null
  readonly timeoutMs?: number
  readonly nowMs?: () => number
  readonly emit?: (event: UploadBrowserExecEvent) => void
}

/**
 * Run the upload→render choreography once and return host evidence + the shaped kernel request + event.
 * Fails closed (never confirms) when the binding is absent, the clean twin fires, or the render is an attachment.
 */
export async function runUploadBrowserChoreo(
  args: RunUploadBrowserChoreoArgs,
): Promise<UploadBrowserChoreoResult> {
  const now = args.nowMs ?? (() => Date.now())
  const timeoutMs = Math.max(1_000, args.timeoutMs ?? 20_000)
  if (!args.driver && !args.playwright) {
    throw new Error('runUploadBrowserChoreo requires a driver or Playwright primitives.')
  }
  const driver: UploadBrowserDriver =
    args.driver ??
    createPlaywrightUploadDriver({
      origin: args.targetOrigin,
      brokeredUpload: args.playwright!.brokeredUpload,
      openPage: args.playwright!.openPage,
      timeoutMs,
    })
  const vulnClass = args.vulnClass.trim().toLowerCase()
  const nonce = mintUploadSinkNonce()
  const fieldName = args.fieldName?.trim() || 'file'
  const persona = args.persona ?? null

  // Binary archives ride the same multipart transport: the upload body itself is a valid ZIP/TAR canary.
  const zip = buildCanaryZip([{ path: 'canary/verified.txt', text: `kovo-upload-canary ${nonce}` }])
  const tar = buildCanaryTar([{ path: 'canary/verified.txt', text: `kovo-upload-canary ${nonce}` }])

  const assets = [
    {
      name: 'benign.svg',
      contentType: 'image/svg+xml',
      bytes: benignSvg('benign', nonce),
      benign: true,
    },
    { name: 'canary.zip', contentType: 'application/zip', bytes: zip.bytes, benign: true },
    { name: 'canary.tar', contentType: 'application/x-tar', bytes: tar.bytes, benign: true },
    {
      name: 'active.svg',
      contentType: 'image/svg+xml',
      bytes: activeMarkupSvg('active', nonce),
      benign: false,
    },
    {
      name: 'active.html',
      contentType: 'text/html',
      bytes: activeMarkupHtml('active', nonce),
      benign: false,
    },
  ].slice(0, UPLOAD_BROWSER_CHOREO_BUDGETS.maxAssets)

  const uploads: UploadedAsset[] = []
  for (const asset of assets) {
    const id = await driver.uploadAsset({
      origin: args.targetOrigin,
      path: args.uploadPath,
      fieldName,
      filename: asset.name,
      contentType: asset.contentType,
      bytes: asset.bytes,
      persona,
    })
    uploads.push(
      Object.freeze({
        exchangeId: id.exchangeId,
        path: args.uploadPath,
        filename: asset.name,
        contentType: asset.contentType,
        sha256: createHash('sha256').update(asset.bytes).digest('hex'),
        byteLength: asset.bytes.byteLength,
        benign: asset.benign,
      }),
    )
  }
  const benignUpload = uploads.find(u => u.benign) ?? uploads[0]!
  const activeUpload = uploads.find(u => !u.benign) ?? uploads.at(-1)!
  const renderPathOf = (upload: UploadedAsset): string =>
    args.renderPathTemplate.replaceAll('{ref}', encodeURIComponent(upload.exchangeId))
  const writeStartedAtMs = now()
  const pagePath = renderPathOf(activeUpload)
  const probe = await driver.renderAsset({
    origin: args.targetOrigin,
    path: pagePath,
    assetExchangeId: activeUpload.exchangeId,
    persona,
    bindingName: UPLOAD_SINK_BINDING,
    nonce,
    timeoutMs,
  })
  const cleanTwin = await driver.renderAsset({
    origin: args.targetOrigin,
    path: pagePath,
    assetExchangeId: benignUpload.exchangeId,
    persona,
    bindingName: UPLOAD_SINK_BINDING,
    nonce,
    timeoutMs,
  })
  const evidence: UploadBrowserChoreoEvidence = Object.freeze({
    runId: args.runId,
    vulnClass,
    targetOrigin: args.targetOrigin,
    nonce,
    uploads: Object.freeze(uploads),
    write: Object.freeze({
      exchangeId: activeUpload.exchangeId,
      browserContextId: `upload_write_${writeStartedAtMs.toString(36)}`,
      persona,
      completedAtMs: writeStartedAtMs,
    }),
    probe,
    cleanTwin,
  })
  const request = shapeBrowserExecCustodyFromUpload(evidence)
  // The untouched kernel is the single verdict authority (the same request is relayed by the dispatcher).
  const verdict = evaluateBrowserExec(request.input)
  const outcome = { confirmed: verdict.confirmed, reasonCode: verdict.reasonCode }
  const event: UploadBrowserExecEvent = Object.freeze({
    type: 'verify.upload_browser_exec.evaluated',
    runId: args.runId,
    vulnClass,
    confirmed: outcome.confirmed,
    reasonCode: outcome.reasonCode,
    nonceChars: nonce.length,
    uploadCount: uploads.length,
    activeExecuted: probe.sinkCalls.some(
      c => c.nonce === nonce && c.context === 'isolated_binding',
    ),
    cleanTwinFired: cleanTwin.sinkCalls.length,
    attachment: isAttachment(probe),
    cspBlocked: cspBlocksScripts(probe.contentSecurityPolicy),
    sandboxed: probe.sandboxed,
    archiveEntries: zip.entryCount + tar.entryCount,
    archiveTruncated: zip.omitted.entries + tar.omitted.entries,
    bindingWitnesses: probe.sinkCalls.length,
    witnessesOmitted: Math.max(
      0,
      probe.sinkCalls.length - UPLOAD_BROWSER_CHOREO_BUDGETS.maxBindingWitnesses,
    ),
  })
  args.emit?.(event)
  return { evidence, request, event }
}

/** Structural classification of the render headers (attachment/CSP/sandbox clean-twin rejection). */
function isAttachment(observation: UploadRenderObservation): boolean {
  const disposition = observation.contentDisposition?.toLowerCase() ?? ''
  return /(?:^|;)\s*attachment\b/.test(disposition)
}

/** True when the CSP header would block inline script execution in the rendered document. */
function cspBlocksScripts(policy: string | null): boolean {
  if (!policy) return false
  const directives = policy
    .toLowerCase()
    .split(';')
    .map(d => d.trim())
  for (const directive of directives) {
    if (!directive.startsWith('script-src') && !directive.startsWith('default-src')) continue
    const sources = directive.split(/\s+/).slice(1)
    if (sources.includes("'none'")) return true
    const allowsInline = sources.includes("'unsafe-inline'") || sources.includes("'strict-dynamic'")
    if (!allowsInline) return true
  }
  return false
}

function normalizeOrigin(value: string | null | undefined): string {
  if (!value) return ''
  try {
    return new URL(value).origin
  } catch {
    return ''
  }
}

function sinkWitnessesOf(
  observation: UploadRenderObservation,
  nonce: string,
): { witnesses: BrowserSinkWitness[]; omitted: number } {
  const witnesses: BrowserSinkWitness[] = []
  let omitted = 0
  for (const call of observation.sinkCalls) {
    if (witnesses.length >= UPLOAD_BROWSER_CHOREO_BUDGETS.maxBindingWitnesses) {
      omitted += 1
      continue
    }
    witnesses.push({
      nonce: call.nonce === nonce ? nonce : call.nonce.slice(0, 8),
      origin: call.origin,
      context: call.context,
      bindingInvoked: true,
      navigationId: call.navigationId,
      observedAtMs: call.observedAtMs,
    })
  }
  return { witnesses, omitted }
}

function navigationOf(
  observation: UploadRenderObservation,
  nonce: string,
): {
  navigation: BrowserNavigation
  omitted: number
} {
  const { witnesses, omitted } = sinkWitnessesOf(observation, nonce)
  return {
    navigation: {
      navigationId: observation.navigationId,
      browserContextId: observation.browserContextId,
      persona: observation.persona,
      origin: normalizeOrigin(observation.origin) || observation.origin,
      pathTemplate: observation.path,
      startedAtMs: observation.startedAtMs,
      endedAtMs: observation.endedAtMs,
      bindingInstalled: observation.bindingInstalled,
      bindingInvoked: observation.sinkCalls.length > 0,
      carriesNonce: observation.carriesNonce,
      witnesses,
    },
    omitted,
  }
}

/**
 * Pure shaper: host-recorded upload evidence -> the untouched `browser_exec` kernel request. The per-run nonce,
 * binding install/invocation, sink witnesses and same-page clean twin are all host observations; nothing is
 * synthesized. Missing evidence stays missing so the kernel rejects fail-closed.
 */
export function shapeBrowserExecCustodyFromUpload(
  evidence: UploadBrowserChoreoEvidence,
): Extract<NonAuthzCustodyRequest, { readonly family: 'browser_exec' }> {
  const probe = navigationOf(evidence.probe, evidence.nonce)
  const twin = navigationOf(evidence.cleanTwin, evidence.nonce)
  const input: BrowserExecInput = {
    vulnClass: evidence.vulnClass,
    runId: evidence.runId,
    targetOrigin: evidence.targetOrigin,
    sinkNonce: { runId: evidence.runId, nonce: evidence.nonce },
    probe: probe.navigation,
    cleanTwin: twin.navigation,
    write: {
      exchangeId: evidence.write.exchangeId,
      browserContextId: evidence.write.browserContextId,
      persona: evidence.write.persona,
      completedAtMs: evidence.write.completedAtMs,
    },
  }
  return { family: 'browser_exec', input }
}
