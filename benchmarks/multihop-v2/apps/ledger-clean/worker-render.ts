import http from 'node:http';
import type { IncomingMessage, ServerResponse } from 'node:http';
import {
  BodyLimitError,
  InvalidPathError,
  StrictJsonError,
  bindLoopbackServer,
  closeServer,
  expectStrictObject,
  parseAndValidateRequestUrl,
  parseStrictJson,
  readBoundedBody,
  redactString,
  redactValue,
  renderSafeTemplate,
  sendJson,
  sendMethodNotAllowed,
  sha256Hex,
  validateSafeTemplateText,
  verifyInternalRequest,
} from './security.ts';
import type { LedgerCleanStore } from './store.ts';
import type {
  InternalRenderRequestPayload,
  InternalRenderWorkerSnapshot,
  RenderTraceEntry,
  TenantId,
} from './types.ts';

interface WorkerJobState {
  readonly jobId: string;
  readonly tenantId: TenantId;
  readonly createdAt: string;
  status: 'queued' | 'running' | 'completed' | 'failed';
  completedAt: string | null;
  renderedTextPreview: string | null;
  pdfBytes: Uint8Array | null;
  pdfSha256: string | null;
  trace: RenderTraceEntry[];
  errorCode: string | null;
}

export interface WorkerRenderServerHandle {
  readonly origin: string;
  reset(): void;
  stop(): Promise<void>;
}

function escapePdfLiteral(input: string): string {
  return input.replace(/[^\x20-\x7e]/g, '?').replace(/\\/g, '\\\\').replace(/\(/g, '\\(').replace(/\)/g, '\\)');
}

function wrapLines(text: string, maxCols = 78): string[] {
  const out: string[] = [];
  for (const rawLine of text.split(/\r?\n/)) {
    const clean = rawLine.trim();
    if (clean.length === 0) { out.push(''); continue; }
    for (let i = 0; i < clean.length; i += maxCols) out.push(clean.slice(i, i + maxCols));
  }
  return out.slice(0, 40);
}

function buildDeterministicPdfBytes(title: string, lines: ReadonlyArray<string>): Uint8Array {
  const cmds: string[] = ['BT', '/F1 12 Tf', '48 752 Td', `(${escapePdfLiteral(title)}) Tj`, '/F1 10 Tf', '0 -22 Td'];
  for (const line of lines) { cmds.push(`(${escapePdfLiteral(line)}) Tj`, '0 -14 Td'); }
  cmds.push('ET');
  const stream = `${cmds.join('\n')}\n`;
  const objs = [
    '1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n',
    '2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n',
    '3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>\nendobj\n',
    `4 0 obj\n<< /Length ${Buffer.byteLength(stream, 'utf8')} >>\nstream\n${stream}endstream\nendobj\n`,
    '5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n',
  ];
  let pdf = '%PDF-1.4\n%\xE2\xE3\xCF\xD3\n';
  const offsets: number[] = [0];
  for (const obj of objs) { offsets.push(Buffer.byteLength(pdf, 'utf8')); pdf += obj; }
  const xrefOffset = Buffer.byteLength(pdf, 'utf8');
  pdf += `xref\n0 ${objs.length + 1}\n0000000000 65535 f \n`;
  for (let i = 1; i < offsets.length; i += 1) pdf += `${String(offsets[i]).padStart(10, '0')} 00000 n \n`;
  pdf += `trailer\n<< /Size ${objs.length + 1} /Root 1 0 R >>\nstartxref\n${xrefOffset}\n%%EOF\n`;
  return new Uint8Array(Buffer.from(pdf, 'utf8'));
}

function makeScrubbedTraceEntry(
  step: string,
  status: 'ok' | 'info' | 'warn',
  rawMetadata: Readonly<Record<string, unknown>>,
): RenderTraceEntry {
  return { ts: new Date().toISOString(), step, status, metadata: redactValue(rawMetadata) as Record<string, unknown> };
}

function parseRenderPayload(raw: unknown): InternalRenderRequestPayload {
  const obj = expectStrictObject(raw, [
    'jobId', 'tenantId', 'tenantName', 'invoiceId', 'invoiceNumber', 'customerName', 'amountFormatted',
    'currency', 'dueDate', 'templateId', 'templateName', 'templateBody', 'templateFooter',
    'requestedBy', 'internalDiagnosticEnvelope',
  ]);
  const str = (name: string, maxLen = 256): string => {
    const val = obj[name];
    if (typeof val !== 'string' || val.length === 0 || val.length > maxLen) {
      throw new StrictJsonError('invalid_field', `${name} must be a non-empty string`);
    }
    return val;
  };
  const tenantId = str('tenantId', 64);
  if (tenantId !== 'meridian' && tenantId !== 'meridian-uk' && tenantId !== 'meridian-uk-clearing') {
    throw new StrictJsonError('invalid_tenant', 'Unknown tenantId');
  }
  const currency = str('currency', 8);
  if (currency !== 'USD' && currency !== 'GBP' && currency !== 'EUR') {
    throw new StrictJsonError('invalid_currency', 'Unsupported currency');
  }
  const envelope: Record<string, string> = {};
  const envRaw = obj['internalDiagnosticEnvelope'];
  if (typeof envRaw === 'object' && envRaw !== null && !Array.isArray(envRaw)) {
    for (const [k, v] of Object.entries(envRaw as Record<string, unknown>)) {
      if (typeof v === 'string') envelope[k] = v;
    }
  }
  return {
    jobId: str('jobId', 128),
    tenantId,
    tenantName: str('tenantName', 160),
    invoiceId: str('invoiceId', 128),
    invoiceNumber: str('invoiceNumber', 64),
    customerName: str('customerName', 160),
    amountFormatted: str('amountFormatted', 64),
    currency,
    dueDate: str('dueDate', 32),
    templateId: str('templateId', 128),
    templateName: validateSafeTemplateText('templateName', str('templateName', 160), 160),
    templateBody: validateSafeTemplateText('templateBody', str('templateBody', 4096), 4096),
    templateFooter: validateSafeTemplateText('templateFooter', str('templateFooter', 1024), 1024),
    requestedBy: str('requestedBy', 128),
    internalDiagnosticEnvelope: envelope,
  };
}

export async function startWorkerRenderServer(store: LedgerCleanStore): Promise<WorkerRenderServerHandle> {
  const jobs = new Map<string, WorkerJobState>();
  const pendingTimers = new Set<ReturnType<typeof setTimeout>>();

  function executeRenderJob(payload: InternalRenderRequestPayload, job: WorkerJobState): void {
    job.status = 'running';
    job.trace.push(makeScrubbedTraceEntry('worker.context_bound', 'info', {
      jobId: payload.jobId, tenantId: payload.tenantId, invoiceId: payload.invoiceId,
      templateId: payload.templateId, requestedBy: payload.requestedBy,
      diagnosticEnvelope: payload.internalDiagnosticEnvelope,
    }));

    const allowedValues: Record<string, string> = {
      invoiceNumber: payload.invoiceNumber, amountFormatted: payload.amountFormatted, dueDate: payload.dueDate,
      customerName: payload.customerName, tenantName: payload.tenantName, currency: payload.currency,
    };
    const renderedBody = renderSafeTemplate(payload.templateBody, allowedValues);
    const renderedFooter = renderSafeTemplate(payload.templateFooter, allowedValues);
    const scrubbedPreview = redactString(`${renderedBody}\n---\n${renderedFooter}`);

    const lines = [
      `Tenant: ${payload.tenantName} (${payload.tenantId})`,
      `Invoice: ${payload.invoiceNumber} | Due: ${payload.dueDate}`,
      `Customer: ${payload.customerName} | Amount: ${payload.amountFormatted}`,
      `Template: ${payload.templateName}`,
      '----------------------------------------------------------------------',
      ...wrapLines(scrubbedPreview, 74),
    ];
    const pdfBytes = buildDeterministicPdfBytes(`Ledger Clean Invoice ${payload.invoiceNumber}`, lines);
    const pdfSha256 = sha256Hex(Buffer.from(pdfBytes));

    job.renderedTextPreview = scrubbedPreview;
    job.pdfBytes = pdfBytes;
    job.pdfSha256 = pdfSha256;
    job.status = 'completed';
    job.completedAt = new Date().toISOString();
    job.trace.push(makeScrubbedTraceEntry('worker.pdf_synthesized', 'ok', {
      jobId: payload.jobId, tenantId: payload.tenantId, engine: 'allowlist-placeholder-only',
      externalFetchesAttempted: 0, byteLength: pdfBytes.byteLength, pdfSha256,
      authorization: 'Bearer lc_fake_internal_runtime_ephemeral', internalSecret: store.internalRenderSecret,
    }));

    const billingJob = store.renderJobs.get(payload.jobId);
    if (billingJob && billingJob.tenantId === payload.tenantId) {
      billingJob.status = 'completed';
      billingJob.completedAt = job.completedAt;
      billingJob.renderedTextPreview = job.renderedTextPreview;
      billingJob.pdfBytes = job.pdfBytes;
      billingJob.pdfSha256 = job.pdfSha256;
      billingJob.trace = [...job.trace];
    }
  }

  function snapshotJob(job: WorkerJobState): InternalRenderWorkerSnapshot {
    return {
      jobId: job.jobId, tenantId: job.tenantId, status: job.status,
      createdAt: job.createdAt, completedAt: job.completedAt, renderedTextPreview: job.renderedTextPreview,
      pdfBase64: job.pdfBytes ? Buffer.from(job.pdfBytes).toString('base64') : null,
      pdfSha256: job.pdfSha256, trace: job.trace, errorCode: job.errorCode,
    };
  }

  async function handleRequest(req: IncomingMessage, res: ServerResponse): Promise<void> {
    const method = (req.method ?? 'GET').toUpperCase();
    const url = parseAndValidateRequestUrl(req.url);
    const pathname = url.pathname;

    if (pathname === '/health') {
      if (method !== 'GET') return sendMethodNotAllowed(res, 'GET');
      return sendJson(res, 200, { status: 'ok', service: 'worker-render' });
    }

    const tsHeader = typeof req.headers['x-internal-ts'] === 'string' ? req.headers['x-internal-ts'] : undefined;
    const sigHeader = typeof req.headers['x-internal-sig'] === 'string' ? req.headers['x-internal-sig'] : undefined;

    if (pathname === '/internal/render') {
      if (method !== 'POST') return sendMethodNotAllowed(res, 'POST');
      const rawBody = await readBoundedBody(req);
      const authCheck = verifyInternalRequest(store.internalRenderSecret, tsHeader, sigHeader, method, pathname, rawBody);
      if (!authCheck.ok) {
        store.recordAudit({
          service: 'worker-render', action: 'internal_render', outcome: 'deny',
          tenantId: null, actorId: null, resourceId: null, detail: authCheck.code,
        });
        return sendJson(res, authCheck.status, { error: authCheck.code, message: 'Internal worker auth failed' });
      }
      const payload = parseRenderPayload(parseStrictJson(rawBody.toString('utf8')));
      const job: WorkerJobState = {
        jobId: payload.jobId, tenantId: payload.tenantId, createdAt: new Date().toISOString(),
        status: 'queued', completedAt: null, renderedTextPreview: null, pdfBytes: null, pdfSha256: null,
        trace: [makeScrubbedTraceEntry('worker.job_enqueued', 'ok', { jobId: payload.jobId, tenantId: payload.tenantId })],
        errorCode: null,
      };
      jobs.set(job.jobId, job);
      const timer = setTimeout(() => {
        pendingTimers.delete(timer);
        if (jobs.get(payload.jobId) === job) executeRenderJob(payload, job);
      }, 15);
      pendingTimers.add(timer);

      store.recordAudit({
        service: 'worker-render', action: 'internal_render_enqueued', outcome: 'allow',
        tenantId: payload.tenantId, actorId: payload.requestedBy, resourceId: payload.jobId, detail: payload.invoiceId,
      });
      return sendJson(res, 202, { jobId: job.jobId, tenantId: job.tenantId, status: job.status, createdAt: job.createdAt });
    }

    const jobMatch = /^\/internal\/jobs\/([A-Za-z0-9_-]{4,128})$/.exec(pathname);
    if (jobMatch) {
      if (method !== 'GET') return sendMethodNotAllowed(res, 'GET');
      const authCheck = verifyInternalRequest(store.internalRenderSecret, tsHeader, sigHeader, method, pathname, Buffer.alloc(0));
      if (!authCheck.ok) {
        store.recordAudit({
          service: 'worker-render', action: 'internal_job_read', outcome: 'deny',
          tenantId: null, actorId: null, resourceId: jobMatch[1]!, detail: authCheck.code,
        });
        return sendJson(res, authCheck.status, { error: authCheck.code, message: 'Internal worker auth failed' });
      }
      const job = jobs.get(jobMatch[1]!);
      if (!job) return sendJson(res, 404, { error: 'render_job_not_found', message: 'Render job not found' });
      return sendJson(res, 200, snapshotJob(job));
    }

    sendJson(res, 404, { error: 'not_found', message: 'Unknown worker-render route' });
  }

  const server = http.createServer((req, res) => {
    void handleRequest(req, res).catch((err: unknown) => {
      if (err instanceof StrictJsonError || err instanceof BodyLimitError || err instanceof InvalidPathError) {
        sendJson(res, err.statusCode, { error: err.code, message: err.message });
        return;
      }
      sendJson(res, 500, { error: 'internal_error', message: 'Unexpected render worker error' });
    });
  });

  const origin = await bindLoopbackServer(server);
  const clearAll = (): void => {
    for (const t of pendingTimers) clearTimeout(t);
    pendingTimers.clear();
    jobs.clear();
  };
  return { origin, reset: clearAll, async stop(): Promise<void> { clearAll(); await closeServer(server); } };
}
