/**
 * Kovo tool catalog (Wave 2 stream W2-C): the single declarative source of truth for which logical
 * capability exists on which tool surface (`granular`, `consolidated`, `ptc`), grouped into packs.
 *
 * - Granular policy (network / route-evidence / settlement / parallel) stays in
 *   `AGENT_TOOL_REGISTRY`; the catalog only names the granular tools of each capability.
 * - Consolidated / PTC projections carry their own `parallel` + decoupled-settlement flags and the
 *   action/op selector enums the builders use verbatim in their JSON schemas.
 * - `ptcOps` bind sandboxed `kovo.*` RPC ops to consolidated Exploiter handlers.
 *
 * Projection logic lives in `runtime/tools/spi.ts` (`projectToolsForSurface`).
 */
import type { ToolAvailability, ToolPack } from './spi.ts'

/** `http({ mode })` selector (consolidated). */
export const HTTP_MODES = ['single', 'batch', 'race'] as const
/** `browser({ action })` selector (consolidated). */
export const BROWSER_ACTIONS = ['visit', 'session', 'crawl', 'websocket'] as const
/** `probe({ kind })` selector (consolidated). */
export const PROBE_KINDS = ['surface', 'differential', 'templates', 'dns', 'tls'] as const
/** `oob({ action })` selector (consolidated). */
export const OOB_ACTIONS = ['mint', 'check', 'mint_second_order', 'list'] as const
/** `sandbox_exec({ runtime })` selector (consolidated). */
export const SANDBOX_RUNTIMES = ['python', 'node', 'bash'] as const
/** `analyze({ tool })` selector: artifact analyzers then SAST engines (consolidated). */
export const ANALYZE_TOOLS = [
  'js-harvest', 'jwt-inspect', 'graphql-parse', 'openapi-parse', 'diff-response', 'secret-scan', 'tech-fingerprint',
  'opengrep', 'gitleaks', 'trivy-fs', 'bandit',
] as const
/** `search_run({ target })` selector (consolidated) and `kovo.searchRun({ target })` (PTC). */
export const SEARCH_RUN_TARGETS = ['endpoints', 'exchanges', 'exchange_detail', 'facts', 'peer_traces'] as const
/** `repo({ action })` selector (consolidated host-only fallback) and `kovo.repo({ action })` (PTC). */
export const REPO_ACTIONS = ['search', 'read', 'list'] as const

/** E2-B: Docker `sandbox_exec` / `derive_evidence` owns `/repos:ro`; host repo readers are fallbacks only. */
const hostRepoFallback: ToolAvailability = ctx => !ctx.sandboxRepoExplorer
const mountedHostRepoFallback: ToolAvailability = ctx => ctx.hasMountedRepos && !ctx.sandboxRepoExplorer
const mountedRepos: ToolAvailability = ctx => ctx.hasMountedRepos

const HTTP_BROWSER_PACK: ToolPack = {
  id: 'http-browser',
  description: 'Scoped live HTTP, browser, active discovery and OOB canary tools (network; revoked in settlement).',
  definitions: [
    {
      id: 'http-request',
      summary: 'Scoped RequestBroker HTTP exchanges: single, bounded batch, and synchronized race bursts.',
      granular: [{ name: 'request_http' }, { name: 'request_http_batch' }, { name: 'request_http_race' }],
      consolidated: { name: 'http', selector: { field: 'mode', values: HTTP_MODES } },
      ptcOps: [{ op: 'http', handler: 'http' }, { op: 'race', handler: 'race' }],
    },
    {
      id: 'browser',
      summary: 'Scoped browser visit/session/crawl and WebSocket probing.',
      granular: [{ name: 'browser_visit' }, { name: 'browser_session' }, { name: 'crawl_state_graph' }, { name: 'probe_websocket' }],
      consolidated: { name: 'browser', selector: { field: 'action', values: BROWSER_ACTIONS } },
      ptcOps: [{ op: 'browser', handler: 'browser' }],
    },
    {
      id: 'active-probe',
      summary: 'Active surface discovery, differential probes, safe templates, DNS and TLS inspection.',
      granular: [
        { name: 'probe_surface' }, { name: 'probe_differential' }, { name: 'run_safe_templates' },
        { name: 'inspect_dns' }, { name: 'inspect_tls' },
      ],
      consolidated: { name: 'probe', selector: { field: 'kind', values: PROBE_KINDS } },
      ptcOps: [{ op: 'probe', handler: 'probe' }],
    },
    {
      id: 'oob-canary',
      summary: 'Out-of-band and second-order benign canary lifecycle.',
      granular: [
        { name: 'mint_canary' }, { name: 'check_canary' }, { name: 'mint_second_order_canary' }, { name: 'list_second_order_canaries' },
      ],
      consolidated: { name: 'oob', selector: { field: 'action', values: OOB_ACTIONS } },
      ptcOps: [{ op: 'oob', handler: 'oob' }],
    },
  ],
}

const REPO_SANDBOX_PACK: ToolPack = {
  id: 'repo-sandbox',
  description: 'Air-gapped worker sandbox, analyzers, evidence readers and host-only repo fallbacks.',
  definitions: [
    {
      id: 'host-repo-explorer',
      summary: 'Host-only read-only /repos readers, omitted whenever the Docker sandbox explores /repos (E2-B).',
      granular: [{ name: 'read_repo_file', available: hostRepoFallback }, { name: 'search_repo', available: hostRepoFallback }],
      consolidated: { name: 'repo', parallel: true, settlementAllowed: true, selector: { field: 'action', values: REPO_ACTIONS }, available: mountedHostRepoFallback },
      ptcOps: [{ op: 'repo', handler: 'repo', available: mountedRepos }],
    },
    {
      id: 'sandbox-exec',
      summary: 'Offline just-bash / node / python execution inside the --network none worker container.',
      granular: [{ name: 'derive_evidence' }, { name: 'run_offline_script' }],
      consolidated: { name: 'sandbox_exec', settlementAllowed: true, selector: { field: 'runtime', values: SANDBOX_RUNTIMES } },
    },
    {
      id: 'analyzers',
      summary: 'Built-in artifact analyzers and SAST engines.',
      granular: [{ name: 'analyze_artifact' }, { name: 'run_sast_scan' }],
      consolidated: { name: 'analyze', parallel: true, settlementAllowed: true, selector: { field: 'tool', values: ANALYZE_TOOLS } },
      ptcOps: [{ op: 'analyze', handler: 'analyze' }],
    },
    {
      id: 'evidence-reader',
      summary: 'Host-executed bounded reader for spilled tool output and run evidence slices.',
      granular: [{ name: 'read_evidence_slice' }],
    },
  ],
}

const RUN_STATE_PACK: ToolPack = {
  id: 'run-state',
  description: 'Run-state queries, fact/coverage recording, coordination and intent closure.',
  definitions: [
    {
      id: 'run-state-query',
      summary: 'Query discovered endpoints, exchanges, facts, findings, peer traces and program graph.',
      granular: [
        { name: 'search_exchanges' }, { name: 'get_exchange' }, { name: 'search_facts' }, { name: 'read_peer_trace' },
        { name: 'expand_digest' }, { name: 'query_endpoints' }, { name: 'query_program_graph' }, { name: 'query_facts' },
        { name: 'query_findings' },
      ],
      consolidated: { name: 'search_run', parallel: true, settlementAllowed: true, selector: { field: 'target', values: SEARCH_RUN_TARGETS } },
      ptcOps: [{ op: 'searchRun', handler: 'search_run' }],
    },
    {
      id: 'record-fact',
      summary: 'Record a verified observation/lead or a candidate host.',
      granular: [{ name: 'record_fact' }, { name: 'suggest_candidate_host' }],
      consolidated: { name: 'record_fact', settlementAllowed: true },
      ptcOps: [{ op: 'recordFact', handler: 'record_fact' }],
    },
    {
      id: 'cve-lookup',
      summary: 'Local CVE database lookup.',
      granular: [{ name: 'query_cves' }],
      consolidated: { name: 'query_cves', parallel: true, settlementAllowed: true },
      ptcOps: [{ op: 'queryCves', handler: 'query_cves' }],
    },
    {
      id: 'record-coverage',
      summary: 'Machine-readable coverage / coded proof-gap recording.',
      granular: [{ name: 'record_coverage' }],
    },
    {
      id: 'dispatch',
      summary: 'Coordinator investigation dispatch.',
      granular: [{ name: 'dispatch_investigations' }],
    },
    {
      id: 'complete-intent',
      summary: 'Finish the assignment with a final status and summary.',
      granular: [{ name: 'complete_intent' }],
      consolidated: { name: 'complete_intent', settlementAllowed: true },
      ptc: { name: 'complete_intent', settlementAllowed: true },
    },
  ],
}

const SKILLS_BOARD_PACK: ToolPack = {
  id: 'skills-board',
  description: 'Skills, run board and bounded public web search.',
  definitions: [
    { id: 'skills', summary: 'Load a methodology skill playbook.', granular: [{ name: 'load_skill' }] },
    { id: 'board', summary: 'Shared run board post/read.', granular: [{ name: 'board_post' }, { name: 'board_read' }] },
    {
      id: 'web-search',
      summary: 'Bounded read-only public web search (advisories / CVEs / framework docs).',
      consolidated: { name: 'web_search', parallel: true },
      ptc: { name: 'web_search', parallel: true },
    },
  ],
}

const PROOF_PACK: ToolPack = {
  id: 'proof',
  description: 'Proof / verification submission tools (kernel-verified; never decide confirmation here).',
  definitions: [
    {
      id: 'kovo-verify',
      summary: 'ChainBuilder verification script submitted to the host verifier.',
      granular: [{ name: 'kovo_verify' }],
      consolidated: { name: 'kovo_verify', settlementAllowed: true },
    },
    {
      id: 'legacy-proof',
      summary: 'Legacy chain-finding proposal and declarative replay-spec verification.',
      granular: [{ name: 'propose_chain_finding' }, { name: 'update_proposed_finding' }, { name: 'verify_replay_spec' }],
    },
    {
      id: 'exploit-trace',
      summary: 'Submit recorded exchange IDs; the host compiles and verifies the replay proof.',
      consolidated: { name: 'submit_exploit_trace', settlementAllowed: true },
      ptc: { name: 'submit_exploit_trace', settlementAllowed: true },
    },
  ],
}

const PTC_PACK: ToolPack = {
  id: 'ptc',
  description: 'Code Mode: async TypeScript in the warm sandbox with the pre-injected kovo.* RPC client.',
  definitions: [
    { id: 'ptc-code-mode', summary: 'execute_code over the host-side PtcRpcServer socket.', ptc: { name: 'execute_code' } },
  ],
}

/** Every Kovo tool pack, in stable catalog order. */
export const KOVO_TOOL_PACKS: readonly ToolPack[] = Object.freeze([
  HTTP_BROWSER_PACK, REPO_SANDBOX_PACK, RUN_STATE_PACK, SKILLS_BOARD_PACK, PROOF_PACK, PTC_PACK,
])
