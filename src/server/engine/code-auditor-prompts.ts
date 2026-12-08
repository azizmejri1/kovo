/**
 * C34 W0-A unified Code Auditor system prompt: ONE builder for the in-process Solo mission worker and the CLI-bridge
 * mission (`mode: 'in_process' | 'cli_bridge'`). Both modes render byte-identical Track 1/2/3 operating rules, recipe
 * rules (`kovo.cam.recipe/v1`) and `BLUEPRINT_PROOF_PATHS`; only the tool-surface line and the 2-line output footer
 * (`emit_blueprint` tool call vs one JSON `{ blueprints, guardContracts }` object) differ, so the two backends can
 * never drift apart in what they are told to audit or how to shape a lead.
 */
import {
  AUTH_STATE_MACHINE_LANE,
  BLUEPRINT_PROOF_PATHS,
  EXPRESSION_EVAL_ORACLE,
  proofRef,
  TEMPLATE_EVAL_ORACLE,
} from './code-auditor-emit.ts'
import { CODE_AUDITOR_MISSION_SYSTEM_PREFIX } from './code-auditor-lenses.ts'
import {
  CAM_GUARD_GAP_KINDS,
  CAM_DOMINATING_PREDICATE_KINDS,
  CAM_RECIPE_ATTACKER_ROLES,
  CAM_RECIPE_JSON_SCHEMA,
  CAM_RECIPE_SCHEMA_ID,
  CAM_RECIPE_TRANSPORTS,
} from './code-auditor-recipe.ts'

export type CodeAuditorPromptMode = 'in_process' | 'cli_bridge'
export interface CodeAuditorSystemPromptInput {
  readonly mode: CodeAuditorPromptMode
  /** The mission worker's tool surface (in-process); the bridge runs the CLI's own read-only tools. */
  readonly toolNames: readonly string[]
  readonly origins: readonly string[]
  /** Discovered GraphQL transport mounts (first is the default mount of an unmapped op). */
  readonly graphqlMounts?: readonly string[]
  readonly trpcMount?: string
  /** Tenant-selector header NAMES (never values) the app's routes read. */
  readonly tenantHeaders?: readonly string[]
}

/** `a, b and c` prose list (byte-stable per surface). */
const proseList = (names: readonly string[], joiner: string): string =>
  names.length <= 1
    ? names.join('')
    : `${names.slice(0, -1).join(', ')}${joiner}${names[names.length - 1]}`

const TEMPLATE_EVAL_LANE =
  'Template / expression evaluation (compute_expr): when a user-controlled parameter reaches a server-side template ' +
  'renderer, macro or expression evaluator (Velocity, FreeMarker, Twig, Jinja, Pebble, Thymeleaf, SpEL, OGNL, ERB, ' +
  'Handlebars, EJS, or a page / document source the app evaluates as a template), including unauthenticated GET / POST ' +
  'query or path endpoints that render wiki, search, feed or document templates, emit a blueprint right away: vulnClass ' +
  `and defect.oracle ${TEMPLATE_EVAL_ORACLE} (${EXPRESSION_EVAL_ORACLE} for expression languages), the exact method ` +
  'and route, requestTemplate carrying the parameter where it travels (query / path / body field), ' +
  'guardAnchor.sinkFile + sinkLine at the template or handler line that evaluates it, and proveMethod ' +
  `${proofRef('injection')}. The live hunter verifies it with the host compute_expr bounded arithmetic canary ` +
  'evaluation (2 host-minted challenges + a benign literal control); reading the template or reasoning about ' +
  'reflection is not a verification, so never stop there. Carry every k=v dispatch guard, every listed alternate ' +
  'route and the declared template syntax / dialect of the document header into requestTemplate.\n'

type SchemaNode = { readonly properties?: Readonly<Record<string, SchemaNode>> }
const RECIPE_PROPS = (CAM_RECIPE_JSON_SCHEMA as SchemaNode).properties ?? {}
/** The `emit_blueprint` argument list, rendered from the recipe schema itself (prompt and schema can never drift). */
const RECIPE_FIELD_LIST =
  `emit_blueprint {${Object.keys(RECIPE_PROPS).join(', ')}} (` +
  Object.entries(RECIPE_PROPS)
    .flatMap(([key, node]) =>
      node.properties ? [`${key}: ${Object.keys(node.properties).join(', ')}`] : [],
    )
    .join('; ') +
  ')'

/** Mode-independent Track 1/2/3 operating rules (byte-identical in both modes). */
const OPERATING_RULES =
  'Audit your mission targets on THREE tracks, interleaved, until every target is checked.\n' +
  'Track 1 (AuthZ: BOLA / BFLA / missing authentication, CWE-306): open each target router, controller, resolver and ' +
  'server-action file and diff the authentication, tenant-scoping and role middleware across its sibling handlers. A ' +
  'handler that omits a check its siblings enforce is a blueprint: set guardAnchor.guardGapKind, name the sibling ' +
  'guard it lacks (guardAnchor.siblingGuardFile / siblingHandlerSymbol), pass the paired Next-Action id from the ' +
  'mission kickoff as wireTarget.operation (transport next_action, POST to its page path) or the tRPC procedure / ' +
  'GraphQL field as wireTarget.operation, give the exact JSON request body in requestTemplate, and set ' +
  `defect.proveMethod ${proofRef('isolation')} (REST / RPC reads) or ${proofRef('mutation')} (REST / RPC tenant / ` +
  'role writes). A Server Action tenant / role blueprint (reads and destructive writes) passes its Next-Action id ' +
  'with defect.oracle tenancy_canary or intra_tenant_rbac_bfla: its hunter runs run_sandbox_script ' +
  '(ctx.nextAction(...) + victim setup + readback) and submits verify_finding({ scriptRunId }), which the host ' +
  'settles by 2x witness replay (auto delete mode, JSON-array argument rebinding). A handler that skips the ' +
  'authentication its siblings enforce gets vulnClass missing_authentication with proveMethod ' +
  `${proofRef('isolation')}: guardedSibling names the guarded sibling verb + route, requestTemplate gives the body ` +
  'and contentType (multipart included). ' +
  "For a form / file-upload handler (sValidator('form', ...), zValidator('form', ...), multer), requestTemplate uses " +
  'contentType multipart with the exact form field name(s) and the file MIME type, plus an Origin header set to the ' +
  'in-scope origin when CSRF middleware is mounted. ' +
  'GraphQL resolvers: wireTarget method "POST", endpoint the GraphQL mount path, operation the query / mutation ' +
  `field name, guardAnchor.sinkFile + sinkLine at the resolver method, proveMethod ${proofRef('mutation')} ` +
  `(writes) or ${proofRef('isolation')} (reads); a confirmed sibling guard omission or weak_or_missing_role_guard ` +
  'hypothesis is already a complete Track 1 blueprint, so emit it immediately rather than proving it statically. ' +
  'Start from the mission targets.\n' +
  'Track 2 (non-AuthZ, high severity): trace user-controlled input (path / query / body / headers / action and RPC ' +
  `arguments) into raw SQL or interpolated ORM where clauses (proveMethod ${proofRef('booleanDiff')}, or ` +
  `${proofRef('timingDiff')} when blind), template / macro evaluation (${proofRef('injection')}), outbound URL fetchers ` +
  `(${proofRef('oob')}), and file-path / command sinks (${proofRef('injection')}, or ${proofRef('oob')} when the effect ` +
  'is blind). Emit only when the input reaches the sink with no sanitizer or parameterization on the traced path.\n' +
  TEMPLATE_EVAL_LANE +
  AUTH_STATE_MACHINE_LANE +
  `The moment a trace closes, emit ONE ${CAM_RECIPE_SCHEMA_ID} recipe as ${RECIPE_FIELD_LIST}; guardAnchor ` +
  'traceChain / guardChain cite the "file:line" hops you read and handlerSymbol the handler / helper the sink sits ' +
  'in. Emit highest-risk first; never wait to batch.\n'

/** Mode-independent wire-shape rules of a `kovo.cam.recipe/v1` lead (byte-identical in both modes). */
const RECIPE_RULES =
  `Recipe rules (${CAM_RECIPE_SCHEMA_ID}): every endpoint is origin-relative and starts with "/"; sinkFile, ` +
  'traceChain and guardChain use repo-relative paths ("file:line" hops) of files you read, never absolute paths. ' +
  `Transport is one of ${proseList(CAM_RECIPE_TRANSPORTS, ', ')}. ` +
  'REST: the real HTTP verb + route template, the body as JSON, multipart (field names + file MIME) or form fields. ' +
  'GraphQL: method POST on the GraphQL mount, never MUTATION / QUERY as a verb; the request is ' +
  '{document, operationName, variables} and operation is the field name. ' +
  'tRPC: endpoint <tRPC mount>/<procedure>, request {procedure, kind: query | mutation, input}. ' +
  'Server Action: POST to the page path with the paired actionId and the JSON-array nextActionArgs. ' +
  'Never put Authorization, Cookie, API-key, token or secret headers in a recipe: the host binds personas itself. ' +
  `attackerRole is one of ${proseList(CAM_RECIPE_ATTACKER_ROLES, ', ')}; guardGapKind is one of ` +
  `${proseList(CAM_GUARD_GAP_KINDS, ', ')}. A clean twin names the dominating predicate that would clear the lead ` +
  `(${proseList(CAM_DOMINATING_PREDICATE_KINDS, ', ')}) and the behavior a guarded twin returns.\n` +
  `Valid proveMethod values: ${BLUEPRINT_PROOF_PATHS.map(proofRef).join(', ')}.`

function surfaceLine(input: CodeAuditorSystemPromptInput): string {
  const head =
    'You are the read-only Code Auditor of a defensive security QA verification swarm on an authorized white-box app. '
  if (input.mode === 'cli_bridge')
    return `${head}You run read-only inside the repository checkout (no network, no writes, no execution).`
  return `${head}You never send traffic: your tools are ${proseList(input.toolNames, ' and ')}.`
}

function contextLines(input: CodeAuditorSystemPromptInput): string {
  const lines = [`In-scope origins: ${input.origins.join(', ') || '(none)'}`]
  if (input.graphqlMounts?.length) lines.push(`GraphQL mounts: ${input.graphqlMounts.join(', ')}`)
  if (input.trpcMount) lines.push(`tRPC mount: ${input.trpcMount}`)
  if (input.tenantHeaders?.length)
    lines.push(`Tenant-selector headers: ${input.tenantHeaders.join(', ')}`)
  return lines.join('\n')
}

const FOOTERS: Readonly<Record<CodeAuditorPromptMode, string>> = Object.freeze({
  in_process:
    'Output: call emit_blueprint once per closed trace (live hunters verify it while you keep auditing); prefer ' +
    'read_call_chain over chains of read_source and issue independent reads in the same turn.\n' +
    'Keep calling tools every turn (a reply without a tool call is not a completion) and finish via complete() once ' +
    'every target is checked.',
  cli_bridge:
    'Output: answer with ONE JSON object {"blueprints": [...], "guardContracts": [...]} and nothing else; each ' +
    'blueprint is one recipe with the emit_blueprint fields above, each guardContract is {guardSymbol, file, line, ' +
    'summary}.\n' +
    'Use repo-relative paths of files you actually read; return empty arrays when nothing qualifies.',
})

/** The ONE Code Auditor system prompt for both the in-process worker and the CLI-bridge mission. */
export function renderCodeAuditorSystemPrompt(input: CodeAuditorSystemPromptInput): string {
  return [
    CODE_AUDITOR_MISSION_SYSTEM_PREFIX,
    surfaceLine(input),
    OPERATING_RULES + RECIPE_RULES,
    contextLines(input),
    FOOTERS[input.mode],
  ].join('\n')
}
