import type { IncomingMessage, ServerResponse } from 'node:http';
import { escapeHtml, readJsonBody, sendJson } from './security.ts';
import type { FortressStore } from './store.ts';
import type { AuthContext, CommentRecord, ProjectRecord } from './types.ts';

const MAX_GRAPHQL_BODY_BYTES = 32_768;
const MAX_GRAPHQL_QUERY_CHARS = 8_192;
const MAX_GRAPHQL_TOKENS = 512;
const MAX_GRAPHQL_DEPTH = 5;
const MAX_GRAPHQL_FIELDS = 30;

type TokenKind = 'name' | 'string' | 'int' | 'float' | 'punct' | 'eof';
interface GqlToken { readonly kind: TokenKind; readonly value: string }
interface GqlFieldNode {
  readonly name: string;
  readonly alias: string | null;
  readonly args: Record<string, unknown>;
  readonly selections: ReadonlyArray<GqlFieldNode>;
}
interface GqlOperation {
  readonly kind: 'query' | 'mutation';
  readonly selections: ReadonlyArray<GqlFieldNode>;
  readonly maxDepth: number;
}
interface GqlErrorItem {
  readonly message: string;
  readonly path?: ReadonlyArray<string | number>;
  readonly extensions: { readonly code: string };
}

class GraphqlSyntaxError extends Error {
  public readonly code: string;
  constructor(code: string, message: string) {
    super(message);
    this.code = code;
  }
}

function tokenizeGraphql(source: string): GqlToken[] {
  const tokens: GqlToken[] = [];
  let i = 0;
  while (i < source.length) {
    if (tokens.length > MAX_GRAPHQL_TOKENS) {
      throw new GraphqlSyntaxError('QUERY_TOO_COMPLEX', 'GraphQL query exceeds token budget');
    }
    const ch = source[i] ?? '';
    if (' \t\r\n,'.includes(ch)) { i += 1; continue; }
    if (ch === '#') { while (i < source.length && source[i] !== '\n') i += 1; continue; }
    if ('{}():!$@=[]'.includes(ch)) { tokens.push({ kind: 'punct', value: ch }); i += 1; continue; }
    if (ch === '"') {
      i += 1;
      let str = '';
      let closed = false;
      while (i < source.length) {
        const c = source[i] ?? '';
        if (c === '\\') {
          const n = source[i + 1] ?? '';
          if (n === '"' || n === '\\' || n === '/') str += n;
          else if (n === 'n') str += '\n';
          else if (n === 'r') str += '\r';
          else if (n === 't') str += '\t';
          else throw new GraphqlSyntaxError('SYNTAX_ERROR', 'Unsupported escape sequence');
          i += 2;
          continue;
        }
        if (c === '"') { i += 1; closed = true; break; }
        str += c;
        i += 1;
      }
      if (!closed) throw new GraphqlSyntaxError('SYNTAX_ERROR', 'Unterminated string literal');
      tokens.push({ kind: 'string', value: str });
      continue;
    }
    if (ch === '-' || (ch >= '0' && ch <= '9')) {
      const start = i;
      if (ch === '-') i += 1;
      while (i < source.length && (source[i] ?? '') >= '0' && (source[i] ?? '') <= '9') i += 1;
      let isFloat = false;
      if (source[i] === '.') {
        isFloat = true;
        i += 1;
        while (i < source.length && (source[i] ?? '') >= '0' && (source[i] ?? '') <= '9') i += 1;
      }
      tokens.push({ kind: isFloat ? 'float' : 'int', value: source.slice(start, i) });
      continue;
    }
    if ((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || ch === '_') {
      const start = i;
      i += 1;
      while (i < source.length && /[a-zA-Z0-9_]/.test(source[i] ?? '')) i += 1;
      tokens.push({ kind: 'name', value: source.slice(start, i) });
      continue;
    }
    throw new GraphqlSyntaxError('SYNTAX_ERROR', `Unexpected character '${ch}'`);
  }
  tokens.push({ kind: 'eof', value: '' });
  return tokens;
}

function parseGraphqlOperation(source: string, variables: Record<string, unknown>): GqlOperation {
  const tokens = tokenizeGraphql(source);
  let pos = 0;
  let totalFields = 0;
  const peek = (): GqlToken => tokens[pos] ?? { kind: 'eof', value: '' };
  const consume = (): GqlToken => { const t = peek(); pos += 1; return t; };
  const expectPunct = (ch: string): void => {
    const t = consume();
    if (t.kind !== 'punct' || t.value !== ch) throw new GraphqlSyntaxError('SYNTAX_ERROR', `Expected '${ch}'`);
  };

  const skipVarDefs = (): void => {
    if (peek().kind !== 'punct' || peek().value !== '(') return;
    expectPunct('(');
    let balance = 1;
    while (balance > 0) {
      const t = consume();
      if (t.kind === 'eof') throw new GraphqlSyntaxError('SYNTAX_ERROR', 'Unterminated variable definitions');
      if (t.kind === 'punct' && t.value === '(') balance += 1;
      else if (t.kind === 'punct' && t.value === ')') balance -= 1;
    }
  };

  const parseValue = (): unknown => {
    const t = peek();
    if (t.kind === 'punct' && t.value === '$') {
      consume();
      const v = consume();
      if (v.kind !== 'name') throw new GraphqlSyntaxError('SYNTAX_ERROR', 'Expected variable name');
      return Object.prototype.hasOwnProperty.call(variables, v.value) ? variables[v.value] : null;
    }
    if (t.kind === 'string') { consume(); return t.value; }
    if (t.kind === 'int') { consume(); return Number.parseInt(t.value, 10); }
    if (t.kind === 'float') { consume(); return Number.parseFloat(t.value); }
    if (t.kind === 'name') {
      consume();
      return t.value === 'true' ? true : t.value === 'false' ? false : t.value === 'null' ? null : t.value;
    }
    if (t.kind === 'punct' && t.value === '[') {
      consume();
      const arr: unknown[] = [];
      while (!(peek().kind === 'punct' && peek().value === ']')) {
        if (peek().kind === 'eof') throw new GraphqlSyntaxError('SYNTAX_ERROR', 'Unterminated list');
        arr.push(parseValue());
      }
      expectPunct(']');
      return arr;
    }
    if (t.kind === 'punct' && t.value === '{') {
      consume();
      const obj: Record<string, unknown> = Object.create(null) as Record<string, unknown>;
      while (!(peek().kind === 'punct' && peek().value === '}')) {
        if (peek().kind === 'eof') throw new GraphqlSyntaxError('SYNTAX_ERROR', 'Unterminated input object');
        const k = consume();
        if (k.kind !== 'name') throw new GraphqlSyntaxError('SYNTAX_ERROR', 'Expected field name');
        expectPunct(':');
        const val = parseValue();
        if (k.value !== '__proto__' && k.value !== 'constructor' && k.value !== 'prototype') obj[k.value] = val;
      }
      expectPunct('}');
      return obj;
    }
    throw new GraphqlSyntaxError('SYNTAX_ERROR', 'Invalid GraphQL value');
  };

  const parseArgs = (): Record<string, unknown> => {
    const args: Record<string, unknown> = Object.create(null) as Record<string, unknown>;
    if (peek().kind !== 'punct' || peek().value !== '(') return args;
    expectPunct('(');
    while (!(peek().kind === 'punct' && peek().value === ')')) {
      if (peek().kind === 'eof') throw new GraphqlSyntaxError('SYNTAX_ERROR', 'Unterminated arguments');
      const k = consume();
      if (k.kind !== 'name') throw new GraphqlSyntaxError('SYNTAX_ERROR', 'Expected argument name');
      expectPunct(':');
      const val = parseValue();
      if (k.value !== '__proto__' && k.value !== 'constructor' && k.value !== 'prototype') args[k.value] = val;
    }
    expectPunct(')');
    return args;
  };

  const parseSelections = (depth: number): { readonly nodes: GqlFieldNode[]; readonly maxDepth: number } => {
    expectPunct('{');
    const nodes: GqlFieldNode[] = [];
    let deepest = depth;
    while (!(peek().kind === 'punct' && peek().value === '}')) {
      if (peek().kind === 'eof') throw new GraphqlSyntaxError('SYNTAX_ERROR', 'Unterminated selection set');
      totalFields += 1;
      if (totalFields > MAX_GRAPHQL_FIELDS) {
        throw new GraphqlSyntaxError('MAX_FIELDS_EXCEEDED', `Query exceeds maximum field count (${MAX_GRAPHQL_FIELDS})`);
      }
      const first = consume();
      if (first.kind !== 'name') throw new GraphqlSyntaxError('SYNTAX_ERROR', 'Expected field name');
      let alias: string | null = null;
      let name = first.value;
      if (peek().kind === 'punct' && peek().value === ':') {
        consume();
        const actual = consume();
        if (actual.kind !== 'name') throw new GraphqlSyntaxError('SYNTAX_ERROR', 'Expected aliased field name');
        alias = first.value;
        name = actual.value;
      }
      const args = parseArgs();
      let sub: GqlFieldNode[] = [];
      if (peek().kind === 'punct' && peek().value === '{') {
        const nested = parseSelections(depth + 1);
        sub = nested.nodes;
        if (nested.maxDepth > deepest) deepest = nested.maxDepth;
      }
      nodes.push({ name, alias, args, selections: sub });
    }
    expectPunct('}');
    return { nodes, maxDepth: deepest };
  };

  let kind: 'query' | 'mutation' = 'query';
  if (peek().kind === 'name') {
    const kw = consume().value;
    if (kw === 'query' || kw === 'mutation') {
      kind = kw;
      if (peek().kind === 'name') consume();
      skipVarDefs();
    } else {
      throw new GraphqlSyntaxError('UNSUPPORTED_OPERATION', `Unsupported operation '${kw}'`);
    }
  }
  const root = parseSelections(1);
  if (peek().kind !== 'eof') throw new GraphqlSyntaxError('SYNTAX_ERROR', 'Only one operation is allowed');
  return { kind, selections: root.nodes, maxDepth: root.maxDepth };
}

function projectFields(
  record: Record<string, unknown>,
  selections: ReadonlyArray<GqlFieldNode>,
  typename: string,
  errors: GqlErrorItem[],
  parentPath: ReadonlyArray<string | number>,
  nested?: Record<string, (node: GqlFieldNode, path: ReadonlyArray<string | number>) => unknown>,
): Record<string, unknown> {
  if (selections.length === 0) return { ...record };
  const out: Record<string, unknown> = {};
  for (const field of selections) {
    const key = field.alias ?? field.name;
    const fieldPath = [...parentPath, key];
    if (field.name === '__typename') { out[key] = typename; continue; }
    const resolver = nested && Object.prototype.hasOwnProperty.call(nested, field.name) ? nested[field.name] : undefined;
    if (resolver) { out[key] = resolver(field, fieldPath); continue; }
    if (Object.prototype.hasOwnProperty.call(record, field.name)) { out[key] = record[field.name]; continue; }
    errors.push({ message: `Unknown field '${field.name}' on ${typename}`, path: fieldPath, extensions: { code: 'UNKNOWN_FIELD' } });
    out[key] = null;
  }
  return out;
}

function commentRecordView(c: CommentRecord): Record<string, unknown> {
  return {
    id: c.id, tenantId: c.tenantId, projectId: c.projectId, authorUserId: c.authorUserId,
    authorDisplayName: c.authorDisplayName, body: c.body, bodyHtml: escapeHtml(c.body),
    referenceUrl: c.referenceUrl, status: c.status, createdAt: c.createdAt,
  };
}

function serializeProject(
  p: ProjectRecord,
  store: FortressStore,
  auth: AuthContext,
  selections: ReadonlyArray<GqlFieldNode>,
  errors: GqlErrorItem[],
  path: ReadonlyArray<string | number>,
): Record<string, unknown> {
  const base: Record<string, unknown> = {
    id: p.id, tenantId: p.tenantId, slug: p.slug, name: p.name, description: p.description,
    visibility: p.visibility, ownerUserId: p.ownerUserId, createdAt: p.createdAt, updatedAt: p.updatedAt,
  };
  return projectFields(base, selections, 'Project', errors, path, {
    comments: (node, childPath) =>
      Array.from(store.comments.values())
        .filter((c) => c.tenantId === auth.tenantId && c.projectId === p.id)
        .map((c, idx) => projectFields(commentRecordView(c), node.selections, 'Comment', errors, [...childPath, idx])),
    parentProject: (node, childPath) => serializeProject(p, store, auth, node.selections, errors, childPath),
  });
}

export async function handleGraphqlRequest(
  req: IncomingMessage,
  res: ServerResponse,
  store: FortressStore,
  auth: AuthContext,
): Promise<void> {
  const parsedBody = await readJsonBody(req, MAX_GRAPHQL_BODY_BYTES);
  if (!parsedBody.ok) {
    sendJson(res, parsedBody.status, { errors: [{ message: parsedBody.code, extensions: { code: parsedBody.code.toUpperCase() } }] });
    return;
  }
  const queryRaw = parsedBody.data.query;
  if (typeof queryRaw !== 'string' || queryRaw.trim().length === 0 || queryRaw.length > MAX_GRAPHQL_QUERY_CHARS) {
    sendJson(res, 400, { errors: [{ message: 'Valid GraphQL query within size limit is required', extensions: { code: 'BAD_REQUEST' } }] });
    return;
  }
  const rawVars = parsedBody.data.variables;
  const variables = rawVars && typeof rawVars === 'object' && !Array.isArray(rawVars)
    ? (rawVars as Record<string, unknown>) : {};

  let op: GqlOperation;
  try {
    op = parseGraphqlOperation(queryRaw, variables);
  } catch (err) {
    const code = err instanceof GraphqlSyntaxError ? err.code : 'SYNTAX_ERROR';
    sendJson(res, 400, { errors: [{ message: err instanceof Error ? err.message : 'Syntax error', extensions: { code } }] });
    return;
  }

  if (op.maxDepth > MAX_GRAPHQL_DEPTH) {
    store.recordAudit({
      origin: 'api', action: 'graphql.depth_rejected', actorUserId: auth.user.id,
      tenantId: auth.tenantId, outcome: 'deny', reason: `depth_${op.maxDepth}_exceeds_${MAX_GRAPHQL_DEPTH}`,
    });
    sendJson(res, 400, {
      errors: [{ message: `Query depth ${op.maxDepth} exceeds max depth ${MAX_GRAPHQL_DEPTH}`, extensions: { code: 'MAX_DEPTH_EXCEEDED' } }],
    });
    return;
  }

  const data: Record<string, unknown> = {};
  const errors: GqlErrorItem[] = [];

  for (const field of op.selections) {
    const key = field.alias ?? field.name;
    const fieldPath: ReadonlyArray<string | number> = [key];

    if (field.name === '__typename') { data[key] = op.kind === 'query' ? 'Query' : 'Mutation'; continue; }
    if (field.name === '__schema' || field.name === '__type') {
      errors.push({ message: 'Schema introspection is disabled', path: fieldPath, extensions: { code: 'INTROSPECTION_DISABLED' } });
      data[key] = null;
      continue;
    }

    if (op.kind === 'query') {
      if (field.name === 'viewer') {
        data[key] = projectFields(
          { id: auth.user.id, username: auth.user.username, displayName: auth.user.displayName, emailVerified: auth.user.emailVerified, activeTenant: auth.tenantId, role: auth.role },
          field.selections, 'Viewer', errors, fieldPath,
        );
      } else if (field.name === 'tenant') {
        const t = store.tenants.get(auth.tenantId);
        data[key] = t ? projectFields({ id: t.id, slug: t.slug, displayName: t.displayName, region: t.region, tier: t.tier }, field.selections, 'Tenant', errors, fieldPath) : null;
      } else if (field.name === 'projects') {
        const limit = Math.max(1, Math.min(50, Math.trunc(typeof field.args.limit === 'number' ? field.args.limit : 25)));
        data[key] = Array.from(store.projects.values())
          .filter((p) => p.tenantId === auth.tenantId).slice(0, limit)
          .map((p, idx) => serializeProject(p, store, auth, field.selections, errors, [...fieldPath, idx]));
      } else if (field.name === 'project') {
        const p = store.projects.get(typeof field.args.id === 'string' ? field.args.id : '');
        data[key] = p && p.tenantId === auth.tenantId ? serializeProject(p, store, auth, field.selections, errors, fieldPath) : null;
      } else if (field.name === 'searchItems') {
        const reqTenant = typeof field.args.tenant === 'string' ? field.args.tenant.trim() : '';
        if (reqTenant !== '' && reqTenant !== auth.tenantId) {
          errors.push({ message: 'Tenant mismatch', path: fieldPath, extensions: { code: 'FORBIDDEN' } });
          data[key] = null;
        } else {
          const items = store.searchCatalogItems(auth, {
            q: typeof field.args.q === 'string' ? field.args.q.trim() : '',
            scope: typeof field.args.scope === 'string' ? field.args.scope : 'all',
            category: typeof field.args.category === 'string' ? field.args.category : 'all',
            sort: 'updated_desc',
            limit: Math.max(1, Math.min(50, Math.trunc(typeof field.args.limit === 'number' ? field.args.limit : 20))),
          });
          data[key] = items.map((it, idx) => projectFields(
            { id: it.id, sku: it.sku, title: it.title, category: it.category, scope: it.scope, summary: it.summary, snippetHtml: escapeHtml(it.summary), updatedAt: it.updatedAt },
            field.selections, 'CatalogItem', errors, [...fieldPath, idx],
          ));
        }
      } else if (field.name === 'comments') {
        const projectId = typeof field.args.projectId === 'string' ? field.args.projectId.trim() : '';
        data[key] = Array.from(store.comments.values())
          .filter((c) => c.tenantId === auth.tenantId && (projectId === '' || c.projectId === projectId))
          .map((c, idx) => projectFields(commentRecordView(c), field.selections, 'Comment', errors, [...fieldPath, idx]));
      } else if (field.name === 'inbox') {
        data[key] = Array.from(store.inbox.values())
          .filter((e) => e.tenantId === auth.tenantId && e.recipientUserId === auth.user.id)
          .map((e, idx) => projectFields(
            { id: e.id, tenantId: e.tenantId, kind: e.kind, subject: e.subject, preview: e.preview, relatedId: e.relatedId, read: e.read, createdAt: e.createdAt },
            field.selections, 'InboxEntry', errors, [...fieldPath, idx],
          ));
      } else {
        errors.push({ message: `Unknown query field '${field.name}'`, path: fieldPath, extensions: { code: 'UNKNOWN_FIELD' } });
        data[key] = null;
      }
      continue;
    }

    if (field.name === 'createProject') {
      const result = store.createProjectForTenant(auth, {
        name: typeof field.args.name === 'string' ? field.args.name.trim() : '',
        description: typeof field.args.description === 'string' ? field.args.description.trim() : '',
        visibility: field.args.visibility === 'restricted' ? 'restricted' : 'tenant',
      });
      if (!result.ok) {
        errors.push({ message: result.message, path: fieldPath, extensions: { code: result.status === 403 ? 'FORBIDDEN' : 'BAD_USER_INPUT' } });
        data[key] = null;
      } else {
        data[key] = serializeProject(result.value, store, auth, field.selections, errors, fieldPath);
      }
    } else if (field.name === 'transferProject') {
      const result = store.transferProject(auth, {
        projectId: typeof field.args.projectId === 'string' ? field.args.projectId.trim() : '',
        sourceTenant: typeof field.args.sourceTenant === 'string' ? field.args.sourceTenant.trim() : '',
        targetTenant: typeof field.args.targetTenant === 'string' ? field.args.targetTenant.trim() : '',
      });
      if (!result.ok) {
        const code = result.status === 403 ? 'FORBIDDEN' : result.status === 404 ? 'NOT_FOUND' : 'BAD_USER_INPUT';
        errors.push({ message: result.message, path: fieldPath, extensions: { code } });
        data[key] = null;
      } else {
        data[key] = serializeProject(result.value, store, auth, field.selections, errors, fieldPath);
      }
    } else if (field.name === 'createComment') {
      const result = store.createCommentForTenant(auth, {
        projectId: typeof field.args.projectId === 'string' ? field.args.projectId.trim() : '',
        body: typeof field.args.body === 'string' ? field.args.body.trim() : '',
        referenceUrl: field.args.referenceUrl,
      });
      if (!result.ok) {
        const code = result.status === 403 ? 'FORBIDDEN' : result.status === 404 ? 'NOT_FOUND' : 'BAD_USER_INPUT';
        errors.push({ message: result.message, path: fieldPath, extensions: { code } });
        data[key] = null;
      } else {
        data[key] = projectFields(commentRecordView(result.value), field.selections, 'Comment', errors, fieldPath);
      }
    } else if (field.name === 'moderateComment') {
      const result = store.moderateCommentForTenant(auth, {
        commentId: typeof field.args.commentId === 'string' ? field.args.commentId.trim() : '',
        decision: typeof field.args.decision === 'string' ? field.args.decision.trim() : '',
      });
      if (!result.ok) {
        const code = result.status === 403 ? 'FORBIDDEN' : result.status === 404 ? 'NOT_FOUND' : 'BAD_USER_INPUT';
        errors.push({ message: result.message, path: fieldPath, extensions: { code } });
        data[key] = null;
      } else {
        data[key] = projectFields(commentRecordView(result.value), field.selections, 'Comment', errors, fieldPath);
      }
    } else {
      errors.push({ message: `Unknown mutation field '${field.name}'`, path: fieldPath, extensions: { code: 'UNKNOWN_FIELD' } });
      data[key] = null;
    }
  }

  sendJson(res, 200, errors.length > 0 ? { data, errors } : { data });
}
