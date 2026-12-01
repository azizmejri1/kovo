/**
 * Compact GraphQL engine for the hrpulse fixture: lexer, parser, executor,
 * and introspection support (no external dependencies).
 *
 * Supports: queries and mutations, named/anonymous operations, variables with
 * defaults, aliases, arguments (scalars + lists), nested selection sets, named
 * and inline fragments, the `@skip` / `@include` directives, `__typename`,
 * `__schema`, `__type(name:)`, and Apollo-style batched request arrays.
 */

export class GraphQLError extends Error {
  readonly path?: string[];

  constructor(message: string, path?: string[]) {
    super(message);
    this.path = path;
  }
}

/* ------------------------------------------------------------------ */
/* Schema definitions                                                 */
/* ------------------------------------------------------------------ */

export type TypeRef =
  | { kind: 'SCALAR'; name: string }
  | { kind: 'OBJECT'; name: string }
  | { kind: 'LIST'; ofType: TypeRef }
  | { kind: 'NON_NULL'; ofType: TypeRef };

export function scalar(name: string): TypeRef {
  return { kind: 'SCALAR', name };
}
export function obj(name: string): TypeRef {
  return { kind: 'OBJECT', name };
}
export function list(ref: TypeRef): TypeRef {
  return { kind: 'LIST', ofType: ref };
}
export function nonNull(ref: TypeRef): TypeRef {
  return { kind: 'NON_NULL', ofType: ref };
}

export function unwrapTypeName(ref: TypeRef): string | null {
  if (ref.kind === 'SCALAR' || ref.kind === 'OBJECT') return ref.name;
  return unwrapTypeName(ref.ofType);
}

export interface ArgDef {
  type: TypeRef;
  defaultValue?: unknown;
  description?: string;
}

export interface FieldDef {
  type: TypeRef;
  args?: Record<string, ArgDef>;
  description?: string;
  resolve?: (source: unknown, args: Record<string, unknown>, ctx: unknown) => unknown;
}

export interface ObjectTypeDef {
  name: string;
  description?: string;
  fields: Record<string, FieldDef>;
}

export interface Schema {
  query: ObjectTypeDef;
  mutation?: ObjectTypeDef;
  objectTypes: Map<string, ObjectTypeDef>;
}

export function buildSchema(query: ObjectTypeDef, mutation: ObjectTypeDef | undefined, others: ObjectTypeDef[]): Schema {
  const objectTypes = new Map<string, ObjectTypeDef>();
  for (const t of [query, ...(mutation ? [mutation] : []), ...others]) objectTypes.set(t.name, t);
  return { query, mutation, objectTypes };
}

/* ------------------------------------------------------------------ */
/* Lexer                                                              */
/* ------------------------------------------------------------------ */

interface Token {
  kind: 'name' | 'int' | 'float' | 'string' | 'blockstring' | 'punct';
  value: string;
  line: number;
  column: number;
}

const PUNCT_3 = ['...'];
const PUNCT_1 = '!$():=@[]{}|';

function lex(source: string): Token[] {
  const tokens: Token[] = [];
  let pos = 0;
  let line = 1;
  let lineStart = 0;
  const length = source.length;

  while (pos < length) {
    const ch = source[pos] ?? '';
    const tokenLine = line;
    const tokenColumn = pos - lineStart + 1;
    if (ch === '\n') {
      pos += 1;
      line += 1;
      lineStart = pos;
      continue;
    }
    if (ch === ' ' || ch === '\t' || ch === '\r' || ch === ',') {
      pos += 1;
      continue;
    }
    if (ch === '#') {
      while (pos < length && source[pos] !== '\n') pos += 1;
      continue;
    }
    if (ch === '"') {
      if (source.startsWith('"""', pos)) {
        const end = source.indexOf('"""', pos + 3);
        if (end === -1) throw new GraphQLError('unterminated block string');
        tokens.push({ kind: 'blockstring', value: source.slice(pos + 3, end), line: tokenLine, column: tokenColumn });
        const body = source.slice(pos, end + 3);
        const newlines = (body.match(/\n/g) ?? []).length;
        if (newlines > 0) {
          line += newlines;
          lineStart = pos + body.lastIndexOf('\n') + 1;
        }
        pos = end + 3;
        continue;
      }
      pos += 1;
      let out = '';
      for (;;) {
        if (pos >= length) throw new GraphQLError('unterminated string');
        const c = source[pos] ?? '';
        if (c === '"') {
          pos += 1;
          tokens.push({ kind: 'string', value: out, line: tokenLine, column: tokenColumn });
          break;
        }
        if (c === '\\') {
          const esc = source[pos + 1] ?? '';
          const simple: Record<string, string> = { '"': '"', '\\': '\\', '/': '/', b: '\b', f: '\f', n: '\n', r: '\r', t: '\t' };
          const mapped = simple[esc];
          if (mapped !== undefined) {
            out += mapped;
            pos += 2;
            continue;
          }
          if (esc === 'u') {
            const hex = source.slice(pos + 2, pos + 6);
            if (!/^[0-9a-fA-F]{4}$/.test(hex)) throw new GraphQLError('invalid unicode escape');
            out += String.fromCharCode(Number.parseInt(hex, 16));
            pos += 6;
            continue;
          }
          throw new GraphQLError('invalid string escape');
        }
        if (c === '\n') throw new GraphQLError('unterminated string');
        out += c;
        pos += 1;
      }
      continue;
    }
    if (ch === '-' || (ch >= '0' && ch <= '9')) {
      const start = pos;
      if (ch === '-') pos += 1;
      while (pos < length && /[0-9]/.test(source[pos] ?? '')) pos += 1;
      let isFloat = false;
      if (source[pos] === '.') {
        isFloat = true;
        pos += 1;
        while (pos < length && /[0-9]/.test(source[pos] ?? '')) pos += 1;
      }
      if (source[pos] === 'e' || source[pos] === 'E') {
        isFloat = true;
        pos += 1;
        if (source[pos] === '+' || source[pos] === '-') pos += 1;
        while (pos < length && /[0-9]/.test(source[pos] ?? '')) pos += 1;
      }
      const text = source.slice(start, pos);
      if (text === '-' || text === '') throw new GraphQLError('invalid number');
      tokens.push({ kind: isFloat ? 'float' : 'int', value: text, line: tokenLine, column: tokenColumn });
      continue;
    }
    if (/[A-Za-z_]/.test(ch)) {
      const start = pos;
      while (pos < length && /[A-Za-z_0-9]/.test(source[pos] ?? '')) pos += 1;
      tokens.push({ kind: 'name', value: source.slice(start, pos), line: tokenLine, column: tokenColumn });
      continue;
    }
    const three = source.slice(pos, pos + 3);
    if (PUNCT_3.includes(three)) {
      tokens.push({ kind: 'punct', value: three, line: tokenLine, column: tokenColumn });
      pos += 3;
      continue;
    }
    if (PUNCT_1.includes(ch)) {
      tokens.push({ kind: 'punct', value: ch, line: tokenLine, column: tokenColumn });
      pos += 1;
      continue;
    }
    throw new GraphQLError(`unexpected character '${ch}'`);
  }
  return tokens;
}

/* ------------------------------------------------------------------ */
/* Parser                                                             */
/* ------------------------------------------------------------------ */

export type ValueNode =
  | { kind: 'variable'; name: string }
  | { kind: 'literal'; value: string | number | boolean | null }
  | { kind: 'list'; items: ValueNode[] }
  | { kind: 'object'; fields: { name: string; value: ValueNode }[] };

interface DirectiveNode {
  name: string;
  args: Record<string, ValueNode>;
}

export interface FieldNode {
  alias?: string;
  name: string;
  args: Record<string, ValueNode>;
  directives: DirectiveNode[];
  selections: SelectionNode[];
}

export type SelectionNode =
  | { kind: 'field'; field: FieldNode }
  | { kind: 'spread'; name: string; directives: DirectiveNode[] }
  | { kind: 'inline'; typeCondition?: string; directives: DirectiveNode[]; selections: SelectionNode[] };

export interface OperationNode {
  type: 'query' | 'mutation';
  name?: string;
  varDefs: { name: string; typeText: string; defaultValue?: ValueNode }[];
  selections: SelectionNode[];
}

export interface DocumentNode {
  operations: OperationNode[];
  fragments: Map<string, { typeCondition: string; selections: SelectionNode[] }>;
}

class Parser {
  private pos = 0;
  private readonly tokens: Token[];

  constructor(tokens: Token[]) {
    this.tokens = tokens;
  }

  private peek(): Token | undefined {
    return this.tokens[this.pos];
  }

  private next(): Token {
    const token = this.tokens[this.pos];
    if (token === undefined) throw new GraphQLError('unexpected end of query');
    this.pos += 1;
    return token;
  }

  private expectPunct(value: string): void {
    const token = this.next();
    if (token.kind !== 'punct' || token.value !== value) {
      throw new GraphQLError(`expected '${value}' but found '${token.value}' (line ${token.line})`);
    }
  }

  private tryPunct(value: string): boolean {
    const token = this.peek();
    if (token !== undefined && token.kind === 'punct' && token.value === value) {
      this.pos += 1;
      return true;
    }
    return false;
  }

  parseDocument(): DocumentNode {
    const operations: OperationNode[] = [];
    const fragments = new Map<string, { typeCondition: string; selections: SelectionNode[] }>();
    while (this.peek() !== undefined) {
      const token = this.peek();
      if (token === undefined) break;
      if (token.kind === 'name' && token.value === 'fragment') {
        this.next();
        const nameToken = this.next();
        if (nameToken.kind !== 'name') throw new GraphQLError('expected fragment name');
        const onToken = this.next();
        if (onToken.kind !== 'name' || onToken.value !== 'on') throw new GraphQLError("expected 'on' in fragment");
        const typeToken = this.next();
        if (typeToken.kind !== 'name') throw new GraphQLError('expected fragment type condition');
        const selections = this.parseSelectionSet();
        fragments.set(nameToken.value, { typeCondition: typeToken.value, selections });
        continue;
      }
      let opType: 'query' | 'mutation';
      if (token.kind === 'name' && (token.value === 'query' || token.value === 'mutation')) {
        opType = this.next().value as 'query' | 'mutation';
      } else if (token.kind === 'punct' && token.value === '{') {
        opType = 'query';
      } else {
        throw new GraphQLError(`expected operation but found '${token.value}'`);
      }
      let name: string | undefined;
      const nameToken = this.peek();
      if (nameToken !== undefined && nameToken.kind === 'name') {
        name = this.next().value;
      }
      let varDefs: OperationNode['varDefs'] = [];
      if (this.tryPunct('(')) varDefs = this.parseVariableDefs();
      this.skipDirectives();
      const selections = this.parseSelectionSet();
      operations.push({ type: opType, name, varDefs, selections });
    }
    if (operations.length === 0) throw new GraphQLError('document contains no operations');
    return { operations, fragments };
  }

  private parseVariableDefs(): OperationNode['varDefs'] {
    const defs: OperationNode['varDefs'] = [];
    while (!this.tryPunct(')')) {
      const dollar = this.next();
      if (dollar.kind !== 'punct' || dollar.value !== '$') throw new GraphQLError('expected variable name');
      const nameToken = this.next();
      if (nameToken.kind !== 'name') throw new GraphQLError('expected variable name');
      this.expectPunct(':');
      const typeText = this.parseTypeText();
      let defaultValue: ValueNode | undefined;
      if (this.tryPunct('=')) defaultValue = this.parseValue();
      defs.push({ name: nameToken.value, typeText, defaultValue });
    }
    return defs;
  }

  private parseTypeText(): string {
    const parts: string[] = [];
    const token = this.peek();
    if (token === undefined) throw new GraphQLError('expected type');
    if (token.kind === 'punct' && token.value === '[') {
      this.next();
      const inner = this.parseTypeText();
      this.expectPunct(']');
      parts.push(`[${inner}]`);
    } else if (token.kind === 'name') {
      this.next();
      parts.push(token.value);
    } else {
      throw new GraphQLError('expected type name');
    }
    while (this.tryPunct('!')) parts.push('!');
    return parts.join('');
  }

  private skipDirectives(): DirectiveNode[] {
    const directives: DirectiveNode[] = [];
    while (this.peek()?.kind === 'punct' && this.peek()?.value === '@') {
      this.next();
      const nameToken = this.next();
      if (nameToken.kind !== 'name') throw new GraphQLError('expected directive name');
      let args: Record<string, ValueNode> = {};
      if (this.tryPunct('(')) args = this.parseArguments();
      directives.push({ name: nameToken.value, args });
    }
    return directives;
  }

  private parseArguments(): Record<string, ValueNode> {
    const args: Record<string, ValueNode> = {};
    while (!this.tryPunct(')')) {
      const nameToken = this.next();
      if (nameToken.kind !== 'name') throw new GraphQLError('expected argument name');
      this.expectPunct(':');
      args[nameToken.value] = this.parseValue();
    }
    return args;
  }

  private parseValue(): ValueNode {
    const token = this.next();
    if (token.kind === 'punct' && token.value === '$') {
      const nameToken = this.next();
      if (nameToken.kind !== 'name') throw new GraphQLError('expected variable name');
      return { kind: 'variable', name: nameToken.value };
    }
    if (token.kind === 'string' || token.kind === 'blockstring') return { kind: 'literal', value: token.value };
    if (token.kind === 'int') return { kind: 'literal', value: Number.parseInt(token.value, 10) };
    if (token.kind === 'float') return { kind: 'literal', value: Number.parseFloat(token.value) };
    if (token.kind === 'name') {
      if (token.value === 'true') return { kind: 'literal', value: true };
      if (token.value === 'false') return { kind: 'literal', value: false };
      if (token.value === 'null') return { kind: 'literal', value: null };
      return { kind: 'literal', value: token.value };
    }
    if (token.kind === 'punct' && token.value === '[') {
      const items: ValueNode[] = [];
      while (!this.tryPunct(']')) items.push(this.parseValue());
      return { kind: 'list', items };
    }
    if (token.kind === 'punct' && token.value === '{') {
      const fields: { name: string; value: ValueNode }[] = [];
      while (!this.tryPunct('}')) {
        const nameToken = this.next();
        if (nameToken.kind !== 'name') throw new GraphQLError('expected input field name');
        this.expectPunct(':');
        fields.push({ name: nameToken.value, value: this.parseValue() });
      }
      return { kind: 'object', fields };
    }
    throw new GraphQLError(`unexpected value '${token.value}'`);
  }

  private parseSelectionSet(): SelectionNode[] {
    this.expectPunct('{');
    const selections: SelectionNode[] = [];
    while (!this.tryPunct('}')) {
      const token = this.peek();
      if (token === undefined) throw new GraphQLError('unterminated selection set');
      if (token.kind === 'punct' && token.value === '...') {
        this.next();
        const after = this.peek();
        if (after !== undefined && after.kind === 'name' && after.value === 'on') {
          this.next();
          const typeToken = this.next();
          if (typeToken.kind !== 'name') throw new GraphQLError('expected inline fragment type');
          const directives = this.skipDirectives();
          selections.push({ kind: 'inline', typeCondition: typeToken.value, directives, selections: this.parseSelectionSet() });
          continue;
        }
        if (after !== undefined && after.kind === 'name') {
          const nameToken = this.next();
          const directives = this.skipDirectives();
          selections.push({ kind: 'spread', name: nameToken.value, directives });
          continue;
        }
        const directives = this.skipDirectives();
        selections.push({ kind: 'inline', directives, selections: this.parseSelectionSet() });
        continue;
      }
      selections.push({ kind: 'field', field: this.parseField() });
    }
    return selections;
  }

  private parseField(): FieldNode {
    const nameToken = this.next();
    if (nameToken.kind !== 'name') throw new GraphQLError(`expected field name but found '${nameToken.value}'`);
    let name = nameToken.value;
    let alias: string | undefined;
    if (this.tryPunct(':')) {
      alias = name;
      const realName = this.next();
      if (realName.kind !== 'name') throw new GraphQLError('expected field name after alias');
      name = realName.value;
    }
    let args: Record<string, ValueNode> = {};
    if (this.tryPunct('(')) args = this.parseArguments();
    const directives = this.skipDirectives();
    let selections: SelectionNode[] = [];
    if (this.peek()?.kind === 'punct' && this.peek()?.value === '{') {
      selections = this.parseSelectionSet();
    }
    return { alias, name, args, directives, selections };
  }
}

export function parseGraphQL(source: string): DocumentNode {
  return new Parser(lex(source)).parseDocument();
}

/* ------------------------------------------------------------------ */
/* Introspection types                                                */
/* ------------------------------------------------------------------ */

export interface TypeDescriptor {
  kind: 'SCALAR' | 'OBJECT' | 'LIST' | 'NON_NULL';
  name?: string;
  ofType?: TypeDescriptor;
  /** OBJECT-only: backing ObjectTypeDef (for field enumeration). */
  def?: ObjectTypeDef;
  isBuiltinScalar?: boolean;
}

function typeRefToDescriptor(ref: TypeRef): TypeDescriptor {
  switch (ref.kind) {
    case 'SCALAR':
      return { kind: 'SCALAR', name: ref.name, isBuiltinScalar: true };
    case 'OBJECT':
      return { kind: 'OBJECT', name: ref.name };
    case 'LIST':
      return { kind: 'LIST', ofType: typeRefToDescriptor(ref.ofType) };
    case 'NON_NULL':
      return { kind: 'NON_NULL', ofType: typeRefToDescriptor(ref.ofType) };
  }
}

function fieldDescriptor(name: string, field: FieldDef): Record<string, unknown> {
  const args = Object.entries(field.args ?? {}).map(([argName, arg]) => ({
    name: argName,
    description: arg.description ?? null,
    type: typeRefToDescriptor(arg.type),
    defaultValue: arg.defaultValue === undefined ? null : JSON.stringify(arg.defaultValue),
  }));
  return {
    name,
    description: field.description ?? null,
    args,
    type: typeRefToDescriptor(field.type),
    isDeprecated: false,
    deprecationReason: null,
  };
}

const SCALAR_DESCRIPTORS: TypeDescriptor[] = ['String', 'Int', 'Float', 'Boolean', 'ID'].map((name) => ({
  kind: 'SCALAR' as const,
  name,
  isBuiltinScalar: true,
}));

/** Register the standard introspection meta types and root fields on a schema. */
export function withIntrospection(schema: Schema): Schema {
  const schemaTypeDef: ObjectTypeDef = {
    name: '__Schema',
    description: 'Introspection root.',
    fields: {
      description: { type: scalar('String'), resolve: () => 'A GraphQL schema for the hrpulse directory service.' },
      types: {
        type: nonNull(list(nonNull(obj('__Type')))),
        resolve: () => {
          const objects: TypeDescriptor[] = [...schema.objectTypes.values()].map((def) => ({
            kind: 'OBJECT' as const,
            name: def.name,
            def,
          }));
          return [...objects, ...SCALAR_DESCRIPTORS];
        },
      },
      queryType: { type: nonNull(obj('__Type')), resolve: () => ({ kind: 'OBJECT', name: schema.query.name, def: schema.query }) },
      mutationType: {
        type: obj('__Type'),
        resolve: () => (schema.mutation ? { kind: 'OBJECT', name: schema.mutation.name, def: schema.mutation } : null),
      },
      subscriptionType: { type: obj('__Type'), resolve: () => null },
      directives: {
        type: nonNull(list(nonNull(obj('__Directive')))),
        resolve: () => [
          {
            name: 'skip',
            description: 'Skips the field when `if` is true.',
            locations: ['FIELD', 'FRAGMENT_SPREAD', 'INLINE_FRAGMENT'],
            args: [{ name: 'if', description: null, type: typeRefToDescriptor(nonNull(scalar('Boolean'))), defaultValue: 'false' }],
          },
          {
            name: 'include',
            description: 'Includes the field when `if` is true.',
            locations: ['FIELD', 'FRAGMENT_SPREAD', 'INLINE_FRAGMENT'],
            args: [{ name: 'if', description: null, type: typeRefToDescriptor(nonNull(scalar('Boolean'))), defaultValue: 'false' }],
          },
        ],
      },
    },
  };

  const typeTypeDef: ObjectTypeDef = {
    name: '__Type',
    description: 'Introspection type descriptor.',
    fields: {
      kind: { type: nonNull(scalar('String')), resolve: (s) => (s as TypeDescriptor).kind },
      name: { type: scalar('String'), resolve: (s) => (s as TypeDescriptor).name ?? null },
      description: {
        type: scalar('String'),
        resolve: (s) => (s as TypeDescriptor).def?.description ?? ((s as TypeDescriptor).isBuiltinScalar ? 'Built-in scalar.' : null),
      },
      specifiedByURL: { type: scalar('String'), resolve: () => null },
      fields: {
        type: list(obj('__Field')),
        args: { includeDeprecated: { type: scalar('Boolean'), defaultValue: false } },
        resolve: (s) => {
          const descriptor = s as TypeDescriptor;
          if (descriptor.kind !== 'OBJECT' || !descriptor.def) return null;
          return Object.entries(descriptor.def.fields).map(([name, field]) => fieldDescriptor(name, field));
        },
      },
      inputFields: { type: list(obj('__InputValue')), resolve: () => [] },
      interfaces: { type: list(obj('__Type')), resolve: () => [] },
      possibleTypes: { type: list(obj('__Type')), resolve: () => [] },
      enumValues: { type: list(obj('__EnumValue')), resolve: () => null },
      ofType: { type: obj('__Type'), resolve: (s) => (s as TypeDescriptor).ofType ?? null },
    },
  };

  const fieldTypeDef: ObjectTypeDef = {
    name: '__Field',
    description: 'Introspection field descriptor.',
    fields: {
      name: { type: nonNull(scalar('String')), resolve: (s) => (s as Record<string, unknown>)['name'] },
      description: { type: scalar('String'), resolve: (s) => (s as Record<string, unknown>)['description'] },
      args: { type: nonNull(list(nonNull(obj('__InputValue')))), resolve: (s) => (s as Record<string, unknown>)['args'] },
      type: { type: nonNull(obj('__Type')), resolve: (s) => (s as Record<string, unknown>)['type'] },
      isDeprecated: { type: nonNull(scalar('Boolean')), resolve: (s) => (s as Record<string, unknown>)['isDeprecated'] },
      deprecationReason: { type: scalar('String'), resolve: (s) => (s as Record<string, unknown>)['deprecationReason'] },
    },
  };

  const inputValueTypeDef: ObjectTypeDef = {
    name: '__InputValue',
    description: 'Introspection argument descriptor.',
    fields: {
      name: { type: nonNull(scalar('String')), resolve: (s) => (s as Record<string, unknown>)['name'] },
      description: { type: scalar('String'), resolve: (s) => (s as Record<string, unknown>)['description'] },
      defaultValue: { type: scalar('String'), resolve: (s) => (s as Record<string, unknown>)['defaultValue'] },
      type: { type: nonNull(obj('__Type')), resolve: (s) => (s as Record<string, unknown>)['type'] },
    },
  };

  const enumValueTypeDef: ObjectTypeDef = {
    name: '__EnumValue',
    description: 'Introspection enum value descriptor.',
    fields: {
      name: { type: nonNull(scalar('String')), resolve: (s) => (s as Record<string, unknown>)['name'] },
      description: { type: scalar('String'), resolve: (s) => (s as Record<string, unknown>)['description'] },
      isDeprecated: { type: nonNull(scalar('Boolean')), resolve: () => false },
      deprecationReason: { type: scalar('String'), resolve: () => null },
    },
  };

  const directiveTypeDef: ObjectTypeDef = {
    name: '__Directive',
    description: 'Introspection directive descriptor.',
    fields: {
      name: { type: nonNull(scalar('String')), resolve: (s) => (s as Record<string, unknown>)['name'] },
      description: { type: scalar('String'), resolve: (s) => (s as Record<string, unknown>)['description'] },
      locations: { type: nonNull(list(nonNull(scalar('String')))), resolve: (s) => (s as Record<string, unknown>)['locations'] },
      args: { type: nonNull(list(nonNull(obj('__InputValue')))), resolve: (s) => (s as Record<string, unknown>)['args'] },
      isRepeatable: { type: nonNull(scalar('Boolean')), resolve: () => false },
    },
  };

  for (const meta of [schemaTypeDef, typeTypeDef, fieldTypeDef, inputValueTypeDef, enumValueTypeDef, directiveTypeDef]) {
    schema.objectTypes.set(meta.name, meta);
  }

  schema.query.fields['__schema'] = {
    type: nonNull(obj('__Schema')),
    description: 'Access the schema introspection root.',
    resolve: () => ({ schemaMarker: true }),
  };
  schema.query.fields['__type'] = {
    type: obj('__Type'),
    description: 'Access a named type.',
    args: { name: { type: nonNull(scalar('String')), description: 'Type name.' } },
    resolve: (_source, args) => {
      const name = args['name'];
      if (typeof name !== 'string') return null;
      const def = schema.objectTypes.get(name);
      if (def) return { kind: 'OBJECT', name, def };
      if (['String', 'Int', 'Float', 'Boolean', 'ID'].includes(name)) return { kind: 'SCALAR', name, isBuiltinScalar: true };
      return null;
    },
  };
  return schema;
}

/* ------------------------------------------------------------------ */
/* Executor                                                           */
/* ------------------------------------------------------------------ */

export interface ExecutionResult {
  data?: Record<string, unknown> | null;
  errors?: { message: string; path?: string[] }[];
}

export interface GraphQLOptions {
  schema: Schema;
  query: string;
  variables?: Record<string, unknown>;
  operationName?: string | null;
  domainContext: unknown;
  /** 'query' restricts execution to query operations (GET requests). */
  rootKind?: 'query' | 'query-or-mutation';
}

interface ExecutorState {
  schema: Schema;
  variables: Record<string, unknown>;
  fragments: Map<string, { typeCondition: string; selections: SelectionNode[] }>;
  errors: { message: string; path?: string[] }[];
  domainContext: unknown;
}

function reportError(state: ExecutorState, message: string, path: string[]): never {
  state.errors.push({ message, path });
  throw new GraphQLError(message, path);
}

function directiveSkips(state: ExecutorState, directives: DirectiveNode[], path: string[]): boolean {
  for (const directive of directives) {
    if (directive.name === 'skip' || directive.name === 'include') {
      const ifNode = directive.args['if'] ?? { kind: 'literal', value: directive.name === 'skip' };
      const value = coerceValueNode(state, ifNode, scalar('Boolean'), path);
      if (directive.name === 'skip' && value === true) return true;
      if (directive.name === 'include' && value !== true) return true;
    }
  }
  return false;
}

function coerceValueNode(state: ExecutorState, node: ValueNode, expected: TypeRef, path: string[]): unknown {
  if (node.kind === 'variable') {
    return state.variables[node.name] ?? null;
  }
  if (node.kind === 'literal') {
    const name = unwrapTypeName(expected);
    const value = node.value;
    if (name === 'Int') {
      if (typeof value !== 'number' || !Number.isInteger(value)) reportError(state, 'argument expects an Int', path);
      return value;
    }
    if (name === 'Float') {
      if (typeof value !== 'number') reportError(state, 'argument expects a Float', path);
      return value;
    }
    if (name === 'Boolean') {
      if (typeof value !== 'boolean') reportError(state, 'argument expects a Boolean', path);
      return value;
    }
    return value;
  }
  if (node.kind === 'list') {
    const itemExpected = expected.kind === 'LIST' ? expected.ofType : expected;
    return node.items.map((item) => coerceValueNode(state, item, itemExpected, path));
  }
  reportError(state, 'object literal arguments are not supported', path);
}

function coerceArgs(state: ExecutorState, field: FieldNode, def: FieldDef, path: string[]): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  const argDefs = def.args ?? {};
  for (const name of Object.keys(field.args)) {
    if (!(name in argDefs)) reportError(state, `unknown argument '${name}' on field '${field.name}'`, path);
  }
  for (const [name, argDef] of Object.entries(argDefs)) {
    const provided = field.args[name];
    if (provided !== undefined) {
      out[name] = coerceValueNode(state, provided, argDef.type, [...path, name]);
    } else if (argDef.defaultValue !== undefined) {
      out[name] = argDef.defaultValue;
    } else if (argDef.type.kind === 'NON_NULL') {
      reportError(state, `missing required argument '${name}'`, path);
    }
  }
  return out;
}

function completeValue(
  state: ExecutorState,
  ref: TypeRef,
  value: unknown,
  selections: SelectionNode[],
  path: string[],
): unknown {
  if (value === null || value === undefined) {
    if (ref.kind === 'NON_NULL') reportError(state, 'non-null field resolved to null', path);
    return null;
  }
  const current = ref.kind === 'NON_NULL' ? ref.ofType : ref;
  if (current.kind === 'LIST') {
    if (!Array.isArray(value)) reportError(state, 'expected a list value', path);
    return value.map((item, i) =>
      completeValue(state, current.kind === 'LIST' ? current.ofType : current, item, selections, [...path, String(i)]),
    );
  }
  if (current.kind === 'SCALAR') {
    if (current.name === 'Int' && (typeof value !== 'number' || !Number.isInteger(value))) {
      reportError(state, 'Int field resolved to a non-integer', path);
    }
    return value;
  }
  if (current.kind !== 'OBJECT') reportError(state, 'unsupported type reference', path);
  const typeDef = state.schema.objectTypes.get(current.name);
  if (!typeDef) reportError(state, `unknown object type '${current.name}'`, path);
  return executeSelectionSet(state, typeDef, value, selections, path);
}

function executeSelectionSet(
  state: ExecutorState,
  typeDef: ObjectTypeDef,
  source: unknown,
  selections: SelectionNode[],
  path: string[],
): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const selection of selections) {
    if (selection.kind === 'spread') {
      const fragment = state.fragments.get(selection.name);
      if (!fragment) reportError(state, `unknown fragment '${selection.name}'`, path);
      if (fragment && fragment.typeCondition === typeDef.name) {
        if (directiveSkips(state, selection.directives, path)) continue;
        Object.assign(out, executeSelectionSet(state, typeDef, source, fragment.selections, path));
      }
      continue;
    }
    if (selection.kind === 'inline') {
      if (selection.typeCondition !== undefined && selection.typeCondition !== typeDef.name) continue;
      if (directiveSkips(state, selection.directives, path)) continue;
      Object.assign(out, executeSelectionSet(state, typeDef, source, selection.selections, path));
      continue;
    }
    const fieldNode = selection.field;
    const key = fieldNode.alias ?? fieldNode.name;
    const fieldPath = [...path, key];
    if (directiveSkips(state, fieldNode.directives, fieldPath)) continue;
    if (fieldNode.name === '__typename') {
      out[key] = typeDef.name;
      continue;
    }
    const fieldDef = typeDef.fields[fieldNode.name];
    if (!fieldDef) reportError(state, `unknown field '${fieldNode.name}' on type '${typeDef.name}'`, fieldPath);
    const args = coerceArgs(state, fieldNode, fieldDef, fieldPath);
    let resolved: unknown;
    try {
      resolved =
        fieldDef.resolve !== undefined
          ? fieldDef.resolve(source, args, state.domainContext)
          : (source as Record<string, unknown> | null)?.[fieldNode.name];
    } catch (err) {
      if (err instanceof GraphQLError) {
        state.errors.push({ message: err.message, path: err.path ?? fieldPath });
        out[key] = null;
        continue;
      }
      state.errors.push({ message: 'resolver failure', path: fieldPath });
      out[key] = null;
      continue;
    }
    try {
      out[key] = completeValue(state, fieldDef.type, resolved, fieldNode.selections, fieldPath);
    } catch (err) {
      if (err instanceof GraphQLError) {
        out[key] = null;
        continue;
      }
      throw err;
    }
  }
  return out;
}

/** Execute one GraphQL request. Returns a standard `{data, errors}` payload. */
export function executeGraphQLOptions(options: GraphQLOptions): { status: number; result: ExecutionResult } {
  let doc: DocumentNode;
  try {
    doc = parseGraphQL(options.query);
  } catch (err) {
    const message = err instanceof Error ? err.message : 'parse error';
    return { status: 400, result: { errors: [{ message }] } };
  }

  const rootKind = options.rootKind ?? 'query-or-mutation';
  const operation =
    options.operationName !== undefined && options.operationName !== null
      ? doc.operations.find((op) => op.name === options.operationName)
      : doc.operations[0];
  if (!operation) {
    return { status: 400, result: { errors: [{ message: 'operation not found' }] } };
  }
  if (operation.type === 'mutation' && rootKind === 'query') {
    return { status: 405, result: { errors: [{ message: 'mutations are not allowed over GET requests' }] } };
  }

  const variables: Record<string, unknown> = { ...(options.variables ?? {}) };
  for (const varDef of operation.varDefs) {
    if (variables[varDef.name] === undefined && varDef.defaultValue !== undefined && varDef.defaultValue.kind === 'literal') {
      variables[varDef.name] = varDef.defaultValue.value;
    }
  }

  const state: ExecutorState = {
    schema: options.schema,
    variables,
    fragments: doc.fragments,
    errors: [],
    domainContext: options.domainContext,
  };

  const rootType = operation.type === 'mutation' ? options.schema.mutation : options.schema.query;
  if (!rootType) {
    return { status: 400, result: { errors: [{ message: 'mutation schema is not available' }] } };
  }

  let data: Record<string, unknown> | null = null;
  try {
    data = executeSelectionSet(state, rootType, {}, operation.selections, []);
  } catch (err) {
    if (!(err instanceof GraphQLError)) {
      return { status: 400, result: { errors: [...state.errors, { message: 'execution failed' }] } };
    }
    data = null;
  }
  const result: ExecutionResult = state.errors.length > 0 ? { data, errors: state.errors } : { data };
  return { status: 200, result };
}
