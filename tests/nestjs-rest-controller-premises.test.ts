/**
 * NestJS REST controller premises (`policy-model-extractor.ts` + `policy-decorator-spans.ts`): a class `@Controller(..)` prefix
 * and class-level `@UseGuards(..)` are read from the whole bracket-balanced class decorator group (multi-line spans joined, any
 * height), multi-line method route decorators bind the full prefixed route, and decorated methods bind their AST name line.
 * Cleanly unguarded route-bound handlers land in `PolicyModel.unguardedOperations` so the operation index classifies them
 * `op_unguarded` (control vs. variant).
 *
 * 0-FP controls: an absent / vacuous guard factory body, an unresolved prefix (identifier or multi-element array), opt-out and
 * authn-only guards, and an opaque inline deny never yield a premise; an opaque deny never lands in `unguardedOperations`.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  extractPolicyModel,
  type PolicyModel,
} from '../src/server/discovery/audit/policy-model-extractor.ts'
import { decodeProtocolRequest } from '../src/server/protocol/operation-ir.ts'
import {
  buildPolicyOperationIndex,
  classifyPremiseCoverage,
} from '../src/server/verify/inline/role-premise-coverage.ts'

type Files = Readonly<Record<string, string>>
const GUARD_FILE = 'src/guards/settings-permission.guard.ts'
const enforcingGuard = `
import { CanActivate, ExecutionContext, ForbiddenException, mixin, Type } from '@nestjs/common'
export const SettingsPermissionGuard = (flag: PermissionFlagType): Type<CanActivate> => {
  class SettingsPermissionMixin implements CanActivate {
    async canActivate(context: ExecutionContext): Promise<boolean> {
      if (!(await this.permissions.userHasSettingPermission(context, flag))) throw new ForbiddenException()
      return true
    }
  }
  return mixin(SettingsPermissionMixin)
}
`
const vacuousGuard = `
import { CanActivate, mixin, Type } from '@nestjs/common'
export const SettingsPermissionGuard = (flag: PermissionFlagType): Type<CanActivate> => {
  class SettingsPermissionMixin implements CanActivate {
    canActivate() {
      return true
    }
  }
  return mixin(SettingsPermissionMixin)
}
`
const modelOf = (
  files: Files,
  guard: string | null = enforcingGuard,
  maxLeads?: number,
): PolicyModel =>
  extractPolicyModel({
    index: {
      files: Object.entries({ ...files, ...(guard ? { [GUARD_FILE]: guard } : {}) }).map(
        ([rel, text]) => ({ rel, ext: rel.slice(rel.lastIndexOf('.')), text }),
      ),
      truncated: false,
      bytesRead: 0,
    },
    env: {},
    ...(maxLeads !== undefined ? { limits: { maxGuardLevelLeads: maxLeads } } : {}),
  })
const adminHints = (m: PolicyModel): string[] =>
  m.rolePremises
    .filter(p => p.kind === 'whitebox_guard_premise' && p.requiredRoles.includes('admin'))
    .map(p => p.operationHint)
    .sort()

const METHODS = `
  constructor(private readonly svc: RecordService) {}

  @Get(':id')
  async findOne(@Param('id') id: string): Promise<RecordDto> {
    return this.svc.findOne(id)
  }

  @Post()
  async create(@Body() dto: CreateRecordDto) {
    return this.svc.create(dto)
  }

  @Patch(':id')
  async update(@Param('id') id: string, @Body() dto: UpdateRecordDto) {
    return this.svc.update(id, dto)
  }

  @Delete(':id')
  async remove(@Param('id') id: string) {
    return this.svc.remove(id)
  }
}
`
const controller = (decorators: string, methods = METHODS): string => `
import { Body, Controller, Delete, Get, Param, Patch, Post, UseFilters, UseGuards } from '@nestjs/common'

${decorators}
export class RecordsController {${methods}`
const fourKeys = (prefix: string): string[] =>
  [`DELETE ${prefix}/:id`, `GET ${prefix}/:id`, `PATCH ${prefix}/:id`, `POST ${prefix}`].sort()

test('class @Controller prefix above a multi-line @UseGuards + @UseFilters group (> 6 lines) binds every prefixed premise', () => {
  const m = modelOf({
    'src/groups/groups.controller.ts': controller(`@Controller('api/rest/groups')
@UseGuards(
  JwtAuthGuard,
  TenantAuthGuard,
  SettingsPermissionGuard(PermissionFlagType.SCHEMA),
)
@UseFilters(
  RestApiExceptionFilter,
)`),
  })
  assert.deepEqual(adminHints(m), fourKeys('/api/rest/groups'))
  for (const p of m.rolePremises) assert.deepEqual(p.requiredRoles, ['admin'], p.operationHint)
  // Variant: no unanchored `/:id` or bare `POST /` premise ever survives.
  assert.ok(!m.rolePremises.some(p => /^\w+ \/(?::id)?$/.test(p.operationHint)))
})

test('multi-line, single-element array, and object-literal @Controller prefixes plus a multi-line @Patch bind full route hints', () => {
  const guards = '@UseGuards(SettingsPermissionGuard(PermissionFlagType.SCHEMA))'
  const multiLinePatch = METHODS.replace("@Patch(':id')", "@Patch(\n    ':id',\n  )")
  for (const [label, deco] of [
    ['multi-line string', `@Controller(\n  'api/rest/items',\n)`],
    ['single-element array', `@Controller(['api/rest/items'])`],
    ['multi-line object', `@Controller({\n  path: 'api/rest/items',\n})`],
  ] as const) {
    const m = modelOf({
      'src/items/items.controller.ts': controller(`${deco}\n${guards}`, multiLinePatch),
    })
    assert.deepEqual(adminHints(m), fourKeys('/api/rest/items'), label)
  }
})

test('nested multi-line class @UseGuards(SettingsPermissionGuard(\\n FLAG,\\n)) is inherited by every handler', () => {
  const m = modelOf({
    'src/items/items.controller.ts': controller(`@Controller('api/rest/items')
@UseGuards(
  TenantAuthGuard,
  SettingsPermissionGuard(
    PermissionFlagType.SCHEMA,
  ),
)`),
  })
  assert.deepEqual(adminHints(m), fourKeys('/api/rest/items'))
})

test('decorated method with inline @Param, multi-line destructured params and a multi-line return type binds its AST name', () => {
  const longParams = Array.from({ length: 8 }, (_, k) => `    @Query('f${k}') f${k}: string,`).join(
    '\n',
  )
  const methods = `
  @Patch(':id')
  async update(
    @Param('id') id: string,
    @Body() dto: UpdateRecordDto,
${longParams}
    @AuthTenant() {
      id: tenantId,
    }: TenantEntity,
  ): Promise<
    RecordDto
  > {
    return this.svc.update(tenantId, id, dto)
  }
}
`
  const m = modelOf({
    'src/items/items.controller.ts': controller(
      `@Controller('api/rest/items')\n@UseGuards(SettingsPermissionGuard(PermissionFlagType.SCHEMA))`,
      methods,
    ),
  })
  assert.deepEqual(adminHints(m), ['PATCH /api/rest/items/:id'])
  const rule = m.rules.find(r => r.routeHint === 'PATCH /api/rest/items/:id')
  assert.equal(rule?.enclosingSymbol, 'update')
})

test('cleanly unguarded REST controller: zero premises, unguardedOperations, and op_unguarded for a plain read and a create', () => {
  const m = modelOf({
    'src/views/views.controller.ts': controller(
      `@Controller('api/rest/views')\n@UseGuards(TenantAuthGuard, NoPermissionGuard)`,
    ).replaceAll('RecordsController', 'ViewsController'),
  })
  assert.deepEqual(adminHints(m), [])
  assert.deepEqual([...(m.unguardedOperations ?? [])].sort(), fourKeys('/api/rest/views'))
  const index = buildPolicyOperationIndex(m)
  const rest = (method: string, path: string, body?: string) =>
    decodeProtocolRequest({
      origin: 'https://app.example.test',
      method,
      path,
      headers: { 'content-type': 'application/json' },
      ...(body ? { body } : {}),
    })
  assert.equal(classifyPremiseCoverage(rest('GET', '/api/rest/views/4021'), index), 'op_unguarded')
  assert.equal(
    classifyPremiseCoverage(rest('POST', '/api/rest/views', '{"name":"n1"}'), index),
    'op_unguarded',
  )
  // Control: an operation the model never extracted stays unbound.
  assert.equal(classifyPremiseCoverage(rest('GET', '/api/rest/other/4021'), index), 'op_unbound')
})

test('negative (0 FP): absent or vacuous guard factory body never yields a premise (C6-P1)', () => {
  const file = {
    'src/groups/groups.controller.ts': controller(
      `@Controller('api/rest/groups')\n@UseGuards(\n  TenantAuthGuard,\n  SettingsPermissionGuard(PermissionFlagType.SCHEMA),\n)`,
    ),
  }
  assert.deepEqual(adminHints(modelOf(file, null)), [])
  assert.deepEqual(adminHints(modelOf(file, vacuousGuard)), [])
  // Unknown guard body: its restriction is unknown, so the handlers never count as cleanly unguarded either.
  assert.deepEqual(modelOf(file, null).unguardedOperations ?? [], [])
})

test('negative (0 FP): unresolved class prefix never yields an unanchored `/:id` premise', () => {
  const guards = '@UseGuards(SettingsPermissionGuard(PermissionFlagType.SCHEMA))'
  for (const deco of ['@Controller(DYNAMIC_PREFIX)', "@Controller(['api/a', 'api/b'])"]) {
    const m = modelOf({ 'src/items/items.controller.ts': controller(`${deco}\n${guards}`) })
    const hints = m.rolePremises.map(p => p.operationHint)
    assert.ok(!hints.some(h => /^[A-Z]+ \/(?::id)?$/.test(h)), `${deco}: ${hints.join(', ')}`)
    assert.ok(!hints.some(h => h.includes('api/a')), deco)
  }
})

test('negative (0 FP): opt-out and authn-only class guards alone never yield a whitebox premise', () => {
  for (const guards of [
    '@UseGuards(TenantAuthGuard)',
    '@UseGuards(\n  TenantAuthGuard,\n  NoPermissionGuard,\n)',
    '@UseGuards(CustomPermissionGuard)',
  ]) {
    const m = modelOf({
      'src/items/items.controller.ts': controller(`@Controller('api/rest/items')\n${guards}`),
    })
    assert.deepEqual(adminHints(m), [], guards)
  }
})

test('negative (0 FP): an opaque inline deny keeps the handler out of unguardedOperations (op_unbound, never refuted)', () => {
  const methods = `
  @Delete(':id')
  async remove(@Param('id') id: string) {
    if (!(await this.svc.mayRemove(id))) throw new ForbiddenException()
    return this.svc.remove(id)
  }

  @Get(':id')
  async findOne(@Param('id') id: string) {
    return this.svc.findOne(id)
  }
}
`
  const m = modelOf({
    'src/items/items.controller.ts': controller(
      `@Controller('api/rest/items')\n@UseGuards(TenantAuthGuard)`,
      methods,
    ),
  })
  assert.deepEqual(m.unguardedOperations, ['GET /api/rest/items/:id'])
  const index = buildPolicyOperationIndex(m)
  const del = decodeProtocolRequest({
    origin: 'https://app.example.test',
    method: 'DELETE',
    path: '/api/rest/items/4021',
  })
  assert.equal(classifyPremiseCoverage(del, index), 'op_unbound')
})

test('truncation: more unguarded operations than maxGuardLevelLeads sets PolicyModel.truncated', () => {
  const files = {
    'src/views/views.controller.ts': controller(
      `@Controller('api/rest/views')\n@UseGuards(TenantAuthGuard)`,
    ),
  }
  const full = modelOf(files)
  assert.equal(full.truncated, false)
  assert.equal(full.unguardedOperations?.length, 4)
  const capped = modelOf(files, enforcingGuard, 1)
  assert.equal(capped.unguardedOperations?.length, 1)
  assert.equal(capped.truncated, true)
})
