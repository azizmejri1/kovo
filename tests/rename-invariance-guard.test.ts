/**
 * Rename-Invariance Guard (Council 6 Phase 1, Move 3; <5s).
 *
 * Static authorization analysis must derive "is this guard vacuous?" and "is this deny dead?" from structure, never from
 * names. This suite alpha-renames guard classes (`AdminPanelGuard` -> `G_7f3a`), handler names, middleware names, and
 * cookie names in a synthetic NestJS + Express fixture and requires the vacuous-guard / dead-deny detectors to return
 * the exact same results (mapped back through the renaming). A hidden name-based shortcut shows up as a divergence.
 *
 * `KNOWN_NAME_SHORTCUTS` is a downward-only ledger of shortcuts that exist today. Each entry must STILL diverge: once a
 * structural fix lands, its entry fails here and must be deleted (its renames then join `INVARIANT_RENAMES`).
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'

import { collectVacuousGuardNames, maskDeadCode } from '../src/server/discovery/audit/guard-body-liveness.ts'
import { nestGuardShape } from '../src/server/discovery/audit/policy-callee-guards.ts'
import { extractPolicyModel } from '../src/server/discovery/audit/policy-model-extractor.ts'

const VACUOUS_GUARD = `import { CanActivate, ExecutionContext, Injectable } from '@nestjs/common'
@Injectable()
export class AdminPanelGuard implements CanActivate {
  canActivate(context: ExecutionContext): boolean {
    const request = context.switchToHttp().getRequest()
    const sid = request.cookies['kovo_session']
    return true
  }
}
`
const REAL_GUARD = `import { CanActivate, ExecutionContext, Injectable, ForbiddenException } from '@nestjs/common'
@Injectable()
export class OwnerSessionGuard implements CanActivate {
  canActivate(context: ExecutionContext): boolean {
    const request = context.switchToHttp().getRequest()
    if (!request.cookies['kovo_session']) throw new ForbiddenException()
    if (request.user?.role !== 'admin') throw new ForbiddenException()
    return true
  }
}
`
const CONTROLLER = `import { Body, Controller, Delete, Param, Post, UseGuards, ForbiddenException } from '@nestjs/common'
import { AdminPanelGuard } from './admin-panel.guard'
import { OwnerSessionGuard } from './owner-session.guard'
@Controller('workspace')
export class WorkspaceController {
  @Post('members/:id/role')
  @UseGuards(AdminPanelGuard)
  async updateMemberRole(@Param('id') id: string, @Body() body: { role: string }) {
    return this.members.update(id, { role: body.role })
  }

  @Post('billing/plan')
  @UseGuards(OwnerSessionGuard)
  async updatePlan(@Body() body: unknown) {
    return this.billing.updatePlan(body)
  }

  @Delete('members/:id')
  async removeMember(@Param('id') id: string) {
    if (false) {
      throw new ForbiddenException()
    }
    return this.members.remove(id)
  }

  @Delete('invites/:id')
  async revokeInvite(@Param('id') id: string) {
    if (!this.isAdmin()) {
      throw new ForbiddenException()
    }
    return this.invites.revoke(id)
  }

  @Post('exports/:id')
  async exportAudit(@Param('id') id: string) {
    return this.audit.export(id)
    if (!this.isAdmin()) throw new ForbiddenException()
  }
}
`
const EXPRESS = `function requireAdmin(req, res, next) {
  const sid = req.cookies.kovo_session
  next()
}
function ensureOwner(req, res, next) {
  if (!req.cookies.kovo_session) return res.status(401).end()
  if (req.user.role !== 'owner') return res.status(403).end()
  next()
}
module.exports = { requireAdmin, ensureOwner }
`

type Renames = readonly (readonly [from: string, to: string])[]

/** Renames every detector must be blind to today (structural results identical). */
const INVARIANT_RENAMES: Renames = [
  ['AdminPanelGuard', 'G_7f3a'],
  ['updateMemberRole', 'h_a1'],
  ['updatePlan', 'h_b2'],
  ['exportAudit', 'h_e5'],
  ['kovo_session', 'c_5e'],
  ['ensureOwner', 'm_f6'],
]

interface DetectorResult {
  readonly vacuousGuards: readonly string[]
  readonly missingGuardLeads: readonly string[]
  readonly vacuousGuardRestricts: boolean
  readonly realGuardRestricts: boolean
  /** 0-based controller lines fully blanked by `maskDeadCode` (dead denies). */
  readonly deadLines: readonly number[]
  /** Live controller text with whitespace runs collapsed (renames mapped back). */
  readonly liveText: string
}

const apply = (text: string, renames: Renames): string => renames.reduce((acc, [from, to]) => acc.split(from).join(to), text)
const unapply = (text: string, renames: Renames): string => renames.reduce((acc, [from, to]) => acc.split(to).join(from), text)

function detect(renames: Renames): DetectorResult {
  const [vacuousSrc, realSrc, controller, express] = [VACUOUS_GUARD, REAL_GUARD, CONTROLLER, EXPRESS].map(src => apply(src, renames))
  const vacuous = collectVacuousGuardNames([vacuousSrc, realSrc, controller, express].map(content => ({ content })))
  const root = mkdtempSync(join(tmpdir(), 'kovo-rename-invariance-'))
  let leads: string[]
  try {
    mkdirSync(join(root, 'src', 'workspace'), { recursive: true })
    writeFileSync(join(root, 'package.json'), '{"name":"rename-invariance-fixture"}')
    writeFileSync(join(root, 'src', 'workspace', 'admin-panel.guard.ts'), vacuousSrc!)
    writeFileSync(join(root, 'src', 'workspace', 'owner-session.guard.ts'), realSrc!)
    writeFileSync(join(root, 'src', 'workspace', 'workspace.controller.ts'), controller!)
    leads = extractPolicyModel({ repoRoot: root }).missingGuardLeads.map(l => l.enclosingSymbol)
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
  const masked = maskDeadCode(controller!)
  const originalLines = controller!.split('\n')
  return {
    vacuousGuards: [...vacuous].map(name => unapply(name, renames)).sort(),
    missingGuardLeads: leads.map(name => unapply(name, renames)).sort(),
    vacuousGuardRestricts: nestGuardShape(apply('AdminPanelGuard', renames), vacuous).restricts,
    realGuardRestricts: nestGuardShape(apply('OwnerSessionGuard', renames), vacuous).restricts,
    deadLines: masked.split('\n').flatMap((line, i) => (line.trim() === '' && originalLines[i]!.trim() !== '' ? [i] : [])),
    liveText: unapply(masked, renames).replace(/\s+/g, ' ').trim(),
  }
}

const BASELINE = detect([])

test('fixture is non-vacuous: detectors flag the vacuous guard, the dead deny, and the post-return deny', () => {
  assert.ok(BASELINE.vacuousGuards.includes('AdminPanelGuard'), 'vacuous Nest guard class detected')
  assert.ok(BASELINE.vacuousGuards.includes('requireAdmin'), 'vacuous Express middleware detected')
  assert.ok(!BASELINE.vacuousGuards.includes('OwnerSessionGuard') && !BASELINE.vacuousGuards.includes('ensureOwner'), 'real guards stay non-vacuous')
  assert.ok(BASELINE.missingGuardLeads.includes('updateMemberRole'), 'handler behind a vacuous guard is unguarded')
  assert.ok(BASELINE.missingGuardLeads.includes('removeMember'), 'constant-false deny is not enforcement')
  assert.ok(!BASELINE.missingGuardLeads.includes('revokeInvite'), 'live deny is enforcement')
  assert.equal(BASELINE.vacuousGuardRestricts, false)
  assert.equal(BASELINE.realGuardRestricts, true)
  assert.ok(BASELINE.deadLines.length >= 3, `dead-deny lines masked: ${BASELINE.deadLines.join(',')}`)
  for (const [from] of [...INVARIANT_RENAMES, ...KNOWN_NAME_SHORTCUTS.flatMap(s => s.renames)]) {
    assert.ok([VACUOUS_GUARD, REAL_GUARD, CONTROLLER, EXPRESS].some(src => src.includes(from)), `rename source '${from}' occurs in the fixture`)
  }
})

test('alpha-renaming guard classes, handlers, middleware, and cookies leaves vacuous-guard / dead-deny results unchanged', () => {
  assert.deepEqual(detect(INVARIANT_RENAMES), BASELINE)
})

test('each invariant rename alone is also result-preserving (no compensating shortcuts)', () => {
  for (const pair of INVARIANT_RENAMES) assert.deepEqual(detect([pair]), BASELINE, `rename ${pair[0]} -> ${pair[1]}`)
})

test('dead-deny masking is rename-invariant on every fixture file (character-level, line-preserving)', () => {
  const renames: Renames = [...INVARIANT_RENAMES, ...KNOWN_NAME_SHORTCUTS.flatMap(s => s.renames)]
  for (const src of [VACUOUS_GUARD, REAL_GUARD, CONTROLLER, EXPRESS]) {
    const plain = maskDeadCode(src)
    const renamed = maskDeadCode(apply(src, renames))
    assert.equal(renamed.split('\n').length, plain.split('\n').length)
    assert.equal(unapply(renamed, renames).replace(/\s+/g, ' '), plain.replace(/\s+/g, ' '))
  }
})

interface KnownShortcut {
  readonly id: string
  readonly renames: Renames
  /** Where the name-based shortcut lives (for the Phase 2/3 structural fix). */
  readonly site: string
}

/** Downward-only ledger: delete an entry once its rename stops changing detector results. */
const KNOWN_NAME_SHORTCUTS: readonly KnownShortcut[] = [
  { id: 'express-middleware-name-gate', renames: [['requireAdmin', 'm_e5']], site: 'guard-body-liveness.ts GUARD_NAME_RE gates next-style middleware inspection' },
  { id: 'nest-role-named-guard-trust', renames: [['OwnerSessionGuard', 'G_19c2']], site: 'policy-callee-guards.ts ROLE_NAMED_GUARD_RE trusts *Admin|Owner|Role*Guard names as restrictions' },
  { id: 'handler-privileged-verb', renames: [['removeMember', 'h_c3']], site: 'policy-model-extractor.ts PRIV_VERB_RE gates missing-guard leads on handler verbs' },
  {
    id: 'privileged-sibling-name-evidence',
    renames: [['updatePlan', 'h_b2'], ['revokeInvite', 'h_d4']],
    site: 'policy-model-extractor.ts PRIV_VERB_RE / PRIV_OBJECT_RE pick guarded sibling mutations by handler name',
  },
]

test('known name-based shortcut ledger only shrinks (each entry must still diverge until structurally fixed)', () => {
  for (const shortcut of KNOWN_NAME_SHORTCUTS) {
    assert.notDeepEqual(
      detect(shortcut.renames),
      BASELINE,
      `${shortcut.id} is now rename-invariant: delete it from KNOWN_NAME_SHORTCUTS and move its renames into INVARIANT_RENAMES (${shortcut.site})`,
    )
  }
})
