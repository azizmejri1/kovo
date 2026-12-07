import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  collectDataAccessObligations,
  type RepoSourceFile,
} from '../src/server/discovery/audit/data-access-obligations.ts'
import { collectPhpFieldAuthorityFacts } from '../src/server/discovery/audit/orm-adapters/php-laravel-eloquent.ts'
import {
  collectGoFieldAuthorityFacts,
  collectJavaFieldAuthorityFacts,
  collectRubyFieldAuthorityFacts,
} from '../src/server/discovery/audit/orm-adapters/polyglot-ruby-go-java.ts'
import {
  collectDjangoFieldAuthorityFacts,
  pythonDjangoSqlaAdapter,
} from '../src/server/discovery/audit/orm-adapters/python-django-sqla.ts'
import { collectTsFieldAuthorityFacts } from '../src/server/discovery/audit/orm-adapters/ts-prisma-typeorm.ts'
import {
  extractRestrictedFieldPremises,
  type FieldAuthorityCollector,
  type FieldAuthorityScanCap,
  type RestrictedFieldPremiseReport,
  type StaticRestrictedFieldPremise,
} from '../src/server/discovery/audit/restricted-field-premises.ts'
import {
  FIELD_AUTHORITY_SCAN_BUDGETS,
  resolveDataAccessObligationScanBudgets,
} from '../src/server/run-safety-budgets.ts'

const budgets = resolveDataAccessObligationScanBudgets({})
const COLLECTORS = [
  collectTsFieldAuthorityFacts,
  collectDjangoFieldAuthorityFacts,
  collectRubyFieldAuthorityFacts,
  collectGoFieldAuthorityFacts,
  collectJavaFieldAuthorityFacts,
  collectPhpFieldAuthorityFacts,
]
const file = (rel: string, text: string): RepoSourceFile => ({
  rel,
  ext: rel.slice(rel.lastIndexOf('.')),
  text,
})
type Spec = { rel: string; ext: string; text: string }

function premisesOf(
  files: RepoSourceFile[],
  specFiles: Spec[] = [],
): readonly StaticRestrictedFieldPremise[] {
  const index = { files, truncated: false, bytesRead: 0 }
  const report = collectDataAccessObligations('/nonexistent', {
    adapters: [pythonDjangoSqlaAdapter],
    index,
    budgets,
  })
  return extractRestrictedFieldPremises({
    repoRoot: '/nonexistent',
    files,
    obligations: report.obligations,
    collectors: COLLECTORS,
    budgets,
    specFiles,
  }).premises
}
const fields = (ps: readonly StaticRestrictedFieldPremise[]): string[] =>
  ps.map(p => p.fieldPath.join('.')).sort()

const OPENAPI_READ_ONLY = `openapi: 3.0.0
servers:
  - url: /api
paths:
  /pages/{id}:
    patch:
      requestBody:
        content:
          application/json:
            schema:
              $ref: '#/components/schemas/PagePatch'
      responses:
        '200':
          description: ok
components:
  schemas:
    PageBase:
      type: object
      properties:
        createdBy:
          type: string
          readOnly: true
    PagePatch:
      allOf:
        - $ref: '#/components/schemas/PageBase'
        - type: object
          properties:
            title:
              type: string
`

const closedSpec = (closed: boolean): string =>
  JSON.stringify({
    openapi: '3.0.0',
    paths: {
      '/items/{id}': {
        put: {
          requestBody: {
            content: {
              'application/json': {
                schema: {
                  type: 'object',
                  additionalProperties: !closed,
                  properties: { name: { type: 'string' } },
                },
              },
            },
          },
          responses: {
            '200': {
              content: { 'application/json': { schema: { $ref: '#/components/schemas/Item' } } },
            },
          },
        },
      },
    },
    components: {
      schemas: {
        Item: {
          type: 'object',
          properties: { name: { type: 'string' }, plan: { type: 'string' } },
        },
      },
    },
  })

const DJANGO_MODELS = (marker: string): string => `from django.db import models

class Task(models.Model):
    title = models.CharField(max_length=200)
    total_count = models.IntegerField(default=0${marker})
`
const DJANGO_SERIALIZER = `from rest_framework import serializers

class TaskSerializer(serializers.ModelSerializer):
    class Meta:
        model = Task
        fields = "__all__"
`

describe('restricted-field premises: OpenAPI', () => {
  it('admits readOnly request properties through $ref + allOf, bound to the operation', () => {
    const ps = premisesOf([], [{ rel: 'openapi.yaml', ext: '.yaml', text: OPENAPI_READ_ONLY }])
    assert.equal(ps.length, 1)
    const p = ps[0]!
    assert.equal(p.kind, 'schema_read_only')
    assert.ok(p.kind === 'schema_read_only' && p.declaration === 'read_only')
    assert.deepEqual(p.fieldPath, ['createdBy'])
    assert.deepEqual(p.target, { method: 'PATCH', pathTemplate: '/api/pages/{id}' })
    assert.equal(p.hostVerified, true)
  })

  it('admits response-only properties of a CLOSED request schema; an open schema yields nothing', () => {
    const closed = premisesOf([], [{ rel: 'openapi.json', ext: '.json', text: closedSpec(true) }])
    assert.deepEqual(fields(closed), ['plan'])
    assert.ok(
      closed[0]!.kind === 'schema_read_only' && closed[0]!.declaration === 'closed_input_omission',
    )
    assert.deepEqual(closed[0]!.target, { method: 'PUT', pathTemplate: '/items/{id}' })
    assert.equal(
      premisesOf([], [{ rel: 'openapi.json', ext: '.json', text: closedSpec(false) }]).length,
      0,
    )
  })

  it('malformed JSON specs yield nothing and never throw', () => {
    assert.equal(
      premisesOf([], [{ rel: 'openapi.json', ext: '.json', text: '{"openapi": ' }]).length,
      0,
    )
  })
})

describe('restricted-field premises: white-box ORM field authority', () => {
  it('joins a declarative non-editable marker with an unfiltered __all__ bind on the same model', () => {
    const ps = premisesOf([
      file('app/models.py', DJANGO_MODELS(', editable=False')),
      file('app/serializers.py', DJANGO_SERIALIZER),
    ])
    assert.deepEqual(fields(ps), ['total_count'])
    const p = ps[0]!
    assert.ok(p.kind === 'whitebox_server_managed' && p.marker === 'declarative_non_editable')
    assert.equal(p.model, 'Task')
    assert.equal(p.hostVerified, true)
    assert.equal(p.bindSite.file, 'app/serializers.py')
  })

  it('a bare __all__ bind with no marker yields nothing', () => {
    assert.equal(
      premisesOf([
        file('app/models.py', DJANGO_MODELS('')),
        file('app/serializers.py', DJANGO_SERIALIZER),
      ]).length,
      0,
    )
  })

  it('a marker with no unfiltered bind on that model yields nothing', () => {
    assert.equal(premisesOf([file('app/models.py', DJANGO_MODELS(', editable=False'))]).length, 0)
  })

  it('derived recompute stays unattested until the sanctioned-write-absence conjunct is discharged', () => {
    const views =
      'def refresh(pk):\n    Task.objects.filter(pk=pk).update(total_count=Count("annotations"))\n'
    const ps = premisesOf([
      file('app/models.py', DJANGO_MODELS('')),
      file('app/serializers.py', DJANGO_SERIALIZER),
      file('app/views.py', views),
    ])
    assert.deepEqual(fields(ps), ['total_count'])
    const p = ps[0]!
    assert.ok(p.kind === 'whitebox_server_managed' && p.marker === 'derived_recompute')
    assert.equal(p.hostVerified, false)
    assert.deepEqual(p.pendingConjuncts, ['sanctioned_write_absence'])
  })

  it('declared allowlist / denylist exclusions are role-dependent declared restrictions', () => {
    const serializer = `class TaskSerializer(serializers.ModelSerializer):
    class Meta:
        model = Task
        fields = ["title"]
`
    const drf = premisesOf([
      file('app/models.py', DJANGO_MODELS('')),
      file('app/serializers.py', serializer),
    ])
    assert.deepEqual(fields(drf), ['total_count'])
    assert.equal(drf[0]!.kind, 'whitebox_declared_restriction')
    const php = `<?php
class Account extends Model {
    protected $guarded = ['plan', 'is_admin'];
}
`
    const laravel = premisesOf([file('app/Models/Account.php', php)])
    assert.deepEqual(fields(laravel), ['is_admin', 'plan'])
    assert.ok(
      laravel.every(
        p => p.kind === 'whitebox_declared_restriction' && p.restriction === '$guarded',
      ),
    )
  })

  it('a CMS-like editable Page model with an unfiltered bind yields nothing', () => {
    const models = `class Page(models.Model):
    title = models.CharField(max_length=200)
    hidden = models.BooleanField(default=False)
    syntax = models.CharField(max_length=40, default="markdown")
    content = models.TextField(blank=True)
`
    const serializer = `class PageSerializer(serializers.ModelSerializer):
    class Meta:
        model = Page
        fields = '__all__'
`
    assert.equal(
      premisesOf([file('cms/models.py', models), file('cms/serializers.py', serializer)]).length,
      0,
    )
  })

  it('polyglot collectors read framework grammar only', () => {
    const prisma =
      'model Doc {\n  id Int @id @default(autoincrement())\n  title String\n  updatedAt DateTime @updatedAt\n}\n'
    const typeorm = `@Entity()
export class Doc {
  @Column({ update: false }) ownerRef!: string
  @Column() title!: string
  @UpdateDateColumn() touchedAt!: Date
}
`
    const ts = collectTsFieldAuthorityFacts([
      file('prisma/schema.prisma', prisma),
      file('src/doc.entity.ts', typeorm),
    ])
    assert.deepEqual(ts.map(f => f.field).sort(), ['id', 'ownerRef', 'touchedAt', 'updatedAt'])
    const goSrc =
      'type Doc struct {\n  Title string `json:"title"`\n  Slug string `gorm:"<-:create"`\n  Views int `gorm:"->"`\n}\n'
    assert.deepEqual(
      collectGoFieldAuthorityFacts([file('doc.go', goSrc)])
        .map(f => f.field)
        .sort(),
      ['Slug', 'Views'],
    )
    const java =
      '@Entity\npublic class Doc {\n  @Column(name = "ref", updatable = false)\n  private String ref;\n  private String title;\n}\n'
    assert.deepEqual(
      collectJavaFieldAuthorityFacts([file('Doc.java', java)]).map(f => f.field),
      ['ref'],
    )
    const schema = 'create_table "docs" do |t|\n    t.string "title"\n    t.string "state"\n  end\n'
    const ctrl =
      'class DocsController\n  def doc_params\n    params.require(:doc).permit(:title)\n  end\nend\nclass Doc < ApplicationRecord\n  attr_readonly :slug\nend\n'
    const rb = collectRubyFieldAuthorityFacts([
      file('db/schema.rb', schema),
      file('app/controllers/docs.rb', ctrl),
    ])
    assert.deepEqual(rb.map(f => `${f.field}:${f.marker}`).sort(), [
      'slug:declarative_non_editable',
      'state:declared_allowlist_exclusion',
    ])
  })
})

// ---- scan-cap truncation telemetry ------------------------------------------------------------------------------

const CAPS = FIELD_AUTHORITY_SCAN_BUDGETS

function reportOf(
  files: RepoSourceFile[],
  specFiles: Spec[] = [],
  collectors: readonly FieldAuthorityCollector[] = COLLECTORS,
): RestrictedFieldPremiseReport {
  return extractRestrictedFieldPremises({
    repoRoot: '/nonexistent',
    files,
    obligations: [],
    collectors,
    budgets,
    specFiles,
  })
}

/** Facts + per-cap hit counts of one collector run. */
function collectWithSink(
  collect: FieldAuthorityCollector,
  files: RepoSourceFile[],
): { fields: string[]; hits: Partial<Record<FieldAuthorityScanCap, number>> } {
  const hits: Partial<Record<FieldAuthorityScanCap, number>> = {}
  const facts = collect(files, cap => {
    hits[cap] = (hits[cap] ?? 0) + 1
  })
  return { fields: facts.map(f => f.field).sort(), hits }
}

/** Filler that pushes a declaration body past `maxDeclarationBodyChars`. */
const bodyPad = (line: string): string =>
  line.repeat(Math.ceil(CAPS.maxDeclarationBodyChars / line.length) + 1)

/** A request schema whose single `readOnly` leaf sits `levels` inline objects deep (`n1.n2...nK.locked`). */
function nestedReadOnlySpec(levels: number): string {
  let schema: Record<string, unknown> = {
    type: 'object',
    properties: { locked: { type: 'string', readOnly: true } },
  }
  for (let i = levels; i >= 1; i -= 1)
    schema = { type: 'object', properties: { [`n${i}`]: schema } }
  const content = { 'application/json': { schema } }
  return JSON.stringify({
    openapi: '3.0.0',
    paths: { '/deep': { post: { requestBody: { content } } } },
  })
}

const RECURSIVE_SPEC = JSON.stringify({
  openapi: '3.0.0',
  paths: {
    '/nodes': {
      post: {
        requestBody: {
          content: { 'application/json': { schema: { $ref: '#/components/schemas/Node' } } },
        },
      },
    },
  },
  components: {
    schemas: {
      Node: {
        type: 'object',
        properties: {
          ownerRef: { type: 'string', readOnly: true },
          parent: { $ref: '#/components/schemas/Node' },
        },
      },
    },
  },
})

describe('restricted-field premises: scan-cap truncation telemetry', () => {
  it('in-budget sources report no truncation', () => {
    const report = reportOf(
      [file('doc.go', 'type Doc struct {\n  Slug string `gorm:"<-:create"`\n}\n')],
      [{ rel: 'openapi.json', ext: '.json', text: RECURSIVE_SPEC }],
    )
    assert.deepEqual(report.scanTruncations, {})
    assert.equal(report.truncated, false)
    assert.equal(report.fieldFacts, 1)
  })

  it('an over-budget declaration body is counted per collector and yields no facts from it', () => {
    const goTag = '  Slug string `gorm:"<-:create"`\n'
    const go = `type Doc struct {\n${goTag}${bodyPad('  Pad string `json:"pad"`\n')}}\n`
    assert.deepEqual(collectWithSink(collectGoFieldAuthorityFacts, [file('doc.go', go)]), {
      fields: [],
      hits: { declaration_body_chars: 1 },
    })
    const entity = (pad: string): string =>
      `@Entity()\nexport class Doc {\n  @UpdateDateColumn() touchedAt!: Date\n${pad}}\n`
    assert.deepEqual(
      collectWithSink(collectTsFieldAuthorityFacts, [
        file('doc.entity.ts', entity(bodyPad('  // pad\n'))),
      ]),
      { fields: [], hits: { declaration_body_chars: 1 } },
    )
    assert.deepEqual(
      collectWithSink(collectTsFieldAuthorityFacts, [file('doc.entity.ts', entity(''))]),
      {
        fields: ['touchedAt'],
        hits: {},
      },
    )
    const php = `<?php\nclass Doc extends Model {\n  protected $guarded = ['ownerRef'];\n${bodyPad('  // pad\n')}}\n`
    assert.deepEqual(collectWithSink(collectPhpFieldAuthorityFacts, [file('Doc.php', php)]), {
      fields: [],
      hits: { declaration_body_chars: 1 },
    })
    const migration = `<?php\nSchema::create('docs', function ($t) {\n${bodyPad("  $table->string('pad');\n")}});\n`
    assert.deepEqual(
      collectWithSink(collectPhpFieldAuthorityFacts, [file('m.php', migration)]).hits,
      {
        declaration_body_chars: 1,
      },
    )
  })

  it('an over-long JPA entity line is skipped and counted', () => {
    const java = (pad: string): string =>
      `@Entity\npublic class Doc {\n  @Version\n  private Long version;${pad}\n}\n`
    assert.deepEqual(
      collectWithSink(collectJavaFieldAuthorityFacts, [file('Doc.java', java(''))]),
      {
        fields: ['version'],
        hits: {},
      },
    )
    const long = ' '.repeat(CAPS.maxEntityLineChars) + '// pad'
    assert.deepEqual(
      collectWithSink(collectJavaFieldAuthorityFacts, [file('Doc.java', java(long))]),
      {
        fields: [],
        hits: { entity_line_chars: 1 },
      },
    )
  })

  it('a serializer whose model binding sits past the block-line cap is unbound and counted', () => {
    const serializer = (pad: number): string =>
      [
        'from rest_framework import serializers',
        '',
        'class DocSerializer(serializers.ModelSerializer):',
        '    class Meta:',
        "        read_only_fields = ['slug']",
        ...Array.from({ length: pad }, () => '        # pad'),
        '        model = Doc',
        '',
      ].join('\n')
    assert.deepEqual(
      collectWithSink(collectDjangoFieldAuthorityFacts, [file('s.py', serializer(0))]),
      {
        fields: ['slug'],
        hits: {},
      },
    )
    const capped = collectWithSink(collectDjangoFieldAuthorityFacts, [
      file('s.py', serializer(CAPS.maxSerializerBlockLines)),
    ])
    assert.deepEqual(capped, { fields: [], hits: { serializer_block_lines: 1 } })
  })

  it('collector cap hits flip report.truncated with a structured per-cap counter', () => {
    const go = `type Doc struct {\n  Slug string \`gorm:"<-:create"\`\n${bodyPad('  Pad string `json:"pad"`\n')}}\n`
    const report = reportOf([file('doc.go', go)])
    assert.equal(report.truncated, true)
    assert.deepEqual(report.scanTruncations, { declaration_body_chars: 1 })
    assert.equal(report.fieldFacts, 0)
    assert.equal(report.premisesDropped, 0)
  })

  it('OpenAPI readOnly nesting walks to the schema depth budget and counts the overflow', () => {
    const at = (levels: number): RestrictedFieldPremiseReport =>
      reportOf([], [{ rel: 'openapi.json', ext: '.json', text: nestedReadOnlySpec(levels) }], [])
    const inBudget = at(CAPS.maxSchemaDepth)
    assert.deepEqual(
      inBudget.premises.map(p => p.fieldPath.length),
      [CAPS.maxSchemaDepth + 1],
    )
    assert.deepEqual(inBudget.scanTruncations, {})
    assert.equal(inBudget.truncated, false)
    const over = at(CAPS.maxSchemaDepth + 1)
    assert.equal(over.premises.length, 0)
    assert.deepEqual(over.scanTruncations, { schema_depth: 1 })
    assert.equal(over.truncated, true)
  })

  it('a recursive $ref schema stops at the ancestor cycle without a cap hit', () => {
    const report = reportOf([], [{ rel: 'openapi.json', ext: '.json', text: RECURSIVE_SPEC }], [])
    assert.deepEqual(
      report.premises.map(p => p.fieldPath.join('.')),
      ['ownerRef'],
    )
    assert.deepEqual(report.scanTruncations, {})
    assert.equal(report.truncated, false)
  })
})
