/**
 * PHP / Laravel Eloquent (+ Doctrine lookups) data-access obligation adapter (defensive QA, hermetic fixtures only).
 * Covers: unscoped `find` / `findOrFail` / `where('id')->first()` / `destroy` vs tenant-scoped, relation-scoped,
 * authorized, global-scoped, and comment-only lookups; raw-request mass assignment (`all()`, bare `input()`, `except()`,
 * tainted locals) vs `validated()` / `only()` / `Validator::make`; `$guarded = []` vs `$fillable`; caller-supplied
 * secondary FKs (assignment, array key, `only()` / `validate()` keys, `->attach()`) vs tenant-scoped loads and scoped
 * `Rule::exists`; Doctrine repository lookups; `.php` repo-walk wiring; laradesk vulnerable vs clean twin.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { collectDataAccessObligations, type DataAccessObligation } from '../src/server/discovery/audit/data-access-obligations.ts'
import { phpLaravelEloquentAdapter } from '../src/server/discovery/audit/orm-adapters/php-laravel-eloquent.ts'
import { POLYGLOT_ORM_ADAPTERS } from '../src/server/discovery/audit/orm-adapters/polyglot-ruby-go-java.ts'
import { pythonDjangoSqlaAdapter } from '../src/server/discovery/audit/orm-adapters/python-django-sqla.ts'
import { tsPrismaTypeormAdapter } from '../src/server/discovery/audit/orm-adapters/ts-prisma-typeorm.ts'
import { diffOrmQueryScoping } from '../src/server/engine/sibling-guard-diff.ts'

function withRepo<T>(files: Readonly<Record<string, string>>, fn: (root: string) => T): T {
  const root = mkdtempSync(join(tmpdir(), 'kovo-php-dao-'))
  try {
    for (const [rel, text] of Object.entries(files)) { mkdirSync(dirname(join(root, rel)), { recursive: true }); writeFileSync(join(root, rel), text) }
    return fn(root)
  } finally { rmSync(root, { recursive: true, force: true }) }
}

/** PHP adapter only, no sibling diff: isolates the adapter's own verdicts. */
const auditPhp = (root: string) => collectDataAccessObligations(root, { adapters: [phpLaravelEloquentAdapter], env: {} })
const ofKind = (obs: readonly DataAccessObligation[], kind: DataAccessObligation['kind']): string[] => obs.filter(o => o.kind === kind).map(o => o.enclosingSymbol).sort()
const php = (...lines: string[]): string => ['<?php', '', ...lines, ''].join('\n')
const controller = (name: string, uses: readonly string[], methods: ReadonlyArray<readonly string[]>): string =>
  php('namespace App\\Http\\Controllers;', '', ...uses.map(u => `use ${u};`), '', `class ${name} extends Controller`, '{', ...methods.flatMap(m => [...m.map(l => `    ${l}`), '']), '}')

const MIGRATION = php(
  'use Illuminate\\Database\\Migrations\\Migration;', 'use Illuminate\\Database\\Schema\\Blueprint;', 'use Illuminate\\Support\\Facades\\Schema;', '',
  'return new class extends Migration', '{', '    public function up(): void', '    {',
  "        Schema::create('organizations', function (Blueprint $table) { $table->id(); $table->string('name'); });",
  "        Schema::create('teams', function (Blueprint $table) { $table->id(); $table->foreignId('organization_id')->constrained(); $table->string('name'); });",
  "        Schema::create('projects', function (Blueprint $table) { $table->id(); $table->foreignId('organization_id')->constrained(); $table->string('name'); });",
  "        Schema::create('tasks', function (Blueprint $table) { $table->id(); $table->foreignIdFor(Organization::class); $table->foreignId('team_id'); $table->string('title'); });",
  "        Schema::create('notes', function (Blueprint $table) { $table->id(); $table->foreignId('organization_id'); $table->text('body'); });",
  '    }', '};',
)
const model = (name: string, ...body: string[]): string =>
  php('namespace App\\Models;', '', 'use Illuminate\\Database\\Eloquent\\Model;', '', `class ${name} extends Model`, '{', ...body.map(l => `    ${l}`), '}')
const SCHEMA: Readonly<Record<string, string>> = {
  'database/migrations/2026_01_01_000000_create_core.php': MIGRATION,
  'app/Models/Project.php': model('Project', "protected $fillable = ['name'];", '', 'public function teams() { return $this->belongsToMany(Team::class); }'),
  'app/Models/Task.php': model('Task', "protected $fillable = ['title'];", '', 'public function team() { return $this->belongsTo(Team::class); }'),
  'app/Models/Team.php': model('Team', "protected $fillable = ['name'];"),
  'app/Models/Note.php': model('Note', 'use BelongsToTenant;', '', "protected $fillable = ['body'];"),
}

// ---- unscoped_entity_lookup ------------------------------------------------------------------------------------

const LOOKUP_CONTROLLER = controller('ProjectController', ['App\\Models\\Note', 'App\\Models\\Project', 'Illuminate\\Http\\Request', 'Illuminate\\Support\\Facades\\Gate'], [
  ['public function showFind(string $id)', '{', '    return Project::find($id);', '}'],
  ['public function showOrFail(string $id)', '{', '    return Project::findOrFail($id);', '}'],
  ['public function showByWhere(string $id)', '{', "    return Project::where('id', $id)->first();", '}'],
  ['public function destroyUnscoped(string $id)', '{', '    Project::destroy($id);', '', '    return response()->noContent();', '}'],
  ['// public function legacy(string $id) { return Project::find($id); }', '/* Project::findOrFail($id) in a block comment */'],
  ['public function showScoped(Request $request, string $id)', '{', "    return Project::where('organization_id', $request->user()->organization_id)->findOrFail($id);", '}'],
  ['public function showRelation(Request $request, string $id)', '{', '    return $request->user()->organization->projects()->findOrFail($id);', '}'],
  ['public function showAuthorized(string $id)', '{', '    $project = Project::findOrFail($id);', "    $this->authorize('view', $project);", '', '    return $project;', '}'],
  ['public function showGate(string $id)', '{', '    $project = Project::findOrFail($id);', "    Gate::authorize('view', $project);", '', '    return $project;', '}'],
  ['public function showBelongsTo(Request $request, string $id)', '{', '    return Project::whereBelongsTo($request->user()->organization)->findOrFail($id);', '}'],
  ['public function showDynamicWhere(Request $request, string $id)', '{', '    return Project::whereOrganizationId($request->user()->organization_id)->findOrFail($id);', '}'],
  ['public function showGlobalScope(string $id)', '{', '    return Note::findOrFail($id);', '}'],
  ['public function index(Request $request)', '{', "    return Project::where('organization_id', $request->user()->organization_id)->get();", '}'],
])

test('php lookups: unscoped find / findOrFail / where(id)->first / destroy are flagged; scoped, authorized, global-scoped and commented-out are not', () => {
  withRepo({ ...SCHEMA, 'app/Http/Controllers/ProjectController.php': LOOKUP_CONTROLLER }, root => {
    const r = auditPhp(root)
    assert.deepEqual(r.adapterErrors, [])
    assert.deepEqual(ofKind(r.obligations, 'unscoped_entity_lookup'), ['destroyUnscoped', 'showByWhere', 'showFind', 'showOrFail'])
    const destroy = r.obligations.find(o => o.enclosingSymbol === 'destroyUnscoped')!
    assert.equal(destroy.severityHint, 'high')
    assert.equal(destroy.language, 'php')
    assert.equal(destroy.model, 'Project')
    assert.deepEqual(destroy.missingPredicates, ['organization_id'])
    assert.equal(r.obligations.find(o => o.enclosingSymbol === 'showFind')!.severityHint, 'medium')
    assert.equal(r.byLanguage.php, 4)
    assert.ok(r.accessSites >= 10, `access sites recorded for the sibling diff: ${r.accessSites}`)
  })
})

test('php lookups: the ORM query-scoping sibling diff corroborates an unscoped findOrFail beside scoped siblings', () => {
  const ctrl = controller('ProjectController', ['App\\Models\\Project', 'Illuminate\\Http\\Request'], [
    ['public function index(Request $request)', '{', "    return Project::where('organization_id', $request->user()->organization_id)->get();", '}'],
    ['public function show(string $id)', '{', '    return Project::findOrFail($id);', '}'],
    ['public function rename(Request $request, string $id)', '{', "    $p = Project::where('organization_id', $request->user()->organization_id)->findOrFail($id);", "    $p->update($request->only(['name']));", '', '    return $p;', '}'],
  ])
  withRepo({ ...SCHEMA, 'app/Http/Controllers/ProjectController.php': ctrl }, root => {
    const r = collectDataAccessObligations(root, { adapters: [phpLaravelEloquentAdapter], scopingDiff: diffOrmQueryScoping, env: {} })
    assert.deepEqual(r.obligations.map(o => `${o.kind}@${o.enclosingSymbol}`), ['unscoped_entity_lookup@show'])
    assert.equal(r.obligations[0]!.severityHint, 'high')
    assert.deepEqual(r.obligations[0]!.siblingEvidence?.withScope, 2)
  })
})

// ---- permissive_schema_mass_assignment -------------------------------------------------------------------------

test('php mass assignment: raw request payloads into create / fill / update are flagged; validated / only / Validator::make are not', () => {
  const ctrl = controller('ProjectWriteController', ['App\\Models\\Project', 'Illuminate\\Http\\Request', 'Illuminate\\Support\\Facades\\Validator'], [
    ['public function storeAll(Request $request)', '{', '    return Project::create($request->all());', '}'],
    ['public function fillAll(Request $request, Project $project)', '{', '    $project->fill($request->all());', '    $project->save();', '', '    return $project;', '}'],
    ['public function updateInput(Request $request, Project $project)', '{', '    $project->update($request->input());', '', '    return $project;', '}'],
    ['public function storeExcept(Request $request)', '{', "    return Project::create($request->except('organization_id'));", '}'],
    ['public function storeTainted(Request $request)', '{', '    $data = $request->all();', '', '    return Project::create($data);', '}'],
    ['public function storeValidated(StoreProjectRequest $request)', '{', '    return Project::create($request->validated());', '}'],
    ['public function storeOnly(Request $request)', '{', "    return Project::create($request->only(['name']));", '}'],
    ['public function storeInputField(Request $request)', '{', "    return Project::create(['name' => $request->input('name')]);", '}'],
    ['public function precheck(Request $request)', '{', "    $v = Validator::make($request->all(), ['name' => 'required']);", '', '    return $v->validate();', '}'],
  ])
  withRepo({ ...SCHEMA, 'app/Http/Controllers/ProjectWriteController.php': ctrl }, root => {
    const r = auditPhp(root)
    assert.deepEqual(ofKind(r.obligations, 'permissive_schema_mass_assignment'), ['fillAll', 'storeAll', 'storeExcept', 'storeTainted', 'updateInput'])
    assert.ok(r.obligations.every(o => o.model === 'Project' && o.severityHint === 'medium'), 'Project keeps $fillable, so medium (not unguarded)')
    assert.deepEqual(ofKind(r.obligations, 'unscoped_entity_lookup'), [])
    assert.deepEqual(ofKind(r.obligations, 'unverified_secondary_fk_binding'), [])
  })
})

test('php mass assignment: $guarded = [] / unguard() are flagged and escalate raw writes to high; $fillable is silent', () => {
  const unguarded = model('Membership', 'protected $guarded = [];')
  const ctrl = controller('MemberController', ['App\\Models\\Membership', 'Illuminate\\Http\\Request'], [
    ['public function update(Request $request)', '{', '    $membership = $request->user()->membership;', '    $membership->update($request->all());', '', '    return $membership;', '}'],
  ])
  const migration = php("Schema::create('memberships', function (Blueprint $table) { $table->id(); $table->foreignId('organization_id'); $table->string('role'); });")
  withRepo({ ...SCHEMA, 'database/migrations/m.php': migration, 'app/Models/Membership.php': unguarded, 'app/Http/Controllers/MemberController.php': ctrl, 'app/Providers/AppServiceProvider.php': php('class AppServiceProvider extends ServiceProvider', '{', '    public function boot(): void', '    {', '        Model::unguard();', '    }', '}') }, root => {
    const r = auditPhp(root)
    const mass = r.obligations.filter(o => o.kind === 'permissive_schema_mass_assignment').map(o => `${o.model}@${o.file}:${o.severityHint}`).sort()
    assert.deepEqual(mass, [
      'Membership@app/Http/Controllers/MemberController.php:high',
      'Membership@app/Models/Membership.php:medium',
      'Model@app/Providers/AppServiceProvider.php:high',
    ])
    assert.deepEqual(r.obligations.find(o => o.file.endsWith('MemberController.php'))!.secondaryFkFields, ['organization_id'])
  })
  withRepo({ ...SCHEMA }, root => assert.deepEqual(auditPhp(root).obligations, [], 'models with $fillable only carry no obligations'))
})

// ---- unverified_secondary_fk_binding ---------------------------------------------------------------------------

test('php secondary FK: caller-supplied team_id / attach() without a tenant-scoped load is flagged; scoped loads and scoped Rule::exists are not', () => {
  const ctrl = controller('TaskController', ['App\\Models\\Project', 'App\\Models\\Task', 'App\\Models\\Team', 'Illuminate\\Http\\Request', 'Illuminate\\Validation\\Rule'], [
    ['public function moveUnverified(Request $request, Task $task)', '{', "    $task->team_id = $request->input('team_id');", '    $task->save();', '', '    return $task;', '}'],
    ['public function moveVerified(Request $request, Task $task)', '{', "    Team::where('organization_id', $task->organization_id)->findOrFail($request->input('team_id'));", "    $task->team_id = $request->input('team_id');", '    $task->save();', '', '    return $task;', '}'],
    ['public function moveCompare(Request $request, Task $task)', '{', "    abort_unless($task->team_id == $request->input('team_id'), 409);", '', '    return $task;', '}'],
    ['public function storeArray(Request $request)', '{', "    return Task::create(['title' => $request->input('title'), 'team_id' => $request->input('team_id')]);", '}'],
    ['public function storeOnlyFk(Request $request)', '{', "    return Task::create($request->only(['title', 'team_id']));", '}'],
    ['public function storeValidatedUnscoped(Request $request)', '{', "    $data = $request->validate(['title' => 'required', 'team_id' => 'required|exists:teams,id']);", '', '    return Task::create($data);', '}'],
    ['public function storeValidatedScoped(Request $request)', '{', '    $data = $request->validate([', "        'title' => 'required',", "        'team_id' => ['required', Rule::exists('teams', 'id')->where('organization_id', $request->user()->organization_id)],", '    ]);', '', '    return Task::create($data);', '}'],
    ['public function attachTeams(Request $request, Project $project)', '{', "    $project->teams()->attach($request->input('team_ids'));", '', '    return $project;', '}'],
    ['public function attachScoped(Request $request, Project $project)', '{', "    $ids = $request->user()->organization->teams()->whereIn('id', $request->input('team_ids'))->pluck('id');", '    $project->teams()->attach($ids);', '', '    return $project;', '}'],
  ])
  withRepo({ ...SCHEMA, 'app/Http/Controllers/TaskController.php': ctrl }, root => {
    const r = auditPhp(root)
    assert.deepEqual(ofKind(r.obligations, 'unverified_secondary_fk_binding'), ['attachTeams', 'moveUnverified', 'storeArray', 'storeOnlyFk', 'storeValidatedUnscoped'])
    const move = r.obligations.find(o => o.enclosingSymbol === 'moveUnverified')!
    assert.equal(move.model, 'Task')
    assert.deepEqual(move.secondaryFkFields, ['team_id'])
    assert.equal(r.obligations.find(o => o.enclosingSymbol === 'attachTeams')!.model, 'Project')
    assert.deepEqual(ofKind(r.obligations, 'permissive_schema_mass_assignment'), [])
  })
})

// ---- Doctrine + repo walk ---------------------------------------------------------------------------------------

test('php Doctrine: getRepository()->find / $em->find by id without an organization criterion are flagged; findOneBy with it is not', () => {
  const entity = php('namespace App\\Entity;', '', 'use Doctrine\\ORM\\Mapping as ORM;', '', '#[ORM\\Entity]', 'class Invoice', '{',
    '    #[ORM\\Id, ORM\\GeneratedValue, ORM\\Column]', '    private ?int $id = null;', '', '    #[ORM\\ManyToOne(targetEntity: Organization::class)]',
    '    private ?Organization $organization = null;', '', '    #[ORM\\Column]', '    private string $number;', '}')
  const ctrl = controller('InvoiceController', ['App\\Entity\\Invoice'], [
    ['public function show(EntityManagerInterface $em, int $id): Response', '{', '    $invoice = $em->getRepository(Invoice::class)->find($id);', '', '    return $this->json($invoice);', '}'],
    ['public function load(EntityManagerInterface $em, int $id): Response', '{', '    return $this->json($em->find(Invoice::class, $id));', '}'],
    ['public function showScoped(EntityManagerInterface $em, int $id): Response', '{', "    $invoice = $em->getRepository(Invoice::class)->findOneBy(['id' => $id, 'organization' => $this->getUser()->getOrganization()]);", '', '    return $this->json($invoice);', '}'],
  ])
  withRepo({ 'src/Entity/Invoice.php': entity, 'src/Controller/InvoiceController.php': ctrl }, root => {
    const r = auditPhp(root)
    assert.equal(r.tenantModels, 1)
    assert.deepEqual(ofKind(r.obligations, 'unscoped_entity_lookup'), ['load', 'show'])
  })
})

test('php repo walk: .php sources are indexed; *Test.php and tests/ dirs are not', () => {
  const vulnerable = controller('ProjectController', ['App\\Models\\Project'], [['public function show(string $id)', '{', '    return Project::findOrFail($id);', '}']])
  withRepo({ ...SCHEMA, 'app/ProjectControllerTest.php': vulnerable, 'tests/Feature/ProjectController.php': vulnerable }, root => {
    const r = auditPhp(root)
    assert.equal(r.filesScanned, Object.keys(SCHEMA).length)
    assert.deepEqual(r.obligations, [])
  })
})

// ---- laradesk vulnerable / clean twins (tests/fixtures/mechanism-kit-twins) ----------------------------------------

const LARADESK = join(import.meta.dirname, 'fixtures', 'mechanism-kit-twins', 'laradesk')

test('laradesk: every vulnerable twin obligation is flagged (all adapters + sibling diff); the clean twin emits 0', () => {
  const adapters = [tsPrismaTypeormAdapter, pythonDjangoSqlaAdapter, ...POLYGLOT_ORM_ADAPTERS]
  const audit = (root: string) => collectDataAccessObligations(root, { adapters, scopingDiff: diffOrmQueryScoping, env: {} })
  const vuln = audit(join(LARADESK, 'vulnerable')), clean = audit(join(LARADESK, 'clean'))
  assert.deepEqual([...vuln.adapterErrors, ...clean.adapterErrors], [])
  assert.deepEqual(vuln.obligations.map(o => `${o.kind}:${o.model}@${o.enclosingSymbol}`).sort(), [
    'permissive_schema_mass_assignment:Membership@(module)',
    'permissive_schema_mass_assignment:Membership@updateProfile',
    'unscoped_entity_lookup:Ticket@show',
    'unverified_secondary_fk_binding:Ticket@move',
  ])
  assert.ok(vuln.obligations.every(o => o.language === 'php'))
  assert.deepEqual(vuln.obligations.find(o => o.kind === 'unverified_secondary_fk_binding')!.secondaryFkFields, ['inbox_id'])
  for (const [kind, file] of [
    ['unscoped_entity_lookup', 'app/Http/Controllers/TicketController.php'],
    ['permissive_schema_mass_assignment', 'app/Http/Controllers/MemberController.php'],
    ['unverified_secondary_fk_binding', 'app/Http/Controllers/TicketController.php'],
  ] as const) assert.ok(vuln.obligations.some(o => o.kind === kind && o.file === file), `${kind} @ ${file}`)
  assert.deepEqual(clean.obligations, [])
  assert.equal(clean.accessSites, vuln.accessSites + 1, 'clean twin adds the tenant-scoped Inbox load')
  assert.ok(clean.tenantModels >= 3)
})
