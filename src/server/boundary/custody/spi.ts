/**
 * `CustodyVault` SPI (Wave 1 W1-A, `boundary/custody`).
 *
 * One injectable seam over persona credential custody (`./vault.ts`), derived-capability handle
 * custody + per-run custody budgets (`./derived.ts`), and run-scoped principal custody
 * (`./principal.ts`). Auth adapters and browser-session flows resolve personas, read credential
 * files, build exact-scrub secret needles, and check origin scope admission through this interface,
 * so hermetic tests inject a fake vault instead of writing credential files to disk.
 *
 * Zero behavioral drift: every member of `defaultCustodyVault` IS the canonical custody function.
 * Signatures are expressed as `typeof <fn>` so this SPI never names storage-layer types itself.
 */
import {
  consumeRunCompositeVerifyBudget,
  consumeRunSealBudget,
  formatDerivedHandle,
  getRunCustodyBudgetUsage,
  hasRunCustodyBudget,
  isDerivedCapabilityHandle,
  parseDerivedHandle,
  resetRunCustodyBudgets,
  scrubDerivedSecrets,
} from './derived.ts'
import { getPrincipalCustodyStore, mergeRunSecretsWithCustody } from './principal.ts'
import {
  assertOriginsWithinProjectScope,
  buildPersonaSecretNeedles,
  bundleSecrets,
  createSecretNeedleBuilder,
  originMatchesAttachment,
  personaSecrets,
  readBrowserSessionCredentialFile,
  readLoginCredentialFile,
  resolveRunPersonas,
} from './vault.ts'

/** Per-run custody budget helpers (seal / composite-verify ceilings from `run-safety-budgets.ts`). */
export interface CustodyBudget {
  readonly consumeSeal: typeof consumeRunSealBudget
  readonly consumeCompositeVerify: typeof consumeRunCompositeVerifyBudget
  readonly usage: typeof getRunCustodyBudgetUsage
  readonly has: typeof hasRunCustodyBudget
  readonly reset: typeof resetRunCustodyBudgets
}

export interface CustodyVault {
  /** Resolve approved personas (credential paths, login config, origin allowlist) for a project. */
  readonly resolvePersonas: typeof resolveRunPersonas
  /** Read an email+password login credential file (owner-only, schema-validated). */
  readonly readLoginCredentials: typeof readLoginCredentialFile
  /** Read a captured browser-session credential bundle file. */
  readonly readBrowserSessionCredentials: typeof readBrowserSessionCredentialFile
  /** Exact-scrub persona secret needles for a resolved persona map. */
  readonly personaSecrets: typeof personaSecrets
  /** Provenance-tiered needle builder entry point shared with the kernel secret path. */
  readonly buildPersonaSecretNeedles: typeof buildPersonaSecretNeedles
  /** Incremental needle builder (primary credential + heuristic-derived needles). */
  readonly createSecretNeedleBuilder: typeof createSecretNeedleBuilder
  /** Scrubbable secrets carried by a minted credential bundle. */
  readonly bundleSecrets: typeof bundleSecrets
  /** Origin scope admission: every origin must sit inside the project's scope anchors (throws otherwise). */
  readonly assertOriginsWithinProjectScope: typeof assertOriginsWithinProjectScope
  /** Whether an origin matches a persona attachment pattern. */
  readonly originMatchesAttachment: typeof originMatchesAttachment
  /** Mint an opaque derived-capability handle for a hop receipt slot. */
  readonly formatHandle: typeof formatDerivedHandle
  /** Resolve a derived-capability handle back to `{ hopReceiptId, slot }` (`null` when malformed). */
  readonly parseHandle: typeof parseDerivedHandle
  /** Derived-capability handle shape test. */
  readonly isHandle: typeof isDerivedCapabilityHandle
  /** Scrub derived-capability secrets held by one or more vaults out of text. */
  readonly scrubDerivedSecrets: typeof scrubDerivedSecrets
  /** Run-scoped principal custody store lookup (no creation). */
  readonly principalStore: typeof getPrincipalCustodyStore
  /** Merge latest persona secrets with principal-custody secrets into a scrub list. */
  readonly mergeRunSecretsWithCustody: typeof mergeRunSecretsWithCustody
  /** Per-run custody budgets. */
  readonly budget: CustodyBudget
}

export type CustodyVaultOverrides = Partial<Omit<CustodyVault, 'budget'>> & { readonly budget?: Partial<CustodyBudget> }

/** Build a frozen `CustodyVault`; overrides replace individual members (hermetic tests). */
export function createCustodyVault(overrides: CustodyVaultOverrides = {}): CustodyVault {
  const budget: CustodyBudget = Object.freeze({
    consumeSeal: overrides.budget?.consumeSeal ?? consumeRunSealBudget,
    consumeCompositeVerify: overrides.budget?.consumeCompositeVerify ?? consumeRunCompositeVerifyBudget,
    usage: overrides.budget?.usage ?? getRunCustodyBudgetUsage,
    has: overrides.budget?.has ?? hasRunCustodyBudget,
    reset: overrides.budget?.reset ?? resetRunCustodyBudgets,
  })
  return Object.freeze({
    resolvePersonas: overrides.resolvePersonas ?? resolveRunPersonas,
    readLoginCredentials: overrides.readLoginCredentials ?? readLoginCredentialFile,
    readBrowserSessionCredentials: overrides.readBrowserSessionCredentials ?? readBrowserSessionCredentialFile,
    personaSecrets: overrides.personaSecrets ?? personaSecrets,
    buildPersonaSecretNeedles: overrides.buildPersonaSecretNeedles ?? buildPersonaSecretNeedles,
    createSecretNeedleBuilder: overrides.createSecretNeedleBuilder ?? createSecretNeedleBuilder,
    bundleSecrets: overrides.bundleSecrets ?? bundleSecrets,
    assertOriginsWithinProjectScope: overrides.assertOriginsWithinProjectScope ?? assertOriginsWithinProjectScope,
    originMatchesAttachment: overrides.originMatchesAttachment ?? originMatchesAttachment,
    formatHandle: overrides.formatHandle ?? formatDerivedHandle,
    parseHandle: overrides.parseHandle ?? parseDerivedHandle,
    isHandle: overrides.isHandle ?? isDerivedCapabilityHandle,
    scrubDerivedSecrets: overrides.scrubDerivedSecrets ?? scrubDerivedSecrets,
    principalStore: overrides.principalStore ?? getPrincipalCustodyStore,
    mergeRunSecretsWithCustody: overrides.mergeRunSecretsWithCustody ?? mergeRunSecretsWithCustody,
    budget,
  })
}

/** Process-wide default vault: every member is the canonical custody function. */
export const defaultCustodyVault: CustodyVault = createCustodyVault()
