/**
 * SARIF export redaction: deep scrub of every string in a SARIF fragment (ZDR-aware), plus
 * approved patch diffs -> SARIF `fixes[].artifactChanges`.
 */
import { redact, redactForExport, redactPii, redactSignedUrlQueryParams } from '../../redact.ts'
import type { NamedSecret } from '../../redact.ts'
import { parseUnifiedDiff } from '../../unified-diff.ts'
import type { SarifArtifactChange, SarifPatchInput } from './sarif-export-types.ts'

export function parseArtifactChangesFromPatch(
  patch: SarifPatchInput,
  secrets: readonly NamedSecret[],
): SarifArtifactChange[] {
  const changes: SarifArtifactChange[] = []

  // M-24: Parse unified diff hunks strictly by declared line counts via shared parser,
  // emitting zero-width deletedRegion for insertion-only hunks (`oldCount === 0`).
  try {
    const filePatches = parseUnifiedDiff(patch.diff, { allowEmpty: true })
    for (const filePatch of filePatches) {
      if (filePatch.isDelete) continue
      const replacements: SarifArtifactChange['replacements'] = []
      for (const hunk of filePatch.hunks) {
        const inserted = hunk.entries
          .filter(entry => entry.kind === 'context' || entry.kind === 'add')
          .map(entry => entry.text)
        const deletedRegion =
          hunk.oldCount === 0
            ? (() => {
                const insertLine = Math.max(1, hunk.oldStart === 0 ? 1 : hunk.oldStart + 1)
                return { startLine: insertLine, startColumn: 1, endLine: insertLine, endColumn: 1 }
              })()
            : {
                startLine: Math.max(1, hunk.oldStart),
                endLine: Math.max(1, hunk.oldStart + hunk.oldCount - 1),
              }
        replacements.push({
          deletedRegion,
          insertedContent: {
            text: redact(inserted.join('\n') + (inserted.length ? '\n' : ''), secrets),
          },
        })
      }
      if (replacements.length > 0) {
        changes.push({
          artifactLocation: { uri: filePatch.normalizedPath },
          replacements,
        })
      }
    }
  } catch {
    // Fall through to explicit codeLocations + fixAfter fallback when diff is unparseable.
  }

  // Fallback to explicit codeLocations + fixAfter if diff had no parseable hunks.
  if (changes.length === 0 && patch.codeLocations?.length && patch.fixAfter !== undefined) {
    const loc = patch.codeLocations[0]
    changes.push({
      artifactLocation: { uri: loc.file },
      replacements: [
        {
          deletedRegion: {
            startLine: Math.max(1, loc.startLine),
            endLine: Math.max(loc.startLine, loc.endLine ?? loc.startLine),
          },
          insertedContent: { text: redact(patch.fixAfter, secrets) },
        },
      ],
    })
  }

  return changes
}

function scrubSarifText(value: string, secrets: readonly NamedSecret[], zdr: boolean): string {
  return zdr
    ? redactSignedUrlQueryParams(redactPii(value, { secrets }))
    : redactForExport(value, secrets)
}

export function redactDeep<T>(value: T, secrets: readonly NamedSecret[], zdr = false): T {
  if (typeof value === 'string') {
    return scrubSarifText(value, secrets, zdr) as unknown as T
  }
  if (Array.isArray(value)) {
    return value.map(item => redactDeep(item, secrets, zdr)) as unknown as T
  }
  if (value && typeof value === 'object') {
    const out: Record<string, unknown> = {}
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (v !== undefined) out[k] = redactDeep(v, secrets, zdr)
    }
    return out as T
  }
  return value
}
