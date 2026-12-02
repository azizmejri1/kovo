// Single source of truth for the CLI version and the container image tags it pins.
import { readFileSync } from 'node:fs'

const pkg = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'))

/** Published `@kovo-sh/cli` version (stamped by release.yml at publish time). */
export const CLI_VERSION = String(pkg.version)

/** Every published CLI pins the container images released under the same tag. */
export const DEFAULT_IMAGE_TAG = `v${CLI_VERSION}`

export const KOVO_IMAGE_REPOSITORY = 'ghcr.io/kovo-sh/kovo'
export const WORKER_IMAGE_REPOSITORY = 'ghcr.io/kovo-sh/kovo-worker'

export const DEFAULT_KOVO_IMAGE = `${KOVO_IMAGE_REPOSITORY}:${DEFAULT_IMAGE_TAG}`
export const DEFAULT_WORKER_IMAGE = `${WORKER_IMAGE_REPOSITORY}:${DEFAULT_IMAGE_TAG}`

/** Minimum supported Node.js runtime (mirrors `engines.node`). */
export const MIN_NODE_VERSION = '20.11.0'

/** Docker image tag grammar: `[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}`. */
export const IMAGE_TAG_RE = /^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$/

/** Server + worker image references for a release tag. */
export function imagesForTag(tag) {
  if (!IMAGE_TAG_RE.test(String(tag))) throw new Error(`Invalid image tag "${String(tag)}" (expected e.g. ${DEFAULT_IMAGE_TAG}).`)
  return {
    tag,
    kovoImage: `${KOVO_IMAGE_REPOSITORY}:${tag}`,
    workerImage: `${WORKER_IMAGE_REPOSITORY}:${tag}`,
  }
}

/** Compare dotted numeric versions (`20.11.0` style, ignores any leading `v` and pre-release suffix). */
export function compareVersions(a, b) {
  const parse = v => String(v).replace(/^v/, '').split('-')[0].split('.').map(n => Number.parseInt(n, 10) || 0)
  const [x, y] = [parse(a), parse(b)]
  for (let i = 0; i < Math.max(x.length, y.length); i += 1) {
    const diff = (x[i] ?? 0) - (y[i] ?? 0)
    if (diff !== 0) return diff > 0 ? 1 : -1
  }
  return 0
}
