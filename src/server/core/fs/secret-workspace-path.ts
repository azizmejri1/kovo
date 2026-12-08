/**
 * Single authoritative secret-path classifier for repository / workspace files (`.env`-class files, private
 * keys, credential files and credential directories). Lives in `core/fs` so every layer that reads repo files
 * (`discovery` snapshot walk, `verify` repo reads, `engine` source tools) shares one definition; the
 * `ScopedRepoPath` jail (`scoped-path.ts`) receives it as its `isSecretPath` policy.
 */
import { extname } from 'node:path'

const SECRET_EXTENSIONS: ReadonlySet<string> = new Set([
  '.key',
  '.pem',
  '.pat',
  '.salt',
  '.p12',
  '.pfx',
  '.jks',
  '.keystore',
])

const SECRET_EXACT_BASENAMES: ReadonlySet<string> = new Set([
  '.env',
  '.envrc',
  '.npmrc',
  '.pypirc',
  '.netrc',
  '.pgpass',
  'id_rsa',
  'id_ed25519',
  'id_ecdsa',
  'id_dsa',
  'htpasswd',
  '.htpasswd',
  'secrets.json',
  'secrets.yml',
  'secrets.yaml',
])

const SECRET_CREDENTIAL_FILE_RE =
  /(?:^|[._-])credentials(?:$|\.(?:json|ya?ml|toml|ini|cfg|conf|txt|xml|properties|env|bak)$)|\.(?:credentials|secret|secrets)$/i
const SECRET_DIR_SEGMENT_RE = /^(?:\.?credentials|\.secrets)$/i

/** True when one directory segment names a credential / secrets directory. */
export function isSecretWorkspaceDirSegment(segment: string): boolean {
  return SECRET_DIR_SEGMENT_RE.test(segment)
}

/** True when a workspace-relative path (either separator) names a secret-bearing file or lives in a secret dir. */
export function isSecretWorkspacePath(filePath: string): boolean {
  const normalized = filePath.replaceAll('\\', '/')
  const segments = normalized.split('/').filter(Boolean)
  if (segments.length === 0) return false

  // Check directory segments for credential/secret directories.
  for (let i = 0; i < segments.length - 1; i += 1) {
    if (isSecretWorkspaceDirSegment(segments[i]!)) return true
  }

  const base = segments[segments.length - 1]!.toLowerCase()
  if (base === '.env.example') return false
  if (base.startsWith('.env.')) return true
  if (SECRET_EXACT_BASENAMES.has(base)) return true

  const ext = extname(base).toLowerCase()
  if (SECRET_EXTENSIONS.has(ext)) return true
  if (SECRET_CREDENTIAL_FILE_RE.test(base)) return true

  return false
}
