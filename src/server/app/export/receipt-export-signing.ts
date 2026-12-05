/**
 * Portable ProofReceipt export — workspace Ed25519 signing-key custody and bundle signing bytes.
 */
import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync } from 'node:crypto'
import type { KeyObject } from 'node:crypto'
import { chmodSync, existsSync, lstatSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { canonicalJson } from '../../core/scope/policy.ts'
import type { Store } from '../../store.ts'
import type {
  ProofReceiptExportPayload,
  ReceiptBundleAlgorithm,
  ReceiptSigningKeyPair,
} from './receipt-export-types.ts'

const RECEIPT_SIGNING_KEY_FILE = 'receipt-signing.ed25519.pem'
const RECEIPT_SIGNING_PUB_FILE = 'receipt-signing.ed25519.pub.pem'

export function ed25519KeyId(publicKey: KeyObject): string {
  const der = publicKey.export({ type: 'spki', format: 'der' })
  return `ed25519:${createHash('sha256').update(der).digest('hex').slice(0, 16)}`
}

function readValidatedReceiptSigningKey(
  privateKeyPath: string,
  publicKeyPath: string,
): ReceiptSigningKeyPair {
  const st = lstatSync(privateKeyPath)
  if (st.isSymbolicLink() || !st.isFile()) {
    throw new Error('Receipt signing private key must be a regular file.')
  }
  if ((st.mode & 0o077) !== 0) {
    throw new Error('Receipt signing private key must have owner-only (0600) permissions.')
  }
  const pem = readFileSync(privateKeyPath, 'utf8')
  const privateKey = createPrivateKey(pem)
  if (privateKey.asymmetricKeyType !== 'ed25519') {
    throw new Error('Receipt signing private key must be an Ed25519 key.')
  }
  const publicKey = createPublicKey(privateKey)
  if (!existsSync(publicKeyPath)) {
    try {
      const publicPem = publicKey.export({ type: 'spki', format: 'pem' }).toString()
      writeFileSync(publicKeyPath, publicPem, { mode: 0o644 })
    } catch {
      /* best-effort convenience export */
    }
  }
  return {
    privateKey,
    publicKey,
    keyId: ed25519KeyId(publicKey),
    privateKeyPath,
    publicKeyPath,
  }
}

/**
 * Load or generate a random workspace Ed25519 signing keypair persisted with strict `0600`
 * permissions under `<KOVO_DATA_DIR>/credentials/` (M-23). Never derives signing keys from
 * workspace UUIDs or other public identifiers.
 */
export function loadOrCreateReceiptSigningKeyPair(storage: Store): ReceiptSigningKeyPair {
  const credDir = join(storage.directory, 'credentials')
  mkdirSync(credDir, { recursive: true, mode: 0o700 })
  chmodSync(credDir, 0o700)
  const privateKeyPath = join(credDir, RECEIPT_SIGNING_KEY_FILE)
  const publicKeyPath = join(credDir, RECEIPT_SIGNING_PUB_FILE)

  if (existsSync(privateKeyPath)) {
    return readValidatedReceiptSigningKey(privateKeyPath, publicKeyPath)
  }

  const { privateKey, publicKey } = generateKeyPairSync('ed25519')
  const privatePem = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString()
  const publicPem = publicKey.export({ type: 'spki', format: 'pem' }).toString()
  try {
    writeFileSync(privateKeyPath, privatePem, { mode: 0o600, flag: 'wx' })
    chmodSync(privateKeyPath, 0o600)
  } catch (err) {
    if ((err as { code?: string }).code === 'EEXIST') {
      return readValidatedReceiptSigningKey(privateKeyPath, publicKeyPath)
    }
    throw err
  }
  writeFileSync(publicKeyPath, publicPem, { mode: 0o644 })
  return {
    privateKey,
    publicKey,
    keyId: ed25519KeyId(publicKey),
    privateKeyPath,
    publicKeyPath,
  }
}

export function payloadSigningBytes(
  payload: ProofReceiptExportPayload,
  payloadSha256: string,
  envelope: { algorithm: ReceiptBundleAlgorithm; keyId?: string | null },
): Buffer {
  return Buffer.from(
    `kovo.receipt-bundle.v2\n${envelope.algorithm}\n${envelope.keyId ?? ''}\n${payloadSha256}\n${canonicalJson(payload)}`,
    'utf8',
  )
}
