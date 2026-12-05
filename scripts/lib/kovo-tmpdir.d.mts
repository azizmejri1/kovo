/** Type surface for `kovo-tmpdir.mjs` (Kovo scratch dir resolution; never the `/tmp` tmpfs). */
export interface KovoTmpDirDeps {
  readonly home?: string
  readonly mkdir?: (dir: string) => void
}
export declare const KOVO_TMPDIR_HOME_SEGMENTS: readonly string[]
export declare const KOVO_TMPDIR_SHELL_PRELUDE: string
export declare function resolveKovoTmpDir(
  env?: Record<string, string | undefined>,
  deps?: KovoTmpDirDeps,
): string
export declare function ensureKovoTmpEnv(
  env?: Record<string, string | undefined>,
  deps?: KovoTmpDirDeps,
): Record<string, string | undefined>
