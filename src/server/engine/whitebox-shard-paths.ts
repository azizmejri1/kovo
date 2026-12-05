/** WB-4 workspace path primitive shared by app-unit discovery and deterministic dossier promotion. */

/** Normalize a repo path to forward-slash, no leading `./`, no trailing `/` (`.` -> ''). */
export const normWorkspaceRel = (raw: string): string => {
  let s = raw.trim().split('\\').join('/')
  while (s.startsWith('./')) s = s.slice(2)
  while (s.endsWith('/')) s = s.slice(0, -1)
  return s === '.' ? '' : s
}
