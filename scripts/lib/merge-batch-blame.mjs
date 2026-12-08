/**
 * Exact Opus-finding -> batch-branch attribution for scripts/merge-batch.mjs (C29-LATENCY S3).
 *
 * A blocking seam finding `{ file, line }` is attributed, in order, by:
 *   1. `blame`: `git blame -L <line>,<line>` on the merged tip; the blamed commit is owned by every batch
 *      branch that reaches it while the base does not (commit reachability);
 *   2. `hunk`:  the tip line is mapped back into each branch's own file version (through the branch->tip
 *      `-U0` hunks) and overlap-tested against that branch's merge-base..branch hunks — this catches
 *      deletions and edits next to an unchanged line that blame alone hands to the base;
 *   3. `file`:  only for line-less findings — or a cited line blame cannot resolve in the tip at all (past
 *      EOF / file absent: invalid line evidence) — the branches whose own diff touched the file.
 * Anything left is `unattributed` (an external-seam finding with null blame): the caller isolates the
 * remaining branches with per-branch re-tests instead of ejecting the whole batch.
 *
 * `git(cwd, args, { allowFail })` => `{ ok, out }` is injected by the caller (scripts/merge-batch.mjs).
 */

const HUNK_RE = /^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@/

/** Parse the `@@ -a,b +c,d @@` headers of a `-U0` unified diff. */
export function parseHunks(diffText) {
  const hunks = []
  for (const line of String(diffText || '').split('\n')) {
    const m = HUNK_RE.exec(line)
    if (!m) continue
    hunks.push({
      oldStart: Number(m[1]),
      oldLen: m[2] === undefined ? 1 : Number(m[2]),
      newStart: Number(m[3]),
      newLen: m[4] === undefined ? 1 : Number(m[4]),
    })
  }
  return hunks
}

/**
 * Map a line of the diff's NEW side back to its OLD side through `-U0` hunks (sorted, non-overlapping).
 * null when that new-side line was itself added or rewritten by the diff (it has no old-side twin).
 */
export function mapNewLineToOld(hunks, line) {
  let delta = 0
  for (const h of hunks) {
    const firstChanged = h.newLen > 0 ? h.newStart : h.newStart + 1
    if (line < firstChanged) return line + delta
    if (h.newLen > 0 && line < h.newStart + h.newLen) return null
    delta += h.oldLen - h.newLen
  }
  return line + delta
}

/** Does `line` (new-side coordinates) fall inside a hunk, or sit right next to a pure-deletion point? */
export function lineInHunks(hunks, line) {
  return hunks.some(h =>
    h.newLen > 0
      ? line >= h.newStart && line < h.newStart + h.newLen
      : line === h.newStart || line === h.newStart + 1,
  )
}

const BLAME_HEAD_RE = /^([0-9a-f]{40,64}) \d+ \d+/

/** Commit that last touched `file:line` in `tipSha`, or '' when blame cannot resolve it. */
export function blameCommit(git, repo, tipSha, file, line) {
  const r = git(repo, ['blame', '--porcelain', '-L', `${line},${line}`, tipSha, '--', file], {
    allowFail: true,
  })
  if (!r.ok) return ''
  const m = BLAME_HEAD_RE.exec(r.out.split('\n')[0] || '')
  return m ? m[1] : ''
}

/** Per-call memo of merge-bases, touched-file sets and hunk lists (one attribution pass, then dropped). */
function makeBranchView(git, repo, baseSha, tipSha) {
  const memo = new Map()
  const once = (key, fn) => {
    if (!memo.has(key)) memo.set(key, fn())
    return memo.get(key)
  }
  const mergeBase = b =>
    once(
      `mb:${b.sha}`,
      () => git(repo, ['merge-base', baseSha, b.sha], { allowFail: true }).out || baseSha,
    )
  const touched = b =>
    once(`files:${b.sha}`, () => {
      const r = git(repo, ['diff', '--name-only', '--no-renames', mergeBase(b), b.sha], {
        allowFail: true,
      })
      if (!r.ok)
        throw new Error(
          `merge-batch blame: cannot diff ${b.name} (${b.sha.slice(0, 8)}) against its merge-base`,
        )
      return new Set(r.out.split('\n').filter(Boolean))
    })
  const hunks = (from, to, file) =>
    once(`hunks:${from}:${to}:${file}`, () => {
      const r = git(repo, ['diff', '-U0', '--no-renames', '--no-color', from, to, '--', file], {
        allowFail: true,
      })
      return r.ok ? parseHunks(r.out) : null
    })
  const reaches = (b, commit) =>
    once(
      `anc:${commit}:${b.sha}`,
      () => git(repo, ['merge-base', '--is-ancestor', commit, b.sha], { allowFail: true }).ok,
    )
  const inBase = commit =>
    once(
      `base:${commit}`,
      () => git(repo, ['merge-base', '--is-ancestor', commit, baseSha], { allowFail: true }).ok,
    )
  return { mergeBase, touched, hunks, reaches, inBase, tipSha }
}

/**
 * Branches owning the blamed commit of the tip line (reachable from the branch, not from the base);
 * null when blame cannot resolve the cited line in the tip at all.
 */
function attributeByBlame(git, repo, view, group, f) {
  const commit = blameCommit(git, repo, view.tipSha, f.file, f.line)
  if (!commit) return null
  if (view.inBase(commit)) return []
  return group.filter(b => view.reaches(b, commit))
}

/** Branches whose own merge-base..branch hunks overlap the tip line, mapped into that branch's file version. */
function attributeByHunks(view, group, f) {
  return group.filter(b => {
    if (!view.touched(b).has(f.file)) return false
    const toTip = view.hunks(b.sha, view.tipSha, f.file)
    const own = view.hunks(view.mergeBase(b), b.sha, f.file)
    if (!toTip || !own) return false
    const branchLine = mapNewLineToOld(toTip, f.line)
    return branchLine !== null && lineInHunks(own, branchLine)
  })
}

/**
 * Attribute blocking findings on the merged `tipSha` (built on `baseSha`) to the batch `group`.
 * Returns `{ byBranch: Map<name, finding[]>, unattributed: finding[] }`; each attributed finding carries
 * `blame: 'blame' | 'hunk' | 'file'` (the evidence used).
 */
export function attributeFindings(git, repo, { baseSha, tipSha, group, findings }) {
  const view = makeBranchView(git, repo, baseSha, tipSha)
  const byBranch = new Map()
  const unattributed = []
  for (const f of findings) {
    const hasLine = !!f.file && Number.isInteger(f.line) && f.line > 0
    const blamed = hasLine ? attributeByBlame(git, repo, view, group, f) : null
    let method = 'blame'
    let owners = blamed || []
    if (blamed && !owners.length) {
      owners = attributeByHunks(view, group, f)
      method = 'hunk'
    } else if (!blamed && f.file) {
      owners = group.filter(b => view.touched(b).has(f.file))
      method = 'file'
    }
    if (!owners.length) {
      unattributed.push(f)
      continue
    }
    for (const b of owners)
      byBranch.set(b.name, [...(byBranch.get(b.name) || []), { ...f, blame: method }])
  }
  return { byBranch, unattributed }
}

/**
 * Pure ejection plan for an Opus BLOCK on a multi-branch group: eject exactly the attributed branches;
 * when any finding stayed unattributed, the clean rest is isolated (per-branch re-test) instead of being
 * re-run combined — or, before exact blame, ejected wholesale. A single-branch group is always its own culprit.
 */
export function planOpusEjection(group, blocking, attribution) {
  if (group.length <= 1 || !attribution) {
    return {
      ejected: group.map(b => ({ branch: b, findings: blocking })),
      rest: [],
      isolate: false,
    }
  }
  const ejected = group
    .filter(b => attribution.byBranch.has(b.name))
    .map(b => ({ branch: b, findings: attribution.byBranch.get(b.name) }))
  const out = new Set(ejected.map(e => e.branch.name))
  const rest = group.filter(b => !out.has(b.name))
  return { ejected, rest, isolate: attribution.unattributed.length > 0 && rest.length > 0 }
}
