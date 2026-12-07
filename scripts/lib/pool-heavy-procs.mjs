/**
 * Heavy-process census for pool-scheduler (local `probeLocal` + remote `REMOTE_PROBE_SCRIPT` awk, kept in parity).
 *
 * Input: `ps -eo pgid=,stat=,args=` (HEAVY_PS_ARGS). A line without a leading `<pgid> <stat>` is read as bare
 * args in its own group (legacy fixtures).
 *
 * Rules (phantom-burst fix: idle daemons and wrapper payloads once reserved 2 cores each):
 *  - Classify by the executable only: the basename of argv[0] with any .sh/.mjs/.cjs/.js/.ts suffix removed.
 *    Flags and payloads are never substring-matched. `--packaging=docker` is not docker, and a
 *    `tailscaled be-child ssh --cmd=... worker-gate` wrapper is not a gate.
 *  - Launchers (node, nodejs, npx, env, bash, sh, dash, zsh) are classified by their script operand
 *    (`bash scripts/worker-gate.sh` -> gate, `npx tsx x.ts` -> tooling). `node --test` -> nodeTest. Inline
 *    payloads (`sh -c ...`, `node -e ...`) are opaque: they are never classified.
 *  - Idle infrastructure daemons never count (dockerd, docker-proxy, containerd, containerd-shim*, tailscaled,
 *    sshd, buildkitd, and `esbuild --service`). Chromium `--type=` helpers do not count either.
 *  - Zombie and stopped processes (stat Z / T) do not count.
 *  - One per process group: a gate's subshells and `node --test` children share its pgid, so they count once.
 *    load1 already captures real CPU, and the caller's in-flight jobs are already reserved.
 */

/** `ps -eo` column list both probes use. */
export const HEAVY_PS_ARGS = Object.freeze(['-eo', 'pgid=,stat=,args='])

export const HEAVY_KINDS = Object.freeze([
  'tsc',
  'nodeTest',
  'docker',
  'chromium',
  'claude',
  'tooling',
  'gate',
])

const PROGRAM_KIND = Object.freeze({
  tsc: 'tsc',
  docker: 'docker',
  'docker-compose': 'docker',
  chromium: 'chromium',
  chrome: 'chromium',
  headless_shell: 'chromium',
  claude: 'claude',
  tsx: 'tooling',
  oxfmt: 'tooling',
  esbuild: 'tooling',
  'worker-gate': 'gate',
  'run-fast-tests': 'gate',
  'run-static-checks': 'gate',
})
const IDLE_DAEMON_RE =
  /^(?:dockerd|docker-proxy|containerd|containerd-shim.*|tailscaled|sshd.*|buildkitd)$/
const LAUNCHER_RE = /^(?:node|nodejs|npx|env|bash|sh|dash|zsh)$/
const SHELL_RE = /^(?:bash|sh|dash|zsh)$/
const SHELL_INLINE_RE = /^-[A-Za-z]*c[A-Za-z]*$/
const NODE_INLINE_RE = /^(?:-e|-p|--eval|--print)$/
const VALUE_FLAG_RE =
  /^(?:-r|--require|--import|--loader|--experimental-loader|--test-concurrency|--test-reporter|--test-reporter-destination|--test-name-pattern)$/
const STRUCTURED_LINE_RE = /^(\d+)\s+([A-Za-z<+]+)\s+(\S.*)$/
const MAX_LAUNCHER_HOPS = 4

const programName = tok =>
  String(tok)
    .replace(/.*\//, '')
    .replace(/\.(?:sh|mjs|cjs|js|ts)$/, '')

/** Heavy kind of one args vector (whitespace-split `ps` args), or null. */
export function classifyHeavyArgs(tokens) {
  let i = 0
  for (let hop = 0; hop < MAX_LAUNCHER_HOPS && i < tokens.length; hop++) {
    const name = programName(tokens[i])
    if (IDLE_DAEMON_RE.test(name)) return null
    if (!LAUNCHER_RE.test(name)) {
      const kind = PROGRAM_KIND[name] ?? null
      if (kind === 'chromium' && tokens.some(t => t.startsWith('--type='))) return null
      if (name === 'esbuild' && tokens.some(t => t === '--service' || t.startsWith('--service=')))
        return null
      return kind
    }
    const shell = SHELL_RE.test(name)
    const nodeish = name.startsWith('node')
    for (i++; i < tokens.length; i++) {
      const t = tokens[i]
      if (shell && SHELL_INLINE_RE.test(t)) return null
      if (nodeish && NODE_INLINE_RE.test(t)) return null
      if (nodeish && t === '--test') return 'nodeTest'
      if (VALUE_FLAG_RE.test(t)) i++
      else if (name === 'env' && t.includes('=')) continue
      else if (!t.startsWith('-')) break
    }
  }
  return null
}

/** Count heavy process groups from `ps -eo pgid=,stat=,args=` output. */
export function countHeavyProcesses(psText) {
  const counts = {
    tsc: 0,
    nodeTest: 0,
    docker: 0,
    chromium: 0,
    claude: 0,
    tooling: 0,
    gate: 0,
    total: 0,
  }
  const groups = new Set()
  String(psText)
    .split('\n')
    .forEach((raw, idx) => {
      const line = raw.trim()
      if (!line || line.includes('KOVO_POOL_PROBE')) return
      const m = STRUCTURED_LINE_RE.exec(line)
      const group = m ? m[1] : `line:${idx}`
      if (m && /^[ZT]/.test(m[2])) return
      if (groups.has(group)) return
      const kind = classifyHeavyArgs((m ? m[3] : line).split(/\s+/))
      if (!kind) return
      groups.add(group)
      counts[kind]++
      counts.total++
    })
  return counts
}

/** POSIX awk port of countHeavyProcesses (prints the deduplicated total). Exported for hermetic parity tests. */
export const REMOTE_HEAVY_PROC_AWK = [
  'function pn(s){sub(/.*\\//,"",s);sub(/\\.(sh|mjs|cjs|js|ts)$/,"",s);return s}',
  'function has(re,  j){for(j=s;j<=NF;j++)if($j~re)return 1;return 0}',
  'function kind(  i,h,b,sh,nd){i=s;for(h=0;h<4&&i<=NF;h++){b=pn($i)',
  'if(b~/^(dockerd|docker-proxy|containerd|containerd-shim.*|tailscaled|sshd.*|buildkitd)$/)return ""',
  'if(b!~/^(node|nodejs|npx|env|bash|sh|dash|zsh)$/){',
  'if(b~/^(chromium|chrome|headless_shell)$/)return has("^--type=")?"":"chromium"',
  'if(b=="esbuild")return has("^--service(=|$)")?"":"tooling"',
  'if(b~/^(tsc|docker|docker-compose|claude|tsx|oxfmt|worker-gate|run-fast-tests|run-static-checks)$/)return b',
  'return ""}',
  'sh=(b~/^(bash|sh|dash|zsh)$/);nd=(b~/^node/)',
  'for(i++;i<=NF;i++){if(sh&&$i~/^-[A-Za-z]*c[A-Za-z]*$/)return ""',
  'if(nd&&$i~/^(-e|-p|--eval|--print)$/)return ""',
  'if(nd&&$i=="--test")return "nodeTest"',
  'if($i~/^(-r|--require|--import|--loader|--experimental-loader|--test-concurrency|--test-reporter|--test-reporter-destination|--test-name-pattern)$/)i++',
  'else if(b=="env"&&$i~/=/)continue',
  'else if($i!~/^-/)break}}',
  'return ""}',
  '/KOVO_POOL_PROBE/{next}',
  '{if($1~/^[0-9]+$/&&$2~/^[A-Za-z<+]+$/&&NF>2){g=$1;s=3;if($2~/^[ZT]/)next}else{g="line:" NR;s=1}',
  'if(g in seen)next;if(kind()!=""){seen[g]=1;n++}}',
  'END{print n+0}',
].join('\n')
