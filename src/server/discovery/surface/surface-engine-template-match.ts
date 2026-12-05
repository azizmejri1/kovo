import type { BrokerExchangeResult } from '../../boundary/transport/broker.ts'
import type { SafeTemplate } from '../../../templates/loader.ts'

// run_safe_templates helpers: placeholder substitution and matcher text extraction.

export function substitute(text: string, vars: Record<string, string>, encode: boolean): string {
  return text.replace(
    /\{\{(rand|kovo_canary_http|kovo_canary_dns|discovered_protected_path|discovered_api_path)\}\}/g,
    (_m, name: string) => {
      const value = vars[name] ?? ''
      // Discovered paths are complete, already-safe path templates: never percent-encode the leading "/".
      return encode && !name.startsWith('discovered_') ? encodeURIComponent(value) : value
    },
  )
}

export function templateNeedsDiscoveredPath(template: SafeTemplate): boolean {
  const serialized = `${template.request.path} ${template.control?.path ?? ''}`
  return /\{\{discovered_(?:protected|api)_path\}\}/.test(serialized)
}

export function pathResolves(template: SafeTemplate, vars: Record<string, string>): boolean {
  const resolved = substitute(template.request.path, vars, true)
  if (!resolved || resolved.includes('{{')) return false
  if (!resolved.startsWith('/') && !/^https?:\/\//.test(resolved)) return false
  return true
}

export function matcherPartText(part: 'body' | 'header' | 'all', ex: BrokerExchangeResult): string {
  const headers = Object.entries(ex.respHeaders)
    .map(([k, v]) => `${k}: ${v}`)
    .join('\n')
  if (part === 'header') return headers
  if (part === 'body') return ex.body
  return `${headers}\n\n${ex.body}`
}

export function snippetAround(text: string, needle: string, caseInsensitive = true): string {
  const hay = caseInsensitive ? text.toLowerCase() : text
  const idx = hay.indexOf(caseInsensitive ? needle.toLowerCase() : needle)
  if (idx < 0) return needle.slice(0, 80)
  return text
    .slice(Math.max(0, idx - 30), idx + needle.length + 50)
    .replace(/\s+/g, ' ')
    .slice(0, 160)
}
