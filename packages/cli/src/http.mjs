// Minimal bounded HTTP client on node:http/node:https (no fetch quirks, full Host/Origin control).
import http from 'node:http'
import https from 'node:https'
import { CliError } from './util.mjs'

const MAX_RESPONSE_BYTES = 64 * 1024 * 1024

/**
 * Perform one HTTP request. Resolves `{ status, headers, text }`; rejects only on transport errors
 * (connection refused, timeout, oversized body). Never follows redirects.
 */
export function httpRequest(url, { method = 'GET', headers = {}, body, timeoutMs = 30_000 } = {}) {
  const target = new URL(url)
  const lib = target.protocol === 'https:' ? https : target.protocol === 'http:' ? http : null
  if (!lib) return Promise.reject(new CliError(`Unsupported URL scheme "${target.protocol}" (expected http: or https:).`))
  return new Promise((resolve, reject) => {
    const req = lib.request(target, { method, headers, timeout: timeoutMs }, res => {
      const chunks = []
      let size = 0
      res.on('data', chunk => {
        size += chunk.length
        if (size > MAX_RESPONSE_BYTES) {
          req.destroy(new CliError('Response from Kovo exceeded the 64 MiB client limit.'))
          return
        }
        chunks.push(chunk)
      })
      res.on('end', () => resolve({ status: res.statusCode ?? 0, headers: res.headers, text: Buffer.concat(chunks).toString('utf8') }))
      res.on('error', reject)
    })
    req.on('timeout', () => req.destroy(new CliError(`Request to ${target.origin} timed out after ${Math.round(timeoutMs / 1000)}s.`)))
    req.on('error', reject)
    if (body !== undefined) req.end(body)
    else req.end()
  })
}
