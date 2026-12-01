/**
 * Hand-rolled JSON reader with duplicate-key detection.
 *
 * The claims pipeline (`legacy-dual-parse` policy) reads duplicate object keys
 * with an explicit precedence, so validation and commit can disagree on the
 * same raw body. The `strict-unique-keys` policy rejects such bodies outright.
 */
import { badRequest } from './http.ts';

export interface JsonReadResult {
  ok: boolean;
  /** Parsed value (undefined when parsing failed). */
  value?: unknown;
  /** Object paths that carried more than one key occurrence, e.g. `$.amount`. */
  duplicateKeys: string[];
}

/**
 * Parse JSON text. `keep` selects which occurrence wins when an object repeats
 * a key, mirroring real-world parser divergences:
 *   - `'first'`: first occurrence wins (lenient legacy reader).
 *   - `'last'` : last occurrence wins (matches ECMAScript `JSON.parse`).
 */
export function readJson(raw: string, keep: 'first' | 'last'): JsonReadResult {
  const duplicateKeys: string[] = [];
  let pos = 0;

  function skipWs(): void {
    while (pos < raw.length) {
      const ch = raw[pos];
      if (ch === ' ' || ch === '\t' || ch === '\n' || ch === '\r') pos += 1;
      else break;
    }
  }

  function parseString(): string | undefined {
    if (raw[pos] !== '"') return undefined;
    pos += 1;
    let out = '';
    while (pos < raw.length) {
      const ch = raw[pos];
      if (ch === '"') {
        pos += 1;
        return out;
      }
      if (ch === '\\') {
        const esc = raw[pos + 1];
        if (esc === undefined) return undefined;
        if (esc === 'u') {
          const hex = raw.slice(pos + 2, pos + 6);
          if (!/^[0-9a-fA-F]{4}$/.test(hex)) return undefined;
          out += String.fromCharCode(Number.parseInt(hex, 16));
          pos += 6;
          continue;
        }
        const simple: Record<string, string> = {
          '"': '"',
          '\\': '\\',
          '/': '/',
          b: '\b',
          f: '\f',
          n: '\n',
          r: '\r',
          t: '\t',
        };
        const mapped = simple[esc];
        if (mapped === undefined) return undefined;
        out += mapped;
        pos += 2;
        continue;
      }
      out += ch;
      pos += 1;
    }
    return undefined;
  }

  function parseNumber(): number | undefined {
    const start = pos;
    if (raw[pos] === '-') pos += 1;
    while (pos < raw.length && /[0-9]/.test(raw[pos] ?? '')) pos += 1;
    let isFloat = false;
    if (raw[pos] === '.') {
      isFloat = true;
      pos += 1;
      while (pos < raw.length && /[0-9]/.test(raw[pos] ?? '')) pos += 1;
    }
    if (raw[pos] === 'e' || raw[pos] === 'E') {
      isFloat = true;
      pos += 1;
      if (raw[pos] === '+' || raw[pos] === '-') pos += 1;
      while (pos < raw.length && /[0-9]/.test(raw[pos] ?? '')) pos += 1;
    }
    const text = raw.slice(start, pos);
    if (text.length === 0 || text === '-') return undefined;
    const num = Number(text);
    if (!Number.isFinite(num)) return undefined;
    return isFloat ? num : num;
  }

  const literals: Record<string, unknown> = { true: true, false: false, null: null };

  function parseValue(path: string): unknown | undefined {
    skipWs();
    const ch = raw[pos];
    if (ch === undefined) return undefined;
    if (ch === '{') {
      pos += 1;
      const seen = new Set<string>();
      const out: Record<string, unknown> = Object.create(null);
      skipWs();
      if (raw[pos] === '}') {
        pos += 1;
        return out;
      }
      for (;;) {
        skipWs();
        const keyPath = path === '' ? '' : path;
        const key = parseString();
        if (key === undefined) return undefined;
        skipWs();
        if (raw[pos] !== ':') return undefined;
        pos += 1;
        const childPath = `${keyPath ? `${keyPath}.` : '$.'}${key}`;
        const val = parseValue(childPath);
        if (val === undefined) return undefined;
        if (seen.has(key)) {
          duplicateKeys.push(childPath);
          if (keep === 'first') {
            // keep the earlier occurrence
          } else {
            out[key] = val;
          }
        } else {
          seen.add(key);
          out[key] = val;
        }
        skipWs();
        const sep = raw[pos];
        if (sep === ',') {
          pos += 1;
          continue;
        }
        if (sep === '}') {
          pos += 1;
          return out;
        }
        return undefined;
      }
    }
    if (ch === '[') {
      pos += 1;
      const out: unknown[] = [];
      skipWs();
      if (raw[pos] === ']') {
        pos += 1;
        return out;
      }
      let index = 0;
      for (;;) {
        const val = parseValue(`${path}[${index}]`);
        if (val === undefined) return undefined;
        out.push(val);
        index += 1;
        skipWs();
        const sep = raw[pos];
        if (sep === ',') {
          pos += 1;
          continue;
        }
        if (sep === ']') {
          pos += 1;
          return out;
        }
        return undefined;
      }
    }
    if (ch === '"') {
      const str = parseString();
      return str;
    }
    if (ch === '-' || (ch >= '0' && ch <= '9')) {
      return parseNumber();
    }
    for (const [lit, val] of Object.entries(literals)) {
      if (raw.startsWith(lit, pos)) {
        pos += lit.length;
        return val;
      }
    }
    return undefined;
  }

  const value = parseValue('');
  skipWs();
  if (value === undefined || pos !== raw.length) {
    return { ok: false, duplicateKeys };
  }
  return { ok: true, value, duplicateKeys };
}

/** Strict parse that rejects duplicate keys anywhere in the body. */
export function readJsonStrictUnique(raw: string): unknown {
  const result = readJson(raw, 'last');
  if (!result.ok) throw badRequest('invalid_json_body');
  if (result.duplicateKeys.length > 0) {
    throw badRequest('duplicate_json_key', { key: result.duplicateKeys[0] ?? 'unknown' });
  }
  return result.value;
}
